<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\AuthPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Logger;
use dokuwiki\plugin\cloudflare\AccessJwt;

/**
 * Cloudflare Access single sign-on
 *
 * Logs in the DokuWiki user whose email matches the identity in the Cloudflare Access
 * token (Cf-Access-Jwt-Assertion), so users who passed Access don't log in twice.
 * The token is checked on every request; nothing is stored in a cookie, so the wiki
 * session ends when the Access session does.
 *
 * Audit: new Access sessions and refused tokens are announced with the event
 * PLUGIN_SECURITY_AUDIT (picked up by the security plugin, harmless without it).
 *
 * @license MIT
 */
class action_plugin_cloudflare_sso extends ActionPlugin
{
    /** @var string session key marking a session that was logged in by Access (value: the email) */
    public const SESSION_KEY = 'cloudflare_access';

    /** @var string session key caching the email → user lookup */
    protected const CACHE_KEY = 'cloudflare_access_cache';

    /** @var string session key remembering the last refusal, so it is announced once */
    protected const FAIL_KEY = 'cloudflare_access_fail';

    /** @var int seconds the email → user lookup and user data are reused */
    protected const CACHE_TTL = 300;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        $controller->register_hook('AUTH_LOGIN_CHECK', 'BEFORE', $this, 'handleLoginCheck');
        $controller->register_hook('ACTION_ACT_PREPROCESS', 'BEFORE', $this, 'handleLogout');
        $controller->register_hook('AUTH_USER_CHANGE', 'BEFORE', $this, 'handleUserChange');
        $controller->register_hook('ACTION_HEADERS_SEND', 'BEFORE', $this, 'handleHeaders');
    }

    /**
     * Log in from the Access token
     *
     * Runs before the normal cookie/password login. Without a valid token that maps to
     * exactly one user, it does nothing and the normal login continues.
     *
     * @param Event $event
     */
    public function handleLoginCheck(Event $event): void
    {
        global $INPUT;
        global $USERINFO;
        /** @var AuthPlugin|null $auth */
        global $auth;

        // the marker only stands while this request is logged in by Access
        $previous = $_SESSION[DOKU_COOKIE]['auth'][self::SESSION_KEY] ?? null;
        unset($_SESSION[DOKU_COOKIE]['auth'][self::SESSION_KEY]);

        if (!$this->getConf('sso')) return;
        if (!$auth instanceof AuthPlugin) return;

        $jwt = $INPUT->server->str(AccessJwt::SERVER_KEY);
        if ($jwt === '') return;

        try {
            $claims = $this->getValidator()->validate($jwt);
        } catch (\Throwable $e) {
            // anything unexpected (e.g. a malformed answer from Cloudflare) logs nobody in, and never 500s
            Logger::debug('cloudflare: Access token rejected: ' . $e->getMessage());
            $this->announceFailure('token rejected: ' . $e->getMessage(), '');
            return;
        }

        // service tokens carry no email: leave them to the normal (Bearer token) login
        $email = (string)($claims['email'] ?? '');
        if ($email === '') return;

        [$user, $info] = $this->resolve($email);
        if ($user === null) {
            $this->announceFailure('no single wiki user has this email', $email);
            return;
        }

        // same session setup as core's token login (auth_tokenlogin)
        $USERINFO = $info;
        $INPUT->server->set('REMOTE_USER', $user);
        $_SESSION[DOKU_COOKIE]['auth']['user'] = $user;
        $_SESSION[DOKU_COOKIE]['auth']['pass'] = 'nope';
        // the keys core's auth_login() reads when a later request brings an old DokuWiki cookie
        // (and AuthPlugin::useSessionCache): without them that request hits an undefined index
        $_SESSION[DOKU_COOKIE]['auth']['buid'] = auth_browseruid();
        $_SESSION[DOKU_COOKIE]['auth']['time'] = time();
        $_SESSION[DOKU_COOKIE]['auth']['info'] = $info;
        $_SESSION[DOKU_COOKIE]['auth'][self::SESSION_KEY] = $email;
        unset($_SESSION[DOKU_COOKIE]['auth'][self::FAIL_KEY]);

        if ($previous !== $email) {
            $this->announce('success', $user, [
                'email' => $email,
                'country' => (string)($claims['country'] ?? ''),
            ]);
        }

        $event->result = true;
        $event->preventDefault();
    }

    /**
     * The user (and their data) for an email, reusing the session's lookup for a few minutes
     *
     * Looking users up on every request is cheap for authplain but a directory
     * search for LDAP/AD, so the result is kept in the session.
     *
     * @param string $email
     * @return array{0: string|null, 1: array<string, mixed>|null} [user, info] or [null, null]
     */
    protected function resolve(string $email): array
    {
        /** @var AuthPlugin|null $auth */
        global $auth;

        $cache = $_SESSION[DOKU_COOKIE]['auth'][self::CACHE_KEY] ?? null;
        if (
            is_array($cache)
            && ($cache['email'] ?? '') === strtolower($email)
            && ($cache['time'] ?? 0) > time() - self::CACHE_TTL
        ) {
            return [$cache['user'], $cache['info']];
        }

        $user = $this->findUserByEmail($email);
        $info = ($user !== null && $auth instanceof AuthPlugin) ? $auth->getUserData($user) : false;
        if ($user === null || !$info) {
            unset($_SESSION[DOKU_COOKIE]['auth'][self::CACHE_KEY]);
            return [null, null];
        }

        $_SESSION[DOKU_COOKIE]['auth'][self::CACHE_KEY] = [
            'email' => strtolower($email),
            'user' => $user,
            'info' => $info,
            'time' => time(),
        ];
        return [$user, $info];
    }

    /**
     * On logout, end the Access session too, or Access would log the user straight back in
     *
     * @param Event $event
     */
    public function handleLogout(Event $event): void
    {
        global $ID;

        if (act_clean($event->data) !== 'logout') return;
        if (!$this->getConf('sso') || !$this->getConf('sso_logout')) return;
        if (empty($_SESSION[DOKU_COOKIE]['auth'][self::SESSION_KEY])) return;
        if (!checkSecurityToken()) return; // core shows its own error

        // the page this user was editing (unlock() leaves anyone else's lock alone); core's own
        // logout asks checklock() first, which answers false for the user's own lock
        unlock($ID);

        auth_logoff();
        send_redirect($this->accessLogoutUrl());
    }

    /**
     * While SSO is on, an email address may belong to one user only
     *
     * Otherwise a user could set their email to someone else's (core doesn't check),
     * either blocking that person's Access login or receiving it.
     *
     * @param Event $event
     */
    public function handleUserChange(Event $event): void
    {
        if (!$this->getConf('sso')) return;

        $type = $event->data['type'] ?? '';
        $params = $event->data['params'] ?? [];
        if ($type === 'create') {
            $user = (string)($params[0] ?? '');
            $mail = (string)($params[3] ?? '');
        } elseif ($type === 'modify') {
            $user = (string)($params[0] ?? '');
            $mail = (string)($params[1]['mail'] ?? '');
            // a rename keeps the same account
            $newName = (string)($params[1]['user'] ?? '');
        } else {
            return;
        }
        if ($mail === '') return;

        $owners = array_diff($this->findUsersByEmail($mail), [$user, $newName ?? '']);
        if (!$owners) return;

        msg(hsc($this->getLang('mail_in_use')), -1);
        Logger::error('cloudflare: refused to give a second user the email of an Access identity', [
            'user' => $user,
            'type' => $type,
        ]);
        $event->data['modification_result'] = false;
        $event->preventDefault();
    }

    /**
     * With SSO, the Access cookie logs users in, also inside frames on other sites:
     * forbid framing by other origins (clickjacking)
     *
     * @param Event $event
     */
    public function handleHeaders(Event $event): void
    {
        if (!$this->getConf('sso') || !$this->getConf('frame_protection')) return;
        foreach ($event->data as $header) {
            if (stripos($header, 'Content-Security-Policy') === 0) return; // someone else sets a policy
        }
        $event->data[] = "Content-Security-Policy: frame-ancestors 'self'";
    }

    /**
     * Find the single user with this email address
     *
     * @param string $email
     * @return string|null user name, null if none or more than one user has it
     */
    public function findUserByEmail(string $email): ?string
    {
        $matches = $this->findUsersByEmail($email);
        if (count($matches) === 1) return $matches[0];
        if (count($matches) > 1) {
            Logger::error('cloudflare: several users have the email of an Access identity, none logged in');
        }
        return null;
    }

    /**
     * All users with this email address (exact, ignoring ASCII case)
     *
     * @param string $email
     * @return string[]
     */
    protected function findUsersByEmail(string $email): array
    {
        /** @var AuthPlugin|null $auth */
        global $auth;
        if (!$auth instanceof AuthPlugin || !$auth->canDo('getUsers')) {
            Logger::debug('cloudflare: the auth backend cannot list users, Access login is not possible');
            return [];
        }

        // the bundled backends filter by regex: quote it, then compare exactly afterwards
        $found = $auth->retrieveUsers(0, -1, ['mail' => preg_quote($email)]);

        $matches = [];
        foreach ($found as $key => $info) {
            if (!is_array($info)) continue;
            if (strcasecmp(trim((string)($info['mail'] ?? '')), $email) !== 0) continue;
            // some backends (authpdo) return a list: take the name from the data
            $matches[] = is_string($key) ? $key : (string)($info['user'] ?? '');
        }
        return array_values(array_unique(array_filter($matches, static fn($u) => $u !== '')));
    }

    /**
     * Announce a refused Access login, once per session and reason
     *
     * @param string $reason
     * @param string $email
     */
    protected function announceFailure(string $reason, string $email): void
    {
        $key = sha1($reason . '|' . $email);
        if (($_SESSION[DOKU_COOKIE]['auth'][self::FAIL_KEY] ?? '') === $key) return;
        $_SESSION[DOKU_COOKIE]['auth'][self::FAIL_KEY] = $key;
        $this->announce('failure', '', ['email' => $email, 'reason' => $reason]);
    }

    /**
     * Fire the audit event
     *
     * @param string $result success|failure
     * @param string $user
     * @param array<string, mixed> $detail
     */
    protected function announce(string $result, string $user, array $detail): void
    {
        $data = [
            'event' => 'login',
            'result' => $result,
            'user' => $user,
            'via' => 'cloudflare-access',
            'detail' => $detail,
        ];
        Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
    }

    /**
     * @return AccessJwt
     */
    protected function getValidator(): AccessJwt
    {
        return new AccessJwt($this->getConf('access_team'), $this->getConf('access_aud'));
    }

    /**
     * @return string the absolute base URL of this wiki (replaced in tests)
     */
    protected function wikiUrl(): string
    {
        return DOKU_URL;
    }

    /**
     * @return string the Access logout URL on this wiki's host
     */
    protected function accessLogoutUrl(): string
    {
        $url = parse_url($this->wikiUrl());
        // without a usable absolute URL fall back to a path on the current host
        if (!is_array($url) || !isset($url['scheme'], $url['host'])) return '/cdn-cgi/access/logout';
        $port = isset($url['port']) ? ':' . $url['port'] : '';
        return $url['scheme'] . '://' . $url['host'] . $port . '/cdn-cgi/access/logout';
    }
}
