<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\ApiException;
use dokuwiki\plugin\cloudflare\Check;

/**
 * The Cloudflare Access side of the settings check: is the wiki behind Access, does
 * the Access application match the settings, which login methods reach it
 *
 * @license MIT
 */
class AccessChecks
{
    /** @var bool the last accessProtection() could not ask Cloudflare (so the answer is unknown) */
    protected bool $protectionUnknown = false;

    /**
     * @param Context $context
     * @param DokuWikiConfig $config
     */
    public function __construct(protected Context $context, protected DokuWikiConfig $config)
    {
    }

    /**
     * Is the wiki behind Cloudflare Access?
     *
     * Behind Access, every visitor has already signed in, so Turnstile adds nothing.
     * An Access app with a Bypass policy leaves part of the site public, so it doesn't count.
     *
     * @return string|null 'app' (Access app found via the API), 'request' (this request
     *                     carries an Access token that validates), 'bypass' (app found, but it has a
     *                     Bypass policy), null (no sign of Access)
     */
    public function accessProtection(): ?string
    {
        global $INPUT;
        $state = $this->context->state;
        if (array_key_exists('protection', $state)) return $state['protection'];
        if (array_key_exists('protection_failed', $state)) {
            // the lookup failed earlier in this run: don't hit a failing API again, and stay "unknown"
            $this->protectionUnknown = $state['protection_failed'] === null;
            return $state['protection_failed'];
        }

        $protection = null;
        $failed = false;
        if ($this->context->api && $this->context->accountId()) {
            try {
                $found = $this->findAccessApps();
                if ($found['app']) {
                    // a Bypass policy on the app, or on an app for part of the host, opens it up
                    $decisions = array_column($found['app']['policies'] ?? [], 'decision');
                    foreach ($found['pathapps'] as $pathApp) {
                        $decisions = array_merge($decisions, array_column($pathApp['policies'] ?? [], 'decision'));
                    }
                    $protection = in_array('bypass', $decisions, true) ? 'bypass' : 'app';
                }
            } catch (ApiException) {
                // we could not look: unknown, which is not the same as "no Access app"
                $failed = true;
            }
        }
        // a header alone proves nothing (a client could send it): the token has to validate
        if ($protection === null && $this->context->isWebRequest && $this->requestHasValidToken()) {
            $protection = 'request';
        }

        // a failed lookup is not an answer ("no Access app"): it is remembered separately, as unknown
        $this->protectionUnknown = $failed && $protection === null;
        $this->context->state[$failed ? 'protection_failed' : 'protection'] = $protection;
        return $protection;
    }

    /**
     * @return bool the last accessProtection() could not ask Cloudflare (so the answer is unknown)
     */
    public function protectionUnknown(): bool
    {
        return $this->protectionUnknown;
    }

    /**
     * Does this request carry an Access token that validates with the configured team and AUD?
     *
     * @return bool
     */
    protected function requestHasValidToken(): bool
    {
        global $INPUT;
        $jwt = $INPUT->server->str(AccessJwt::SERVER_KEY);
        $team = trim((string)$this->context->plugin->getConf('access_team'));
        $aud = trim((string)$this->context->plugin->getConf('access_aud'));
        if ($jwt === '' || $team === '' || $aud === '') return false;
        try {
            (new AccessJwt($team, $aud))->validate($jwt);
            return true;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @return Check[]
     * @throws ApiException
     */
    public function checks(): array
    {
        $app = $this->findAccessApp();
        if (!$app) {
            return [new Check(
                'access.app',
                'access',
                $this->context->lang('val_none'),
                '',
                Check::WARN,
                false,
                $this->context->lang('note_noapp', $this->context->hostname())
            )];
        }

        $team = $this->accessTeamDomain();
        $plugin = $this->context->plugin;
        $cfgAud = array_filter(array_map(trim(...), explode(',', (string)$plugin->getConf('access_aud'))));
        $cfgTeam = trim((string)$plugin->getConf('access_team'));
        $teamOk = false;
        try {
            $teamOk = $cfgTeam !== '' && $team !== null
                && AccessJwt::issuerFromTeam($cfgTeam) === AccessJwt::issuerFromTeam($team);
        } catch (\InvalidArgumentException) {
            // invalid configured team: not ok
        }
        $ok = in_array($app['aud'], $cfgAud, true) && $teamOk;

        return [
            new Check(
                'access.app',
                'access',
                ($app['name'] ?? '') . ' (' . substr((string)$app['aud'], 0, 8) . '…, ' . ($team ?? '?') . ')',
                $this->context->lang('val_appinsettings'),
                $ok ? Check::OK : Check::WARN,
                true
            ),
            $this->loginMethodsCheck($app),
        ];
    }

    /**
     * Which login methods can reach the wiki through Access?
     *
     * With SSO, every one of them is a way into the matching wiki account, admins
     * included. The app token doesn't say which method was used, so the only control
     * is the Access configuration: the app's allowed identity providers and
     * login_method rules in its allow policies. Email one-time PIN only proves access
     * to a mailbox and skips the identity provider's MFA. Report only: this is
     * account configuration the plugin doesn't change.
     *
     * @param array<string, mixed> $app
     * @return Check
     * @throws ApiException
     */
    protected function loginMethodsCheck(array $app): Check
    {
        if (!isset($this->context->state['idps'])) {
            $idps = [];
            $path = '/accounts/' . $this->context->accountId() . '/access/identity_providers';
            foreach ($this->context->api()->requestAll($path) as $idp) {
                $idps[(string)$idp['id']] = $idp;
            }
            $this->context->state['idps'] = $idps;
        }
        $idps = $this->context->state['idps'];
        $methods = self::reachableLoginMethods($app, array_map('strval', array_keys($idps)));

        $weak = [];
        $names = [];
        foreach ($methods as $id) {
            $type = (string)($idps[$id]['type'] ?? '?');
            $names[] = ($idps[$id]['name'] ?? '') !== '' ? $idps[$id]['name'] . " ($type)" : $type;
            if ($type === 'onetimepin') $weak[] = $id;
        }

        $sso = (bool)$this->context->plugin->getConf('sso');
        if ($weak) {
            $status = $sso ? Check::ERROR : Check::WARN;
            $note = $this->context->lang('note_login_methods_weak');
        } else {
            $status = count($methods) > 1 ? Check::INFO : Check::OK;
            $note = count($methods) > 1 ? $this->context->lang('note_login_methods_several') : '';
        }
        return new Check(
            'access.login_methods',
            'access',
            $names ? implode(', ', $names) : $this->context->lang('val_none'),
            $this->context->lang('val_strong_idp'),
            $status,
            false,
            $note
        );
    }

    /**
     * The identity providers a user can sign in with to reach the app
     *
     * Start from the app's allowed providers (none listed: all of the account's), then
     * per allow policy apply its login_method rules: require (all must match, so only
     * those), include (when it consists only of login methods, one of those), exclude.
     * Rules inside Access groups are not expanded (best effort: may over-report).
     *
     * @param array<string, mixed> $app
     * @param string[] $allIdps IDs of all of the account's identity providers
     * @return string[] provider IDs
     */
    public static function reachableLoginMethods(array $app, array $allIdps): array
    {
        $base = ($app['allowed_idps'] ?? []) ?: $allIdps;
        $ids = static fn(array $rules) => array_values(array_filter(array_map(
            static fn($rule) => $rule['login_method']['id'] ?? null,
            $rules
        )));

        $reachable = [];
        foreach ($app['policies'] ?? [] as $policy) {
            if (($policy['decision'] ?? '') !== 'allow') continue;
            $allowed = $base;
            $required = $ids($policy['require'] ?? []);
            if ($required) $allowed = array_intersect($allowed, $required);
            $include = $policy['include'] ?? [];
            $included = $ids($include);
            if ($include && count($included) === count($include)) $allowed = array_intersect($allowed, $included);
            $allowed = array_diff($allowed, $ids($policy['exclude'] ?? []));
            $reachable = array_merge($reachable, $allowed);
        }
        return array_values(array_unique($reachable));
    }

    /**
     * Copy the Access application's AUD and the team domain into the plugin settings
     *
     * @return string
     * @throws \Exception
     */
    public function applyAccessApp(): string
    {
        global $INPUT;
        $app = $this->findAccessApp();
        if (!$app) throw new \RuntimeException($this->context->lang('note_noapp', $this->context->hostname()));
        $team = $this->accessTeamDomain();
        if ($team === null) throw new \RuntimeException('Could not read the Zero Trust team domain');
        $aud = (string)$app['aud'];

        // throws for a team domain that isn't a Cloudflare Access one
        $validator = new AccessJwt($team, $aud);
        if ($this->context->plugin->getConf('access_enforce')) {
            // enforcement refuses everything without a token for the configured team and AUD: switching them
            // to another application is only safe when this very request's token already validates for it
            if (!$this->context->isWebRequest) {
                throw new \RuntimeException($this->context->lang('note_enforce_web'));
            }
            $validator->validate($INPUT->server->str(AccessJwt::SERVER_KEY));
        }
        // both together: a half-saved pair would refuse everybody
        $this->config->setAll([
            'plugin____cloudflare____access_team' => $team,
            'plugin____cloudflare____access_aud' => $aud,
        ]);
        return "access_team = $team, access_aud = $aud";
    }

    /**
     * @return array<string, mixed>|null the self-hosted Access application for this host
     * @throws ApiException
     */
    protected function findAccessApp(): ?array
    {
        return $this->findAccessApps()['app'];
    }

    /**
     * The self-hosted Access applications for this host
     *
     * Built in locals and remembered only when the whole lookup worked: a failed API call
     * must not look like "there is no Access app".
     *
     * @return array{app: array<string, mixed>|null, pathapps: list<array<string, mixed>>}
     * @throws ApiException
     */
    protected function findAccessApps(): array
    {
        if (!isset($this->context->state['apps'])) {
            $app = null;
            $pathApps = [];
            $host = $this->context->hostname();
            $appsPath = '/accounts/' . $this->context->accountId() . '/access/apps';
            foreach ($this->context->api()->requestAll($appsPath) as $candidate) {
                if (($candidate['type'] ?? '') !== 'self_hosted') continue;
                $domains = array_merge([$candidate['domain'] ?? ''], $candidate['self_hosted_domains'] ?? []);
                foreach ($candidate['destinations'] ?? [] as $dest) $domains[] = $dest['uri'] ?? '';
                foreach ($domains as $domain) {
                    [$domainHost, $path] = array_pad(explode('/', strtolower(trim((string)$domain)), 2), 2, '');
                    if ($domainHost !== $host) continue;
                    if ($path === '' || $path === '*') {
                        // the whole host: the first one found counts
                        $app ??= $candidate;
                    } else {
                        // covers only part of the site (e.g. a public path with a Bypass policy)
                        $pathApps[] = $candidate;
                    }
                }
            }
            $this->context->state['apps'] = ['app' => $app, 'pathapps' => $pathApps];
        }
        return $this->context->state['apps'];
    }

    /**
     * @return string|null e.g. yourteam.cloudflareaccess.com
     * @throws ApiException
     */
    protected function accessTeamDomain(): ?string
    {
        if (!array_key_exists('team', $this->context->state)) {
            $path = '/accounts/' . $this->context->accountId() . '/access/organizations';
            $org = $this->context->api()->getOrNull($path);
            $this->context->state['team'] = $org['auth_domain'] ?? null;
        }
        return $this->context->state['team'];
    }
}
