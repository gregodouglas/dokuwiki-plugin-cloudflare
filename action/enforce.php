<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Logger;
use dokuwiki\plugin\cloudflare\AccessJwt;

/**
 * Refuse every web request that didn't come through this site's Cloudflare Access application
 *
 * Allowing only Cloudflare's IP addresses at the origin isn't enough: every Cloudflare
 * customer's traffic comes from those addresses. A request that really passed Access
 * carries a token signed for this application (Cf-Access-Jwt-Assertion); anything else
 * is refused with 403 before DokuWiki does any work. Service tokens get such a token too,
 * so scripts that authenticate to Access keep working.
 *
 * Runs on INIT_LANG_LOAD (BEFORE), the last event in inc/init.php before auth_setup(): a request
 * without a valid token is refused before any login is attempted (password, Basic auth,
 * cookie, API token), so nothing can be guessed or replayed against the wiki's own login.
 * Every entry point passes there (doku.php, the API, fetch.php, css.php, js.php, ...), with
 * or without NOSESSION. What still runs before the refusal: the bootstrap up to that point,
 * including the start of the PHP session (so a refused request may get a session cookie),
 * the configuration, the plugin and event setup. The command line is never affected.
 *
 * This is defence in depth, not the primary control: the complete control is to refuse
 * such requests at the edge (a Cloudflare Access policy on every path) or in the web
 * server (nginx), before PHP starts at all.
 *
 * @license MIT
 */
class action_plugin_cloudflare_enforce extends ActionPlugin
{
    /** @var string|null under unit tests: the reason the last request was refused */
    public static ?string $refused = null;

    /** @var int seconds before the same address and reason is announced again */
    protected const ANNOUNCE_INTERVAL = 3600;

    /** @var int most remembered refusals */
    public const MAX_MARKERS = 1000;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        // before auth_setup() (which does the logins) and before anything else reacts to the request
        $controller->register_hook('INIT_LANG_LOAD', 'BEFORE', $this, 'handleEarly', null, -10000);
    }

    /**
     * @param Event $event
     */
    public function handleEarly(Event $event): void
    {
        self::$refused = null;
        if (PHP_SAPI === 'cli' && !defined('DOKU_UNITTEST')) return;

        $reason = $this->check();
        if ($reason === null) return;

        try {
            $this->announce($reason);
        } catch (\Throwable $e) {
            // the refusal must not depend on logging working
            Logger::error('cloudflare: could not record a refused request: ' . $e->getMessage());
        }
        if (defined('DOKU_UNITTEST')) {
            self::$refused = $reason;
            return;
        }
        http_status(403);
        header('Content-Type: text/plain; charset=utf-8');
        header('Cache-Control: no-store');
        echo "Forbidden: this site is only available through Cloudflare Access.\n";
        exit;
    }

    /**
     * Should this request be refused?
     *
     * @return string|null why, or null to let it through
     */
    public function check(): ?string
    {
        global $INPUT;
        if (!$this->getConf('access_enforce')) return null;

        $team = trim((string)$this->getConf('access_team'));
        $aud = trim((string)$this->getConf('access_aud'));
        if ($team === '' || $aud === '') {
            // never lock everybody out over a half-done configuration; the settings check flags it
            Logger::debug('cloudflare: access_enforce is on but the team domain or AUD is missing');
            return null;
        }

        $jwt = $INPUT->server->str(AccessJwt::SERVER_KEY);
        if ($jwt === '') return 'no Access token';
        try {
            (new AccessJwt($team, $aud))->validate($jwt);
        } catch (\Throwable $e) {
            // anything unexpected (e.g. a malformed answer from Cloudflare) refuses: fail closed
            return 'Access token rejected: ' . $e->getMessage();
        }
        return null;
    }

    /**
     * Has this key not been announced within the last hour? Remembers it if so
     *
     * One small JSON map (key => time) under a lock. Entries older than an hour are dropped
     * on every write and the map is capped, so a flood from many addresses can't grow it
     * (or the cache folder) without bound.
     *
     * @param string $key
     * @param int|null $now unix time (tests)
     * @return bool announce it
     */
    public function shouldAnnounce(string $key, ?int $now = null): bool
    {
        $now ??= time();
        $file = getCacheName('cloudflare-enforce', '.refused.json');
        io_makeFileDir($file);
        $fh = @fopen($file, 'c+');
        if (!$fh) return true; // can't remember: better a repeated line than a missing one
        try {
            if (!flock($fh, LOCK_EX)) return true;
            $map = json_decode((string)stream_get_contents($fh), true);
            if (!is_array($map)) $map = [];
            $map = array_filter($map, static fn($t) => is_int($t) && $t > $now - self::ANNOUNCE_INTERVAL);

            $announce = !isset($map[$key]);
            if ($announce) {
                $map[$key] = $now;
                if (count($map) > self::MAX_MARKERS) {
                    asort($map); // oldest first
                    $map = array_slice($map, -self::MAX_MARKERS, null, true);
                }
            }
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string)json_encode($map));
            fflush($fh);
            flock($fh, LOCK_UN);
            return $announce;
        } finally {
            fclose($fh);
        }
    }

    /**
     * Audit the refusal, once an hour per address and reason (refused requests can come in floods)
     *
     * @param string $reason
     */
    protected function announce(string $reason): void
    {
        global $INPUT;
        $ip = clientIP(true);
        if (!$this->shouldAnnounce(sha1($ip . '|' . $reason))) return;

        Logger::error('cloudflare: refused a request that did not come through Access', [
            'reason' => $reason,
            'ip' => $ip,
        ]);
        $data = [
            'event' => 'access_enforced',
            'result' => 'failure',
            'user' => '',
            'via' => 'cloudflare-access',
            'detail' => [
                'reason' => $reason,
                'host' => $INPUT->server->str('HTTP_HOST'),
                'uri' => substr($INPUT->server->str('REQUEST_URI'), 0, 200),
            ],
        ];
        Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
    }
}
