<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\Logger;

/**
 * Validates Cloudflare Access application tokens
 *
 * Cloudflare Access adds a signed JWT to every request it lets through, in the
 * Cf-Access-Jwt-Assertion header. The token is RS256-signed with the team's keys,
 * published at https://<team>.cloudflareaccess.com/cdn-cgi/access/certs.
 *
 * @license MIT
 */
class AccessJwt
{
    /** @var string the $_SERVER key of the header Access adds */
    public const SERVER_KEY = 'HTTP_CF_ACCESS_JWT_ASSERTION';

    /** @var int seconds the signing certificates are cached */
    protected const CACHE_TTL = 3600;

    /** @var int minimum seconds between two certificate fetches (unknown key IDs force a refetch) */
    protected const REFETCH_COOLDOWN = 60;

    /** @var int seconds Cloudflare gets to answer */
    protected const FETCH_TIMEOUT = 5;

    /** @var int allowed clock skew in seconds */
    protected const LEEWAY = 60;

    /** @var int certificates older than this are not trusted, even when a refetch fails */
    protected const MAX_STALE = 86400;

    /** @var array<string, array<string, mixed>|\RuntimeException> per-request memo of validation results by key */
    protected static array $validated = [];

    /** @var array<string, array{fetched: int, certs: array<string, string>, attempted?: int}|null> per-request memo of the certificate cache by file */
    protected static array $certCache = [];

    protected string $issuer;

    /** @var string[] accepted application audience tags */
    protected array $audiences;

    /** @var callable|null fn(string $url): ?string, replaces the HTTP fetch (tests) */
    protected $fetcher;

    /**
     * @param string $team team name ("yourteam") or team domain ("yourteam.cloudflareaccess.com")
     * @param string|string[] $audiences application AUD tag(s), comma separated if a string
     * @param callable|null $fetcher replaces the HTTP fetch of the certificates
     */
    public function __construct(string $team, string|array $audiences, ?callable $fetcher = null)
    {
        $this->issuer = self::issuerFromTeam($team);
        if (is_string($audiences)) $audiences = explode(',', $audiences);
        $this->audiences = array_values(array_filter(array_map(trim(...), $audiences)));
        if (!$this->audiences) throw new \InvalidArgumentException('No Access application audience (AUD) configured');
        $this->fetcher = $fetcher;
    }

    /**
     * The token issuer for a team: https://<team>.cloudflareaccess.com
     *
     * @param string $team team name or team domain, with or without https://
     * @return string
     */
    public static function issuerFromTeam(string $team): string
    {
        $team = strtolower(trim($team));
        $team = rtrim((string)preg_replace('#^https?://#', '', $team), '/');
        if ($team === '') throw new \InvalidArgumentException('No Access team domain configured');
        if (!str_contains($team, '.')) $team .= '.cloudflareaccess.com';
        // the issuer decides who may sign tokens: only ever a Cloudflare Access team domain
        if (!preg_match('/^[a-z0-9]([a-z0-9-]*[a-z0-9])?\.cloudflareaccess\.com$/', $team)) {
            throw new \InvalidArgumentException('Invalid Access team domain (expected <team>.cloudflareaccess.com)');
        }
        return 'https://' . $team;
    }

    /**
     * Forget what this request has already validated and read (tests; a long-running process)
     */
    public static function resetMemo(): void
    {
        self::$validated = [];
        self::$certCache = [];
    }

    /**
     * @return string the issuer tokens must carry
     */
    public function getIssuer(): string
    {
        return $this->issuer;
    }

    /**
     * Validate a token and return its claims
     *
     * @param string $jwt
     * @return array<string, mixed> the claims (email, sub, aud, exp, ...)
     * @throws \RuntimeException when the token is not valid for this application
     */
    public function validate(string $jwt): array
    {
        // sign-on and enforcement both check the same token in one request: do the work once
        $key = sha1($jwt . '|' . $this->issuer . '|' . implode(',', $this->audiences));
        if (!isset(self::$validated[$key])) {
            try {
                self::$validated[$key] = $this->verify($jwt);
            } catch (\RuntimeException $e) {
                self::$validated[$key] = $e;
            }
        }
        $result = self::$validated[$key];
        if ($result instanceof \RuntimeException) throw new \RuntimeException($result->getMessage());
        return $result;
    }

    /**
     * @param string $jwt
     * @return array<string, mixed>
     * @throws \RuntimeException
     */
    protected function verify(string $jwt): array
    {
        $parts = explode('.', trim($jwt));
        if (count($parts) !== 3) throw new \RuntimeException('Malformed token');
        [$h64, $p64, $s64] = $parts;

        $header = json_decode((string)self::base64UrlDecode($h64), true);
        $claims = json_decode((string)self::base64UrlDecode($p64), true);
        $signature = self::base64UrlDecode($s64);
        if (!is_array($header) || !is_array($claims) || $signature === null || $signature === '') {
            throw new \RuntimeException('Malformed token');
        }

        // only RS256 is used by Access; never let the token choose (alg=none, HS256 key confusion)
        if (($header['alg'] ?? '') !== 'RS256') throw new \RuntimeException('Unexpected token algorithm');
        $kid = (string)($header['kid'] ?? '');
        if ($kid === '') throw new \RuntimeException('Token has no key ID');

        $cert = $this->getCertificate($kid);
        $ok = openssl_verify("$h64.$p64", $signature, $cert, OPENSSL_ALGO_SHA256);
        if ($ok !== 1) throw new \RuntimeException('Bad token signature');

        $now = $this->now();
        if (!isset($claims['exp']) || !is_numeric($claims['exp'])) throw new \RuntimeException('Token has no expiry');
        if ($claims['exp'] < $now - self::LEEWAY) throw new \RuntimeException('Token expired');
        if (isset($claims['nbf']) && $claims['nbf'] > $now + self::LEEWAY) {
            throw new \RuntimeException('Token not yet valid');
        }
        if (isset($claims['iat']) && $claims['iat'] > $now + self::LEEWAY) {
            throw new \RuntimeException('Token issued in the future');
        }
        if (($claims['iss'] ?? '') !== $this->issuer) throw new \RuntimeException('Wrong token issuer');
        // application tokens only (not organization/App Launcher tokens)
        if (($claims['type'] ?? '') !== 'app') throw new \RuntimeException('Not an application token');

        $aud = $claims['aud'] ?? [];
        if (!is_array($aud)) $aud = [$aud];
        if (!array_intersect($aud, $this->audiences)) throw new \RuntimeException('Token is for another application');

        return $claims;
    }

    /**
     * Get the PEM certificate for a key ID, fetching the team's certificates when needed
     *
     * @param string $kid
     * @return string PEM
     * @throws \RuntimeException
     */
    protected function getCertificate(string $kid): string
    {
        $now = $this->now();
        $cache = $this->readCache();
        // a cache "from the future" was planted or survived a clock jump: don't let it pin old keys
        if ($cache && $cache['fetched'] > $now + self::LEEWAY) $cache = null;

        $fresh = $cache && $cache['fetched'] > $now - self::CACHE_TTL;
        if ($fresh && isset($cache['certs'][$kid])) return $cache['certs'][$kid];

        // stale, missing, or an unknown key (rotation): refetch, at most once a minute
        // (failed attempts count too) and by one request at a time
        if (self::lastAttempt($cache) < $now - self::REFETCH_COOLDOWN) {
            // with a copy that is still trusted, whoever comes second goes on with that; without
            // one it waits, or only the first of several tabs opened at once would get in
            $lock = $this->lock(!$this->isTrusted($cache));
            if ($lock !== null) {
                $cache = $this->refetch($cache);
                if (is_resource($lock)) {
                    flock($lock, LOCK_UN);
                    fclose($lock);
                }
            }
        }

        if ($cache && isset($cache['certs'][$kid]) && $this->isTrusted($cache)) return $cache['certs'][$kid];
        throw new \RuntimeException('Unknown token signing key');
    }

    /**
     * @param array{fetched: int, certs: array<string, string>, attempted?: int}|null $cache
     * @return int when Cloudflare was last asked, successfully or not
     */
    protected static function lastAttempt(?array $cache): int
    {
        return max((int)($cache['attempted'] ?? 0), (int)($cache['fetched'] ?? 0));
    }

    /**
     * @param array{fetched: int, certs: array<string, string>, attempted?: int}|null $cache
     * @return bool the copy holds certificates that are recent enough to rely on
     */
    protected function isTrusted(?array $cache): bool
    {
        return $cache && $cache['certs'] && $cache['fetched'] > $this->now() - self::MAX_STALE;
    }

    /**
     * Ask Cloudflare for the certificates and keep them, unless another request just did
     *
     * @param array{fetched: int, certs: array<string, string>, attempted?: int}|null $cache the copy so far
     * @return array{fetched: int, certs: array<string, string>, attempted?: int}|null the copy now
     */
    protected function refetch(?array $cache): ?array
    {
        $now = $this->now();
        unset(self::$certCache[$this->cacheFile()]);
        $latest = $this->readCache();
        if ($latest && $latest['fetched'] <= $now + self::LEEWAY) {
            if (self::lastAttempt($latest) >= $now - self::REFETCH_COOLDOWN) return $latest;
            $cache = $latest;
        }

        $certs = $this->fetchCertificates();
        $cache = [
            'fetched' => $certs === null ? (int)($cache['fetched'] ?? 0) : $now,
            'attempted' => $now,
            'certs' => $certs ?? $cache['certs'] ?? [],
        ];
        $this->writeCache($cache);
        return $cache;
    }

    /**
     * @return int the current Unix time (replaced in tests)
     */
    protected function now(): int
    {
        return time();
    }

    /**
     * Take the refetch lock
     *
     * Where the cache folder can't be written there is no lock to take, and nothing to keep the
     * certificates in: they are then fetched for every request. Slow, but with access_enforce on
     * the alternative is to refuse everybody.
     *
     * @param bool $wait wait for the request that holds it, as long as its fetch may take
     * @return resource|true|null the locked handle, true where no lock is possible, null if
     *         another request holds it
     */
    protected function lock(bool $wait = false)
    {
        $lockFile = $this->cacheFile() . '.lock';
        io_makeFileDir($lockFile); // the cache folder may not exist yet: without it no fetch could ever happen
        $handle = @fopen($lockFile, 'c');
        if (!$handle) {
            Logger::error(
                'cloudflare: the Access certificates cannot be kept and are fetched for every request: '
                . 'the cache folder is not writable',
                $lockFile
            );
            return true;
        }
        $until = microtime(true) + static::FETCH_TIMEOUT + 1;
        while (!flock($handle, LOCK_EX | LOCK_NB)) {
            if (!$wait || microtime(true) > $until) {
                fclose($handle);
                return null;
            }
            usleep(50000);
        }
        return $handle;
    }

    /**
     * Fetch the team's signing certificates
     *
     * @return array<string,string>|null kid => PEM, null on failure
     */
    protected function fetchCertificates(): ?array
    {
        $url = $this->issuer . '/cdn-cgi/access/certs';
        if ($this->fetcher) {
            $body = ($this->fetcher)($url);
        } else {
            $http = $this->httpClient();
            $http->timeout = self::FETCH_TIMEOUT;
            $http->debug = false; // never echo requests, even with allowdebug
            $http->max_redirect = 0;
            $body = $http->get($url);
            if ((int)$http->status !== 200) $body = null; // status is a string
        }
        if (!is_string($body)) return null;

        return self::parseCertificates($body);
    }

    /**
     * The HTTP client for fetching the certificates (replaced in tests)
     *
     * @return DokuHTTPClient
     */
    protected function httpClient(): DokuHTTPClient
    {
        return new DokuHTTPClient();
    }

    /**
     * Parse the certs endpoint response
     *
     * @param string $json
     * @return array<string,string>|null kid => PEM
     */
    public static function parseCertificates(string $json): ?array
    {
        $data = json_decode($json, true);
        if (!is_array($data)) return null;
        $certs = [];
        $list = $data['public_certs'] ?? [];
        if (!is_array($list)) return null;
        foreach ($list as $entry) {
            if (!is_array($entry) || !isset($entry['kid'], $entry['cert'])) continue;
            if (!is_scalar($entry['kid']) || !is_string($entry['cert'])) continue; // a malformed response
            if (!str_starts_with(trim($entry['cert']), '-----BEGIN CERTIFICATE-----')) continue;
            $certs[(string)$entry['kid']] = $entry['cert'];
        }
        return $certs ?: null;
    }

    /**
     * @return string the cache file for this team's certificates
     */
    protected function cacheFile(): string
    {
        return getCacheName($this->issuer, '.cfaccess-certs.json');
    }

    /**
     * Seed the certificate cache (tests, or a pre-fetch from the CLI)
     *
     * @param array<string,string> $certs kid => PEM
     */
    public function storeCertificates(array $certs, ?int $fetched = null): void
    {
        $fetched ??= time();
        $this->writeCache(['fetched' => $fetched, 'attempted' => $fetched, 'certs' => $certs]);
    }

    /**
     * @return array{fetched: int, certs: array<string, string>, attempted?: int}|null
     */
    protected function readCache(): ?array
    {
        $file = $this->cacheFile();
        if (array_key_exists($file, self::$certCache)) return self::$certCache[$file];
        $data = file_exists($file) ? json_decode((string)io_readFile($file, false), true) : null;
        return self::$certCache[$file] = is_array($data) ? self::normalizeCache($data) : null;
    }

    /**
     * Keep only well-formed cache content (a damaged or planted file never reaches the validation)
     *
     * @param array<mixed> $data
     * @return array{fetched: int, certs: array<string, string>, attempted?: int}|null
     */
    protected static function normalizeCache(array $data): ?array
    {
        if (!isset($data['fetched']) || !is_numeric($data['fetched']) || !is_array($data['certs'] ?? null)) {
            return null;
        }
        $certs = [];
        foreach ($data['certs'] as $kid => $cert) {
            if (is_string($cert)) $certs[(string)$kid] = $cert;
        }
        $cache = ['fetched' => (int)$data['fetched'], 'certs' => $certs];
        if (isset($data['attempted']) && is_numeric($data['attempted'])) $cache['attempted'] = (int)$data['attempted'];
        return $cache;
    }

    /**
     * @param array<string, mixed> $data
     */
    protected function writeCache(array $data): void
    {
        $file = $this->cacheFile();
        unset(self::$certCache[$file]);
        $json = json_encode($data);
        if ($json === false) return; // nothing cacheable, the next request fetches again

        // write a temp file and rename it over the cache: a concurrent reader sees the old or the new
        // file, never half of one
        global $conf;
        io_makeFileDir($file);
        $tmp = $file . '.' . bin2hex(random_bytes(6)) . '.tmp';
        if (@file_put_contents($tmp, $json) === false) { // lock() has logged a folder that can't be written
            @unlink($tmp);
            return;
        }
        if (!empty($conf['fperm'])) @chmod($tmp, (int)$conf['fperm']);
        if (!@rename($tmp, $file)) {
            @unlink($tmp);
            return;
        }
        self::$certCache[$file] = self::normalizeCache($data);
    }

    /**
     * @param string $data base64url without padding
     * @return string|null
     */
    public static function base64UrlDecode(string $data): ?string
    {
        if (!preg_match('/^[A-Za-z0-9_-]*$/', $data)) return null;
        $decoded = base64_decode(strtr($data, '-_', '+/'), true);
        return $decoded === false ? null : $decoded;
    }
}
