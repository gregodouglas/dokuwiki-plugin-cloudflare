<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\cloudflare\AccessJwt;
use DokuWikiTest;

/**
 * Cloudflare Access token validation
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AccessJwtTest extends DokuWikiTest
{
    use CapturesLogs;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public const TEAM = 'example.cloudflareaccess.com';
    public const ISSUER = 'https://example.cloudflareaccess.com';
    public const AUD = 'aud0123456789abcdef';
    public const KID = 'kid-1';

    /** @var array{key: \OpenSSLAsymmetricKey, cert: string}|null */
    protected static ?array $keypair = null;

    /**
     * A key and self-signed certificate, made once per run
     *
     * @return array{key: \OpenSSLAsymmetricKey, cert: string}
     */
    public static function keypair(): array
    {
        if (!self::$keypair) {
            $key = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
            if ($key === false) throw new \RuntimeException('Could not generate the test key');
            $csr = openssl_csr_new(['commonName' => self::TEAM], $key, ['digest_alg' => 'sha256']);
            if (!$csr instanceof \OpenSSLCertificateSigningRequest) {
                throw new \RuntimeException('Could not create the test CSR');
            }
            $x509 = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
            if ($x509 === false) throw new \RuntimeException('Could not sign the test certificate');
            openssl_x509_export($x509, $cert);
            self::$keypair = ['key' => $key, 'cert' => $cert];
        }
        return self::$keypair;
    }

    /**
     * Make a signed token
     *
     * @param array<string, mixed> $claims merged over valid defaults
     * @param array<string, mixed> $header merged over valid defaults
     * @param \OpenSSLAsymmetricKey|null $key signing key (default: the test key)
     * @return string
     */
    public static function token(array $claims = [], array $header = [], $key = null): string
    {
        $b64 = static fn(string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $header = array_merge(['alg' => 'RS256', 'kid' => self::KID, 'typ' => 'JWT'], $header);
        $claims = array_merge([
            'aud' => [self::AUD],
            'email' => 'arthur@example.com',
            'exp' => time() + 3600,
            'iat' => time(),
            'nbf' => time(),
            'iss' => self::ISSUER,
            'type' => 'app',
            'sub' => 'some-uuid',
        ], $claims);
        $signing = $b64((string)json_encode($header)) . '.' . $b64((string)json_encode($claims));
        openssl_sign($signing, $sig, $key ?? self::keypair()['key'], OPENSSL_ALGO_SHA256);
        return $signing . '.' . $b64($sig);
    }

    /**
     * The certs endpoint response for the test key
     *
     * @return string
     */
    public static function certsJson(): string
    {
        return (string)json_encode([
            'keys' => [],
            'public_cert' => ['kid' => self::KID, 'cert' => self::keypair()['cert']],
            'public_certs' => [['kid' => self::KID, 'cert' => self::keypair()['cert']]],
        ]);
    }

    /**
     * Load one of this plugin's components, failing the test when it is not there
     *
     * @param string $type admin|action
     * @param string $name e.g. cloudflare or cloudflare_sso
     * @return PluginInterface
     */
    public static function loadPlugin(string $type, string $name = 'cloudflare'): PluginInterface
    {
        $plugin = plugin_load($type, $name);
        if ($plugin === null) throw new \RuntimeException("Plugin $type/$name did not load");
        return $plugin;
    }

    /**
     * The parsed certificates of the test key
     *
     * @return array<string, string> kid => PEM
     */
    public static function certs(): array
    {
        $certs = AccessJwt::parseCertificates(self::certsJson());
        if ($certs === null) throw new \RuntimeException('The test certificates do not parse');
        return $certs;
    }

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/FakeHttpClient.php';
    }

    public function setUp(): void
    {
        parent::setUp();
        AccessJwt::resetMemo();
        @unlink(getCacheName(self::ISSUER, '.cfaccess-certs.json'));
    }

    /**
     * @param int $fetches counts certificate fetches
     * @return AccessJwt
     */
    protected function validator(&$fetches = 0): AccessJwt
    {
        return new AccessJwt(self::TEAM, self::AUD, function ($url) use (&$fetches) {
            $this->assertEquals(self::ISSUER . '/cdn-cgi/access/certs', $url);
            $fetches++;
            return self::certsJson();
        });
    }

    public function testValidToken(): void
    {
        $claims = $this->validator()->validate(self::token());
        $this->assertEquals('arthur@example.com', $claims['email']);
    }

    public function testCertificatesAreCached(): void
    {
        $fetches = 0;
        $this->validator($fetches)->validate(self::token());
        $this->validator($fetches)->validate(self::token());
        $this->assertEquals(1, $fetches);
    }

    public function testAudienceAsStringAndList(): void
    {
        $v = new AccessJwt(self::TEAM, 'other, ' . self::AUD, fn() => self::certsJson());
        $v->validate(self::token(['aud' => self::AUD]));
        $this->addToAssertionCount(1);
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideBadTokens(): array
    {
        $other = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]);
        if ($other === false) throw new \RuntimeException('Could not generate the test key');
        return [
            'wrong audience' => [fn() => self::token(['aud' => ['someone-else']]), 'another application'],
            'wrong issuer' => [fn() => self::token(['iss' => 'https://evil.cloudflareaccess.com']), 'issuer'],
            'expired' => [fn() => self::token(['exp' => time() - 3600]), 'expired'],
            'not yet valid' => [fn() => self::token(['nbf' => time() + 3600]), 'not yet valid'],
            'no expiry' => [fn() => self::token(['exp' => null]), 'expiry'],
            'other key' => [fn() => self::token([], [], $other), 'signature'],
            'unknown kid' => [fn() => self::token([], ['kid' => 'nope']), 'Unknown'],
            'alg none' => [fn() => self::token([], ['alg' => 'none']), 'algorithm'],
            'org token' => [fn() => self::token(['type' => 'org']), 'application token'],
            'no type' => [fn() => self::token(['type' => null]), 'application token'],
            'alg HS256' => [fn() => self::token([], ['alg' => 'HS256']), 'algorithm'],
            'malformed' => [fn() => 'abc.def', 'Malformed'],
            'garbage parts' => [fn() => 'a!.b.c', 'Malformed'],
            'tampered claims' => [function () {
                [$h, , $s] = explode('.', self::token());
                $p = rtrim(strtr(base64_encode((string)json_encode([
                    'aud' => [self::AUD], 'email' => 'admin@example.com', 'exp' => time() + 60, 'iss' => self::ISSUER,
                ])), '+/', '-_'), '=');
                return "$h.$p.$s";
            }, 'signature'],
        ];
    }

    /**
     * @dataProvider provideBadTokens
     */
    public function testBadTokens(callable $make, string $message): void
    {
        $this->expectException(\RuntimeException::class);
        $this->expectExceptionMessage($message);
        $this->validator()->validate($make());
    }

    public function testUnknownKidRefetchIsRateLimited(): void
    {
        $fetches = 0;
        $v = $this->validator($fetches);
        $v->validate(self::token()); // 1 fetch
        for ($i = 0; $i < 3; $i++) {
            try {
                $v->validate(self::token([], ['kid' => 'rotated']));
            } catch (\RuntimeException) {
            }
        }
        $this->assertEquals(1, $fetches, 'unknown key IDs must not refetch within the cooldown');
    }

    public function testFetchFailure(): void
    {
        $v = new AccessJwt('nocache-team', self::AUD, fn() => null);
        $this->expectException(\RuntimeException::class);
        $v->validate(self::token([], [], null));
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideTeams(): array
    {
        return [
            ['yourteam', 'https://yourteam.cloudflareaccess.com'],
            ['yourteam.cloudflareaccess.com', 'https://yourteam.cloudflareaccess.com'],
            ['https://YourTeam.cloudflareaccess.com/', 'https://yourteam.cloudflareaccess.com'],
        ];
    }

    /**
     * @dataProvider provideTeams
     */
    public function testIssuerFromTeam(string $team, string $issuer): void
    {
        $this->assertEquals($issuer, AccessJwt::issuerFromTeam($team));
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideInvalidTeams(): array
    {
        return [
            ['evil.com/x?'],
            ['evil.example.com'],
            ['team.cloudflareaccess.com.evil.com'],
            ['a.b.cloudflareaccess.com'],
        ];
    }

    /**
     * @dataProvider provideInvalidTeams
     */
    public function testInvalidTeam(string $team): void
    {
        $this->expectException(\InvalidArgumentException::class);
        AccessJwt::issuerFromTeam($team);
    }

    public function testFailedFetchesAreRateLimitedToo(): void
    {
        $fetches = 0;
        $v = new AccessJwt(self::TEAM, self::AUD, function () use (&$fetches) {
            $fetches++;
            return null; // Cloudflare unreachable
        });
        for ($i = 0; $i < 3; $i++) {
            try {
                $v->validate(self::token());
            } catch (\RuntimeException) {
            }
        }
        $this->assertEquals(1, $fetches, 'a failing fetch must not be retried on every request');
    }

    public function testStaleCertificatesExpireWhenRefetchFails(): void
    {
        $v = new AccessJwt(self::TEAM, self::AUD, fn() => null);
        $v->storeCertificates(self::certs(), time() - 2 * 86400);
        $this->expectException(\RuntimeException::class);
        $v->validate(self::token());
    }

    public function testStaleCertificatesBridgeAShortOutage(): void
    {
        $v = new AccessJwt(self::TEAM, self::AUD, fn() => null);
        $v->storeCertificates(self::certs(), time() - 2 * 3600);
        $this->assertEquals('arthur@example.com', $v->validate(self::token())['email']);
    }

    public function testCacheFromTheFutureIsIgnored(): void
    {
        $fetches = 0;
        $v = $this->validator($fetches);
        $v->storeCertificates(['planted' => self::keypair()['cert']], time() + 10 * 86400);
        $v->validate(self::token());
        $this->assertEquals(1, $fetches, 'the planted cache must not stop a refetch');
    }

    public function testNoAudience(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        new AccessJwt(self::TEAM, ' , ');
    }

    public function testParseRealCertsShape(): void
    {
        $this->assertArrayHasKey(self::KID, self::certs());
        $this->assertNull(AccessJwt::parseCertificates('{"public_certs":[{"kid":"x","cert":"not a cert"}]}'));
        $this->assertNull(AccessJwt::parseCertificates('nope'));
    }

    public function testNonStringCertificatesAreIgnored(): void
    {
        $json = (string)json_encode(['public_certs' => [
            ['kid' => 'a', 'cert' => ['-----BEGIN CERTIFICATE-----']],
            ['kid' => ['x'], 'cert' => self::keypair()['cert']],
            'junk',
            ['kid' => 'b', 'cert' => 42],
        ]]);
        $this->assertNull(AccessJwt::parseCertificates($json));
        $this->assertNull(AccessJwt::parseCertificates('{"public_certs":"nope"}'));
        $good = AccessJwt::parseCertificates((string)json_encode(['public_certs' => [
            ['kid' => 'a', 'cert' => 5],
            ['kid' => 7, 'cert' => self::keypair()['cert']],
        ]]));
        $this->assertIsArray($good);
        $this->assertSame([7], array_keys($good)); // PHP turns the numeric key into an int
    }

    public function testCacheWithNonStringCertificatesIsNotTrusted(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        file_put_contents($file, (string)json_encode([
            'fetched' => time(),
            'attempted' => time(),
            'certs' => [self::KID => ['not', 'a', 'string']],
        ]));
        $this->expectException(\RuntimeException::class);
        $this->validator()->validate(self::token());
    }

    public function testFirstFetchWorksWhenTheCacheFolderDoesNotExist(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        // remove everything of ours in the folder, then the folder
        foreach (glob(dirname($file) . '/*') ?: [] as $f) @unlink($f);
        @rmdir(dirname($file));
        $this->assertDirectoryDoesNotExist(dirname($file));
        AccessJwt::resetMemo();

        $fetches = 0;
        $claims = $this->validator($fetches)->validate(self::token());
        $this->assertEquals(1, $fetches, 'the certificates are fetched although the folder was missing');
        $this->assertEquals('arthur@example.com', $claims['email']);
        $this->assertFileExists($file);
    }

    public function testCacheIsWrittenAtomically(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        $this->validator()->storeCertificates(self::certs());
        $this->assertIsArray(json_decode((string)file_get_contents($file), true));
        $this->assertSame([], glob($file . '.*.tmp') ?: [], 'no temp file is left behind');
    }

    public function testSameTokenIsValidatedOncePerRequest(): void
    {
        $fetches = 0;
        $token = self::token();
        $this->validator($fetches)->validate($token);
        // the cache file is gone and the fetcher would fail: only the memo can answer
        @unlink(getCacheName(self::ISSUER, '.cfaccess-certs.json'));
        $again = new AccessJwt(self::TEAM, self::AUD, function () use (&$fetches) {
            $fetches++;
            return null;
        });
        $this->assertEquals('arthur@example.com', $again->validate($token)['email']);
        $this->assertEquals(1, $fetches);

        AccessJwt::resetMemo();
        $this->expectException(\RuntimeException::class);
        $again->validate($token); // after the reset it really validates again (and now fails)
    }

    public function testRejectionIsMemoizedToo(): void
    {
        $fetches = 0;
        $bad = self::token(['aud' => ['other']]);
        for ($i = 0; $i < 2; $i++) {
            try {
                $this->validator($fetches)->validate($bad);
                $this->fail('accepted');
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString('another application', $e->getMessage());
            }
        }
        $this->assertEquals(1, $fetches);
    }

    public function testMemoDoesNotCrossApplications(): void
    {
        $token = self::token();
        $this->validator()->validate($token);
        $other = new AccessJwt(self::TEAM, 'someone-else', fn() => self::certsJson());
        $this->expectException(\RuntimeException::class);
        $other->validate($token);
    }
    /**
     * A token whose header and payload are exactly these JSON texts, signed with the test key
     *
     * @param string $headerJson
     * @param string $payloadJson
     * @return string
     */
    public static function rawToken(string $headerJson, string $payloadJson): string
    {
        $b64 = static fn(string $s): string => rtrim(strtr(base64_encode($s), '+/', '-_'), '=');
        $signing = $b64($headerJson) . '.' . $b64($payloadJson);
        openssl_sign($signing, $sig, self::keypair()['key'], OPENSSL_ALGO_SHA256);
        return $signing . '.' . $b64($sig);
    }

    /**
     * @param callable $make
     * @param string $message part of the expected exception message
     */
    protected function assertRejected(callable $make, string $message): void
    {
        try {
            $this->validator()->validate($make());
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString($message, $e->getMessage());
            return;
        }
        $this->fail("A token that should be rejected ($message) was accepted");
    }

    public function testClockSkewIsTolerated(): void
    {
        // a minute of skew either way is fine, an hour is not
        foreach ([['exp', -30], ['nbf', 30], ['iat', 30], ['exp', 30]] as [$claim, $offset]) {
            $claims = $this->validator()->validate(self::token([$claim => time() + $offset, 'sub' => "$claim$offset"]));
            $this->assertSame('arthur@example.com', $claims['email'], "$claim $offset");
        }
        $this->assertRejected(fn() => self::token(['exp' => time() - 300]), 'expired');
        $this->assertRejected(fn() => self::token(['nbf' => time() + 300]), 'not yet valid');
        $this->assertRejected(fn() => self::token(['iat' => time() + 300]), 'issued in the future');
    }

    public function testExpiryMustBeANumber(): void
    {
        $this->assertRejected(fn() => self::token(['exp' => 'soon']), 'no expiry');
        $this->assertRejected(fn() => self::token(['exp' => ['x']]), 'no expiry');
    }

    public function testKeyIdIsRequired(): void
    {
        $this->assertRejected(fn() => self::token([], ['kid' => '']), 'no key ID');
        $this->assertRejected(fn() => self::rawToken('{"alg":"RS256"}', '{"exp":' . (time() + 60) . '}'), 'no key ID');
    }

    public function testNothingButAFullyFormedTokenIsAccepted(): void
    {
        $exp = '{"exp":' . (time() + 60) . '}';
        $this->assertRejected(fn() => self::rawToken('{"alg":"RS256","kid":"kid-1"}', 'null'), 'Malformed');
        $this->assertRejected(fn() => self::rawToken('{"alg":"RS256","kid":"kid-1"}', '"text"'), 'Malformed');
        $this->assertRejected(fn() => self::rawToken('null', $exp), 'Malformed');
        $this->assertRejected(fn() => self::rawToken('"RS256"', $exp), 'Malformed');
        [$h, $p] = explode('.', self::token());
        $this->assertRejected(fn() => "$h.$p.", 'Malformed');
        $this->assertRejected(fn() => "$h.$p.!!", 'Malformed');
        $this->assertRejected(fn() => "$h.$p.a.b", 'Malformed');
    }

    public function testSurroundingWhitespaceIsIgnored(): void
    {
        $claims = $this->validator()->validate("  \n" . self::token() . "\r\n");
        $this->assertSame('arthur@example.com', $claims['email']);
    }

    public function testAudienceIsOneOfSeveralAndFiltered(): void
    {
        $v = new AccessJwt(self::TEAM, [' ', ' other ', self::AUD], fn() => self::certsJson());
        $this->assertSame('arthur@example.com', $v->validate(self::token(['aud' => 'other']))['email']);
        // an empty audience claim never matches an empty configured entry
        $this->assertRejected(fn() => self::token(['aud' => ['']]), 'another application');
        $this->assertRejected(fn() => self::token(['aud' => []]), 'another application');
        $this->assertRejected(fn() => self::token(['aud' => null]), 'another application');
    }

    public function testMemoDoesNotCrossTeams(): void
    {
        $token = self::token();
        $this->validator()->validate($token);
        // same token, same audience, another team: the token's issuer is not that team's
        $other = new AccessJwt('another-team', self::AUD, fn() => self::certsJson());
        $this->expectExceptionMessage('issuer');
        $other->validate($token);
    }

    public function testTeamDomainIsTrimmedAndRequired(): void
    {
        $this->assertSame('https://yourteam.cloudflareaccess.com', AccessJwt::issuerFromTeam("  YourTeam \n"));
        foreach (['', '   ', 'https://', 'https:///'] as $empty) {
            try {
                AccessJwt::issuerFromTeam($empty);
                $this->fail("'$empty' is not a team");
            } catch (\InvalidArgumentException $e) {
                $this->assertStringContainsString('No Access team', $e->getMessage());
            }
        }
        $this->assertSame('https://x.cloudflareaccess.com', (new AccessJwt('x', 'a'))->getIssuer());
    }

    /**
     * Same as the validator, but a distinct token on every call: a repeated token is answered from the
     * per-request memo and would never reach the certificate logic
     *
     * @param AccessJwt $v
     * @param string $kid
     * @return bool accepted
     */
    protected function accepts(AccessJwt $v, string $kid = self::KID): bool
    {
        static $n = 0;
        try {
            $v->validate(self::token(['sub' => 'n' . ++$n], ['kid' => $kid]));
            return true;
        } catch (\RuntimeException) {
            return false;
        }
    }

    public function testFailedAndUnknownKeyFetchesAreLimitedEvenForDistinctTokens(): void
    {
        $fetches = 0;
        $v = new AccessJwt(self::TEAM, self::AUD, function () use (&$fetches) {
            $fetches++;
            return null; // Cloudflare unreachable
        });
        for ($i = 0; $i < 4; $i++) {
            $this->assertFalse($this->accepts($v));
        }
        $this->assertSame(1, $fetches, 'a failing fetch is not retried on every request');

        @unlink(getCacheName(self::ISSUER, '.cfaccess-certs.json'));
        AccessJwt::resetMemo();
        $fetches = 0;
        $v = $this->validator($fetches);
        $this->assertTrue($this->accepts($v));
        for ($i = 0; $i < 4; $i++) {
            $this->assertFalse($this->accepts($v, 'rotated'));
        }
        $this->assertSame(1, $fetches, 'unknown key IDs do not refetch within the cooldown');
    }

    public function testCertificatesAreFreshForAnHourOnly(): void
    {
        $fetches = 0;
        $v = $this->validator($fetches);
        $v->storeCertificates(self::certs(), time() - 1800);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v));
        $this->assertSame(0, $fetches, 'half an hour old: no fetch');

        $v->storeCertificates(self::certs(), time() - 2 * 3600);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v));
        $this->assertSame(1, $fetches, 'two hours old: fetched again');
    }

    public function testUnknownKeyAfterTheCooldownRefetchesAndPicksUpTheNewKey(): void
    {
        $fetches = 0;
        $v = $this->validator($fetches);
        $v->storeCertificates(['old' => self::keypair()['cert']], time() - 120);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v), 'the rotated key is found by refetching');
        $this->assertSame(1, $fetches);
    }

    public function testAnAttemptCountsForTheCooldownEvenWhenTheLastFetchIsOld(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        file_put_contents($file, (string)json_encode([
            'fetched' => time() - 7200, 'attempted' => time() - 10, 'certs' => [self::KID => self::keypair()['cert']],
        ]));
        $fetches = 0;
        $v = $this->validator($fetches);
        $this->assertTrue($this->accepts($v), 'the stale certificate bridges the outage');
        $this->assertSame(0, $fetches, 'the failed attempt ten seconds ago is not repeated');
    }

    public function testACacheWithoutAnAttemptTimeUsesTheFetchTime(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        $fetches = 0;
        $v = $this->validator($fetches);
        file_put_contents($file, (string)json_encode(['fetched' => time() - 30, 'certs' => ['other' => 'x']]));
        $this->assertFalse($this->accepts($v), 'unknown key, fetched 30 seconds ago: no refetch');
        $this->assertSame(0, $fetches);

        AccessJwt::resetMemo();
        file_put_contents($file, (string)json_encode(['fetched' => time() - 300, 'certs' => ['other' => 'x']]));
        $this->assertTrue($this->accepts($v), 'fetched five minutes ago: refetch finds the key');
        $this->assertSame(1, $fetches);
    }

    public function testAFailedFetchKeepsWhatWeHadAndRemembersTheAttempt(): void
    {
        $v = new AccessJwt(self::TEAM, self::AUD, fn() => null);
        $v->storeCertificates(self::certs(), time() - 7200);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v));
        $cache = json_decode((string)file_get_contents(getCacheName(self::ISSUER, '.cfaccess-certs.json')), true);
        $this->assertIsArray($cache);
        $this->assertEqualsWithDelta(time() - 7200, $cache['fetched'], 5, 'the fetch time stays');
        $this->assertEqualsWithDelta(time(), $cache['attempted'], 5);
        $this->assertArrayHasKey(self::KID, $cache['certs']);
    }

    public function testAFailedFetchWithNothingCachedRemembersZeroAsFetchTime(): void
    {
        $v = new AccessJwt(self::TEAM, self::AUD, fn() => null);
        $this->assertFalse($this->accepts($v));
        $cache = json_decode((string)file_get_contents(getCacheName(self::ISSUER, '.cfaccess-certs.json')), true);
        $this->assertSame(0, $cache['fetched']);
        $this->assertSame([], $cache['certs']);
    }

    public function testACacheWithoutCertificatesIsRefetched(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        file_put_contents($file, (string)json_encode(['fetched' => time() - 300, 'certs' => 'not a list']));
        $fetches = 0;
        $this->assertTrue($this->accepts($this->validator($fetches)));
        $this->assertSame(1, $fetches);
    }

    public function testACacheNeedsAFetchTime(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        file_put_contents($file, (string)json_encode(['certs' => [self::KID => self::keypair()['cert']]]));
        $fetches = 0;
        $this->assertTrue($this->accepts($this->validator($fetches)));
        $this->assertSame(1, $fetches, 'without a fetch time the cache is no cache');
        file_put_contents($file, 'not json');
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($this->validator($fetches)));
        $this->assertSame(2, $fetches);
    }

    public function testCacheFromTheFutureIsIgnoredButAMinuteOfSkewIsNot(): void
    {
        $fetches = 0;
        $v = $this->validator($fetches);
        $v->storeCertificates(self::certs(), time() + 30);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v));
        $this->assertSame(0, $fetches, 'a cache written by a clock a few seconds ahead is trusted');
    }

    public function testCertificatesBeyondTheStaleLimitAreNotTrustedWhenTheRefetchIsRefused(): void
    {
        // just under a day old: still bridges; the refetch fails
        $v = new AccessJwt(self::TEAM, self::AUD, fn() => null);
        $v->storeCertificates(self::certs(), time() - 86400 + 600);
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($v));
        $v->storeCertificates(self::certs(), time() - 86400 - 600);
        AccessJwt::resetMemo();
        $this->assertFalse($this->accepts($v));
    }

    public function testPartlyBrokenCertificateListsKeepTheGoodEntries(): void
    {
        $good = self::keypair()['cert'];
        $certs = AccessJwt::parseCertificates((string)json_encode(['public_certs' => [
            'junk',
            ['kid' => 'no-cert'],
            ['kid' => 'bad', 'cert' => 'x'],
            ['kid' => 'padded', 'cert' => "\n  " . $good],
            ['kid' => 'good', 'cert' => $good],
        ]]));
        $this->assertIsArray($certs);
        $this->assertSame(['padded', 'good'], array_keys($certs));
    }

    public function testBase64UrlDecode(): void
    {
        $this->assertSame('hello?>', AccessJwt::base64UrlDecode('aGVsbG8_Pg'));
        $this->assertSame('', AccessJwt::base64UrlDecode(''));
        // only the URL-safe alphabet, no padding, no whitespace, nothing around it
        foreach (['aGVsbG8/Pg', 'aGVsbG8+Pg', 'aGVsbG8_Pg==', "aGVs\nbG8", ' aGVsbG8', 'aGVsbG8 ', 'a!b'] as $bad) {
            $this->assertNull(AccessJwt::base64UrlDecode($bad), $bad);
        }
    }

    public function testStoringCertificatesCreatesTheCacheFolderAndFollowsTheFilePermissions(): void
    {
        global $conf;
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        foreach (glob(dirname($file) . '/*') ?: [] as $f) @unlink($f);
        @rmdir(dirname($file));
        $conf['fperm'] = 0600;
        $this->validator()->storeCertificates(self::certs(), 1234);
        $this->assertFileExists($file);
        $this->assertSame('0600', substr(sprintf('%o', fileperms($file)), -4));
        $this->assertSame(1234, json_decode((string)file_get_contents($file), true)['fetched']);
        $this->assertSame(1234, json_decode((string)file_get_contents($file), true)['attempted']);
    }

    public function testNoTempFilesAreLeftAfterFetching(): void
    {
        $this->accepts($this->validator());
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        $this->assertSame([], glob($file . '*.tmp') ?: []);
        $this->assertSame([$file . '.lock'], glob($file . '.lock') ?: [], 'the refetch lock sits beside the cache');
    }

    public function testOnlyOneRequestRefetchesAtATime(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        $other = fopen($file . '.lock', 'c');
        $this->assertNotFalse($other);
        $this->assertTrue(flock($other, LOCK_EX | LOCK_NB), 'another request holds the lock');
        $probe = fopen($file . '.lock', 'c');
        $this->assertNotFalse($probe);
        $enforced = !flock($probe, LOCK_EX | LOCK_NB);
        fclose($probe);
        if (!$enforced) {
            fclose($other);
            $this->markTestSkipped('this file system does not enforce flock() between two handles');
        }
        $fetches = 0;
        $validator = $this->validator($fetches);
        try {
            // two hours old: due for a refetch, but still trusted
            $validator->storeCertificates(self::certs(), time() - 7200);
            AccessJwt::resetMemo();
            $start = microtime(true);
            $this->assertTrue($this->accepts($validator));
            $this->assertSame(0, $fetches, 'whoever does not get the lock goes on with the copy');
            $this->assertLessThan(0.5, microtime(true) - $start, 'without waiting');
            AccessJwt::resetMemo();
            $start = microtime(true);
            $this->assertFalse($this->accepts($validator, 'unknown'));
            $this->assertLessThan(0.5, microtime(true) - $start, 'an unknown key is no reason to wait either');

            // nothing to go on with: wait for the other request, but not for ever
            unlink($file);
            AccessJwt::resetMemo();
            $impatient = new class (self::TEAM, self::AUD, fn() => null) extends AccessJwt {
                protected const FETCH_TIMEOUT = 0;
            };
            $start = microtime(true);
            $this->assertFalse($this->accepts($impatient));
            $this->assertGreaterThan(0.9, microtime(true) - $start, 'waited for the fetch');
        } finally {
            fclose($other);
        }
        // once it is free, the refetch goes ahead
        AccessJwt::resetMemo();
        $this->assertTrue($this->accepts($validator));
        $this->assertSame(1, $fetches);
    }

    public function testWhoGetsTheLockSecondUsesWhatTheFirstHasFetched(): void
    {
        $fetches = 0;
        $validator = $this->validator($fetches);
        $copy = new \ReflectionMethod($validator, 'refetch');
        // this request looked before the other one had stored its fetch
        $validator->storeCertificates(self::certs());
        $cache = $copy->invoke($validator, null);
        $this->assertSame(self::certs(), $cache['certs']);
        $this->assertSame(0, $fetches);
    }

    public function testWithoutAPlaceForTheLockTheCertificatesAreFetchedAnyway(): void
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        @unlink($file . '.lock');
        // a folder in its place can't be opened for writing, whoever runs the tests
        io_mkdir_p($file . '.lock');
        $fetches = 0;
        try {
            $validator = $this->validator($fetches);
            $this->captureLogs();
            $this->assertTrue($this->accepts($validator));
            $this->assertSame(1, $fetches);
            $this->assertStringContainsString('the cache folder is not writable', $this->loggedMessages()[0] ?? '');
        } finally {
            rmdir($file . '.lock');
        }
    }

    /**
     * A validator that fetches through a fake HTTP client instead of the network
     *
     * @param FakeHttpClient $client
     * @return AccessJwt
     */
    protected function httpValidator(FakeHttpClient $client): AccessJwt
    {
        return new class (self::TEAM, self::AUD, $client) extends AccessJwt {
            public function __construct(string $team, string $aud, private FakeHttpClient $fake)
            {
                parent::__construct($team, $aud);
            }

            protected function httpClient(): \dokuwiki\HTTP\DokuHTTPClient
            {
                return $this->fake;
            }
        };
    }

    public function testCertificatesAreFetchedOverHttpFromTheTeamDomain(): void
    {
        $client = new FakeHttpClient('200', self::certsJson());
        $v = $this->httpValidator($client);
        $this->assertTrue($this->accepts($v));
        $this->assertSame(self::ISSUER . '/cdn-cgi/access/certs', $client->requested);
        $this->assertFalse($client->debug, 'never echo requests, even with allowdebug');
        $this->assertSame(0, $client->max_redirect, 'the certificates are never fetched from somewhere else');
        $this->assertGreaterThan(0, $client->timeout);
    }

    public function testNothingButAnOkAnswerIsUsedAsCertificates(): void
    {
        foreach (['404', '500', '301', '199', '201', '0'] as $status) {
            @unlink(getCacheName(self::ISSUER, '.cfaccess-certs.json'));
            AccessJwt::resetMemo();
            $v = $this->httpValidator(new FakeHttpClient($status, self::certsJson()));
            $this->assertFalse($this->accepts($v), "status $status");
        }
    }

    /** @var int the time the validators of the tests below believe it is */
    protected const NOW = 1800000000;

    /**
     * A validator that believes it is NOW, to test the edges of every time window exactly
     *
     * @param callable $fetcher
     * @return AccessJwt
     */
    protected function validatorAtNow(callable $fetcher): AccessJwt
    {
        return new class (self::TEAM, self::AUD, $fetcher, self::NOW) extends AccessJwt {
            public function __construct(string $team, string $aud, callable $fetcher, private int $at)
            {
                parent::__construct($team, $aud, $fetcher);
            }

            protected function now(): int
            {
                return $this->at;
            }
        };
    }

    /**
     * @param array<string, mixed> $claims
     * @return string a token that is otherwise valid at NOW
     */
    protected function tokenAtNow(array $claims = []): string
    {
        return self::token($claims + ['iat' => self::NOW, 'nbf' => self::NOW, 'exp' => self::NOW + 3600]);
    }

    /**
     * @return array<string, array{string, int, bool}> the claim, its offset from NOW, whether it is accepted
     */
    public static function provideClockEdges(): array
    {
        return [
            'expired a minute ago' => ['exp', -60, true],
            'expired a minute and a second ago' => ['exp', -61, false],
            'valid from a minute away' => ['nbf', 60, true],
            'valid from a minute and a second away' => ['nbf', 61, false],
            'issued a minute ahead' => ['iat', 60, true],
            'issued a minute and a second ahead' => ['iat', 61, false],
        ];
    }

    /**
     * @dataProvider provideClockEdges
     */
    public function testTheMinuteOfClockSkewEndsExactlyThere(string $claim, int $offset, bool $accepted): void
    {
        $validator = $this->validatorAtNow(fn() => self::certsJson());
        $token = $this->tokenAtNow([$claim => self::NOW + $offset]);
        if ($accepted) {
            $this->assertSame('arthur@example.com', $validator->validate($token)['email']);
        } else {
            $this->expectException(\RuntimeException::class);
            $validator->validate($token);
        }
    }

    /**
     * @param array<string, mixed> $cache the cache file's content
     * @param int $fetches receives how many times the certificates were fetched
     * @param bool $fetchWorks whether the fetch gets an answer
     * @return bool whether the test token validates
     */
    protected function validatesWithCache(array $cache, &$fetches = 0, bool $fetchWorks = true): bool
    {
        $file = getCacheName(self::ISSUER, '.cfaccess-certs.json');
        io_makeFileDir($file);
        file_put_contents($file, (string)json_encode($cache));
        AccessJwt::resetMemo();
        $validator = $this->validatorAtNow(function () use (&$fetches, $fetchWorks) {
            $fetches++;
            return $fetchWorks ? self::certsJson() : null;
        });
        try {
            $validator->validate($this->tokenAtNow());
            return true;
        } catch (\RuntimeException) {
            return false;
        }
    }

    public function testCertificatesFromTheFutureAreTrustedOnlyWithinTheSkew(): void
    {
        $certs = [self::KID => self::keypair()['cert']];
        foreach ([60 => 0, 61 => 1] as $ahead => $expectedFetches) {
            $fetches = 0;
            $this->assertTrue(
                $this->validatesWithCache(['fetched' => self::NOW + $ahead, 'certs' => $certs], $fetches),
                "{$ahead}s ahead"
            );
            $this->assertSame($expectedFetches, $fetches, "{$ahead}s ahead");
        }
    }

    public function testCertificatesAreFreshForExactlyAnHour(): void
    {
        $certs = [self::KID => self::keypair()['cert']];
        foreach ([3599 => 0, 3600 => 1] as $age => $expectedFetches) {
            $fetches = 0;
            $this->assertTrue($this->validatesWithCache(['fetched' => self::NOW - $age, 'certs' => $certs], $fetches));
            $this->assertSame($expectedFetches, $fetches, "{$age}s old");
        }
    }

    public function testAnotherFetchIsAllowedExactlyAMinuteAfterTheLastAttempt(): void
    {
        $other = ['other-key' => self::keypair()['cert']]; // the key of the token is not in the cache
        foreach ([60 => [0, false], 61 => [1, true]] as $since => [$expectedFetches, $accepted]) {
            $fetches = 0;
            $cache = ['fetched' => self::NOW - 120, 'attempted' => self::NOW - $since, 'certs' => $other];
            $this->assertSame($accepted, $this->validatesWithCache($cache, $fetches), "attempt {$since}s ago");
            $this->assertSame($expectedFetches, $fetches, "attempt {$since}s ago");
        }
    }

    public function testStaleCertificatesAreTrustedForExactlyADayWhenCloudflareCannotBeReached(): void
    {
        $certs = [self::KID => self::keypair()['cert']];
        foreach ([86399 => true, 86400 => false] as $age => $accepted) {
            $cache = ['fetched' => self::NOW - $age, 'certs' => $certs];
            $this->assertSame($accepted, $this->validatesWithCache($cache, $fetches, false), "{$age}s old");
        }
    }
}
