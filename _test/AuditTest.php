<?php

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Extension\Event;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\AccessChecks;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Audit\CloudflareChecks;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Check;
use dokuwiki\plugin\cloudflare\CloudflareApi;
use DokuWikiTest;

require_once __DIR__ . '/FakeCloudflare.php';

/**
 * Settings check and Apply against a fake Cloudflare API
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AuditTest extends DokuWikiTest
{
    use FakeCloudflare;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
    }

    public function setUp(): void
    {
        parent::setUp();
        $this->setUpCloudflare();
    }

    /**
     * @param bool $web a web request (not the command line)
     * @return Audit
     */
    protected function audit(bool $web = false): Audit
    {
        return new Audit(AccessJwtTest::loadPlugin('admin'), $this->fakeApi(), $web);
    }

    /**
     * @return CloudflareChecks the Cloudflare zone checks on their own, against the fake API
     */
    protected function cloudflareChecks(): CloudflareChecks
    {
        return new CloudflareChecks(new Context(AccessJwtTest::loadPlugin('admin'), $this->fakeApi(), false));
    }


    /**
     * @param Check[] $checks
     * @param string $id
     * @return Check
     */
    protected function find(array $checks, string $id): Check
    {
        foreach ($checks as $check) if ($check->id === $id) return $check;
        $this->fail("no check $id");
    }

    public function testEffectiveValuesFollowTheHostRule(): void
    {
        $checks = $this->audit()->run();
        // the wiki's own rule wins over the zone default, the other host's rule is ignored
        $this->assertEquals(Check::OK, $this->find($checks, 'cf.ssl')->status);
        $this->assertStringStartsWith('strict', $this->find($checks, 'cf.ssl')->current);
        $this->assertEquals(Check::OK, $this->find($checks, 'cf.email_obfuscation')->status);
        // rocket loader only set zone-wide: on
        $rl = $this->find($checks, 'cf.rocket_loader');
        $this->assertEquals(Check::WARN, $rl->status);
        $this->assertTrue($rl->fixable);
        // zone-wide settings are never fixable
        $this->assertFalse($this->find($checks, 'cf.always_use_https')->fixable);
        $this->assertEquals(Check::OK, $this->find($checks, 'cf.cache_assets')->status);
        $this->assertEquals(Check::OK, $this->find($checks, 'cf.cache_html')->status);
    }

    public function testApplyUpdatesTheExistingHostRule(): void
    {
        $this->audit()->apply('cf.rocket_loader');
        $writes = array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
        $this->assertCount(1, $writes);
        [$method, $path, $body] = $writes[0];
        assert(is_array($body));
        $this->assertEquals('PATCH', $method);
        $this->assertEquals('/zones/' . self::ZONE . '/rulesets/rs-config/rules/rule-wiki', $path);
        // existing parameters are kept
        $this->assertEquals(
            ['email_obfuscation' => false, 'ssl' => 'strict', 'rocket_loader' => false],
            $body['action_parameters']
        );
        $this->assertEquals('(http.host eq "' . self::HOST . '")', $body['expression']);
        $this->assertNotEmpty(ChangeLog::recent());
    }

    public function testApplyCreatesARuleWhenTheHostHasNone(): void
    {
        array_pop($this->cf['http_config_settings']['rules']); // drop the wiki rule
        $this->audit()->apply('cf.ssl');
        $writes = array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
        [$method, $path, $body] = $writes[0];
        assert(is_array($body));
        $this->assertEquals('POST', $method);
        $this->assertEquals('/zones/' . self::ZONE . '/rulesets/rs-config/rules', $path);
        $this->assertEquals(['ssl' => 'strict'], $body['action_parameters']);
        $this->assertEquals('(http.host eq "' . self::HOST . '")', $body['expression']);
    }

    public function testApplyCreatesTheEntrypointWhenMissing(): void
    {
        $this->cf['http_request_cache_settings'] = null;
        $this->audit()->apply('cf.cache_assets');
        $writes = array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
        [$method, $path, $body] = $writes[0];
        assert(is_array($body));
        $this->assertEquals('PUT', $method);
        $this->assertEquals('/zones/' . self::ZONE . '/rulesets/phases/http_request_cache_settings/entrypoint', $path);
        $this->assertStringContainsString('/lib/exe/css.php', $body['rules'][0]['expression']);
        $this->assertStringContainsString('"' . self::HOST . '"', $body['rules'][0]['expression']);
    }

    public function testBroadCacheRuleIsFlagged(): void
    {
        $this->cf['http_request_cache_settings']['rules'][] = [
            'id' => 'everything',
            'description' => 'cache everything',
            'action' => 'set_cache_settings',
            'expression' => '(http.host eq "' . self::HOST . '")',
            'action_parameters' => ['cache' => true],
            'enabled' => true,
        ];
        $this->assertEquals(Check::WARN, $this->find($this->audit()->run(), 'cf.cache_html')->status);
    }

    public function testTurnstileGreyedBehindAccess(): void
    {
        global $conf;
        $audit = $this->audit();
        $this->assertTrue($audit->turnstileRedundant());
        $check = $this->find($audit->run(), 'turnstile.enabled');
        $this->assertEquals(Check::OK, $check->status); // off is right behind Access
        $this->assertFalse($check->fixable);

        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $check = $this->find($this->audit()->run(), 'turnstile.enabled');
        $this->assertEquals(Check::WARN, $check->status);
        $this->assertTrue($check->fixable);
    }

    public function testTurnstileUsefulWithBypassPolicy(): void
    {
        $this->cf['apps'][0]['policies'][] = ['decision' => 'bypass'];
        $audit = $this->audit();
        $this->assertEquals('bypass', $audit->accessProtection());
        $this->assertFalse($audit->turnstileRedundant());
        $this->assertEquals(Check::INFO, $this->find($audit->run(), 'turnstile.enabled')->status);
    }

    public function testDisabledHostRuleIsNeverReEnabled(): void
    {
        // the wiki's rule is switched off on purpose
        $this->cf['http_config_settings']['rules'][1]['enabled'] = false;
        $this->audit()->apply('cf.rocket_loader');
        $writes = array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
        [$method, , $body] = $writes[0];
        assert(is_array($body));
        $this->assertEquals('POST', $method, 'a new rule, not a PATCH of the disabled one');
        $this->assertEquals(['rocket_loader' => false], $body['action_parameters']);
    }

    public function testAssetRuleMustNameExactlyThisHost(): void
    {
        $this->cf['http_request_cache_settings']['rules'][0]['expression'] =
            '(http.host ne "' . self::HOST . '" and http.request.uri.path in {"/lib/exe/css.php" "/lib/exe/js.php"})';
        $this->assertEquals(Check::WARN, $this->find($this->audit()->run(), 'cf.cache_assets')->status);
    }

    public function testPathAppDoesNotCountAsProtectingTheSite(): void
    {
        $this->cf['apps'] = [[
            'name' => 'Admin only', 'type' => 'self_hosted', 'domain' => self::HOST . '/admin',
            'aud' => 'x', 'policies' => [['decision' => 'allow']],
        ]];
        $audit = $this->audit();
        $this->assertNull($audit->accessProtection());
        $this->assertFalse($audit->turnstileRedundant());
    }

    public function testBypassOnAPathAppOpensTheSite(): void
    {
        $this->cf['apps'][] = [
            'name' => 'Public', 'type' => 'self_hosted', 'domain' => self::HOST . '/public',
            'aud' => 'y', 'policies' => [['decision' => 'bypass']],
        ];
        $this->assertEquals('bypass', $this->audit()->accessProtection());
    }

    public function testNonSelfHostedAppIsIgnored(): void
    {
        $this->cf['apps'][0]['type'] = 'saas';
        $this->assertNull($this->audit()->accessProtection());
    }

    public function testRefusesToActWithoutARealHostName(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['hostname'] = 'webhost';
        $this->expectException(\RuntimeException::class);
        $this->audit()->apply('cf.ssl');
    }

    public function testOneTimePinIsAnErrorWithSso(): void
    {
        global $conf;
        // the app allows every provider (allowed_idps empty), the policy doesn't narrow it
        $check = $this->find($this->audit()->run(), 'access.login_methods');
        $this->assertEquals(Check::WARN, $check->status);
        $this->assertStringContainsString('onetimepin', $check->current);
        $this->assertFalse($check->fixable, 'report only: account configuration');

        $conf['plugin']['cloudflare']['sso'] = 1;
        $this->assertEquals(Check::ERROR, $this->find($this->audit()->run(), 'access.login_methods')->status);
    }

    public function testOnlyTheCompanyLoginAllowedOnTheApp(): void
    {
        $this->cf['apps'][0]['allowed_idps'] = ['idp-okta'];
        $check = $this->find($this->audit()->run(), 'access.login_methods');
        $this->assertEquals(Check::OK, $check->status);
        $this->assertEquals('Company login (okta)', $check->current);
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideLoginMethodPolicies(): array
    {
        $all = ['idp-okta', 'idp-otp', 'idp-cf'];
        $group = ['group' => ['id' => 'g1']];
        $okta = ['login_method' => ['id' => 'idp-okta']];
        $otp = ['login_method' => ['id' => 'idp-otp']];
        $allow = static fn(array ...$rules): array => [['decision' => 'allow'] + array_merge(...$rules)];
        return [
            'no restriction' => [[], $allow(['include' => [$group]]), $all],
            'app allows two' => [['idp-okta', 'idp-otp'], $allow(['include' => [$group]]), ['idp-okta', 'idp-otp']],
            'policy requires okta' => [[], $allow(['include' => [$group], 'require' => [$okta]]), ['idp-okta']],
            'policy includes only okta' => [[], $allow(['include' => [$okta]]), ['idp-okta']],
            'include mixes group and method: no narrowing' => [[], $allow(['include' => [$group, $okta]]), $all],
            'policy excludes otp' => [
                [],
                $allow(['include' => [$group], 'exclude' => [$otp]]),
                ['idp-okta', 'idp-cf'],
            ],
            'two policies: union' => [[], [
                ['decision' => 'allow', 'include' => [$okta]],
                ['decision' => 'allow', 'include' => [$otp]],
            ], ['idp-okta', 'idp-otp']],
            'service token policy ignored' => [[], [['decision' => 'non_identity', 'include' => [$group]]], []],
        ];
    }

    /**
     * @param string[] $allowed
     * @param list<array<string, mixed>> $policies
     * @param string[] $expected
     * @dataProvider provideLoginMethodPolicies
     */
    public function testReachableLoginMethods(array $allowed, array $policies, array $expected): void
    {
        $app = ['allowed_idps' => $allowed, 'policies' => $policies];
        $actual = AccessChecks::reachableLoginMethods($app, ['idp-okta', 'idp-otp', 'idp-cf']);
        sort($actual);
        sort($expected);
        $this->assertEquals($expected, $actual);
    }

    public function testTurnstileUsefulWithoutAccess(): void
    {
        $this->cf['apps'] = [];
        $audit = $this->audit();
        $this->assertNull($audit->accessProtection());
        $this->assertEquals(Check::WARN, $this->find($audit->run(), 'access.app')->status);
    }

    public function testAccessAppCheck(): void
    {
        global $conf;
        $this->assertEquals(Check::WARN, $this->find($this->audit()->run(), 'access.app')->status);
        $conf['plugin']['cloudflare']['access_team'] = 'team';
        $conf['plugin']['cloudflare']['access_aud'] = self::APP_AUD;
        $this->assertEquals(Check::OK, $this->find($this->audit()->run(), 'access.app')->status);
    }

    public function testApplyDokuWikiSettingChangesOnlyThatSetting(): void
    {
        global $config_cascade, $conf;
        $conf['securecookie'] = 0;
        $file = $config_cascade['main']['local'][0];
        $original = (string)file_get_contents($file);
        // a local.php as the config manager writes it, with on/off settings that differ from the defaults
        $before = "<?php\n\$conf['title'] = 'Test';\n\$conf['securecookie'] = 0;\n\$conf['useacl'] = 1;\n"
            . "\$conf['compress'] = 0;\n\$conf['userewrite'] = '1';\n\$conf['plugin']['cloudflare']['sso'] = 1;\n";
        file_put_contents($file, $before);
        try {
            $this->audit()->apply('dw.securecookie');
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
        // securecookie is on by default, so the config manager drops the line
        $this->assertStringNotContainsString("\$conf['securecookie']", $after);
        $unchanged = [
            "['useacl'] = 1",
            "['compress'] = 0",
            "['userewrite'] = '1'",
            "['plugin']['cloudflare']['sso'] = 1",
        ];
        foreach ($unchanged as $kept) {
            $this->assertStringContainsString($kept, $after, "$kept was changed");
        }
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideExpressions(): array
    {
        return [
            ['(http.host eq "wiki.example.net")', true],
            ['http.host eq "wiki.example.net"', true],
            ['( http.host  ==  "wiki.example.net" )', true],
            ['(http.host eq "wiki.example.net" and http.request.uri.path eq "/x")', false],
            ['(http.host eq "other.example.net")', false],
            ['(http.host eq "xwiki.example.net")', false],
        ];
    }

    /**
     * @dataProvider provideExpressions
     */
    public function testIsHostExpression(string $expression, bool $expected): void
    {
        $this->assertSame($expected, $this->cloudflareChecks()->isHostExpression($expression));
    }

    public function testTurnstileUnknownOnCliWithoutApi(): void
    {
        $audit = new Audit(AccessJwtTest::loadPlugin('admin'), null, false);
        $this->assertNull($audit->accessProtection());
        $check = $this->find($audit->run(), 'turnstile.enabled');
        $this->assertEquals('', $check->recommended, 'no recommendation when Access cannot be detected');
        $this->assertStringContainsString("Can't tell", $check->note);
    }

    public function testNoTokenStillChecksDokuWiki(): void
    {
        $audit = new Audit(AccessJwtTest::loadPlugin('admin'), null, false);
        $checks = $audit->run();
        $this->assertEquals(Check::INFO, $this->find($checks, 'cf.token')->status);
        $this->find($checks, 'dw.securecookie');
    }

    /**
     * Run code with a local.php of this content, restoring the original afterwards
     *
     * @param string $content
     * @param callable $fn gets the path of the file
     * @return string the file's content after $fn
     */
    protected function withLocalConf(string $content, callable $fn): string
    {
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $original = (string)file_get_contents($file);
        file_put_contents($file, $content);
        try {
            $fn($file);
            return (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
    }

    /**
     * @return list<array{string, string, array<mixed>|null}> the requests that change something
     */
    protected function writes(): array
    {
        return array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
    }

    // region failed lookups

    public function testFailedAccessLookupDoesNotMakeTheSitePublic(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = 'sitekey';
        $conf['plugin']['cloudflare']['turnstile_secret'] = 'secret';
        $this->failApps = true;
        $audit = $this->audit();

        $this->assertNull($audit->accessProtection());
        $this->assertFalse($audit->turnstileRedundant());
        $checks = $audit->run();
        $this->assertEquals(Check::ERROR, $this->find($checks, 'access.api')->status);
        $turnstile = $this->find($checks, 'turnstile.enabled');
        $this->assertStringNotContainsString('The site is public', $turnstile->note);
        $this->assertSame('', $turnstile->recommended, 'no recommendation when Access could not be looked up');
        $this->assertFalse($turnstile->fixable, 'never offer Turnstile on the strength of a failed call');
    }

    public function testFailedAccessLookupIsNotRemembered(): void
    {
        $this->failApps = true;
        $audit = $this->audit();
        $this->assertEquals(Check::ERROR, $this->find($audit->run(), 'access.api')->status);

        // Cloudflare answers again: the earlier failure left no "no app" behind
        $this->failApps = false;
        $this->assertEquals(Check::WARN, $this->find($audit->run(), 'access.app')->status);
    }

    public function testFailedLookupIsNotRepeatedWithinARun(): void
    {
        $this->failApps = true;
        $audit = $this->audit();
        $audit->run();
        $audit->turnstileRedundant();
        $appCalls = array_filter($this->sent, fn($r) => str_contains($r[1], '/access/apps'));
        $this->assertLessThanOrEqual(2, count($appCalls), 'one failing call for the checks, one for the protection');
    }

    public function testIdentityProvidersAreFetchedOnce(): void
    {
        $audit = $this->audit();
        $audit->run();
        $audit->run();
        $idpCalls = array_filter($this->sent, fn($r) => str_contains($r[1], '/identity_providers'));
        $this->assertCount(1, $idpCalls);
    }

    // endregion

    // region access.app

    /**
     * An Access token for this application on the fake team
     *
     * @return string
     */
    protected function tokenForApp(): string
    {
        $team = new AccessJwt('team.cloudflareaccess.com', self::APP_AUD);
        $team->storeCertificates(AccessJwtTest::certs());
        return AccessJwtTest::token(['iss' => 'https://team.cloudflareaccess.com', 'aud' => [self::APP_AUD]]);
    }

    public function testApplyAccessAppSavesTeamAndAudInOneSave(): void
    {
        $after = $this->withLocalConf("<?php\n\$conf['title'] = 'Test';\n", function () {
            $done = $this->audit()->apply('access.app');
            $this->assertStringContainsString(self::APP_AUD, $done);
        });
        $this->assertStringContainsString("['access_team'] = 'team.cloudflareaccess.com'", $after);
        $this->assertStringContainsString("['access_aud'] = '" . self::APP_AUD . "'", $after);
    }

    public function testApplyAccessAppWhileEnforcingNeedsAValidTokenForTheNewApplication(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['cloudflare']['access_enforce'] = 1;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        $local = "<?php\n\$conf['title'] = 'Test';\n";

        // from the command line: no token to prove anything with
        $after = $this->withLocalConf($local, function () {
            try {
                $this->audit(false)->apply('access.app');
                $this->fail('applied without proof');
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString('Admin', $e->getMessage());
            }
        });
        $this->assertStringNotContainsString('access_aud', $after);

        // a web request whose token is for the OLD application: the new one would lock it out
        (new AccessJwt('team.cloudflareaccess.com', self::APP_AUD))->storeCertificates(AccessJwtTest::certs());
        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        $INPUT = new \dokuwiki\Input\Input();
        $after = $this->withLocalConf($local, function () {
            try {
                $this->audit(true)->apply('access.app');
                $this->fail('applied with a token for another application');
            } catch (\RuntimeException $e) {
                $this->assertStringContainsString('issuer', $e->getMessage());
            }
        });
        $this->assertStringNotContainsString('access_aud', $after);
        $this->assertSame([], $this->writes());

        // a token that validates for the new team and AUD: fine, both saved
        $_SERVER[AccessJwt::SERVER_KEY] = $this->tokenForApp();
        $INPUT = new \dokuwiki\Input\Input();
        $after = $this->withLocalConf($local, function () {
            $this->audit(true)->apply('access.app');
        });
        unset($_SERVER[AccessJwt::SERVER_KEY]);
        $this->assertStringContainsString("['access_team'] = 'team.cloudflareaccess.com'", $after);
        $this->assertStringContainsString("['access_aud'] = '" . self::APP_AUD . "'", $after);
    }

    // endregion

    // region hostile input

    /**
     * @return array<string, array{string}>
     */
    public static function provideHostileHostnames(): array
    {
        return [
            'quote breaks out' => ['wiki.example.net" or http.host ne "x'],
            'backslash' => ['wiki.example.net\\'],
            'space' => ['wiki.example.net or true'],
            'trailing dot-dash' => ['wiki.example.net-'],
            'parenthesis' => ['wiki.example.net)'],
        ];
    }

    /**
     * @dataProvider provideHostileHostnames
     */
    public function testHostileHostnameIsNeverSentToCloudflare(string $host): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['hostname'] = $host;
        foreach (['cf.ssl', 'cf.cache_assets', 'access.app'] as $id) {
            try {
                $this->audit()->apply($id);
                $this->fail("applied $id");
            } catch (\RuntimeException) {
                // refused
            }
        }
        $this->assertSame([], $this->sent, 'not a single API call was made');
        $this->expectException(\RuntimeException::class);
        $this->cloudflareChecks()->hostExpression();
    }

    public function testHostileBasePathIsNeverPutIntoACacheRule(): void
    {
        $this->cf['http_request_cache_settings']['rules'] = [];
        $audit = new class (AccessJwtTest::loadPlugin('admin'), $this->fakeApi(), false) extends Audit {
            protected function docBase(): string
            {
                return '/wi"ki' . "\\";
            }
        };
        try {
            $audit->apply('cf.cache_assets');
            $this->fail('applied');
        } catch (\RuntimeException) {
            // refused
        }
        $this->assertSame([], $this->writes());
    }

    // endregion

    // region apply only what is fixable

    public function testApplyRefusesWhatTheCheckDoesNotOffer(): void
    {
        // no team and AUD configured: dw.sso is not fixable
        try {
            $this->audit()->apply('dw.sso');
            $this->fail('applied dw.sso without a configured application');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('Access single sign-on', $e->getMessage());
        }
    }

    public function testApplyRefusesAnItemThatIsAlreadyFine(): void
    {
        $this->expectException(\RuntimeException::class);
        try {
            $this->audit()->apply('cf.ssl'); // strict through the host rule already
        } finally {
            $this->assertSame([], $this->writes());
        }
    }

    public function testApplyRefusesTurnstileWithoutKeys(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->cf['apps'] = [];
        $this->expectException(\RuntimeException::class);
        $this->audit()->apply('turnstile.enabled'); // no site key and secret
    }

    public function testApplyRefusesWithoutAZone(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['zone_id'] = '';
        $this->expectException(\RuntimeException::class);
        $this->audit()->apply('cf.rocket_loader');
    }

    public function testApplyUnknownIdStillSaysSo(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Nothing to apply for nope');
        $this->audit()->apply('nope');
    }

    // endregion

    // region audit events

    /**
     * @return list<array<string, mixed>> the PLUGIN_SECURITY_AUDIT events fired from now on
     */
    protected function &collectAudit(): array
    {
        global $EVENT_HANDLER;
        $seen = [];
        $EVENT_HANDLER->register_hook(
            'PLUGIN_SECURITY_AUDIT',
            'BEFORE',
            null,
            static function (Event $event) use (&$seen) {
                $seen[] = $event->data;
            }
        );
        return $seen;
    }

    public function testCloudflareChangeIsAuditedWithTheCheckAndTheChange(): void
    {
        $seen = &$this->collectAudit();
        $this->audit()->apply('cf.rocket_loader');
        $this->assertCount(1, $seen);
        $this->assertEquals('cf_change', $seen[0]['event']);
        $this->assertEquals('success', $seen[0]['result']);
        $this->assertEquals('cloudflare', $seen[0]['via']);
        $this->assertEquals('cf.rocket_loader', $seen[0]['detail']['check']);
        $this->assertStringContainsString('rocket_loader', $seen[0]['detail']['change']);
    }

    public function testPurgeIsAudited(): void
    {
        $seen = &$this->collectAudit();
        $this->audit()->purge();
        $this->assertCount(1, $seen);
        $this->assertEquals('purge', $seen[0]['detail']['check']);
        $this->assertStringContainsString(self::HOST, $seen[0]['detail']['change']);
    }

    public function testEnforceOffIsAudited(): void
    {
        $seen = &$this->collectAudit();
        $local = "<?php\n\$conf['title'] = 'Test';\n\$conf['plugin']['cloudflare']['access_enforce'] = 1;\n";
        $this->withLocalConf($local, function () {
            $this->audit()->disableEnforce();
        });
        $this->assertCount(1, $seen);
        $this->assertEquals('dw.access_enforce', $seen[0]['detail']['check']);
    }

    public function testEnforceOffWorksWhenItWasTheOnlySetting(): void
    {
        // the way back in after a lock-out: core refuses to write a local.php with nothing in it
        $after = $this->withLocalConf("<?php\n\$conf['plugin']['cloudflare']['access_enforce'] = 1;\n", function () {
            $this->assertSame('plugin____cloudflare____access_enforce = 0', $this->audit()->disableEnforce());
        });
        $this->assertStringNotContainsString('$conf', $after, 'every setting at its default');
    }

    // endregion

    // region request protection

    public function testForgedAccessHeaderDoesNotCountAsAccessProtection(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(AccessJwtTest::certs());
        $web = fn() => new Audit(AccessJwtTest::loadPlugin('admin'), null, true);

        $_SERVER[AccessJwt::SERVER_KEY] = 'forged';
        $INPUT = new \dokuwiki\Input\Input();
        $audit = $web();
        $this->assertNull($audit->accessProtection());
        $this->assertFalse($audit->turnstileRedundant());

        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token(['aud' => ['someone-else']]);
        $INPUT = new \dokuwiki\Input\Input();
        $this->assertNull($web()->accessProtection());

        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        $INPUT = new \dokuwiki\Input\Input();
        $this->assertEquals('request', $web()->accessProtection());

        // a perfectly valid token can't be checked without a configured team and AUD
        $conf['plugin']['cloudflare']['access_team'] = '';
        $this->assertNull($web()->accessProtection());
        unset($_SERVER[AccessJwt::SERVER_KEY]);
    }

    // endregion

    public function testAccessAudPatternNeedsAtLeastOneRealAud(): void
    {
        /** @var array<string, array<string, mixed>> $meta */
        $meta = [];
        include __DIR__ . '/../conf/metadata.php';
        $pattern = $meta['access_aud']['_pattern'];
        $aud = str_repeat('ab12', 8);
        foreach (['', $aud, "$aud, $aud", "$aud,$aud", strtoupper($aud)] as $ok) {
            $this->assertSame(1, preg_match($pattern, $ok), "'$ok' should be accepted");
        }
        foreach ([',', ' ', ', ,', "$aud,", ",$aud", "$aud,,$aud", 'abc', 'nothex' . $aud, "$aud $aud"] as $bad) {
            $this->assertSame(0, preg_match($pattern, $bad), "'$bad' should be refused");
        }
    }
}
