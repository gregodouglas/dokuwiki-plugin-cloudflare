<?php

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Audit\CloudflareChecks;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

require_once __DIR__ . '/FakeCloudflare.php';

/**
 * The Cloudflare zone side of the settings check: what it reports, what it sends to Cloudflare when applying
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class CloudflareChecksTest extends DokuWikiTest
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
     * @param bool $withApi whether an API token is configured
     * @return CloudflareChecks
     */
    protected function cloudflare(bool $withApi = true): CloudflareChecks
    {
        $api = $withApi ? $this->fakeApi() : null;
        return new CloudflareChecks(new Context(AccessJwtTest::loadPlugin('admin'), $api));
    }

    /**
     * @param string $id
     * @return Check
     */
    protected function check(string $id): Check
    {
        foreach ($this->cloudflare()->checks() as $check) {
            if ($check->id === $id) return $check;
        }
        $this->fail("no check $id");
    }

    /**
     * @param string $key
     * @param mixed ...$args
     * @return string
     */
    protected function lang(string $key, ...$args): string
    {
        $text = AccessJwtTest::loadPlugin('admin')->getLang($key);
        return $args ? vsprintf($text, $args) : $text;
    }

    /**
     * @return list<array{string, string, array<mixed>|null}> what was written to Cloudflare
     */
    protected function writes(): array
    {
        return array_values(array_filter($this->sent, static fn($r) => $r[0] !== 'GET'));
    }

    /**
     * Replace the zone settings
     *
     * @param array<string, mixed> $values setting id => value
     */
    protected function zone(array $values): void
    {
        $this->cf['settings'] = [];
        foreach ($values as $id => $value) $this->cf['settings'][] = ['id' => $id, 'value' => $value];
    }

    /**
     * Replace the configuration rules
     *
     * @param list<array<string, mixed>> $rules
     */
    protected function configRules(array $rules): void
    {
        $this->cf['http_config_settings'] = ['id' => 'rs-config', 'rules' => $rules];
    }

    /**
     * @param array<string, mixed> $parameters
     * @param array<string, mixed> $more
     * @return array<string, mixed> a configuration rule for this host
     */
    protected function hostRule(array $parameters, array $more = []): array
    {
        return $more + [
            'id' => 'r-' . md5(serialize($parameters)),
            'action' => 'set_config',
            'expression' => '(http.host eq "' . self::HOST . '")',
            'action_parameters' => $parameters,
        ];
    }

    // region what is reported

    public function testSslIsFineWhenStrict(): void
    {
        $values = ['strict' => true, 'origin_pull' => true, 'full' => false, 'flexible' => false, 'off' => false];
        foreach ($values as $v => $ok) {
            $this->zone(['ssl' => $v]);
            $this->configRules([]);
            $check = $this->check('cf.ssl');
            $this->assertSame($ok ? Check::OK : Check::WARN, $check->status, $v);
            $this->assertSame("$v (" . $this->lang('src_zone') . ')', $check->current);
            $this->assertSame('strict', $check->recommended);
            $this->assertSame(!$ok, $check->fixable, 'Apply only when something is wrong');
        }
    }

    public function testTheHostRuleOverridesTheZoneAndSaysSo(): void
    {
        $this->zone(['ssl' => 'flexible', 'email_obfuscation' => 'on', 'rocket_loader' => 'on']);
        $this->configRules([
            $this->hostRule(['ssl' => 'strict', 'email_obfuscation' => false, 'rocket_loader' => false]),
        ]);
        foreach (['ssl' => 'strict', 'email_obfuscation' => 'off', 'rocket_loader' => 'off'] as $setting => $value) {
            $check = $this->check("cf.$setting");
            $this->assertSame(Check::OK, $check->status, $setting);
            $this->assertSame("$value (" . $this->lang('src_rule') . ')', $check->current);
        }
    }

    public function testEmailObfuscationAndRocketLoaderShouldBeOff(): void
    {
        $this->configRules([]);
        $both = ['cf.email_obfuscation' => 'email_obfuscation', 'cf.rocket_loader' => 'rocket_loader'];
        foreach ($both as $id => $setting) {
            $this->zone([$setting => 'on']);
            $check = $this->check($id);
            $this->assertSame(Check::WARN, $check->status);
            $this->assertTrue($check->fixable);
            $this->assertSame('off', $check->recommended);
            $this->zone([$setting => 'off']);
            $this->assertSame(Check::OK, $this->check($id)->status);
        }
    }

    public function testZoneWideSettingsAreOnlyReported(): void
    {
        foreach (['1.2' => true, '1.3' => true, '1.0' => false, '1.1' => false, '' => false] as $tls => $ok) {
            $this->zone($tls === '' ? [] : ['min_tls_version' => $tls]);
            $check = $this->check('cf.min_tls_version');
            $this->assertSame($ok ? Check::OK : Check::WARN, $check->status, "TLS $tls");
            $this->assertSame($tls, $check->current);
            $this->assertSame('1.2+', $check->recommended);
            $this->assertFalse($check->fixable, 'it would change every site on the zone');
            $this->assertSame($this->lang('note_zonewide'), $check->note);
        }
        $others = [
            'cf.always_use_https' => ['always_use_https', 'note_always_https'],
            'cf.http3' => ['http3', 'note_zonewide'],
        ];
        foreach ($others as $id => [$setting, $note]) {
            $this->zone([$setting => 'on']);
            $check = $this->check($id);
            $this->assertSame(
                [Check::OK, 'on', 'on', false],
                [$check->status, $check->current, $check->recommended, $check->fixable]
            );
            $this->zone([$setting => 'off']);
            $check = $this->check($id);
            $this->assertSame(Check::INFO, $check->status, 'worth knowing, not a fault');
            $this->assertSame('off', $check->current);
            $this->assertFalse($check->fixable);
            $this->assertSame($this->lang($note), $check->note);
            $this->zone([]);
            $this->assertSame('', $this->check($id)->current);
        }
    }

    public function testTheAssetCacheRuleIsNamedByDescriptionOrId(): void
    {
        $check = $this->check('cf.cache_assets');
        $this->assertSame(Check::OK, $check->status);
        $this->assertSame($this->lang('val_rule', 'wiki assets'), $check->current);
        $this->assertSame($this->lang('val_cacherule'), $check->recommended);
        $this->assertFalse($check->fixable);

        unset($this->cf['http_request_cache_settings']['rules'][0]['description']);
        $this->assertSame($this->lang('val_rule', 'rule-cache'), $this->check('cf.cache_assets')->current);

        $this->cf['http_request_cache_settings']['rules'] = [];
        $check = $this->check('cf.cache_assets');
        $this->assertSame(
            [Check::WARN, true, $this->lang('val_none')],
            [$check->status, $check->fixable, $check->current]
        );
    }

    /**
     * @param string $expression
     * @param array<string, mixed> $more
     * @return array<string, mixed> a cache rule
     */
    protected function cacheRule(string $expression, array $more = []): array
    {
        return $more + [
            'id' => 'c-' . md5($expression),
            'action' => 'set_cache_settings',
            'expression' => $expression,
            'action_parameters' => ['cache' => true],
        ];
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function provideAssetRuleExpressions(): array
    {
        $h = self::HOST;
        $both = '{"/lib/exe/css.php" "/lib/exe/js.php"}';
        return [
            'exact' => ["(http.host eq \"$h\" and http.request.uri.path in $both)", true],
            'double equals, any case, extra spaces' => [
                "(HTTP.HOST  ==  \"" . strtoupper($h) . "\"\n and uri in $both)",
                true,
            ],
            'only css' => ["(http.host eq \"$h\" and http.request.uri.path eq \"/lib/exe/css.php\")", false],
            'only js' => ["(http.host eq \"$h\" and http.request.uri.path eq \"/lib/exe/js.php\")", false],
            'another host' => ["(http.host eq \"other.example.net\" and uri in $both)", false],
            'a host that only looks like it (dots are dots)' => [
                '(http.host eq "' . str_replace('.', 'X', $h) . "\" and uri in $both)",
                false,
            ],
            'with an or' => ["(http.host eq \"$h\" or http.host eq \"x\") and uri in $both", false],
            'with a not' => ["(http.host eq \"$h\" and not ip.src in {1.1.1.1} and uri in $both)", false],
            'no host test' => ["(uri in $both)", false],
        ];
    }

    /**
     * @dataProvider provideAssetRuleExpressions
     */
    public function testWhichRulesCountAsTheAssetCacheRule(string $expression, bool $counts): void
    {
        // junk first: a rule that does not qualify must not hide the one after it
        $elsewhere = str_ireplace(self::HOST, 'other.example.net', $expression);
        $this->cf['http_request_cache_settings']['rules'] = [
            $this->cacheRule($elsewhere, ['id' => 'other-host']),
            $this->cacheRule('(http.host eq "' . self::HOST . '" and css.php js.php)', [
                'enabled' => false,
                'id' => 'off',
            ]),
            $this->cacheRule($expression, ['action' => 'other', 'id' => 'wrong-action']),
            $this->cacheRule($expression, ['action_parameters' => ['cache' => false], 'id' => 'no-cache']),
            $this->cacheRule($expression, ['id' => 'candidate']),
        ];
        $this->assertSame($counts ? Check::OK : Check::WARN, $this->check('cf.cache_assets')->status);
        // and none of the junk counts on its own
        $junk = $this->cf['http_request_cache_settings']['rules'];
        $this->cf['http_request_cache_settings']['rules'] = array_slice($junk, 0, -1);
        $this->assertSame(Check::WARN, $this->check('cf.cache_assets')->status);
    }

    public function testCachingEverythingOfTheHostIsReported(): void
    {
        $host = self::HOST;
        $this->cf['http_request_cache_settings']['rules'] = [
            $this->cacheRule("(http.host eq \"$host\")", ['enabled' => false, 'id' => 'disabled']),
            $this->cacheRule("(http.host eq \"$host\")", ['action' => 'other', 'id' => 'other-action']),
            $this->cacheRule("(http.host eq \"$host\")", [
                'action_parameters' => ['cache' => false],
                'id' => 'no-cache',
            ]),
            $this->cacheRule("(http.host eq \"$host\" and http.request.uri.path eq \"/x\")", ['id' => 'path']),
            $this->cacheRule("(http.host eq \"$host\" and http.request.uri.query ne \"\")", ['id' => 'uri']),
            $this->cacheRule('(http.host eq "other.example.net")', ['id' => 'other-host']),
            $this->cacheRule("(http.host eq \"$host\")", ['id' => 'broad', 'description' => 'host wide']),
            $this->cacheRule(" ( true ) ", ['id' => 'catch-all']),
            $this->cacheRule('(http.host eq "' . $host . 'x")', ['id' => 'suffix-only']),
            $this->cacheRule('(http.host eq "x' . $host . '")', ['id' => 'prefix-only']),
        ];
        $check = $this->check('cf.cache_html');
        $this->assertSame(Check::WARN, $check->status);
        $this->assertSame('host wide, catch-all', $check->current, 'the description, else the id; all of them');
        $this->assertSame($this->lang('val_none'), $check->recommended);
        $this->assertSame($this->lang('note_cache_html'), $check->note);
        $this->assertFalse($check->fixable);
    }

    public function testNoBroadCacheRuleIsFine(): void
    {
        $check = $this->check('cf.cache_html');
        $this->assertSame([Check::OK, $this->lang('val_none'), ''], [$check->status, $check->current, $check->note]);
    }

    // endregion

    // region which rules are in effect

    public function testLaterRulesWinAndOnlyEnabledOnesForThisHostCount(): void
    {
        $this->zone(['ssl' => 'off']);
        $this->configRules([
            $this->hostRule(['ssl' => 'full'], ['enabled' => false]),
            $this->hostRule(['ssl' => 'flexible'], ['action' => 'other']),
            $this->hostRule(['ssl' => 'origin_pull'], ['expression' => '(http.host eq "other.example.net")']),
            $this->hostRule(['email_obfuscation' => false]), // says nothing about ssl
            $this->hostRule(['ssl' => 'full']),
            $this->hostRule(['rocket_loader' => true]), // after it, and still says nothing about ssl
        ]);
        $this->assertSame(['full', 'rule'], $this->cloudflare()->effective('ssl'));

        $this->configRules([$this->hostRule(['ssl' => 'full']), $this->hostRule(['ssl' => 'strict'])]);
        $this->assertSame(['strict', 'rule'], $this->cloudflare()->effective('ssl'), 'the later one wins');
        $this->configRules([$this->hostRule(['ssl' => 'full'], ['enabled' => true])]);
        $this->assertSame(['full', 'rule'], $this->cloudflare()->effective('ssl'));
    }

    public function testNothingButTheZoneWhenNoRuleSaysAnything(): void
    {
        $this->zone(['ssl' => 'full']);
        $this->cf['http_config_settings'] = null;
        $this->assertSame(['full', 'zone'], $this->cloudflare()->effective('ssl'));
        $this->assertSame(['', 'zone'], $this->cloudflare()->effective('unknown_setting'));
        $this->configRules([$this->hostRule(['ssl' => true])]);
        $this->assertSame(['on', 'rule'], $this->cloudflare()->effective('ssl'));
    }

    /**
     * @return array<string, array{string, bool}>
     */
    public static function provideHostExpressions(): array
    {
        $h = self::HOST;
        return [
            'plain' => ["http.host eq \"$h\"", true],
            'in brackets' => ["(http.host eq \"$h\")", true],
            'in several brackets and spaces' => ["  ( ( http.host   ==  \"$h\" ) ) \n", true],
            'any case' => ['HTTP.Host EQ "' . strtoupper($h) . '"', true],
            'another host' => ['(http.host eq "other.example.net")', false],
            'where the dots would be anything' => ['(http.host eq "' . str_replace('.', 'X', $h) . '")', false],
            'a longer host' => ["(http.host eq \"$h.evil.example\")", false],
            'something else as well' => ["(http.host eq \"$h\" and ip.src eq 1.1.1.1)", false],
            'a different test' => ["(http.host contains \"$h\")", false],
            'open bracket only' => ["(http.host eq \"$h\"", false],
            'open bracket and a stray character' => ["(http.host eq \"$h\"x", false],
            'stray character and close bracket' => ["xhttp.host eq \"$h\")", false],
            'close bracket only' => ["http.host eq \"$h\")", false],
            'two brackets around different things' => ["(http.host eq \"$h\") or (ip.src eq 1.1.1.1)", false],
            'empty' => ['', false],
        ];
    }

    /**
     * @dataProvider provideHostExpressions
     */
    public function testIsHostExpression(string $expression, bool $expected): void
    {
        $this->assertSame($expected, $this->cloudflare()->isHostExpression($expression), $expression);
    }

    public function testHostExpression(): void
    {
        $this->assertSame('(http.host eq "' . self::HOST . '")', $this->cloudflare()->hostExpression());
        $this->assertTrue($this->cloudflare()->isHostExpression($this->cloudflare()->hostExpression()));
    }

    // endregion

    // region what is sent to Cloudflare

    public function testRulesThatDoNotQualifyDoNotHideTheHostRuleAfterThem(): void
    {
        $this->configRules([
            $this->hostRule(['ssl' => 'full'], ['enabled' => false, 'id' => 'off']),
            $this->hostRule(['ssl' => 'full'], ['action' => 'other', 'id' => 'other-action']),
            $this->hostRule(['ssl' => 'full'], [
                'expression' => '(http.host eq "other.example.net")',
                'id' => 'other-host',
            ]),
            $this->hostRule(['ssl' => 'full'], ['id' => 'mine']),
        ]);
        $this->cloudflare()->setHostConfig('ssl', 'strict');
        $this->assertSame('PATCH', $this->writes()[0][0]);
        $this->assertStringEndsWith('/rules/mine', $this->writes()[0][1]);
    }

    public function testChangingASettingPatchesTheHostRuleAndKeepsWhatItHas(): void
    {
        $this->configRules([
            $this->hostRule(['ssl' => 'flexible'], ['id' => 'old', 'description' => 'earlier']),
            $this->hostRule(['ssl' => 'full', 'rocket_loader' => true], [
                'id' => 'mine', 'description' => 'wiki rule', 'expression' => ' ( http.host == "' . self::HOST . '" ) ',
            ]),
        ]);
        $done = $this->cloudflare()->setHostConfig('ssl', 'strict');

        $writes = $this->writes();
        $this->assertCount(1, $writes);
        [$method, $path, $body] = $writes[0];
        $this->assertSame('PATCH', $method);
        $rules = '/zones/' . self::ZONE . '/rulesets/rs-config/rules';
        $this->assertSame("$rules/mine", $path, 'the last rule for the host');
        $this->assertSame([
            'action' => 'set_config',
            'action_parameters' => ['ssl' => 'strict', 'rocket_loader' => true],
            'expression' => ' ( http.host == "' . self::HOST . '" ) ',
            'description' => 'wiki rule',
            'enabled' => true,
        ], $body);
        $this->assertSame('ssl: "full" → "strict" (rule "wiki rule")', $done);
    }

    public function testASettingTheRuleDidNotHaveIsReportedAsNew(): void
    {
        $this->configRules([
            ['id' => 'bare', 'action' => 'set_config', 'expression' => '(http.host eq "' . self::HOST . '")'],
        ]);
        $done = $this->cloudflare()->setHostConfig('rocket_loader', false);
        [, , $body] = $this->writes()[0];
        $this->assertSame(['rocket_loader' => false], $body['action_parameters'] ?? null);
        $this->assertSame('', $body['description'], 'a rule without a description keeps none');
        $this->assertSame('rocket_loader: null → false (rule "bare")', $done);
    }

    public function testChangingAHostRuleNeverSwitchesItOnWhenItWasOff(): void
    {
        $this->configRules([$this->hostRule(['ssl' => 'full'], ['enabled' => false, 'id' => 'off'])]);
        $this->cloudflare()->setHostConfig('ssl', 'strict');
        [$method, $path, $body] = $this->writes()[0];
        $this->assertSame('POST', $method, 'a rule that was switched off stays as it is: a new one is added');
        $this->assertSame('/zones/' . self::ZONE . '/rulesets/rs-config/rules', $path);
        $this->assertSame(true, $body['enabled'] ?? null);
    }

    public function testWithoutAHostRuleANewOneIsAddedForThisHostOnly(): void
    {
        $other = ['expression' => '(http.host eq "other.example.net")'];
        $this->configRules([$this->hostRule(['ssl' => 'full'], $other)]);
        $done = $this->cloudflare()->setHostConfig('ssl', 'strict');
        [$method, $path, $body] = $this->writes()[0];
        $this->assertSame('POST', $method);
        $this->assertSame('/zones/' . self::ZONE . '/rulesets/rs-config/rules', $path);
        $this->assertSame([
            'action' => 'set_config',
            'action_parameters' => ['ssl' => 'strict'],
            'expression' => '(http.host eq "' . self::HOST . '")',
            'description' => sprintf(CloudflareChecks::RULE_DESCRIPTION, self::HOST),
            'enabled' => true,
        ], $body);
        $this->assertSame('ssl → "strict" (new rule)', $done);
    }

    public function testARuleWithoutAnIdCannotBeChanged(): void
    {
        $this->cf['http_config_settings']['rules'][1]['id'] = null;
        unset($this->cf['http_config_settings']['rules'][1]['id']);
        $this->expectExceptionMessage('Could not identify the configuration rule');
        $this->cloudflare()->setHostConfig('ssl', 'strict');
    }

    public function testNothingIsSentWithoutAZoneAnApiOrARealHost(): void
    {
        global $conf;
        foreach (['zone_id' => '', 'hostname' => 'intranet'] as $setting => $value) {
            $this->setUpCloudflare();
            $conf['plugin']['cloudflare'][$setting] = $value;
            foreach (
                [
                fn() => $this->cloudflare()->setHostConfig('ssl', 'strict'),
                fn() => $this->cloudflare()->addAssetCacheRule(''),
                fn() => $this->cloudflare()->purge(),
                ] as $action
            ) {
                try {
                    $action();
                    $this->fail("$setting: acted anyway");
                } catch (\RuntimeException) {
                    $this->assertSame([], $this->writes());
                }
            }
        }
        $this->setUpCloudflare();
        foreach (
            [
            fn() => $this->cloudflare(false)->setHostConfig('ssl', 'strict'),
            fn() => $this->cloudflare(false)->addAssetCacheRule(''),
            fn() => $this->cloudflare(false)->purge(),
            ] as $action
        ) {
            try {
                $action();
                $this->fail('acted without an API');
            } catch (\RuntimeException $e) {
                $this->assertSame($this->lang('note_token'), $e->getMessage());
            }
        }
    }

    public function testPurgeIsForThisHostOnly(): void
    {
        $this->cloudflare()->purge();
        $purge = ['POST', '/zones/' . self::ZONE . '/purge_cache', ['hosts' => [self::HOST]]];
        $this->assertSame([$purge], $this->writes());
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function provideBasePaths(): array
    {
        return [
            'the root' => ['/', ''],
            'empty' => ['', ''],
            'a folder' => ['/wiki/', '/wiki'],
            'a deeper one, no trailing slash' => ['/a/b', '/a/b'],
            'several trailing slashes' => ['/wiki//', '/wiki'],
        ];
    }

    /**
     * @dataProvider provideBasePaths
     */
    public function testTheAssetCacheRuleIsForThisHostAndThePathsOfThisInstall(string $docBase, string $base): void
    {
        $this->cf['http_request_cache_settings']['rules'] = [];
        $done = $this->cloudflare()->addAssetCacheRule($docBase);
        $this->assertSame('cache rule added', $done);

        $this->assertCount(1, $this->writes());
        [$method, $path, $body] = $this->writes()[0];
        $this->assertSame('POST', $method);
        $this->assertSame('/zones/' . self::ZONE . '/rulesets/rs-cache/rules', $path);
        $this->assertSame([
            'action' => 'set_cache_settings',
            'action_parameters' => [
                'cache' => true,
                'edge_ttl' => ['mode' => 'respect_origin'],
                'browser_ttl' => ['mode' => 'respect_origin'],
            ],
            'expression' => '(http.host eq "' . self::HOST . '" and http.request.uri.path in {"'
                . $base . '/lib/exe/css.php" "' . $base . '/lib/exe/js.php"})',
            'description' => sprintf(CloudflareChecks::CACHE_RULE_DESCRIPTION, self::HOST),
            'enabled' => true,
        ], $body);
    }

    public function testTheAssetCacheRuleIsNotAddedTwice(): void
    {
        $this->assertSame('already present', $this->cloudflare()->addAssetCacheRule('/'));
        $this->assertSame([], $this->writes());
    }

    public function testTheCacheEntrypointIsCreatedWhenThereIsNone(): void
    {
        $this->cf['http_request_cache_settings'] = null;
        $this->cloudflare()->addAssetCacheRule('/');
        [$method, $path, $body] = $this->writes()[0];
        $this->assertSame('PUT', $method);
        $this->assertSame('/zones/' . self::ZONE . '/rulesets/phases/http_request_cache_settings/entrypoint', $path);
        $this->assertIsArray($body);
        $this->assertIsArray($body['rules'] ?? null);
        $this->assertCount(1, $body['rules']);
        $this->assertSame('set_cache_settings', $body['rules'][0]['action']);

        $this->setUpCloudflare();
        $this->cf['http_config_settings'] = null;
        $this->cloudflare()->setHostConfig('ssl', 'strict');
        [$method, $path] = $this->writes()[0];
        $this->assertSame('PUT', $method);
        $this->assertSame('/zones/' . self::ZONE . '/rulesets/phases/http_config_settings/entrypoint', $path);
    }

    public function testARulesetWithoutAnIdCannotBeAddedTo(): void
    {
        $this->cf['http_request_cache_settings'] = ['rules' => []];
        $this->expectExceptionMessage('Could not identify the ruleset');
        $this->cloudflare()->addAssetCacheRule('/');
    }

    /**
     * @return array<string, array{string}>
     */
    public static function provideHostileBasePaths(): array
    {
        return [
            'a quote' => ['/x"y'],
            'a backslash' => ['/x\\y'],
            'a newline' => ["/x\ny"],
            'a control character' => ["/x\x01"],
        ];
    }

    /**
     * @dataProvider provideHostileBasePaths
     */
    public function testABasePathThatWouldBreakTheExpressionIsRefused(string $docBase): void
    {
        $this->cf['http_request_cache_settings']['rules'] = [];
        try {
            $this->cloudflare()->addAssetCacheRule($docBase);
            $this->fail('accepted');
        } catch (\RuntimeException $e) {
            $this->assertSame($this->lang('note_basepath'), $e->getMessage());
        }
        $this->assertSame([], $this->writes());
    }

    // endregion
}
