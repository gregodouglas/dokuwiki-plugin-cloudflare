<?php

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

require_once __DIR__ . '/FakeCloudflare.php';

/**
 * What Apply sends and saves for each fixable item, how the whole check is put together, and the record it leaves
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AuditApplyTest extends DokuWikiTest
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
        @unlink(ChangeLog::file());
    }

    /**
     * @param bool $web
     * @param bool $api
     * @return Audit
     */
    protected function audit(bool $web = false, bool $api = true): Audit
    {
        return new Audit(AccessJwtTest::loadPlugin('admin'), $api ? $this->fakeApi() : null, $web);
    }

    /**
     * Run something that saves settings and give back what ended up in conf/local.php
     *
     * @param callable $fn
     * @param string $content what local.php holds before
     * @return string
     */
    protected function savedSettings(callable $fn, string $content = "<?php\n\$conf['title'] = 'Test';\n"): string
    {
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $original = (string)file_get_contents($file);
        file_put_contents($file, $content);
        try {
            $fn();
            return (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $original);
        }
    }

    /**
     * @return list<array{string, string, array<mixed>|null}>
     */
    protected function writes(): array
    {
        return array_values(array_filter($this->sent, static fn($r) => $r[0] !== 'GET'));
    }

    /**
     * @param string $id
     * @param Check[] $checks
     * @return Check
     */
    protected function find(string $id, array $checks): Check
    {
        foreach ($checks as $check) if ($check->id === $id) return $check;
        $this->fail("no check $id");
    }

    // region the whole check

    public function testWithoutAnApiTokenOnlyDokuWikiAndTurnstileAreChecked(): void
    {
        $checks = $this->audit(true, false)->run();
        $ids = array_map(static fn($c) => $c->id, $checks);
        $this->assertContains('dw.securecookie', $ids);
        $this->assertContains('turnstile.enabled', $ids);
        $this->assertSame([], array_filter($ids, static fn($id) => str_starts_with($id, 'cf.') && $id !== 'cf.token'));
        $token = $this->find('cf.token', $checks);
        $this->assertSame([Check::INFO, false, ''], [$token->status, $token->fixable, $token->recommended]);
        $this->assertSame($this->lang('val_notset'), $token->current);
        $this->assertSame($this->lang('note_token'), $token->note);
        $this->assertSame([], $this->sent);
    }

    public function testWithoutAZoneOrAnAccountTheMissingPartsAreNotFixable(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['zone_id'] = '';
        $conf['plugin']['cloudflare']['account_id'] = '';
        $checks = $this->audit()->run();
        foreach (['cf.zone' => Check::WARN, 'access.account' => Check::INFO] as $id => $status) {
            $check = $this->find($id, $checks);
            $this->assertSame([$status, false, ''], [$check->status, $check->fixable, $check->recommended], $id);
            $this->assertSame($this->lang('val_notset'), $check->current);
        }
        $this->assertSame($this->lang('note_zone'), $this->find('cf.zone', $checks)->note);
        $this->assertSame($this->lang('note_account'), $this->find('access.account', $checks)->note);
    }

    public function testTheWebRequestFlagDecidesWhatIsChecked(): void
    {
        $withRequest = array_map(static fn($c) => $c->id, Audit::fromConfig(AccessJwtTest::loadPlugin('admin'))->run());
        $this->assertContains('dw.https', $withRequest, 'a web request by default');
        $commandLine = array_map(
            static fn($c) => $c->id,
            Audit::fromConfig(AccessJwtTest::loadPlugin('admin'), false)->run()
        );
        $this->assertNotContains('dw.https', $commandLine);

        $this->assertContains('dw.https', array_map(
            static fn($c) => $c->id,
            (new Audit(AccessJwtTest::loadPlugin('admin'), null))->run()
        ));
    }

    public function testTheTokenCanComeFromTheConfiguration(): void
    {
        global $conf;
        $this->assertNull(Audit::fromConfig(AccessJwtTest::loadPlugin('admin'))->getApi());
        $conf['plugin']['cloudflare']['apitoken'] = 'secret-token';
        $this->assertNotNull(Audit::fromConfig(AccessJwtTest::loadPlugin('admin'))->getApi());
    }

    public function testTheHostIsTheConfiguredOne(): void
    {
        $this->assertSame(self::HOST, $this->audit()->hostname());
    }

    // endregion

    // region what Apply saves and sends

    public function testSecureCookieAndCompressionAreSwitchedOn(): void
    {
        global $conf;
        $conf['securecookie'] = 0;
        $conf['compress'] = 0;
        $before = "<?php\n\$conf['title'] = 'Test';\n\$conf['securecookie'] = 0;\n\$conf['compress'] = 0;\n";
        $saved = $this->savedSettings(function () {
            $this->assertSame('securecookie = 1', $this->audit()->apply('dw.securecookie'));
            $this->assertSame('compress = 1', $this->audit()->apply('dw.compress'));
        }, $before);
        // both are on by default, so switching them on removes the override that switched them off
        $this->assertStringNotContainsString("['securecookie'] = 0", $saved);
        $this->assertStringNotContainsString("['compress'] = 0", $saved);
        $this->assertStringContainsString("\$conf['title'] = 'Test';", $saved);
    }

    public function testSsoIsSwitchedOnOnceItIsSetUp(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_team'] = 'team.cloudflareaccess.com';
        $conf['plugin']['cloudflare']['access_aud'] = self::APP_AUD;
        $saved = $this->savedSettings(function () {
            $this->assertSame('plugin____cloudflare____sso = 1', $this->audit()->apply('dw.sso'));
        });
        $this->assertStringContainsString("\$conf['plugin']['cloudflare']['sso'] = 1;", $saved);
    }

    /**
     * @return array<string, array{string, string, mixed}>
     */
    public static function provideHostSettings(): array
    {
        return [
            'ssl' => ['cf.ssl', 'ssl', 'strict'],
            'email obfuscation' => ['cf.email_obfuscation', 'email_obfuscation', false],
            'rocket loader' => ['cf.rocket_loader', 'rocket_loader', false],
        ];
    }

    /**
     * @param mixed $value
     * @dataProvider provideHostSettings
     */
    public function testHostSettingsAreSetToTheRecommendedValue(string $id, string $setting, $value): void
    {
        // make the zone and the host rule disagree with the recommendation
        $this->cf['settings'] = [
            ['id' => 'ssl', 'value' => 'full'],
            ['id' => 'email_obfuscation', 'value' => 'on'],
            ['id' => 'rocket_loader', 'value' => 'on'],
        ];
        $this->cf['http_config_settings']['rules'] = [];
        $done = $this->audit()->apply($id);

        $this->assertCount(1, $this->writes());
        $body = $this->writes()[0][2];
        $this->assertIsArray($body);
        $this->assertSame([$setting => $value], $body['action_parameters']);
        $this->assertSame(sprintf('%s → %s (new rule)', $setting, json_encode($value)), $done);
        $this->assertSame($id, ChangeLog::recent()[0]['check']);
        $this->assertSame($done, ChangeLog::recent()[0]['change']);
    }

    public function testTheAssetCacheRuleUsesTheBasePathOfTheInstall(): void
    {
        $this->cf['http_request_cache_settings']['rules'] = [];
        $audit = new class (AccessJwtTest::loadPlugin('admin'), $this->fakeApi(), false) extends Audit {
            protected function docBase(): string
            {
                return '/dokuwiki/';
            }
        };
        $this->assertSame('cache rule added', $audit->apply('cf.cache_assets'));
        $body = $this->writes()[0][2];
        $this->assertIsArray($body);
        $this->assertStringContainsString('"/dokuwiki/lib/exe/css.php"', (string)$body['expression']);
    }

    public function testTheDefaultBasePathIsDokuWikis(): void
    {
        $this->cf['http_request_cache_settings']['rules'] = [];
        $this->audit()->apply('cf.cache_assets');
        $body = $this->writes()[0][2];
        $this->assertIsArray($body);
        $css = '"' . rtrim(DOKU_BASE, '/') . '/lib/exe/css.php"';
        $this->assertStringContainsString($css, (string)$body['expression']);
    }

    public function testApplyOnlyTouchesWhatTheIdNames(): void
    {
        $this->cf['settings'] = [['id' => 'ssl', 'value' => 'full'], ['id' => 'rocket_loader', 'value' => 'on']];
        $this->cf['http_config_settings']['rules'] = [];
        $this->audit()->apply('cf.rocket_loader');
        $body = $this->writes()[0][2];
        $this->assertIsArray($body);
        $this->assertSame(['rocket_loader' => false], $body['action_parameters']);
    }

    public function testApplyRefusesAnUnknownItemWithoutAskingCloudflare(): void
    {
        try {
            $this->audit()->apply('cf.nothing');
            $this->fail('applied');
        } catch (\InvalidArgumentException $e) {
            $this->assertSame('Nothing to apply for cf.nothing', $e->getMessage());
        }
        $this->assertSame([], $this->sent);
    }

    public function testApplyRefusesAnItemThatIsNotFixableWithItsName(): void
    {
        try {
            $this->audit()->apply('dw.sso'); // no team and AUD
            $this->fail('applied');
        } catch (\RuntimeException $e) {
            $plugin = AccessJwtTest::loadPlugin('admin');
            $this->assertSame(
                sprintf($plugin->getLang('apply_notfixable'), Check::label($plugin, 'dw.sso')),
                $e->getMessage()
            );
        }
    }

    public function testApplyDoesNotNeedAZoneForDokuWikiItems(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['zone_id'] = '';
        $conf['plugin']['cloudflare']['hostname'] = 'intranet';
        $conf['securecookie'] = 0;
        $before = "<?php\n\$conf['title'] = 'Test';\n\$conf['securecookie'] = 0;\n";
        $saved = $this->savedSettings(fn() => $this->audit()->apply('dw.securecookie'), $before);
        $this->assertStringNotContainsString("['securecookie'] = 0", $saved);
    }

    public function testEnforcementIsSwitchedOnFromARequestThatProvesItWorks(): void
    {
        global $conf, $INPUT;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        (new \dokuwiki\plugin\cloudflare\AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))
            ->storeCertificates(AccessJwtTest::certs());
        $_SERVER[\dokuwiki\plugin\cloudflare\AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        $INPUT = new \dokuwiki\Input\Input();
        try {
            $saved = $this->savedSettings(function () use (&$done) {
                $done = $this->audit(true)->apply('dw.access_enforce');
            });
        } finally {
            unset($_SERVER[\dokuwiki\plugin\cloudflare\AccessJwt::SERVER_KEY]);
        }
        $this->assertSame('plugin____cloudflare____access_enforce = 1', $done);
        $this->assertStringContainsString("['access_enforce'] = 1;", $saved);
        $this->assertSame('dw.access_enforce', ChangeLog::recent()[0]['check']);
    }

    // endregion

    // region the record of changes

    public function testPurgeAnnouncesAndRecordsTheHost(): void
    {
        $done = $this->audit()->purge();
        $this->assertSame(sprintf($this->lang('purged'), self::HOST), $done);
        $purge = ['POST', '/zones/' . self::ZONE . '/purge_cache', ['hosts' => [self::HOST]]];
        $this->assertSame([$purge], $this->writes());
        $last = ChangeLog::recent()[0];
        $this->assertSame('purge', $last['check']);
        $this->assertSame('purged ' . self::HOST, $last['change']);
    }

    public function testEnforcementCanBeSwitchedOffAndThatIsRecorded(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 1;
        $saved = $this->savedSettings(function () use (&$done) {
            $done = $this->audit()->disableEnforce();
        }, "<?php\n\$conf['title'] = 'Test';\n\$conf['plugin']['cloudflare']['access_enforce'] = 1;\n");
        $this->assertSame('plugin____cloudflare____access_enforce = 0', $done);
        $this->assertStringNotContainsString("['access_enforce'] = 1", $saved);
        $last = ChangeLog::recent()[0];
        $this->assertSame(['dw.access_enforce', $done], [$last['check'], $last['change']]);
    }

    // endregion

    /**
     * @param string $key
     * @return string
     */
    protected function lang(string $key): string
    {
        return AccessJwtTest::loadPlugin('admin')->getLang($key);
    }
}
