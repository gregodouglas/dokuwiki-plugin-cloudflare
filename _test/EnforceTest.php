<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Extension\Event;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

/**
 * Refusing requests that didn't come through Access (setting access_enforce)
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class EnforceTest extends DokuWikiTest
{
    use CapturesLogs;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
        require_once __DIR__ . '/CapturesLogs.php';
    }

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['plugin']['cloudflare']['access_enforce'] = 1;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        AccessJwt::resetMemo();
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(
            AccessJwtTest::certs()
        );
        @unlink(getCacheName('cloudflare-enforce', '.refused.json'));
    }

    /**
     * Fire INIT_LANG_LOAD (where init.php lets the plugin refuse) for a request carrying this Access token
     *
     * @param string|null $jwt
     * @return string|null why it was refused, null if let through
     */
    protected function requestWith(?string $jwt): ?string
    {
        global $INPUT;
        unset($_SERVER[AccessJwt::SERVER_KEY]);
        if ($jwt !== null) $_SERVER[AccessJwt::SERVER_KEY] = $jwt;
        $INPUT = new \dokuwiki\Input\Input();
        $lang = 'en';
        \action_plugin_cloudflare_enforce::$refused = null;
        Event::createAndTrigger('INIT_LANG_LOAD', $lang, null, false);
        return \action_plugin_cloudflare_enforce::$refused;
    }

    public function testValidUserTokenPasses(): void
    {
        $this->assertNull($this->requestWith(AccessJwtTest::token()));
    }

    public function testServiceTokenPasses(): void
    {
        $this->assertNull($this->requestWith(AccessJwtTest::token(['email' => null, 'common_name' => 'abc.access'])));
    }

    /**
     * @return array<string, array{callable, string}>
     */
    public static function provideRefused(): array
    {
        return [
            'no token' => [fn() => null, 'no Access token'],
            'other application' => [fn() => AccessJwtTest::token(['aud' => ['other']]), 'rejected'],
            'expired' => [fn() => AccessJwtTest::token(['exp' => time() - 3600]), 'rejected'],
            'garbage' => [fn() => 'not.a.token', 'rejected'],
            'other team' => [fn() => AccessJwtTest::token(['iss' => 'https://evil.cloudflareaccess.com']), 'rejected'],
        ];
    }

    /**
     * @dataProvider provideRefused
     */
    public function testRefused(callable $make, string $reason): void
    {
        $this->assertStringContainsString($reason, (string)$this->requestWith($make()));
    }

    public function testOffLetsEverythingThrough(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 0;
        $this->assertNull($this->requestWith(null));
    }

    public function testHalfConfiguredNeverLocksOut(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_aud'] = '';
        $this->assertNull($this->requestWith(null));
    }

    public function testRefusalIsAuditedOncePerHour(): void
    {
        $seen = [];
        $handler = function (Event $event) use (&$seen) {
            $seen[] = $event->data;
        };
        global $EVENT_HANDLER;
        $EVENT_HANDLER->register_hook('PLUGIN_SECURITY_AUDIT', 'BEFORE', null, $handler);

        $this->requestWith(null);
        $this->requestWith(null);
        $this->assertCount(1, $seen);
        $this->assertEquals('access_enforced', $seen[0]['event']);
        $this->assertEquals('failure', $seen[0]['result']);
        $this->assertEquals('no Access token', $seen[0]['detail']['reason']);
    }

    /**
     * @param bool $web
     * @return Check
     */
    protected function enforceCheck(bool $web): Check
    {
        $audit = new Audit(AccessJwtTest::loadPlugin('admin'), null, $web);
        foreach ($audit->run() as $check) {
            if ($check->id === 'dw.access_enforce') return $check;
        }
        $this->fail('no dw.access_enforce check');
    }

    public function testCheckOfferedOnlyWithAValidTokenOnThisRequest(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 0;

        $this->requestWith(null);
        $check = $this->enforceCheck(true);
        $this->assertEquals(Check::WARN, $check->status);
        $this->assertFalse($check->fixable, 'no token: switching it on could lock everybody out');

        $this->requestWith(AccessJwtTest::token());
        $this->assertTrue($this->enforceCheck(true)->fixable);
        $this->assertFalse($this->enforceCheck(false)->fixable, 'never from the command line');
    }

    public function testCheckWhenOn(): void
    {
        $this->requestWith(AccessJwtTest::token());
        $this->assertEquals(Check::OK, $this->enforceCheck(true)->status);

        global $conf;
        $conf['plugin']['cloudflare']['access_team'] = '';
        $this->assertEquals(Check::ERROR, $this->enforceCheck(true)->status);
    }

    public function testApplyRefusesWithoutAValidToken(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 0;
        $this->requestWith(AccessJwtTest::token(['aud' => ['other']]));
        $this->expectException(\Exception::class);
        (new Audit(AccessJwtTest::loadPlugin('admin'), null, true))->apply('dw.access_enforce');
    }

    public function testRefusalHappensBeforeAuthSetupInInit(): void
    {
        $init = (string)file_get_contents(DOKU_INC . 'inc/init.php');
        $lang = strpos($init, "Event::createAndTrigger('INIT_LANG_LOAD'");
        $auth = strpos($init, "    auth_setup();");
        $this->assertNotFalse($lang);
        $this->assertNotFalse($auth);
        $this->assertLessThan($auth, $lang, 'the hook must fire before auth_setup()');
    }

    public function testPasswordLoginWithoutTokenIsRefusedBeforeAnyPasswordCheck(): void
    {
        global $auth, $INPUT;
        $auth = new class extends \dokuwiki\Extension\AuthPlugin {
            public int $checks = 0;

            public function checkPass($user, $pass)
            {
                $this->checks++;
                return true;
            }
        };
        unset($_SERVER['REMOTE_USER'], $_SERVER[AccessJwt::SERVER_KEY]);
        $_REQUEST['u'] = $_POST['u'] = 'testuser';
        $_REQUEST['p'] = $_POST['p'] = 'secret';
        $_SERVER['HTTP_AUTHORIZATION'] = 'Basic ' . base64_encode('testuser:secret');
        try {
            $INPUT = new \dokuwiki\Input\Input();
            $lang = 'en';
            Event::createAndTrigger('INIT_LANG_LOAD', $lang, null, false);
            $this->assertEquals('no Access token', \action_plugin_cloudflare_enforce::$refused);
            // in init.php the refusal exits here: nothing past it (auth_setup) ever runs
            $this->assertSame(0, $auth->checks);
            $this->assertSame('', $INPUT->server->str('REMOTE_USER'));
        } finally {
            unset($_REQUEST['u'], $_POST['u'], $_REQUEST['p'], $_POST['p'], $_SERVER['HTTP_AUTHORIZATION']);
            $auth = null;
        }
    }

    public function testMalformedCertificateDataFailsClosed(): void
    {
        $file = getCacheName(AccessJwtTest::ISSUER, '.cfaccess-certs.json');
        file_put_contents($file, (string)json_encode([
            'fetched' => time(), 'attempted' => time(), 'certs' => [AccessJwtTest::KID => ['array']],
        ]));
        AccessJwt::resetMemo();
        $this->assertStringContainsString('rejected', (string)$this->requestWith(AccessJwtTest::token()));
    }

    public function testAnnouncementIsRememberedForAnHour(): void
    {
        /** @var \action_plugin_cloudflare_enforce $plugin */
        $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_enforce');
        $this->assertTrue($plugin->shouldAnnounce('a', 1000));
        $this->assertFalse($plugin->shouldAnnounce('a', 1100));
        $this->assertTrue($plugin->shouldAnnounce('b', 1100));
        $this->assertFalse($plugin->shouldAnnounce('a', 4599));
        $this->assertTrue($plugin->shouldAnnounce('a', 4601), 'announced again after an hour');
    }

    public function testRemembersOldEntriesAreDroppedAndMapIsCapped(): void
    {
        /** @var \action_plugin_cloudflare_enforce $plugin */
        $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_enforce');
        $cap = \action_plugin_cloudflare_enforce::MAX_MARKERS;
        $plugin->shouldAnnounce('old', 1000);
        for ($i = 0; $i < $cap + 200; $i++) {
            $plugin->shouldAnnounce("k$i", 100000 + $i);
        }
        $file = getCacheName('cloudflare-enforce', '.refused.json');
        $map = json_decode((string)file_get_contents($file), true);
        $this->assertIsArray($map);
        $this->assertCount($cap, $map);
        $this->assertArrayNotHasKey('old', $map, 'expired entries are dropped');
        $this->assertArrayHasKey('k' . ($cap + 199), $map, 'the newest are kept');
        $this->assertArrayNotHasKey('k0', $map, 'the oldest go first');
        $this->assertSame([], glob(dirname($file) . '/*.refused') ?: [], 'no marker file per refusal');
    }

    /**
     * @return \action_plugin_cloudflare_enforce
     */
    protected function enforcer(): \action_plugin_cloudflare_enforce
    {
        $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_enforce');
        $this->assertInstanceOf(\action_plugin_cloudflare_enforce::class, $plugin);
        return $plugin;
    }

    /**
     * Remove the folder of the refusal markers, as on a fresh install
     */
    protected function removeMarkerFolder(): void
    {
        $file = getCacheName('cloudflare-enforce', '.refused.json');
        foreach (glob(dirname($file) . '/*') ?: [] as $f) @unlink($f);
        @rmdir(dirname($file));
    }

    public function testRefusalRunsFirstOfAllEarlyHooks(): void
    {
        global $EVENT_HANDLER;
        $seen = [];
        foreach (['just after' => -9999, 'same, later' => -10000, 'just before' => -10001] as $name => $seq) {
            $EVENT_HANDLER->register_hook(
                'INIT_LANG_LOAD',
                'BEFORE',
                null,
                static function () use (&$seen, $name) {
                    $seen[$name] = \action_plugin_cloudflare_enforce::$refused;
                },
                null,
                $seq
            );
        }
        $this->requestWith(null);
        $this->assertSame('no Access token', $seen['just after'], 'decided before everything that follows it');
        $this->assertSame('no Access token', $seen['same, later'], 'and before a later hook at the same place');
        $this->assertNull($seen['just before'], 'only hooks that run before it come first');
    }

    public function testCheckSaysWhyAndLetsGoodTokensThrough(): void
    {
        global $INPUT;
        $plugin = $this->enforcer();
        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        $INPUT = new \dokuwiki\Input\Input();
        $this->assertNull($plugin->check());

        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token(['exp' => time() - 3600]);
        $INPUT = new \dokuwiki\Input\Input();
        $reason = $plugin->check();
        $this->assertStringStartsWith('Access token rejected: ', (string)$reason);
        $this->assertStringContainsString('expired', (string)$reason);

        unset($_SERVER[AccessJwt::SERVER_KEY]);
        $INPUT = new \dokuwiki\Input\Input();
        $this->assertSame('no Access token', $plugin->check());
    }

    public function testBlankSettingsCountAsMissing(): void
    {
        global $conf;
        foreach (['access_team', 'access_aud'] as $setting) {
            $conf['plugin']['cloudflare'][$setting] = '  ';
            $this->assertNull($this->requestWith(null), "$setting is only spaces: never lock everybody out");
            $original = $setting === 'access_team' ? AccessJwtTest::TEAM : AccessJwtTest::AUD;
            $conf['plugin']['cloudflare'][$setting] = $original;
        }
        $this->assertSame('no Access token', $this->requestWith(null));
    }

    public function testEachRefusalIsRecordedWithWhoAskedForWhat(): void
    {
        global $EVENT_HANDLER;
        $this->captureLogs();
        $seen = [];
        $collect = static function (Event $event) use (&$seen) {
            $seen[] = $event->data;
        };
        $EVENT_HANDLER->register_hook('PLUGIN_SECURITY_AUDIT', 'BEFORE', null, $collect);
        $_SERVER['REMOTE_ADDR'] = '203.0.113.7';
        $_SERVER['HTTP_HOST'] = 'wiki.example.net';
        $_SERVER['REQUEST_URI'] = '/' . str_repeat('x', 300);
        $this->requestWith(null);

        $this->assertCount(1, $seen);
        $this->assertSame('access_enforced', $seen[0]['event']);
        $this->assertSame('failure', $seen[0]['result']);
        $this->assertSame('', $seen[0]['user']);
        $this->assertSame('cloudflare-access', $seen[0]['via']);
        $this->assertSame('wiki.example.net', $seen[0]['detail']['host']);
        $this->assertSame('/' . str_repeat('x', 199), $seen[0]['detail']['uri'], 'cut after 200 characters');
        $this->assertSame('no Access token', $seen[0]['detail']['reason']);
        $this->assertCount(1, $this->loggedMessages());
        $this->assertSame(
            ['reason' => 'no Access token', 'ip' => '203.0.113.7'],
            $this->logged[0]['details']
        );

        // the same address and reason within the hour: silent; another reason or another address: announced
        $this->requestWith(null);
        $this->assertCount(1, $seen);
        $this->requestWith('not.a.token');
        $this->assertCount(2, $seen, 'another reason');
        $_SERVER['REMOTE_ADDR'] = '203.0.113.8';
        $this->requestWith(null);
        $this->assertCount(3, $seen, 'another address');
        $this->assertSame(3, count($this->loggedMessages()));
    }

    public function testAnnouncementsAreRememberedPerKeyAndExpireExactlyAfterAnHour(): void
    {
        $plugin = $this->enforcer();
        $this->assertTrue($plugin->shouldAnnounce('a', 1000));
        $this->assertFalse($plugin->shouldAnnounce('a', 4599));
        $this->assertTrue($plugin->shouldAnnounce('a', 4600), 'an hour later it is news again');
    }

    public function testAShorterMapReplacesALongerOne(): void
    {
        $plugin = $this->enforcer();
        $file = getCacheName('cloudflare-enforce', '.refused.json');
        $plugin->shouldAnnounce(str_repeat('long-key-', 20), 1000);
        $plugin->shouldAnnounce(str_repeat('other-key-', 20), 1100);
        $plugin->shouldAnnounce('b', 9000); // the two others are old by now
        $this->assertSame(['b' => 9000], json_decode((string)file_get_contents($file), true));
    }

    public function testWhenTheMapIsFullTheOldestEntriesGoNotTheNewest(): void
    {
        $plugin = $this->enforcer();
        $cap = \action_plugin_cloudflare_enforce::MAX_MARKERS;
        $plugin->shouldAnnounce('newest', 200000);
        for ($i = 0; $i < $cap; $i++) {
            $plugin->shouldAnnounce("k$i", 190000 + $i); // announced earlier than "newest" in time, later in order
        }
        $map = json_decode((string)file_get_contents(getCacheName('cloudflare-enforce', '.refused.json')), true);
        $this->assertIsArray($map);
        $this->assertCount($cap, $map);
        $this->assertArrayHasKey('newest', $map);
        $this->assertArrayNotHasKey('k0', $map);
        $this->assertArrayHasKey('k1', $map);
    }

    public function testMarkersWorkWhenTheirFolderDoesNotExistYet(): void
    {
        $this->removeMarkerFolder();
        $plugin = $this->enforcer();
        $this->assertTrue($plugin->shouldAnnounce('a', 1000));
        $this->assertFalse($plugin->shouldAnnounce('a', 1001), 'the first one was remembered');
    }

    public function testWhenMarkersCannotBeKeptEveryRefusalIsAnnounced(): void
    {
        $this->removeMarkerFolder();
        $file = getCacheName('cloudflare-enforce', '.refused.json');
        io_makeFileDir($file);
        mkdir($file); // something that cannot be opened as a file
        try {
            $plugin = $this->enforcer();
            $this->assertTrue($plugin->shouldAnnounce('a', 1000));
            $this->assertTrue($plugin->shouldAnnounce('a', 1001), 'better a repeated line than a missing one');
        } finally {
            rmdir($file);
        }
    }
}
