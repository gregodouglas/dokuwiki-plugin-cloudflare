<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Input\Input;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

/**
 * The small parts the settings check is built from: its shared context, the change record, the check line
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class SupportTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
    }

    public function setUp(): void
    {
        parent::setUp();
        @unlink(ChangeLog::file());
    }

    /**
     * @param array<string, string> $settings
     * @param bool $api
     * @return Context
     */
    protected function context(array $settings = [], bool $api = false): Context
    {
        global $conf;
        foreach ($settings as $key => $value) $conf['plugin']['cloudflare'][$key] = $value;
        $fake = $api
            ? new \dokuwiki\plugin\cloudflare\CloudflareApi('', fn() => ['success' => true, 'result' => []])
            : null;
        return new Context(AccessJwtTest::loadPlugin('admin'), $fake);
    }

    // region Context

    public function testTheContextAssumesAWebRequest(): void
    {
        $this->assertTrue($this->context()->isWebRequest);
        $this->assertFalse((new Context(AccessJwtTest::loadPlugin('admin'), null, false))->isWebRequest);
    }

    public function testTheHostComesFromTheSettingOrTheWikisUrl(): void
    {
        $this->assertSame('wiki.example.net', $this->context(['hostname' => "  Wiki.Example.NET \n"])->hostname());
        $url = strtolower((string)parse_url(DOKU_URL, PHP_URL_HOST));
        $this->assertSame($url, $this->context(['hostname' => '  '])->hostname());
        $this->assertSame($url, $this->context(['hostname' => ''])->hostname());
    }

    public function testTheIdsAreTrimmed(): void
    {
        $context = $this->context(['zone_id' => '  z1 ', 'account_id' => "\ta1\n"]);
        $this->assertSame('z1', $context->zoneId());
        $this->assertSame('a1', $context->accountId());
    }

    public function testNoApiMeansNoRequests(): void
    {
        $context = $this->context();
        $this->expectExceptionMessage($context->lang('note_token'));
        $context->api();
    }

    public function testTheApiIsThereWhenConfigured(): void
    {
        $context = $this->context([], true);
        $this->assertSame($context->api, $context->api());
    }

    public function testRequireZoneNamesWhatIsMissing(): void
    {
        $messages = [];
        foreach (
            [
            [[], false],
            [['zone_id' => ''], true],
            [['zone_id' => ' ', 'hostname' => 'wiki.example.net'], true],
            [['zone_id' => 'z', 'hostname' => 'intranet'], true],
            [['zone_id' => 'z', 'hostname' => 'wiki.example.net'], true],
            ] as [$settings, $api]
        ) {
            try {
                $this->context($settings, $api)->requireZone();
                $messages[] = 'ok';
            } catch (\RuntimeException $e) {
                $messages[] = $e->getMessage();
            }
        }
        $lang = fn(string $key) => AccessJwtTest::loadPlugin('admin')->getLang($key);
        $this->assertSame([
            $lang('note_token'),
            $lang('note_zone'),
            $lang('note_zone'),
            $lang('note_hostname'),
            'ok',
        ], $messages);
    }

    public function testAHostThatIsNotAPlainNameNeverReachesAnExpression(): void
    {
        $hosts = ['a"b.example.net', 'a b.example.net', '-a.example.net', 'a.example.net-', 'a.example.net)'];
        foreach ($hosts as $host) {
            $context = $this->context(['hostname' => $host]);
            try {
                $context->safeHostname();
                $this->fail("$host accepted");
            } catch (\RuntimeException $e) {
                $this->assertSame($context->lang('note_hostname_invalid'), $e->getMessage());
            }
        }
        $this->assertSame('a-b.example.net', $this->context(['hostname' => 'A-B.example.net'])->safeHostname());
        $this->assertSame('a', $this->context(['hostname' => 'a'])->safeHostname());
    }

    public function testOnOffAndLanguageStrings(): void
    {
        $context = $this->context();
        $this->assertSame('on', $context->onoff(1));
        $this->assertSame('on', $context->onoff(true));
        $this->assertSame('off', $context->onoff(0));
        $this->assertSame('off', $context->onoff(null));
        $purged = sprintf($context->plugin->getLang('purged'), 'x.example.net');
        $this->assertSame($purged, $context->lang('purged', 'x.example.net'));
        $this->assertSame('no_such_key', $context->lang('no_such_key'), 'the key itself when there is no text');
    }

    // endregion

    // region ChangeLog

    public function testChangesAreRecordedOnePerLineNewestFirst(): void
    {
        global $INPUT;
        $_SERVER['REMOTE_USER'] = 'robin';
        $INPUT = new Input();
        ChangeLog::record('cf.ssl', 'ssl: "full" → "strict" (/wiki/é)');
        ChangeLog::record('purge', 'purged wiki.example.net');
        unset($_SERVER['REMOTE_USER']);

        $text = (string)file_get_contents(ChangeLog::file());
        $this->assertSame(2, substr_count($text, "\n"));
        $this->assertStringEndsWith("\n", $text);
        $expected = '"change":"ssl: \\"full\\" → \\"strict\\" (/wiki/é)"';
        $this->assertStringContainsString($expected, $text, 'readable, not escaped');

        $recent = ChangeLog::recent();
        $this->assertCount(2, $recent);
        $this->assertSame(['purge', 'cf.ssl'], array_column($recent, 'check'));
        $this->assertSame('robin', $recent[0]['user']);
        $this->assertSame('purged wiki.example.net', $recent[0]['change']);
        $this->assertSame(date('c', (int)strtotime($recent[0]['time'])), $recent[0]['time'], 'an ISO 8601 time');
        $this->assertEqualsWithDelta(time(), strtotime($recent[0]['time']), 5);
    }

    public function testWithoutALoginTheCommandLineIsTheUser(): void
    {
        global $INPUT;
        unset($_SERVER['REMOTE_USER']);
        $INPUT = new Input();
        ChangeLog::record('purge', 'x');
        $this->assertSame('cli', ChangeLog::recent()[0]['user']);
    }

    public function testRecentIsLimitedAndSkipsDamagedLines(): void
    {
        $none = ChangeLog::recent();
        $this->assertSame([], $none);
        for ($i = 1; $i <= 20; $i++) ChangeLog::record('x', "change $i");
        $recent = ChangeLog::recent();
        $this->assertCount(15, $recent, 'fifteen by default');
        $this->assertSame('change 20', $recent[0]['change']);
        $this->assertSame('change 6', $recent[14]['change']);
        $this->assertCount(3, ChangeLog::recent(3));
        $this->assertSame('change 18', ChangeLog::recent(3)[2]['change']);

        file_put_contents(ChangeLog::file(), "not json\n\n{\"check\":\"y\",\"change\":\"ok\"}\n", FILE_APPEND);
        $recent = ChangeLog::recent(2);
        $this->assertSame(['y'], array_column($recent, 'check'), 'the damaged and the empty line are skipped');
        $this->assertSame([0], array_keys($recent));
    }

    public function testBlankLinesDoNotTakeUpPlacesInTheRecentList(): void
    {
        ChangeLog::record('x', 'one');
        file_put_contents(ChangeLog::file(), "\n\n", FILE_APPEND);
        ChangeLog::record('x', 'two');
        file_put_contents(ChangeLog::file(), "\n", FILE_APPEND);
        ChangeLog::record('x', 'three');
        $this->assertSame(['three', 'two'], array_column(ChangeLog::recent(2), 'change'));
    }

    public function testTheChangeFileSitsInTheMetaFolder(): void
    {
        global $conf;
        $this->assertSame($conf['metadir'] . '/_cloudflare.changes', ChangeLog::file());
    }

    public function testTheSecurityLogHearsOfEachChange(): void
    {
        global $EVENT_HANDLER;
        $seen = [];
        $EVENT_HANDLER->register_hook('PLUGIN_SECURITY_AUDIT', 'BEFORE', null, static function ($event) use (&$seen) {
            $seen[] = $event->data;
        });
        ChangeLog::record('cf.ssl', 'ssl strict');
        $this->assertCount(1, $seen);
        $this->assertSame('cf_change', $seen[0]['event']);
        $this->assertSame('success', $seen[0]['result']);
        $this->assertSame('cloudflare', $seen[0]['via']);
        $this->assertSame(['check' => 'cf.ssl', 'change' => 'ssl strict'], $seen[0]['detail']);
    }

    // endregion

    // region Check

    public function testAFixableCheckIsOnlyOfferedWhenSomethingIsWrong(): void
    {
        $this->assertFalse((new Check('x', 'g', 'a', 'b', Check::WARN))->fixable, 'not fixable unless said so');
        $this->assertTrue((new Check('x', 'g', 'a', 'b', Check::WARN, true))->fixable);
        $this->assertFalse((new Check('x', 'g', 'a', 'a', Check::OK, true))->fixable, 'nothing to fix when it is fine');
        $this->assertTrue((new Check('x', 'g', 'a', 'b', Check::INFO, true))->fixable);
    }

    public function testALabelFallsBackToTheId(): void
    {
        $plugin = AccessJwtTest::loadPlugin('admin');
        $this->assertSame($plugin->getLang('chk_cf_ssl'), Check::label($plugin, 'cf.ssl'));
        $this->assertNotSame('', $plugin->getLang('chk_cf_ssl'));
        $this->assertSame('nothing.like.this', Check::label($plugin, 'nothing.like.this'));
    }

    // endregion
}
