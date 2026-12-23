<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared
require_once __DIR__ . '/FakeCloudflare.php';

/**
 * The Turnstile part of the settings check, and how an API outage shows in the whole check
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class TurnstileChecksTest extends DokuWikiTest
{
    use FakeCloudflare;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    protected const SITEKEY = '0x4AAAAAAAtest';

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
    }

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->setUpCloudflare();
        $this->cf['apps'] = []; // the site is open: Turnstile makes sense
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = self::SITEKEY;
        $conf['plugin']['cloudflare']['turnstile_secret'] = 'secret';
    }

    /**
     * @param bool $web
     * @return Audit
     */
    protected function audit(bool $web = true): Audit
    {
        return new Audit(AccessJwtTest::loadPlugin('admin'), $this->fakeApi(), $web);
    }

    /**
     * @return array<string, Check> the Turnstile checks by id
     */
    protected function turnstile(): array
    {
        $out = [];
        foreach ($this->audit()->run() as $check) {
            if ($check->group === 'turnstile') $out[$check->id] = $check;
        }
        return $out;
    }

    public function testWidgetCoveringTheHostIsOk(): void
    {
        $this->cf['widget'] = ['name' => 'Wiki login', 'domains' => ['Example.NET']];
        $checks = $this->turnstile();
        $this->assertSame(Check::OK, $checks['turnstile.enabled']->status);
        $this->assertSame(Check::OK, $checks['turnstile.widget']->status);
        $this->assertSame('Wiki login: example.net', $checks['turnstile.widget']->current);
        $this->assertSame(self::HOST, $checks['turnstile.widget']->recommended);
        $this->assertFalse($checks['turnstile.widget']->fixable);
        $this->assertContains(
            ['GET', '/accounts/' . self::ACCOUNT . '/challenges/widgets/' . self::SITEKEY, null],
            $this->sent
        );
    }

    public function testWidgetNotCoveringTheHostIsAWarning(): void
    {
        $this->cf['widget'] = ['name' => 'Other', 'domains' => ['other.example.org', 'notexample.net']];
        $check = $this->turnstile()['turnstile.widget'];
        $this->assertSame(Check::WARN, $check->status, 'a suffix that is not a subdomain does not count');
        $this->assertSame('Other: other.example.org, notexample.net', $check->current);
    }

    public function testWidgetWithoutNameShowsTheSiteKey(): void
    {
        $this->cf['widget'] = ['domains' => [self::HOST]];
        $this->assertSame(self::SITEKEY . ': ' . self::HOST, $this->turnstile()['turnstile.widget']->current);
    }

    public function testUnknownWidgetIsAnError(): void
    {
        $this->cf['widget'] = null;
        $check = $this->turnstile()['turnstile.widget'];
        $this->assertSame(Check::ERROR, $check->status);
        $this->assertSame(self::SITEKEY, $check->recommended);
    }

    public function testOnWithoutKeysIsAnError(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile_secret'] = '';
        $checks = $this->turnstile();
        $this->assertSame(Check::ERROR, $checks['turnstile.widget']->status);
        $this->assertFalse($checks['turnstile.widget']->fixable);
        $lookups = array_filter($this->sent, fn($r) => str_contains($r[1], '/challenges/'));
        $this->assertSame([], $lookups, 'no widget lookup without keys');
    }

    public function testOffIsOptionalAndOfferedOnlyWithKeys(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame(Check::INFO, $check->status);
        $this->assertSame('on', $check->recommended);
        $this->assertTrue($check->fixable);
        $this->assertArrayNotHasKey('turnstile.widget', $this->turnstile());

        $conf['plugin']['cloudflare']['turnstile_secret'] = '';
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertFalse($check->fixable, 'without keys there is nothing to switch on');
        $this->assertNotSame('', $check->note);
    }

    public function testBehindAccessOnIsAWarningToSwitchOff(): void
    {
        $this->cf['apps'] = [[
            'name' => 'Wiki', 'type' => 'self_hosted', 'domain' => self::HOST,
            'aud' => self::APP_AUD, 'policies' => [['decision' => 'allow']],
        ]];
        $checks = $this->turnstile();
        $this->assertCount(1, $checks, 'no widget lookup while Access gates the site');
        $this->assertSame(Check::WARN, $checks['turnstile.enabled']->status);
        $this->assertSame('on', $checks['turnstile.enabled']->current);
        $this->assertSame('off', $checks['turnstile.enabled']->recommended);
        $this->assertTrue($checks['turnstile.enabled']->fixable);
    }

    public function testApplyBehindAccessSwitchesTurnstileOff(): void
    {
        $this->cf['apps'] = [[
            'name' => 'Wiki', 'type' => 'self_hosted', 'domain' => self::HOST,
            'aud' => self::APP_AUD, 'policies' => [['decision' => 'allow']],
        ]];
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $before = (string)file_get_contents($file);
        $local = "<?php\n\$conf['title'] = 'Test';\n\$conf['plugin']['cloudflare']['turnstile'] = 1;\n";
        file_put_contents($file, $local);
        try {
            $this->audit()->apply('turnstile.enabled');
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $before);
        }
        $this->assertStringNotContainsString("['turnstile'] = 1", $after);
    }

    public function testApplyOnSwitchesTurnstileOnWhenTheSiteIsOpen(): void
    {
        global $conf, $config_cascade;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $file = $config_cascade['main']['local'][0];
        $before = (string)file_get_contents($file);
        try {
            $done = $this->audit()->apply('turnstile.enabled');
            $after = (string)file_get_contents($file);
        } finally {
            file_put_contents($file, $before);
        }
        $this->assertSame('plugin____cloudflare____turnstile = 1', $done);
        $this->assertStringContainsString("['turnstile'] = 1;", $after);
    }

    // region why Turnstile is or is not worth it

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

    public function testWhenAccessAlreadyGatesTheSiteTheNoteSaysHow(): void
    {
        $this->cf['apps'] = [[
            'name' => 'Wiki', 'type' => 'self_hosted', 'domain' => self::HOST,
            'aud' => self::APP_AUD, 'policies' => [['decision' => 'allow']],
        ]];
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame($this->lang('note_turnstile_redundant', $this->lang('prot_app')), $check->note);

        // off already: nothing to fix, nothing to warn about
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame(
            [Check::OK, false, 'off', 'off'],
            [$check->status, $check->fixable, $check->current, $check->recommended]
        );
    }

    public function testNotesForAnOpenSite(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame($this->lang('note_turnstile_public'), $check->note);
        $this->assertSame(
            [Check::INFO, true, 'off', 'on'],
            [$check->status, $check->fixable, $check->current, $check->recommended]
        );

        $conf['plugin']['cloudflare']['turnstile_secret'] = '';
        $check = $this->turnstile()['turnstile.enabled'];
        $expected = $this->lang('note_turnstile_public') . ' ' . $this->lang('note_turnstile_keys');
        $this->assertSame($expected, $check->note);

        // switched on: nothing to explain
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $this->assertSame('', $this->turnstile()['turnstile.enabled']->note);
    }

    public function testASiteKeyOfOnlySpacesIsNoKey(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = '   ';
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertFalse($check->fixable, 'nothing to switch on');
        $this->assertStringContainsString($this->lang('note_turnstile_keys'), $check->note);
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $this->assertArrayHasKey('turnstile.widget', $this->turnstile());
        $this->assertSame(Check::ERROR, $this->turnstile()['turnstile.widget']->status);
    }

    public function testABypassPolicyIsMentionedAndStillAllowsTurnstile(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->cf['apps'] = [[
            'name' => 'Wiki', 'type' => 'self_hosted', 'domain' => self::HOST,
            'aud' => self::APP_AUD, 'policies' => [['decision' => 'bypass']],
        ]];
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame($this->lang('note_turnstile_bypass'), $check->note);
        $this->assertTrue($check->fixable);
    }

    public function testWhenAccessCannotBeLookedUpNothingIsRecommended(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->failApps = true;
        $check = $this->turnstile()['turnstile.enabled'];
        $this->assertSame($this->lang('note_turnstile_unknown'), $check->note);
        $this->assertSame('', $check->recommended);
        $this->assertFalse($check->fixable);
    }

    /**
     * @return array<string, array{bool, bool, bool, bool}>
     */
    public static function provideWhoCanTell(): array
    {
        // [web request, API token, account id] => the answer is unknown
        return [
            'a web request can look at its own token' => [true, false, false, false],
            'a web request with the API' => [true, true, true, false],
            'the command line without an API' => [false, false, true, true],
            'the command line with the API but no account' => [false, true, false, true],
            'the command line with everything' => [false, true, true, false],
        ];
    }

    /**
     * @dataProvider provideWhoCanTell
     */
    public function testTheAnswerIsUnknownWhereNothingCanLookAtAccess(
        bool $web,
        bool $api,
        bool $account,
        bool $unknown
    ): void {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $conf['plugin']['cloudflare']['account_id'] = $account ? self::ACCOUNT : '';
        $audit = new Audit(AccessJwtTest::loadPlugin('admin'), $api ? $this->fakeApi() : null, $web);
        $check = null;
        foreach ($audit->run() as $c) {
            if ($c->id === 'turnstile.enabled') $check = $c;
        }
        $this->assertInstanceOf(Check::class, $check);
        $this->assertSame($unknown, $check->recommended === '');
        $why = $this->lang($unknown ? 'note_turnstile_unknown' : 'note_turnstile_public');
        $this->assertStringStartsWith($why, $check->note);
    }

    public function testWithoutAnApiTheWidgetIsNotLookedUp(): void
    {
        $audit = new Audit(AccessJwtTest::loadPlugin('admin'), null, true);
        $ids = array_map(static fn($c) => $c->id, $audit->run());
        $this->assertContains('turnstile.enabled', $ids);
        $this->assertNotContains('turnstile.widget', $ids);
    }

    public function testAWidgetCoversTheHostAndItsSubdomainsOnly(): void
    {
        foreach (
            [
            [['example.net'], Check::OK],
            [[self::HOST], Check::OK],
            [['EXAMPLE.net'], Check::OK],
            [['other.org', 'example.net'], Check::OK],
            [['ki.example.net'], Check::WARN],
            [['xample.net'], Check::WARN],
            [['wiki.example.net.evil.org'], Check::WARN],
            [[], Check::WARN],
            ] as [$domains, $status]
        ) {
            $this->cf['widget'] = ['name' => 'W', 'domains' => $domains];
            $this->assertSame($status, $this->turnstile()['turnstile.widget']->status, implode(',', $domains));
        }
    }

    // region API outages

    public function testAFailingCloudflareApiBecomesOneErrorLineNotAnException(): void
    {
        $this->failing = ['/settings'];
        $checks = $this->audit()->run();
        $errors = array_values(array_filter($checks, fn($c) => $c->id === 'cf.api'));
        $this->assertCount(1, $errors);
        $this->assertSame(Check::ERROR, $errors[0]->status);
        $this->assertSame('cloudflare', $errors[0]->group);
        $this->assertFalse($errors[0]->fixable);
        $this->assertStringContainsString('HTTP 500', $errors[0]->note);
        $this->assertStringContainsString('down', $errors[0]->note);
        // the other groups are still checked
        $ids = array_map(fn($c) => $c->id, $checks);
        $this->assertContains('dw.securecookie', $ids);
        $this->assertContains('turnstile.enabled', $ids);
    }

    public function testAFailingTurnstileLookupBecomesOneErrorLine(): void
    {
        $this->cf['widget'] = ['domains' => [self::HOST]];
        $this->failing = ['/challenges/widgets/' . self::SITEKEY];
        $errors = array_values(array_filter($this->audit()->run(), fn($c) => $c->id === 'turnstile.api'));
        $this->assertCount(1, $errors);
        $this->assertSame(Check::ERROR, $errors[0]->status);
        $this->assertStringContainsString('HTTP 500', $errors[0]->note);
    }

    public function testNoZoneIsAWarningAndNoCloudflareRequestIsMade(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['zone_id'] = '';
        $checks = $this->audit()->run();
        $zone = array_values(array_filter($checks, fn($c) => $c->id === 'cf.zone'));
        $this->assertCount(1, $zone);
        $this->assertSame(Check::WARN, $zone[0]->status);
        $this->assertSame([], array_filter($this->sent, fn($r) => str_starts_with($r[1], '/zones/')));
    }

    public function testNoAccountSkipsTheAccessChecks(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['account_id'] = '';
        $checks = $this->audit()->run();
        $account = array_values(array_filter($checks, fn($c) => $c->id === 'access.account'));
        $this->assertCount(1, $account);
        $this->assertSame(Check::INFO, $account[0]->status);
        $this->assertSame([], array_filter($this->sent, fn($r) => str_contains($r[1], '/accounts/')));
    }

    // endregion
}
