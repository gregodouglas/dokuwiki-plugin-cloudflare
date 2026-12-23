<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Input\Input;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiChecks;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiConfig;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

/**
 * The DokuWiki side of the settings check, and what Apply does to DokuWiki's own settings
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class DokuWikiChecksTest extends DokuWikiTest
{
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
        AccessJwt::resetMemo();
    }

    protected function tearDown(): void
    {
        unset($_SERVER[AccessJwt::SERVER_KEY], $_SERVER['HTTPS'], $_SERVER['HTTP_CF_CONNECTING_IP']);
        parent::tearDown();
    }

    /**
     * @param bool $web a web request (not the command line)
     * @param string $url what the wiki believes its URL is
     * @return DokuWikiChecks
     */
    protected function checker(bool $web = true, string $url = 'https://wiki.example.net/'): DokuWikiChecks
    {
        $context = new Context(AccessJwtTest::loadPlugin('admin'), null, $web);
        return new class ($context, new DokuWikiConfig($context), $url) extends DokuWikiChecks {
            public function __construct(Context $context, DokuWikiConfig $config, private string $url)
            {
                parent::__construct($context, $config);
            }

            protected function wikiUrl(): string
            {
                return $this->url;
            }
        };
    }

    /**
     * @param string $id
     * @param bool $web
     * @param string $url
     * @return Check
     */
    protected function check(string $id, bool $web = true, string $url = 'https://wiki.example.net/'): Check
    {
        foreach ($this->checker($web, $url)->checks() as $check) {
            if ($check->id === $id) return $check;
        }
        $this->fail("no check $id");
    }

    /**
     * @param string $id
     * @param bool $web
     * @return bool whether the check is listed
     */
    protected function has(string $id, bool $web = true): bool
    {
        foreach ($this->checker($web)->checks() as $check) {
            if ($check->id === $id) return true;
        }
        return false;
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
     * Make the request look like this
     *
     * @param array<string, string> $server
     */
    protected function request(array $server): void
    {
        global $INPUT;
        foreach ($server as $key => $value) $_SERVER[$key] = $value;
        $INPUT = new Input();
    }

    /**
     * @param string|null $jwt
     * @param bool $sso
     * @param bool $configured team and AUD set
     */
    protected function sso(?string $jwt, bool $sso = true, bool $configured = true): void
    {
        global $conf, $INPUT;
        $conf['plugin']['cloudflare']['sso'] = (int)$sso;
        $conf['plugin']['cloudflare']['access_team'] = $configured ? AccessJwtTest::TEAM : '';
        $conf['plugin']['cloudflare']['access_aud'] = $configured ? AccessJwtTest::AUD : '';
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(AccessJwtTest::certs());
        unset($_SERVER[AccessJwt::SERVER_KEY]);
        if ($jwt !== null) $_SERVER[AccessJwt::SERVER_KEY] = $jwt;
        $INPUT = new Input();
    }

    // region transport and cookies

    public function testHttpsNeedsBothTheRequestAndTheUrl(): void
    {
        $url = 'https://wiki.example.net/';
        foreach (
            [
            ['on', $url, Check::OK],
            ['off', $url, Check::WARN],
            ['on', 'http://wiki.example.net/', Check::WARN],
            ['off', 'http://wiki.example.net/', Check::WARN],
            ] as [$https, $wikiUrl, $status]
        ) {
            $this->request(['HTTPS' => $https]);
            $check = $this->check('dw.https', true, $wikiUrl);
            $this->assertSame($status, $check->status, "request $https, url $wikiUrl");
            $this->assertSame($wikiUrl, $check->current);
            $this->assertSame('https://', $check->recommended);
            $this->assertFalse($check->fixable);
        }
    }

    public function testClientAddressIsOnlyCheckedOnWebRequestsAndBehindCloudflare(): void
    {
        $this->request(['REMOTE_ADDR' => '203.0.113.1']);
        $this->assertFalse($this->has('dw.https', false), 'nothing to look at on the command line');
        $this->assertFalse($this->has('dw.clientip', false));

        unset($_SERVER['HTTP_CF_CONNECTING_IP']);
        $this->request([]);
        $check = $this->check('dw.clientip');
        $this->assertSame(Check::INFO, $check->status);
        $this->assertSame($this->lang('val_nocf'), $check->current);
        $this->assertSame('', $check->recommended);

        $this->request(['HTTP_CF_CONNECTING_IP' => '198.51.100.7']);
        $check = $this->check('dw.clientip');
        $this->assertSame(Check::WARN, $check->status, 'Cloudflare sees another visitor than DokuWiki does');
        $this->assertSame('203.0.113.1', $check->current);
        $this->assertSame('198.51.100.7', $check->recommended);
        $this->assertSame($this->lang('note_clientip'), $check->note);
        $this->assertFalse($check->fixable);

        $this->request(['HTTP_CF_CONNECTING_IP' => '203.0.113.1']);
        $check = $this->check('dw.clientip');
        $this->assertSame([Check::OK, '203.0.113.1', ''], [$check->status, $check->current, $check->note]);
    }

    public function testSecureCookieAndCompressionAreShownAndFixable(): void
    {
        global $conf;
        $settings = ['dw.securecookie' => ['securecookie', Check::WARN], 'dw.compress' => ['compress', Check::INFO]];
        foreach ($settings as $id => [$setting, $bad]) {
            $conf[$setting] = 1;
            $check = $this->check($id);
            $this->assertSame(
                [Check::OK, 'on', 'on', false],
                [$check->status, $check->current, $check->recommended, $check->fixable]
            );
            $conf[$setting] = 0;
            $check = $this->check($id);
            $this->assertSame(
                [$bad, 'off', 'on', true],
                [$check->status, $check->current, $check->recommended, $check->fixable]
            );
        }
    }

    // endregion

    // region single sign-on

    /**
     * @return array<string, array{bool, bool, string, bool, string}>
     */
    public static function provideSsoStates(): array
    {
        return [
            'off, not configured' => [false, false, Check::INFO, false, ''],
            'off, configured' => [false, true, Check::INFO, true, ''],
            'on, configured' => [true, true, Check::OK, false, ''],
            'on, not configured' => [true, false, Check::ERROR, false, 'note_sso_unconfigured'],
        ];
    }

    /**
     * @dataProvider provideSsoStates
     */
    public function testSsoCheck(bool $on, bool $configured, string $status, bool $fixable, string $note): void
    {
        $this->sso(null, $on, $configured);
        $check = $this->check('dw.sso');
        $this->assertSame($status, $check->status);
        $this->assertSame($fixable, $check->fixable, 'offered when it is set up and only switched off');
        $this->assertSame($on ? 'on' : 'off', $check->current);
        $this->assertSame('on', $check->recommended);
        $this->assertSame($note === '' ? '' : $this->lang($note), $check->note);
        $this->assertSame('access', $check->group);
    }

    public function testBlanksDoNotCountAsASetting(): void
    {
        global $conf;
        $this->sso(null, false, true);
        foreach (['access_team', 'access_aud'] as $setting) {
            $conf['plugin']['cloudflare'][$setting] = '   ';
            $check = $this->check('dw.sso');
            $this->assertFalse($check->fixable, "$setting is only spaces");
            $this->sso(null, false, true);
        }
    }

    public function testTheTokenOfThisRequestIsShownWhenSsoIsSetUp(): void
    {
        $this->sso(null);
        $check = $this->check('dw.ssotoken');
        $this->assertSame([Check::WARN, $this->lang('val_notoken'), $this->lang('note_notoken'), false, ''], [
            $check->status, $check->current, $check->note, $check->fixable, $check->recommended,
        ]);

        $this->sso(AccessJwtTest::token());
        $check = $this->check('dw.ssotoken');
        $this->assertSame([Check::OK, $this->lang('val_validtoken', 'arthur@example.com'), false], [
            $check->status, $check->current, $check->fixable,
        ]);

        $this->sso(AccessJwtTest::token(['email' => null]));
        $this->assertSame($this->lang('val_validtoken', '-'), $this->check('dw.ssotoken')->current, 'a service token');

        $this->sso(AccessJwtTest::token(['exp' => time() - 3600]));
        $check = $this->check('dw.ssotoken');
        $this->assertSame(Check::ERROR, $check->status);
        $this->assertStringContainsString('expired', $check->current);
        $this->assertSame($this->lang('note_badtoken'), $check->note);
        $this->assertFalse($check->fixable);
    }

    public function testNoTokenCheckWithoutARequestOrAConfiguredTeam(): void
    {
        $this->sso(AccessJwtTest::token());
        $this->assertFalse($this->has('dw.ssotoken', false), 'a command line has no token');
        $this->sso(AccessJwtTest::token(), true, false);
        $this->assertFalse($this->has('dw.ssotoken'), 'nothing to check it against');
    }

    // endregion

    // region enforcement

    /**
     * @return array<string, array{bool, bool, bool, bool, string, string, bool, string, string}>
     */
    public static function provideEnforceStates(): array
    {
        // [on, configured, web, tokenValid] => status, note key, fixable, current, recommended
        return [
            'on and configured' => [true, true, true, true, Check::OK, '', false, 'on', 'on'],
            'on, nothing to enforce with' => [
                true, false, true, true, Check::ERROR, 'note_enforce_unconfigured', false, 'on', 'on',
            ],
            'off, not configured' => [
                false, false, true, true, Check::INFO, 'note_enforce_unconfigured', false, 'off', 'on',
            ],
            'off, command line' => [false, true, false, false, Check::WARN, 'note_enforce_web', false, 'off', 'on'],
            'off, no valid token here' => [
                false, true, true, false, Check::WARN, 'note_enforce_notoken', false, 'off', 'on',
            ],
            'off, can be switched on' => [false, true, true, true, Check::WARN, 'note_enforce_off', true, 'off', 'on'],
        ];
    }

    /**
     * @dataProvider provideEnforceStates
     */
    public function testEnforceCheck(
        bool $on,
        bool $configured,
        bool $web,
        bool $valid,
        string $status,
        string $note,
        bool $fixable,
        string $current,
        string $recommended
    ): void {
        global $conf;
        $this->sso($valid ? AccessJwtTest::token() : null, false, $configured);
        $conf['plugin']['cloudflare']['access_enforce'] = (int)$on;
        $check = $this->check('dw.access_enforce', $web);
        $this->assertSame($status, $check->status);
        $this->assertSame($fixable, $check->fixable);
        $this->assertSame($note === '' ? '' : $this->lang($note), $check->note);
        $this->assertSame($current, $check->current);
        $this->assertSame($recommended, $check->recommended);
    }

    public function testEnforcementIsOnlyOfferedWhenAllThreeThingsHold(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 0;
        // configured and a valid token, but a command line: no
        $this->sso(AccessJwtTest::token());
        $this->assertFalse($this->check('dw.access_enforce', false)->fixable);
        // a web request with a valid token, but nothing configured is the same as no team: no
        $this->sso(AccessJwtTest::token(), false, false);
        $this->assertFalse($this->check('dw.access_enforce')->fixable);
        // configured, web, but the token is for another application: no
        $this->sso(AccessJwtTest::token(['aud' => ['other']]));
        $this->assertFalse($this->check('dw.access_enforce')->fixable);
        $this->sso(AccessJwtTest::token());
        $this->assertTrue($this->check('dw.access_enforce')->fixable);
    }

    public function testApplyEnforceProvesTheTokenFirst(): void
    {
        try {
            $this->sso(AccessJwtTest::token());
            $this->checker(false)->applyEnforce();
            $this->fail('applied from the command line');
        } catch (\RuntimeException $e) {
            $this->assertSame($this->lang('note_enforce_web'), $e->getMessage());
        }
        foreach ([null, AccessJwtTest::token(['aud' => ['other']])] as $jwt) {
            $this->sso($jwt);
            $this->expectException(\RuntimeException::class);
            $this->checker()->applyEnforce();
        }
    }

    // endregion
}
