<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use DokuWikiTest;

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared
require_once __DIR__ . '/FakeCloudflare.php';

/**
 * The admin page's form handling
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AdminTest extends DokuWikiTest
{
    use FakeCloudflare;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
        require_once __DIR__ . '/../admin.php';
        require_once __DIR__ . '/admin_plugin_cloudflare_double.php';
    }

    public function setUp(): void
    {
        parent::setUp();
        $this->setUpCloudflare();
        @unlink(ChangeLog::file());
    }

    /**
     * @param bool $api use the fake Cloudflare API (false: no token configured)
     * @return \admin_plugin_cloudflare_double
     */
    protected function admin(bool $api = true): \admin_plugin_cloudflare_double
    {
        /** @var \admin_plugin_cloudflare_double $admin */
        $admin = new \admin_plugin_cloudflare_double();
        $admin->audit = new Audit(AccessJwtTest::loadPlugin('admin'), $api ? $this->fakeApi() : null, true);
        return $admin;
    }

    /**
     * Post the admin form
     *
     * @param array<string, string> $post
     * @param bool $validToken send the right security token
     * @param \admin_plugin_cloudflare_double|null $admin the screen (default: one with the fake API)
     * @return list<array<string, mixed>> the messages shown
     */
    protected function submit(array $post, bool $validToken, ?\admin_plugin_cloudflare_double $admin = null): array
    {
        global $INPUT, $MSG, $ID;
        $ID = 'start';
        $MSG = [];
        $_SERVER['REMOTE_USER'] = 'admin';
        $_SERVER['REQUEST_METHOD'] = 'POST';
        $INPUT = new \dokuwiki\Input\Input();
        $token = $validToken ? getSecurityToken() : 'wrong';
        $admin ??= $this->admin();
        $_POST = $_REQUEST = $post + ['sectok' => $token];
        $INPUT = new \dokuwiki\Input\Input();
        try {
            $admin->handle();
        } finally {
            $_POST = $_REQUEST = [];
            unset($_SERVER['REMOTE_USER'], $_SERVER['REQUEST_METHOD']);
        }
        return $MSG;
    }

    public function testBadSecurityTokenChangesNothingAndSaysSo(): void
    {
        global $config_cascade;
        $file = $config_cascade['main']['local'][0];
        $before = (string)file_get_contents($file);
        $msgs = $this->submit(['cf_apply' => 'dw.securecookie'], false);
        $this->assertSame($before, (string)file_get_contents($file));
        $this->assertNotEmpty($msgs, 'the user is told (core\'s own security token message)');
        $this->assertEquals('error', $msgs[0]['lvl']);
        $this->assertStringContainsString('Security Token', $msgs[0]['msg']);
        $this->assertEmpty(\dokuwiki\plugin\cloudflare\Audit\ChangeLog::recent());
    }

    public function testBadSecurityTokenDoesNotPurge(): void
    {
        $msgs = $this->submit(['cf_purge' => '1'], false);
        $this->assertEquals('error', $msgs[0]['lvl']);
        $this->assertEmpty(\dokuwiki\plugin\cloudflare\Audit\ChangeLog::recent());
    }

    public function testUnknownApplyIdIsReportedAsAnError(): void
    {
        $msgs = $this->submit(['cf_apply' => 'no.such.check'], true);
        $this->assertCount(1, $msgs);
        $this->assertEquals('error', $msgs[0]['lvl']);
        $this->assertStringContainsString('Nothing to apply for no.such.check', $msgs[0]['msg']);
        $this->assertEmpty(\dokuwiki\plugin\cloudflare\Audit\ChangeLog::recent());
    }

    public function testIdThatIsNotOfferedIsReportedAsAnError(): void
    {
        $msgs = $this->submit(['cf_apply' => 'dw.sso'], true); // no team and AUD configured
        $this->assertCount(1, $msgs);
        $this->assertEquals('error', $msgs[0]['lvl']);
        $this->assertStringContainsString('Not applied', $msgs[0]['msg']);
    }

    // region handle

    public function testPurgeSendsOneRequestForThisHostAndSaysSo(): void
    {
        $msgs = $this->submit(['cf_purge' => '1'], true);
        $this->assertCount(1, $msgs);
        $this->assertSame('success', $msgs[0]['lvl']);
        $this->assertSame('Cloudflare cache purged for ' . self::HOST . '.', $msgs[0]['msg']);
        $this->assertSame(
            [['POST', '/zones/' . self::ZONE . '/purge_cache', ['hosts' => [self::HOST]]]],
            $this->writes()
        );
        $this->assertSame('purge', ChangeLog::recent()[0]['check']);
    }

    public function testPurgeFailureIsShownAsAnErrorAndNotLogged(): void
    {
        $msgs = $this->submit(['cf_purge' => '1'], true, $this->admin(false)); // no API token
        $this->assertCount(1, $msgs);
        $this->assertSame('error', $msgs[0]['lvl']);
        $this->assertStringStartsWith('Not applied: ', $msgs[0]['msg']);
        $this->assertSame([], $this->writes());
        $this->assertSame([], ChangeLog::recent());
    }

    public function testApplyChangesExactlyThatSettingAndReportsWhatWasDone(): void
    {
        $msgs = $this->submit(['cf_apply' => 'cf.rocket_loader'], true);
        $this->assertCount(1, $msgs);
        $this->assertSame('success', $msgs[0]['lvl']);
        $this->assertStringStartsWith('Rocket Loader: ', $msgs[0]['msg']);
        $writes = $this->writes();
        $this->assertCount(1, $writes);
        $this->assertSame('PATCH', $writes[0][0]);
        $this->assertSame('cf.rocket_loader', ChangeLog::recent()[0]['check']);
    }

    /**
     * @return array<int, array{0: string, 1: string}>
     */
    public static function outcomes(): array
    {
        return [
            ['plugin____cloudflare____access_enforce = 1', 'on'],
            ['plugin____cloudflare____turnstile = 0', 'off'],
            ["proxy = 'x.example'", 'x.example'],
            ['cache rule added', 'cache rule added'],
            ["a = 1, b = 'x'", "a = 1, b = 'x'"],
        ];
    }

    /**
     * @dataProvider outcomes
     */
    public function testAChangedSettingIsToldByItsValueNotItsInternalName(string $done, string $told): void
    {
        $outcome = new \ReflectionMethod(\admin_plugin_cloudflare::class, 'outcome');
        $this->assertSame($told, $outcome->invoke(null, $done));
    }

    public function testPurgeWinsWhenBothAreSent(): void
    {
        $msgs = $this->submit(['cf_purge' => '1', 'cf_apply' => 'cf.rocket_loader'], true);
        $this->assertCount(1, $msgs);
        $this->assertSame('purge', ChangeLog::recent()[0]['check']);
        $this->assertCount(1, $this->writes());
        $this->assertSame('POST', $this->writes()[0][0]);
    }

    public function testNothingToDoWithoutAnApplyOrPurgeField(): void
    {
        $msgs = $this->submit([], true);
        $this->assertSame([], $msgs);
        $this->assertSame([], $this->sent, 'not even a look at Cloudflare');
    }

    public function testAGetRequestNeverChangesAnything(): void
    {
        global $INPUT, $MSG;
        $MSG = [];
        $_SERVER['REMOTE_USER'] = 'admin';
        $_SERVER['REQUEST_METHOD'] = 'GET';
        $_GET = $_REQUEST = ['cf_purge' => '1', 'cf_apply' => 'cf.rocket_loader', 'sectok' => getSecurityToken()];
        $INPUT = new \dokuwiki\Input\Input();
        try {
            $this->admin()->handle();
        } finally {
            $_GET = $_REQUEST = [];
            unset($_SERVER['REMOTE_USER'], $_SERVER['REQUEST_METHOD']);
        }
        $this->assertSame([], $MSG);
        $this->assertSame([], $this->sent);
        $this->assertSame([], ChangeLog::recent());
    }

    public function testErrorMessagesAreEscaped(): void
    {
        $msgs = $this->submit(['cf_apply' => 'x<script>'], true);
        $this->assertStringNotContainsString('<script>', $msgs[0]['msg']);
        $this->assertStringContainsString('x&lt;script&gt;', $msgs[0]['msg']);
    }

    public function testOnlyAdminsGetTheScreen(): void
    {
        $admin = $this->admin();
        $this->assertTrue($admin->forAdminOnly());
        $this->assertSame(300, $admin->getMenuSort());
    }

    public function testAfterAnApplyOrPurgeTheBrowserIsSentBackToTheAdminPage(): void
    {
        global $conf;
        $conf['useacl'] = 1;
        $conf['superuser'] = 'admin';
        $_SERVER['REMOTE_USER'] = 'admin';
        $GLOBALS['INPUT'] = new \dokuwiki\Input\Input();
        $sectok = getSecurityToken();
        unset($_SERVER['REMOTE_USER']);

        $request = new \TestRequest();
        $request->setServer('REMOTE_USER', 'admin');
        $request->setSession(DOKU_COOKIE, ['auth' => ['user' => 'admin', 'info' => ['grps' => ['admin']]]]);
        $response = $request->post([
            'id' => 'start', 'do' => 'admin', 'page' => 'cloudflare', 'cf_apply' => 'nope', 'sectok' => $sectok,
        ]);
        $redirects = (array)$response->getData('send_redirect');
        $this->assertCount(1, $redirects, 'a reload must not repeat the change');
        parse_str((string)parse_url($redirects[0], PHP_URL_QUERY), $query);
        $this->assertSame('admin', $query['do'] ?? null);
        $this->assertSame('cloudflare', $query['page'] ?? null);
        $this->assertStringNotContainsString('&amp;', $redirects[0]);
    }

    // endregion
    // region html

    /**
     * @return array<string, string> group => the html of its section
     */
    protected function sections(string $html): array
    {
        preg_match_all('/<section class="group (group_\w+)[^"]*">(.*?)<\/section>/s', $html, $m, PREG_SET_ORDER);
        $out = [];
        foreach ($m as $section) $out[$section[1]] = $section[2];
        return $out;
    }

    public function testScreenShowsHostTokenStateAndTheGroupsInOrder(): void
    {
        $html = $this->admin()->render();
        $this->assertStringStartsWith('<div class="plugin_cloudflare"><h1>Cloudflare</h1>', $html);
        $this->assertSame(1, substr_count($html, '<h1'), 'the intro has no heading of its own');
        $this->assertStringContainsString('Host: <code>' . self::HOST . '</code> · API token: set', $html);
        $this->assertSame(
            ['group_access', 'group_cloudflare', 'group_dokuwiki', 'group_turnstile', 'group_purge', 'group_changes'],
            array_keys($this->sections($html))
        );
        $this->assertStringContainsString('<h2>Access single sign-on</h2>', $html);
        $this->assertStringContainsString('<h2>Recent changes by this plugin</h2>', $html);
    }

    public function testScreenWithoutATokenSaysSoAndOffersNoPurge(): void
    {
        $html = $this->admin(false)->render();
        $this->assertStringContainsString('API token: <strong>not set (Cloudflare checks skipped)</strong>', $html);
        $this->assertStringNotContainsString('name="cf_purge"', $html);
        $cf = $this->sections($html)['group_cloudflare'];
        $this->assertSame(1, substr_count($cf, '<tr '), 'only the "API token not set" row');
        $this->assertStringContainsString('<td>Cloudflare API token<div class="note">Set a Cloudflare API token', $cf);
        $this->assertSame([], $this->sent, 'no token, no request');
    }

    public function testTableRowsShowLabelValuesStatusAndOfferApplyOnlyWhereItFixesSomething(): void
    {
        $sections = $this->sections($this->admin()->render());
        $cf = $sections['group_cloudflare'];
        $this->assertStringContainsString('<th>Setting</th><th>Current</th><th>Recommended</th><th>Status</th>', $cf);
        // rocket loader: on zone-wide, fixable -> a warning row with its own Apply form
        $this->assertMatchesRegularExpression('/<tr class="status_warn"><td>Rocket Loader/', $cf);
        $this->assertSame(1, substr_count($cf, 'name="cf_apply" value="cf.rocket_loader"'));
        $this->assertStringContainsString('<span class="badge">Change</span>', $cf);
        // a good row has the "OK" badge and no button
        $this->assertMatchesRegularExpression('/<tr class="status_ok"><td>SSL\/TLS mode to origin.*?OK<\/span>/s', $cf);
        $this->assertStringNotContainsString('value="cf.ssl"', $cf);
        // zone-wide settings are shown but never fixable
        $this->assertStringContainsString('<td>Always Use HTTPS<div class="note">Zone-wide setting', $cf);
        $this->assertStringNotContainsString('value="cf.always_use_https"', $cf);
    }

    public function testTurnstileSectionIsGreyedWithoutButtonsWhileAccessProtectsTheSite(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $html = $this->admin()->render();
        $this->assertStringContainsString('<section class="group group_turnstile greyed">', $html);
        $this->assertStringContainsString('<p class="greyed_note">Cloudflare Access protects this site', $html);
        $this->assertStringNotContainsString('cf_apply" value="turnstile.enabled"', $html);
    }

    public function testTurnstileSectionIsNormalWhenTheSiteIsOpen(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->cf['apps'] = [];
        $html = $this->admin()->render();
        $this->assertStringContainsString('<section class="group group_turnstile">', $html);
        $this->assertStringNotContainsString('greyed_note', $html);
    }

    public function testApplyButtonIsAFormThatPostsToTheAdminPage(): void
    {
        $html = $this->admin()->render();
        $form = '/<form method="POST" class="apply[ "][^>]*action="[^"]*doku\.php"/';
        $this->assertMatchesRegularExpression($form, $html);
        $this->assertStringContainsString('name="do" value="admin"', $html);
        $this->assertStringContainsString('name="page" value="cloudflare"', $html);
        $this->assertStringContainsString('name="sectok"', $html, 'the form carries the security token');
    }

    public function testPurgeSectionNamesTheHostAndHasTheButton(): void
    {
        $purge = $this->sections($this->admin()->render())['group_purge'];
        $this->assertStringContainsString('<h2>Cache</h2>', $purge);
        $this->assertStringContainsString('cached for <code>' . self::HOST . '</code>', $purge);
        $this->assertStringContainsString('name="cf_purge" value="1"', $purge);
        $this->assertStringContainsString('Purge cache', $purge);
    }

    public function testNoPurgeButtonWithoutAZone(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['zone_id'] = '';
        $purge = $this->sections($this->admin()->render())['group_purge'];
        $this->assertStringContainsString('<code>' . self::HOST . '</code>', $purge);
        $this->assertStringNotContainsString('cf_purge', $purge);
    }

    public function testChangeLogShowsNoneYetThenTheEntriesEscaped(): void
    {
        $none = $this->sections($this->admin()->render())['group_changes'];
        $this->assertStringContainsString('<p>None yet.</p>', $none);

        ChangeLog::record('cf.ssl', 'ssl = <i>strict</i>');
        $changes = $this->sections($this->admin()->render())['group_changes'];
        $this->assertStringNotContainsString('None yet', $changes);
        $this->assertStringContainsString('<ul class="changes">', $changes);
        $this->assertStringContainsString('<code>cf.ssl</code> ssl = &lt;i&gt;strict&lt;/i&gt;</li>', $changes);
        $this->assertSame(1, substr_count($changes, '<li>'));
    }

    // endregion

    /**
     * @return list<array{string, string, array<mixed>|null}> the requests that change something
     */
    protected function writes(): array
    {
        return array_values(array_filter($this->sent, fn($r) => $r[0] !== 'GET'));
    }
}
