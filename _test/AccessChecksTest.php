<?php

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Input\Input;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\AccessChecks;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiConfig;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

require_once __DIR__ . '/FakeCloudflare.php';

/**
 * The Cloudflare Access side of the settings check: is the site behind Access, does the application match the
 * settings, which login methods reach it
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AccessChecksTest extends DokuWikiTest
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

    protected function tearDown(): void
    {
        unset($_SERVER[AccessJwt::SERVER_KEY]);
        parent::tearDown();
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
     * @param bool $withApi whether an API token is configured
     * @param bool $web a web request (not the command line)
     * @return AccessChecks the Access checks on their own
     */
    protected function accessChecks(bool $withApi = true, bool $web = true): AccessChecks
    {
        $context = new Context(AccessJwtTest::loadPlugin('admin'), $withApi ? $this->fakeApi() : null, $web);
        return new AccessChecks($context, new DokuWikiConfig($context));
    }

    /**
     * @param string $id
     * @param bool $web
     * @return Check
     */
    protected function check(string $id, bool $web = false): Check
    {
        foreach ($this->audit($web)->run() as $check) {
            if ($check->id === $id) return $check;
        }
        $this->fail("no check $id");
    }

    /**
     * @param string $key
     * @return string the text of a language string of the plugin
     */
    protected function lang(string $key): string
    {
        return AccessJwtTest::loadPlugin('admin')->getLang($key);
    }

    /**
     * Make the request carry this token and the plugin know the team and application it is for
     *
     * @param string $jwt
     */
    protected function requestWithToken(string $jwt): void
    {
        global $conf, $INPUT;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(AccessJwtTest::certs());
        $_SERVER[AccessJwt::SERVER_KEY] = $jwt;
        $INPUT = new Input();
    }

    /**
     * @param string $name
     * @param string $domain
     * @param string $aud
     * @return array<string, mixed> a self-hosted Access application
     */
    protected function app(string $name, string $domain, string $aud): array
    {
        return ['name' => $name, 'type' => 'self_hosted', 'domain' => $domain, 'aud' => $aud, 'policies' => []];
    }

    // region is the site behind Access?

    public function testNoApplicationAtAllIsNotProtected(): void
    {
        $this->cf['apps'] = [];
        $this->assertNull($this->audit(true)->accessProtection());
    }

    public function testAnApplicationForTheWholeHostProtectsIt(): void
    {
        $this->assertSame('app', $this->audit(true)->accessProtection());
        $this->cf['apps'][0]['domain'] = self::HOST . '/*';
        $this->assertSame('app', $this->audit(true)->accessProtection(), 'a wildcard path is the whole host');
    }

    /**
     * @return array<string, array{array<string, mixed>}>
     */
    public static function provideWaysToNameTheHost(): array
    {
        $host = self::HOST;
        $other = 'other.example.net';
        $destinations = [['uri' => 'x.example.net'], ['uri' => $host]];
        return [
            'domain, case and spaces ignored' => [['domain' => '  ' . strtoupper($host) . ' ']],
            'one of several self-hosted domains' => [
                ['domain' => $other, 'self_hosted_domains' => ['x.example.net', $host]],
            ],
            'a destination' => [['domain' => $other, 'destinations' => $destinations]],
            'a destination without a uri, then the domain' => [
                ['destinations' => [['type' => 'public']], 'domain' => $host],
            ],
        ];
    }

    /**
     * @param array<string, mixed> $change
     * @dataProvider provideWaysToNameTheHost
     */
    public function testTheApplicationIsFoundHoweverItNamesTheHost(array $change): void
    {
        $app = ['name' => 'Wiki', 'type' => 'self_hosted', 'aud' => self::APP_AUD, 'policies' => []];
        $this->cf['apps'] = [$app + $change];
        $this->assertSame('app', $this->audit(true)->accessProtection());
    }

    public function testApplicationsForOtherHostsAndKindsAreSkippedWhereverTheyStand(): void
    {
        $this->cf['apps'] = [
            $this->app('Elsewhere', 'other.example.net', 'o'),
            ['type' => 'saas'] + $this->app('SaaS', self::HOST, 's'),
            $this->app('Wiki', self::HOST, self::APP_AUD),
        ];
        $this->assertSame('app', $this->audit(true)->accessProtection());
        $this->assertStringStartsWith('Wiki (', $this->check('access.app')->current);
    }

    public function testTheFirstApplicationForTheWholeHostCounts(): void
    {
        $this->cf['apps'] = [
            $this->app('First', self::HOST, 'aaaaaaaa1'),
            $this->app('Second', self::HOST, 'bbbbbbbb2'),
        ];
        $this->assertStringStartsWith('First (aaaaaaaa', $this->check('access.app')->current);
    }

    public function testABypassPolicyAnywhereOpensTheSite(): void
    {
        // on the application itself, whatever the applications for parts of the site say
        $this->cf['apps'][0]['policies'] = [['decision' => 'allow'], ['decision' => 'bypass']];
        $this->cf['apps'][] = [
            'name' => 'Admin', 'type' => 'self_hosted', 'domain' => self::HOST . '/admin',
            'aud' => 'y', 'policies' => [['decision' => 'allow']],
        ];
        $this->assertSame('bypass', $this->audit(true)->accessProtection());

        // on an application for a part of the site: also on a host's other path apps
        $this->cf['apps'][0]['policies'] = [['decision' => 'allow']];
        $this->cf['apps'][1]['policies'] = [['decision' => 'allow']];
        $this->cf['apps'][] = [
            'name' => 'Public', 'type' => 'self_hosted', 'domain' => self::HOST . '/public',
            'aud' => 'z', 'policies' => [['decision' => 'bypass']],
        ];
        $this->assertSame('bypass', $this->audit(true)->accessProtection());

        // a bypass for another host does not count
        $this->cf['apps'][2]['domain'] = 'other.example.net/public';
        $this->assertSame('app', $this->audit(true)->accessProtection());
    }

    public function testAValidTokenOnThisRequestOnlyCountsWhenNothingElseSaidAnything(): void
    {
        $this->requestWithToken(AccessJwtTest::token());
        // Cloudflare knows no application: this request's own token is the evidence
        $this->cf['apps'] = [];
        $this->assertSame('request', $this->audit(true)->accessProtection());
        $this->assertNull($this->audit(false)->accessProtection(), 'a command line has no request to look at');

        // Cloudflare knows the application: that answer stands, the token does not override it
        $this->cf['apps'] = [[
            'name' => 'Wiki', 'type' => 'self_hosted', 'domain' => self::HOST,
            'aud' => self::APP_AUD, 'policies' => [['decision' => 'allow']],
        ]];
        $this->assertSame('app', $this->audit(true)->accessProtection());
        $this->cf['apps'][0]['policies'] = [['decision' => 'bypass']];
        $this->assertSame('bypass', $this->audit(true)->accessProtection());
    }

    public function testWhenCloudflareCannotBeAskedTheAnswerIsUnknownUnlessTheRequestProvesIt(): void
    {
        $this->failApps = true;
        $checks = $this->accessChecks();
        $this->assertNull($checks->accessProtection());
        $this->assertTrue($checks->protectionUnknown());
        $this->assertNull($checks->accessProtection(), 'also when asked again');
        $this->assertTrue($checks->protectionUnknown());

        $this->requestWithToken(AccessJwtTest::token());
        $checks = $this->accessChecks();
        $this->assertSame('request', $checks->accessProtection());
        $this->assertFalse($checks->protectionUnknown(), 'the token settles it');
    }

    public function testWithoutAnApiTheAnswerComesFromTheRequestOnly(): void
    {
        $checks = $this->accessChecks(false);
        $this->assertNull($checks->accessProtection());
        $this->assertFalse($checks->protectionUnknown(), 'nothing was asked, so nothing failed');
    }

    // endregion

    // region the application and the settings

    public function testNoApplicationIsAWarningThatCannotBeApplied(): void
    {
        $this->cf['apps'] = [];
        $check = $this->check('access.app');
        $this->assertSame(Check::WARN, $check->status);
        $this->assertFalse($check->fixable);
        $this->assertSame($this->lang('val_none'), $check->current);
        $this->assertSame('', $check->recommended);
        $this->assertStringContainsString(self::HOST, $check->note);
    }

    public function testTheApplicationIsDescribedByNameKeyAndTeam(): void
    {
        $check = $this->check('access.app');
        $this->assertSame('Wiki (a1b2c3d4…, team.cloudflareaccess.com)', $check->current);
        $this->assertSame($this->lang('val_appinsettings'), $check->recommended);

        unset($this->cf['apps'][0]['name']);
        $this->cf['org'] = [];
        $this->assertSame(' (a1b2c3d4…, ?)', $this->check('access.app')->current, 'no name, no team domain');
    }

    /**
     * @return array<string, array{string, string, bool}>
     */
    public static function provideSettingsAgainstTheApplication(): array
    {
        $aud = self::APP_AUD;
        return [
            'both match' => ['team', $aud, true],
            'team as domain' => ['team.cloudflareaccess.com', $aud, true],
            'team as URL, any case' => [' https://Team.cloudflareaccess.com/ ', $aud, true],
            'aud among several' => ['team', "other, $aud", true],
            'aud with spaces' => ['team', "  $aud  ", true],
            'wrong team' => ['another', $aud, false],
            'not a Cloudflare team' => ['evil.example.com', $aud, false],
            'no team' => ['', $aud, false],
            'wrong aud' => ['team', 'something-else', false],
            'no aud' => ['team', '', false],
            'only blanks as aud' => ['team', ' , ', false],
            'nothing' => ['', '', false],
        ];
    }

    /**
     * @dataProvider provideSettingsAgainstTheApplication
     */
    public function testSettingsMustNameThisTeamAndApplication(string $team, string $aud, bool $matches): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_team'] = $team;
        $conf['plugin']['cloudflare']['access_aud'] = $aud;
        $check = $this->check('access.app');
        $this->assertSame($matches ? Check::OK : Check::WARN, $check->status);
        $this->assertSame(!$matches, $check->fixable, 'Apply copies the application into the settings');
    }

    public function testWithoutATeamDomainFromCloudflareTheSettingsCannotMatch(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_team'] = 'team';
        $conf['plugin']['cloudflare']['access_aud'] = self::APP_AUD;
        $this->cf['org'] = ['auth_domain' => null];
        $this->assertSame(Check::WARN, $this->check('access.app')->status);
    }

    public function testApplyNeedsAnApplicationAndATeamDomain(): void
    {
        $this->cf['apps'] = [];
        try {
            $this->accessChecks(true, false)->applyAccessApp();
            $this->fail('applied without an application');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString(self::HOST, $e->getMessage());
        }

        $this->setUpCloudflare();
        $this->cf['org'] = [];
        try {
            $this->accessChecks(true, false)->applyAccessApp();
            $this->fail('applied without a team domain');
        } catch (\RuntimeException $e) {
            $this->assertStringContainsString('team domain', $e->getMessage());
        }
    }

    // endregion

    // region login methods

    public function testLoginMethodsAreListedByNameAndType(): void
    {
        $check = $this->check('access.login_methods');
        $this->assertSame(
            'Company login (okta), onetimepin, Cloudflare account members (cloudflare)',
            $check->current
        );
        $this->assertSame(Check::WARN, $check->status, 'a one-time PIN can reach the application');
        $this->assertSame($this->lang('val_strong_idp'), $check->recommended);
        $this->assertSame($this->lang('note_login_methods_weak'), $check->note);
        $this->assertFalse($check->fixable);
    }

    public function testSeveralStrongMethodsAreOnlyInformation(): void
    {
        $this->cf['apps'][0]['allowed_idps'] = ['idp-okta', 'idp-cf'];
        $check = $this->check('access.login_methods');
        $this->assertSame(Check::INFO, $check->status);
        $this->assertSame($this->lang('note_login_methods_several'), $check->note);
        $this->assertSame('Company login (okta), Cloudflare account members (cloudflare)', $check->current);
    }

    public function testOneStrongMethodIsFine(): void
    {
        $this->cf['apps'][0]['allowed_idps'] = ['idp-okta'];
        $check = $this->check('access.login_methods');
        $this->assertSame(Check::OK, $check->status);
        $this->assertSame('', $check->note);
    }

    public function testNoReachableMethodIsReportedAsNone(): void
    {
        $this->cf['apps'][0]['policies'] = [['decision' => 'non_identity']];
        $check = $this->check('access.login_methods');
        $this->assertSame($this->lang('val_none'), $check->current);
        $this->assertSame(Check::OK, $check->status);
    }

    public function testAMethodTheAccountDoesNotListIsShownAsUnknown(): void
    {
        $this->cf['apps'][0]['allowed_idps'] = ['idp-ghost'];
        $this->assertSame('?', $this->check('access.login_methods')->current);
    }

    public function testOneTimePinWithSsoIsAnError(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['sso'] = 1;
        $this->assertSame(Check::ERROR, $this->check('access.login_methods')->status);
        $this->cf['apps'][0]['allowed_idps'] = ['idp-okta'];
        $this->assertSame(Check::OK, $this->check('access.login_methods')->status, 'SSO is fine with a strong one');
    }

    /**
     * @return array<string, array{array<string, mixed>, string[]}>
     */
    public static function provideReachableMethods(): array
    {
        $all = ['idp-okta', 'idp-otp', 'idp-cf'];
        $okta = ['login_method' => ['id' => 'idp-okta']];
        $otp = ['login_method' => ['id' => 'idp-otp']];
        $cf = ['login_method' => ['id' => 'idp-cf']];
        $group = ['group' => ['id' => 'g1']];
        return [
            'a policy that is not an allow, then one that is' => [[
                'policies' => [
                    ['decision' => 'non_identity', 'include' => [$group]],
                    ['decision' => 'deny', 'include' => [$group]],
                    ['decision' => 'allow', 'include' => [$okta]],
                ],
            ], ['idp-okta']],
            'required methods narrow what the application allows' => [[
                'allowed_idps' => ['idp-okta', 'idp-otp'],
                'policies' => [['decision' => 'allow', 'include' => [$group], 'require' => [$otp, $cf]]],
            ], ['idp-otp']],
            'included methods narrow what the application allows' => [[
                'allowed_idps' => ['idp-okta', 'idp-otp'],
                'policies' => [['decision' => 'allow', 'include' => [$otp, $cf]]],
            ], ['idp-otp']],
            'two policies, one method twice' => [[
                'policies' => [
                    ['decision' => 'allow', 'include' => [$okta]],
                    ['decision' => 'allow', 'include' => [$okta, $otp]],
                ],
            ], ['idp-okta', 'idp-otp']],
            'a policy that excludes everything allowed' => [[
                'allowed_idps' => ['idp-otp'],
                'policies' => [['decision' => 'allow', 'include' => [$group], 'exclude' => [$otp]]],
            ], []],
            'no policies at all' => [[], []],
            'an application that lists no providers allows them all' => [[
                'allowed_idps' => [],
                'policies' => [['decision' => 'allow', 'include' => [$group]]],
            ], $all],
        ];
    }

    /**
     * @param array<string, mixed> $app
     * @param string[] $expected
     * @dataProvider provideReachableMethods
     */
    public function testReachableMethodsExactly(array $app, array $expected): void
    {
        $this->assertSame($expected, AccessChecks::reachableLoginMethods($app, ['idp-okta', 'idp-otp', 'idp-cf']));
    }

    // endregion
}
