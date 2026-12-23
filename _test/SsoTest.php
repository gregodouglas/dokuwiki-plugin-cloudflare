<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\Extension\AuthPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Input\Input;
use DokuWikiTest;
use TestRequest;

/**
 * Access single sign-on, end to end through a request
 *
 * @phpstan-type AuditEvent array{event: string, result: string, user: string, via: string,
 *     detail: array<string, mixed>}
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class SsoTest extends DokuWikiTest
{
    use CapturesLogs;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
        require_once __DIR__ . '/CapturesLogs.php';
        require_once __DIR__ . '/FakeAuth.php';
    }

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $conf['plugin']['cloudflare']['sso'] = 1;
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        AccessJwt::resetMemo();

        // seed the certificate cache, so no network is needed
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(
            AccessJwtTest::certs()
        );
    }

    /**
     * Run core's auth_setup() for a request carrying this token, like init.php does
     *
     * (TestRequest doesn't run auth_setup, so the login is tested directly.)
     *
     * @param string|null $jwt
     * @return bool logged in
     */
    protected function requestWith(?string $jwt): bool
    {
        global $INPUT;
        global $USERINFO;
        global $auth;
        $auth = null;
        $USERINFO = null;
        unset($_SERVER['REMOTE_USER'], $_SERVER[AccessJwt::SERVER_KEY]);
        if ($jwt !== null) $_SERVER[AccessJwt::SERVER_KEY] = $jwt;
        $_SESSION = [];
        $INPUT = new \dokuwiki\Input\Input();
        auth_setup();
        return $INPUT->server->str('REMOTE_USER') !== '';
    }

    public function testValidTokenLogsIn(): void
    {
        global $USERINFO;
        $this->assertTrue($this->requestWith(AccessJwtTest::token()));
        $this->assertEquals('Arthur Dent', $USERINFO['name']);
    }

    public function testEmailMatchIsCaseInsensitive(): void
    {
        $this->assertTrue($this->requestWith(AccessJwtTest::token(['email' => 'Arthur@Example.COM'])));
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideNoLogin(): array
    {
        return [
            'no header' => [null],
            'unknown email' => [fn() => AccessJwtTest::token(['email' => 'ford@example.com'])],
            'email is a regex that matches' => [fn() => AccessJwtTest::token(['email' => 'arthur@example.co.'])],
            'service token (no email)' => [
                fn() => AccessJwtTest::token(['email' => null, 'common_name' => 'abc.access']),
            ],
            'wrong audience' => [fn() => AccessJwtTest::token(['aud' => ['other']])],
            'expired' => [fn() => AccessJwtTest::token(['exp' => time() - 3600])],
            'garbage' => ['not-a-token'],
        ];
    }

    /**
     * @param string|callable $jwt
     * @dataProvider provideNoLogin
     */
    public function testNoLogin($jwt): void
    {
        if (is_callable($jwt)) $jwt = $jwt();
        $this->assertFalse($this->requestWith($jwt));
    }

    public function testDisabled(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['sso'] = 0;
        $this->assertFalse($this->requestWith(AccessJwtTest::token()));
    }

    public function testAmbiguousEmailLogsNobodyIn(): void
    {
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $auth = new \auth_plugin_authplain();
        $auth->createUser('arthur2', 'secret', 'Arthur Two', 'arthur@example.com');
        try {
            $this->assertFalse($this->requestWith(AccessJwtTest::token()));
        } finally {
            $auth->deleteUsers(['arthur2']);
        }
    }

    public function testEmailOfAnotherUserIsRefusedWhileSsoIsOn(): void
    {
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $auth = new \auth_plugin_authplain();
        $auth->createUser('ford', 'secret', 'Ford Prefect', 'ford@example.com');
        try {
            // ford takes arthur's address (case changed): refused
            $this->assertFalse($auth->triggerUserMod('modify', ['ford', ['mail' => 'ARTHUR@example.com']]));
            $ford = $auth->getUserData('ford');
            $this->assertIsArray($ford);
            $this->assertEquals('ford@example.com', $ford['mail']);
            // a new account with arthur's address: refused
            $this->assertFalse(
                $auth->triggerUserMod('create', ['zaphod', 'pw', 'Zaphod', 'arthur@example.com', ['user']])
            );
            // arthur keeping his own address, and a fresh address: fine
            $this->assertTrue(
                $auth->triggerUserMod('modify', ['testuser', ['mail' => 'arthur@example.com', 'name' => 'A. Dent']])
            );
            $this->assertTrue($auth->triggerUserMod('modify', ['ford', ['mail' => 'ford2@example.com']]));
        } finally {
            $auth->deleteUsers(['ford', 'zaphod']);
        }
    }

    public function testFrameProtectionHeaderOnlyWithSso(): void
    {
        global $conf;
        $headers = ['Content-Type: text/html'];
        \dokuwiki\Extension\Event::createAndTrigger('ACTION_HEADERS_SEND', $headers);
        $this->assertContains("Content-Security-Policy: frame-ancestors 'self'", $headers);

        $conf['plugin']['cloudflare']['sso'] = 0;
        $headers = ['Content-Type: text/html'];
        \dokuwiki\Extension\Event::createAndTrigger('ACTION_HEADERS_SEND', $headers);
        $this->assertNotContains("Content-Security-Policy: frame-ancestors 'self'", $headers);
    }

    public function testAuditEventOncePerAccessSession(): void
    {
        global $EVENT_HANDLER;
        $seen = [];
        $EVENT_HANDLER->register_hook(
            'PLUGIN_SECURITY_AUDIT',
            'BEFORE',
            null,
            static function ($event) use (&$seen) {
                $seen[] = $event->data;
            }
        );

        $this->assertTrue($this->requestWith(AccessJwtTest::token()));
        $session = $_SESSION;
        // a second request in the same session: no new announcement
        unset($_SERVER['REMOTE_USER']);
        $GLOBALS['INPUT'] = new \dokuwiki\Input\Input();
        $_SESSION = $session;
        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        auth_setup();

        $this->assertCount(1, $seen);
        $this->assertEquals('login', $seen[0]['event']);
        $this->assertEquals('success', $seen[0]['result']);
        $this->assertEquals('testuser', $seen[0]['user']);
        $this->assertEquals('cloudflare-access', $seen[0]['via']);
        $this->assertEquals('arthur@example.com', $seen[0]['detail']['email']);
    }

    public function testAuditEventForRefusedIdentity(): void
    {
        global $EVENT_HANDLER;
        $seen = [];
        $EVENT_HANDLER->register_hook(
            'PLUGIN_SECURITY_AUDIT',
            'BEFORE',
            null,
            static function ($event) use (&$seen) {
                $seen[] = $event->data;
            }
        );
        $this->assertFalse($this->requestWith(AccessJwtTest::token(['email' => 'nobody@example.com'])));
        $this->assertCount(1, $seen);
        $this->assertEquals('failure', $seen[0]['result']);
        $this->assertEquals('nobody@example.com', $seen[0]['detail']['email']);
    }

    public function testAccessMarkerIsClearedWithoutAccessLogin(): void
    {
        global $INPUT;
        $this->assertTrue($this->requestWith(AccessJwtTest::token()));
        $this->assertNotEmpty($_SESSION[DOKU_COOKIE]['auth']['cloudflare_access']);

        // next request without a token (e.g. a password login): no Access logout later
        $session = $_SESSION;
        unset($_SERVER[AccessJwt::SERVER_KEY]);
        $INPUT = new \dokuwiki\Input\Input();
        $_SESSION = $session;
        auth_setup();
        $this->assertArrayNotHasKey('cloudflare_access', $_SESSION[DOKU_COOKIE]['auth'] ?? []);
    }

    public function testLogoutRedirectsToAccess(): void
    {
        $response = $this->logoutRequest(true, true);
        $redirects = (array)$response->getData('send_redirect');
        $this->assertNotEmpty($redirects);
        $this->assertStringEndsWith('/cdn-cgi/access/logout', $redirects[0]);
    }

    public function testLogoutWithoutSectokDoesNotRedirectToAccess(): void
    {
        $response = $this->logoutRequest(false, true);
        $toAccess = array_filter(
            (array)$response->getData('send_redirect'),
            static fn($url) => str_contains($url, '/cdn-cgi/access/logout')
        );
        $this->assertEmpty($toAccess);
    }

    public function testPasswordLoginLogoutStaysInDokuWiki(): void
    {
        $response = $this->logoutRequest(true, false);
        foreach ((array)$response->getData('send_redirect') as $url) {
            $this->assertStringNotContainsString('/cdn-cgi/access/logout', $url);
        }
        $this->assertNotEmpty((array)$response->getData('send_redirect'), 'core logout still redirects');
    }

    /**
     * A logout request from a logged-in user
     *
     * @param bool $withSectok send a valid security token
     * @param bool $viaAccess the session was logged in by Access
     * @return \TestResponse
     */
    protected function logoutRequest(bool $withSectok, bool $viaAccess): \TestResponse
    {
        global $INPUT;
        $INPUT->server->set('REMOTE_USER', 'testuser');
        $sectok = getSecurityToken();
        $INPUT->server->remove('REMOTE_USER');

        $request = new TestRequest();
        $request->setServer('REMOTE_USER', 'testuser');
        $auth = ['user' => 'testuser'];
        if ($viaAccess) $auth['cloudflare_access'] = 'arthur@example.com';
        $request->setSession(DOKU_COOKIE, ['auth' => $auth]);
        $get = ['id' => 'wiki:syntax', 'do' => 'logout'];
        if ($withSectok) $get['sectok'] = $sectok;
        return $request->get($get);
    }

    public function testSessionHasTheKeysCoreReadsOnLaterRequests(): void
    {
        global $auth;
        $this->assertTrue($this->requestWith(AccessJwtTest::token()));
        $session = $_SESSION[DOKU_COOKIE]['auth'];
        $this->assertArrayHasKey('time', $session);
        $this->assertArrayHasKey('buid', $session);
        $this->assertSame(auth_browseruid(), $session['buid']);
        $this->assertGreaterThan(time() - 5, $session['time']);
        // core's cookie path (an old DokuWiki cookie on a later request) reads these via useSessionCache()
        $this->assertTrue($auth->useSessionCache('testuser'));
    }

    public function testMalformedCertificateDataLogsNobodyInAndDoesNotCrash(): void
    {
        $file = getCacheName(AccessJwtTest::ISSUER, '.cfaccess-certs.json');
        file_put_contents($file, (string)json_encode([
            'fetched' => time(), 'attempted' => time(), 'certs' => [AccessJwtTest::KID => ['array']],
        ]));
        AccessJwt::resetMemo();
        $this->assertFalse($this->requestWith(AccessJwtTest::token()));
    }

    public function testTokenWithoutTypeDoesNotLogIn(): void
    {
        $this->assertFalse($this->requestWith(AccessJwtTest::token(['type' => null])));
    }

    /**
     * @return \action_plugin_cloudflare_sso
     */
    protected function sso(): \action_plugin_cloudflare_sso
    {
        $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_sso');
        $this->assertInstanceOf(\action_plugin_cloudflare_sso::class, $plugin);
        return $plugin;
    }

    /**
     * Run the plugin's login check for a request, without core's own login around it
     *
     * @param string|null $jwt the Access token header
     * @param array<string, mixed> $session the auth part of the session at the start of the request
     * @param AuthPlugin|null $backend the auth backend (default: the plain file backend)
     * @return Event the event the plugin saw
     */
    protected function loginCheck(?string $jwt, array $session = [], ?AuthPlugin $backend = null): Event
    {
        global $INPUT;
        global $USERINFO;
        global $auth;
        $auth = $backend ?? new \auth_plugin_authplain();
        $USERINFO = null;
        unset($_SERVER['REMOTE_USER'], $_SERVER[AccessJwt::SERVER_KEY]);
        if ($jwt !== null) $_SERVER[AccessJwt::SERVER_KEY] = $jwt;
        $_SESSION = [DOKU_COOKIE => ['auth' => $session]];
        $INPUT = new Input();
        $data = ['user' => '', 'password' => '', 'sticky' => false, 'silent' => false];
        $event = new Event('AUTH_LOGIN_CHECK', $data);
        $this->sso()->handleLoginCheck($event);
        return $event;
    }

    /**
     * @return array<string, mixed> the auth part of the session as the last request left it
     */
    protected function authSession(): array
    {
        return $_SESSION[DOKU_COOKIE]['auth'] ?? [];
    }

    /**
     * Collect the audit events the plugin announces
     *
     * @return \ArrayObject<int, AuditEvent>
     */
    protected function collectAudit(): \ArrayObject
    {
        global $EVENT_HANDLER;
        /** @var \ArrayObject<int, AuditEvent> $seen */
        $seen = new \ArrayObject();
        $EVENT_HANDLER->register_hook(
            'PLUGIN_SECURITY_AUDIT',
            'BEFORE',
            null,
            static function (Event $event) use ($seen) {
                $seen[] = $event->data;
            }
        );
        return $seen;
    }

    /**
     * @param \ArrayObject<int, AuditEvent> $seen
     * @param int $i
     * @return AuditEvent
     */
    protected function auditEvent(\ArrayObject $seen, int $i): array
    {
        $event = $seen[$i] ?? null;
        $this->assertIsArray($event, "audit event $i");
        return $event;
    }

    /**
     * @param array<int|string, mixed> $listing what retrieveUsers() returns
     * @param bool $canList whether it claims to be able to list users
     * @return FakeAuth
     */
    protected function backendListing(array $listing, bool $canList = true): FakeAuth
    {
        return new FakeAuth($listing, $canList);
    }

    /**
     * @return string the name of the test user, as the file backend has it
     */
    protected function testUserName(): string
    {
        $data = (new \auth_plugin_authplain())->getUserData('testuser');
        $this->assertIsArray($data);
        return (string)$data['name'];
    }

    public function testLoginTakesOverTheLoginCheck(): void
    {
        global $INPUT;
        global $USERINFO;
        $event = $this->loginCheck(AccessJwtTest::token());
        $this->assertTrue($event->result);
        $this->assertFalse($event->mayRunDefault(), 'core must not look for a password or cookie any more');

        $session = $this->authSession();
        $this->assertSame('testuser', $session['user']);
        $this->assertSame('nope', $session['pass'], 'a value that can never be a password');
        $this->assertSame('arthur@example.com', $session[\action_plugin_cloudflare_sso::SESSION_KEY]);
        $name = $this->testUserName();
        $this->assertSame($name, $session['info']['name']);
        $this->assertSame($name, $USERINFO['name']);
        $this->assertSame('testuser', $INPUT->server->str('REMOTE_USER'));
    }

    /**
     * @return array<string, array{callable|null}>
     */
    public static function provideTokensThatDoNotLogIn(): array
    {
        return [
            'no token' => [null],
            'unknown email' => [fn() => AccessJwtTest::token(['email' => 'nobody@example.com'])],
            'service token' => [fn() => AccessJwtTest::token(['email' => null])],
            'empty email' => [fn() => AccessJwtTest::token(['email' => ''])],
            'expired' => [fn() => AccessJwtTest::token(['exp' => time() - 3600])],
        ];
    }

    /**
     * @dataProvider provideTokensThatDoNotLogIn
     */
    public function testWhoIsNotLoggedInLeavesTheLoginToCore(?callable $make): void
    {
        $event = $this->loginCheck($make ? $make() : null);
        $this->assertNull($event->result);
        $this->assertTrue($event->mayRunDefault());
        $this->assertArrayNotHasKey('user', $this->authSession());
        $this->assertArrayNotHasKey(\action_plugin_cloudflare_sso::SESSION_KEY, $this->authSession());
        $this->assertSame('', $GLOBALS['INPUT']->server->str('REMOTE_USER'));
    }

    public function testBackendThatCannotListUsersLogsNobodyIn(): void
    {
        $event = $this->loginCheck(AccessJwtTest::token(), [], $this->backendListing([], false));
        $this->assertNull($event->result);
        $listing = ['bob' => ['mail' => 'arthur@example.com']];
        $event = $this->loginCheck(AccessJwtTest::token(), [], $this->backendListing($listing, false));
        $this->assertNull($event->result);
    }

    public function testNoAuthBackendNoLogin(): void
    {
        global $auth;
        $this->loginCheck(AccessJwtTest::token());
        $auth = null;
        $data = ['user' => '', 'password' => '', 'sticky' => false, 'silent' => false];
        $_SERVER[AccessJwt::SERVER_KEY] = AccessJwtTest::token();
        $event = new Event('AUTH_LOGIN_CHECK', $data);
        $this->sso()->handleLoginCheck($event);
        $this->assertNull($event->result);
    }

    public function testUserWhoseDataCannotBeReadIsNotLoggedIn(): void
    {
        $backend = $this->backendListing(['testuser' => ['mail' => 'arthur@example.com']]);
        $backend->userData = false;
        $event = $this->loginCheck(AccessJwtTest::token(), [], $backend);
        $this->assertNull($event->result);
        $this->assertArrayNotHasKey('cloudflare_access_cache', $this->authSession());
    }

    public function testFirstAccessLoginIsAnnouncedAndOnlyThat(): void
    {
        $seen = $this->collectAudit();
        $this->loginCheck(AccessJwtTest::token(['country' => 'US']));
        $this->assertCount(1, $seen);
        $this->assertSame('US', $this->auditEvent($seen, 0)['detail']['country']);
        $this->loginCheck(AccessJwtTest::token(['country' => 49]));
        $this->assertSame('49', $this->auditEvent($seen, 1)['detail']['country'], 'the audit log holds text');
        $seen->exchangeArray([$seen[0]]);
        $this->assertSame('arthur@example.com', $this->auditEvent($seen, 0)['detail']['email']);

        // the same identity again in the same session: nothing new
        $this->loginCheck(AccessJwtTest::token(), $this->authSession());
        $this->assertCount(1, $seen);

        // another identity in a session that had one: announced again
        $other = [\action_plugin_cloudflare_sso::SESSION_KEY => 'someone@else.example'];
        $this->loginCheck(AccessJwtTest::token(), $other);
        $this->assertCount(2, $seen);
        $this->assertSame('', $this->auditEvent($seen, 1)['detail']['country'], 'no country in the token');
    }

    public function testRefusalsAreAnnouncedOncePerSessionAndReason(): void
    {
        $seen = $this->collectAudit();
        $unknown = AccessJwtTest::token(['email' => 'nobody@example.com']);
        $this->loginCheck($unknown);
        $this->assertCount(1, $seen);
        $this->assertSame('failure', $this->auditEvent($seen, 0)['result']);
        $this->assertSame('login', $this->auditEvent($seen, 0)['event']);
        $this->assertSame('cloudflare-access', $this->auditEvent($seen, 0)['via']);
        $this->assertSame('', $this->auditEvent($seen, 0)['user']);
        $this->assertSame('nobody@example.com', $this->auditEvent($seen, 0)['detail']['email']);
        $this->assertStringContainsString('no single wiki user', $this->auditEvent($seen, 0)['detail']['reason']);

        $this->loginCheck($unknown, $this->authSession());
        $this->assertCount(1, $seen, 'the same refusal in the same session is not repeated');

        $this->loginCheck(AccessJwtTest::token(['email' => 'nobody2@example.com']), $this->authSession());
        $this->assertCount(2, $seen, 'another address is another refusal');

        // refused tokens carry no address: the reason tells them apart
        $this->loginCheck(AccessJwtTest::token(['exp' => time() - 3600]), $this->authSession());
        $this->assertCount(3, $seen);
        $this->assertStringStartsWith('token rejected: ', $this->auditEvent($seen, 2)['detail']['reason']);
        $this->assertStringContainsString('expired', $this->auditEvent($seen, 2)['detail']['reason']);
        $this->assertSame('', $this->auditEvent($seen, 2)['detail']['email']);
        $this->loginCheck(AccessJwtTest::token(['aud' => ['other']]), $this->authSession());
        $this->assertCount(4, $seen, 'another reason is announced');
        $this->assertStringContainsString('another application', $this->auditEvent($seen, 3)['detail']['reason']);

        // a successful login forgets the refusals: the next one is news again
        $this->loginCheck(AccessJwtTest::token(), $this->authSession());
        $this->assertCount(5, $seen);
        $this->assertArrayNotHasKey('cloudflare_access_fail', $this->authSession());
        $this->loginCheck(AccessJwtTest::token(['aud' => ['other']]), $this->authSession());
        $this->assertCount(6, $seen);
    }

    /**
     * @return array<string, mixed> an auth session holding a cached lookup for arthur@example.com that maps to "cached"
     */
    protected function cachedLookup(int $age, string $email = 'arthur@example.com'): array
    {
        return ['cloudflare_access_cache' => [
            'email' => $email,
            'user' => 'cached',
            'info' => ['name' => 'Cached', 'mail' => $email, 'grps' => ['user']],
            'time' => time() - $age,
        ]];
    }

    public function testTheLookupIsReusedForFiveMinutes(): void
    {
        $this->loginCheck(AccessJwtTest::token(), $this->cachedLookup(100));
        $this->assertSame('cached', $this->authSession()['user'], 'recent lookup is reused');

        $this->loginCheck(AccessJwtTest::token(['email' => 'ARTHUR@Example.com']), $this->cachedLookup(100));
        $this->assertSame('cached', $this->authSession()['user'], 'the address is compared in lower case');

        $this->loginCheck(AccessJwtTest::token(), $this->cachedLookup(400));
        $this->assertSame('testuser', $this->authSession()['user'], 'an old lookup is done again');

        $this->loginCheck(AccessJwtTest::token(), $this->cachedLookup(-3000));
        $this->assertSame('cached', $this->authSession()['user'], 'a lookup stamped slightly ahead is still recent');

        $this->loginCheck(AccessJwtTest::token(), $this->cachedLookup(100, 'other@example.com'));
        $this->assertSame('testuser', $this->authSession()['user'], 'a lookup for another address is not reused');

        $cache = $this->cachedLookup(100);
        unset($cache['cloudflare_access_cache']['time']);
        $this->loginCheck(AccessJwtTest::token(), $cache);
        $this->assertSame('testuser', $this->authSession()['user'], 'a lookup without a time is not reused');

        $this->loginCheck(AccessJwtTest::token(), ['cloudflare_access_cache' => 'junk']);
        $this->assertSame('testuser', $this->authSession()['user']);
    }

    public function testTheLookupIsRememberedInTheSession(): void
    {
        $this->loginCheck(AccessJwtTest::token(['email' => 'Arthur@Example.COM']));
        $cache = $this->authSession()['cloudflare_access_cache'];
        $this->assertSame('arthur@example.com', $cache['email']);
        $this->assertSame('testuser', $cache['user']);
        $this->assertSame($this->testUserName(), $cache['info']['name']);
        $this->assertEqualsWithDelta(time(), $cache['time'], 5);
    }

    public function testAFailedLookupForgetsTheRememberedOne(): void
    {
        $session = $this->cachedLookup(100, 'someone@example.com');
        $this->loginCheck(AccessJwtTest::token(['email' => 'nobody@example.com']), $session);
        $this->assertArrayNotHasKey('cloudflare_access_cache', $this->authSession());
    }

    public function testEmailsAreFoundWhateverTheBackendReturns(): void
    {
        $listing = [
            0 => 'junk',
            'carol' => ['mail' => 'carol@example.com'],
            1 => ['user' => '', 'mail' => 'arthur@example.com'],
            2 => ['user' => 'bob', 'mail' => ' ARTHUR@example.com '],
            3 => ['user' => 'bob', 'mail' => ' ARTHUR@example.com '],
        ];
        $backend = $this->backendListing($listing);
        global $auth;
        $auth = $backend;
        $this->assertSame('bob', $this->sso()->findUserByEmail('arthur@example.com'));
        $this->assertSame(
            [0, -1, ['mail' => 'arthur@example\.com']],
            $backend->asked,
            'all users, matched as a quoted pattern'
        );
    }

    public function testSeveralUsersWithTheSameEmailLogNobodyInAndAreLogged(): void
    {
        global $auth;
        $this->captureLogs();
        $auth = $this->backendListing([
            'bob' => ['mail' => 'arthur@example.com'],
            'carol' => ['mail' => 'arthur@example.com'],
        ]);
        $this->assertNull($this->sso()->findUserByEmail('arthur@example.com'));
        $this->assertCount(1, $this->loggedMessages());
        $this->assertStringContainsString('several users', $this->loggedMessages()[0]);

        $this->logged = [];
        $auth = $this->backendListing(['bob' => ['mail' => 'arthur@example.com']]);
        $this->assertSame('bob', $this->sso()->findUserByEmail('arthur@example.com'));
        $this->assertSame([], $this->loggedMessages(), 'one user is not worth a log line');
        $this->assertNull($this->sso()->findUserByEmail('nobody@example.com'));
        $this->assertSame([], $this->loggedMessages());
    }

    public function testEmailsWithRegexCharactersAreMatchedExactly(): void
    {
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $auth = new \auth_plugin_authplain();
        $auth->createUser('plus', 'secret', 'Plus', 'a.b+c@example.com');
        $auth->createUser('plain', 'secret', 'Plain', 'aab@example.com');
        try {
            $this->assertSame('plus', $this->sso()->findUserByEmail('a.b+c@example.com'));
            $this->assertNull($this->sso()->findUserByEmail('a.b+c@example.co'));
            $this->assertNull($this->sso()->findUserByEmail('a.b'));
            $this->assertNull($this->sso()->findUserByEmail('a'), 'a pattern that would match more than one user');
        } finally {
            $auth->deleteUsers(['plus', 'plain']);
        }
    }

    public function testRefusedEmailChangeIsExplainedAndLogged(): void
    {
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $GLOBALS['MSG'] = [];
        $this->captureLogs();
        $auth = new \auth_plugin_authplain();
        $auth->createUser('ford', 'secret', 'Ford', 'ford@example.com');
        try {
            $this->assertFalse($auth->triggerUserMod('modify', ['ford', ['mail' => 'arthur@example.com']]));
            $this->assertCount(1, $GLOBALS['MSG']);
            $this->assertSame('error', $GLOBALS['MSG'][0]['lvl']);
            $this->assertSame(hsc($this->sso()->getLang('mail_in_use')), $GLOBALS['MSG'][0]['msg']);
            $this->assertCount(1, $this->loggedMessages());
            $this->assertStringContainsString('refused', $this->loggedMessages()[0]);
            $this->assertSame(['user' => 'ford', 'type' => 'modify'], $this->logged[0]['details']);

            // the name of the new account is the one in the first parameter, not the password
            $create = ['testuser2', 'testuser', 'T', 'arthur@example.com', ['user']];
            $this->assertFalse($auth->triggerUserMod('create', $create));
            $this->assertSame(['user' => 'testuser2', 'type' => 'create'], $this->logged[1]['details']);
        } finally {
            $auth->deleteUsers(['ford']);
        }
    }

    public function testALaterHandlerSeesThatTheChangeWasRefused(): void
    {
        global $EVENT_HANDLER;
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $auth = new \auth_plugin_authplain();
        $result = 'untouched';
        $EVENT_HANDLER->register_hook('AUTH_USER_CHANGE', 'AFTER', null, static function (Event $event) use (&$result) {
            $result = $event->data['modification_result'];
        });
        $this->assertFalse($auth->triggerUserMod('create', ['zaphod', 'pw', 'Zaphod', 'arthur@example.com', ['user']]));
        $this->assertFalse($result);
    }

    public function testChangesThatLeaveEmailsAloneAreNotChecked(): void
    {
        global $conf;
        /** @var \auth_plugin_authplain $auth */
        global $auth;
        $auth = new \auth_plugin_authplain();
        $auth->createUser('ford', 'secret', 'Ford', 'ford@example.com');
        try {
            // no address in the change: nothing to compare
            $this->assertTrue($auth->triggerUserMod('modify', ['ford', ['name' => 'Ford P.']]));
            $this->assertNotFalse($auth->triggerUserMod('create', ['zaphod', 'pw', 'Zaphod', '', ['user']]));
            $this->assertNotFalse($auth->triggerUserMod('delete', [['zaphod']]));
            // with SSO off, addresses may repeat
            $conf['plugin']['cloudflare']['sso'] = 0;
            $this->assertTrue($auth->triggerUserMod('modify', ['ford', ['mail' => 'arthur@example.com']]));
        } finally {
            $auth->deleteUsers(['ford', 'zaphod']);
        }
    }

    public function testAnExistingContentSecurityPolicyIsLeftAlone(): void
    {
        global $conf;
        $headers = ['Content-Type: text/html', 'content-security-policy: default-src none'];
        Event::createAndTrigger('ACTION_HEADERS_SEND', $headers);
        $this->assertCount(2, $headers);

        $conf['plugin']['cloudflare']['frame_protection'] = 0;
        $headers = ['Content-Type: text/html'];
        Event::createAndTrigger('ACTION_HEADERS_SEND', $headers);
        $this->assertSame(['Content-Type: text/html'], $headers);

        $conf['plugin']['cloudflare']['frame_protection'] = 1;
        $conf['plugin']['cloudflare']['sso'] = 0;
        $headers = ['Content-Type: text/html'];
        Event::createAndTrigger('ACTION_HEADERS_SEND', $headers);
        $this->assertSame(['Content-Type: text/html'], $headers);
    }

    /**
     * Run the logout handler directly, as the session of a user who came in through Access
     *
     * @param string $user who is logged in and logs out
     * @return void
     */
    protected function logoutDirectly(string $user = 'testuser'): void
    {
        global $INPUT;
        global $ID;
        global $auth;
        $auth = new \auth_plugin_authplain();
        $ID = 'wiki:syntax';
        $_SESSION = [DOKU_COOKIE => ['auth' => ['user' => $user, 'pass' => 'nope', 'cloudflare_access' => 'a@b.c']]];
        $INPUT = new Input();
        $INPUT->server->set('REMOTE_USER', $user);
        $_REQUEST['sectok'] = getSecurityToken();
        $INPUT = new Input();
        $INPUT->server->set('REMOTE_USER', $user);
        $act = 'logout';
        $event = new Event('ACTION_ACT_PREPROCESS', $act);
        try {
            $this->sso()->handleLogout($event);
        } finally {
            unset($_REQUEST['sectok']);
        }
    }

    public function testLogoutEndsTheWikiSessionItself(): void
    {
        $this->logoutDirectly();
        $this->assertArrayNotHasKey('user', $this->authSession());
        $this->assertSame('', $GLOBALS['INPUT']->server->str('REMOTE_USER'));
    }

    public function testLogoutReleasesTheUsersOwnPageLock(): void
    {
        $lock = wikiLockFN('wiki:syntax');
        io_saveFile($lock, "testuser\nsome-session");
        $this->logoutDirectly();
        $this->assertFileDoesNotExist($lock);
    }

    public function testLogoutLeavesSomeoneElsesPageLock(): void
    {
        $lock = wikiLockFN('wiki:syntax');
        io_saveFile($lock, "otheruser\nother-session");
        $this->logoutDirectly();
        $this->assertFileExists($lock);
        @unlink($lock);
    }

    public function testLogoutIsLeftToCoreWhenAccessLogoutIsOff(): void
    {
        global $conf;
        foreach ([['sso', 0], ['sso_logout', 0]] as [$setting, $value]) {
            $conf['plugin']['cloudflare'][$setting] = $value;
            $this->logoutDirectly();
            $this->assertSame('testuser', $this->authSession()['user'], "$setting off: the handler does nothing");
            $conf['plugin']['cloudflare'][$setting] = 1;
        }
        $response = $this->logoutRequest(true, true);
        $this->assertNotEmpty($response->getData('send_redirect'));
        $conf['plugin']['cloudflare']['sso_logout'] = 0;
        $toAccess = array_filter(
            (array)$this->logoutRequest(true, true)->getData('send_redirect'),
            static fn($url) => str_contains($url, '/cdn-cgi/access/logout')
        );
        $this->assertEmpty($toAccess);
    }

    public function testNothingIsDoneForOtherActions(): void
    {
        global $ID;
        $ID = 'start';
        $_SESSION = [DOKU_COOKIE => ['auth' => ['user' => 'testuser', 'cloudflare_access' => 'a@b.c']]];
        $act = 'show';
        $this->sso()->handleLogout(new Event('ACTION_ACT_PREPROCESS', $act));
        $this->assertSame('testuser', $this->authSession()['user']);
    }

    public function testLogoutUrlIsOnTheWikisHost(): void
    {
        $plugin = new class extends \action_plugin_cloudflare_sso {
            public string $url = '';

            protected function wikiUrl(): string
            {
                return $this->url;
            }

            public function logoutUrl(): string
            {
                return $this->accessLogoutUrl();
            }
        };
        $plugin->url = 'https://wiki.example.net/dw/';
        $this->assertSame('https://wiki.example.net/cdn-cgi/access/logout', $plugin->logoutUrl());
        $plugin->url = 'http://wiki.example.net:8080/';
        $this->assertSame('http://wiki.example.net:8080/cdn-cgi/access/logout', $plugin->logoutUrl());
        $plugin->url = '/just/a/path/';
        $this->assertSame('/cdn-cgi/access/logout', $plugin->logoutUrl());
        $plugin->url = '';
        $this->assertSame('/cdn-cgi/access/logout', $plugin->logoutUrl());
    }
}
