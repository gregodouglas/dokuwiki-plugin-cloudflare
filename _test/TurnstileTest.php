<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Turnstile;
use dokuwiki\Extension\Event;
use dokuwiki\Form\Form;
use dokuwiki\Input\Input;
use DokuWikiTest;
use TestRequest;

/**
 * Turnstile widget and verification
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class TurnstileTest extends DokuWikiTest
{
    use CapturesLogs;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/CapturesLogs.php';
        require_once __DIR__ . '/FakeHttpClient.php';
    }

    /**
     * @param array<string, mixed>|null $answer what siteverify returns
     * @param array<string, mixed>|null $sent receives the POST data
     * @return Turnstile
     */
    protected function turnstile(?array $answer, &$sent = null): Turnstile
    {
        return new Turnstile('secret', function ($post) use ($answer, &$sent) {
            $sent = $post;
            return $answer === null ? null : (string)json_encode($answer);
        });
    }

    public function testVerify(): void
    {
        $sent = null;
        $ok = $this->turnstile(['success' => true, 'action' => 'login', 'hostname' => 'wiki.example.net'], $sent)
            ->verify('resp', '1.2.3.4', 'login', 'wiki.example.net');
        $this->assertTrue($ok);
        $this->assertEquals(['secret' => 'secret', 'response' => 'resp', 'remoteip' => '1.2.3.4'], $sent);
    }

    /**
     * @return array<int|string, array<mixed>>
     */
    public static function provideFailures(): array
    {
        return [
            'rejected' => [['success' => false, 'error-codes' => ['invalid-input-response']], 'resp'],
            'no answer' => [null, 'resp'],
            'empty response' => [['success' => true], ''],
            'other action' => [['success' => true, 'action' => 'register', 'hostname' => 'wiki.example.net'], 'resp'],
            'other host' => [['success' => true, 'action' => 'login', 'hostname' => 'evil.example'], 'resp'],
            'example.com with a real secret' => [
                ['success' => true, 'action' => 'login', 'hostname' => 'example.com'],
                'resp',
            ],
        ];
    }

    /**
     * @param array<string, mixed>|null $answer
     * @dataProvider provideFailures
     */
    public function testVerifyFailures(?array $answer, string $response): void
    {
        $this->assertFalse($this->turnstile($answer)->verify($response, '', 'login', 'wiki.example.net'));
    }

    public function testWidgetOnLoginFormOnlyWhenEnabled(): void
    {
        global $conf;
        $request = new TestRequest();
        $html = $request->get(['do' => 'login'])->getContent();
        $this->assertStringNotContainsString('cf-turnstile', $html);

        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = '1x00000000000000000000AA';
        $conf['plugin']['cloudflare']['turnstile_secret'] = '1x0000000000000000000000000000000AA';
        // hooks are registered when plugins load, so reload them
        $this->reloadPlugins();

        $request = new TestRequest();
        $html = $request->get(['do' => 'login'])->getContent();
        $this->assertStringContainsString('data-sitekey="1x00000000000000000000AA"', $html);
        $this->assertStringContainsString('data-action="login"', $html);
    }

    public function testTestSecretAcceptsExampleCom(): void
    {
        $t = new Turnstile('1x0000000000000000000000000000000AA', fn() => json_encode([
            'success' => true, 'hostname' => 'example.com',
        ]));
        $this->assertTrue($t->verify('XXXX.DUMMY.TOKEN.XXXX', '', '', 'wiki.example.net'));
    }

    /**
     * @return array<int|string, array<mixed>> ways to send a user name and password
     */
    public static function provideLoginPaths(): array
    {
        return [
            'form post' => [['user' => 'testuser', 'password' => 'testpass', 'sticky' => false, 'silent' => false]],
            'get or http basic auth (silent)' => [
                ['user' => 'testuser', 'password' => 'testpass', 'sticky' => false, 'silent' => true],
            ],
        ];
    }

    /**
     * Every password login is checked, not only form posts
     *
     * @param array<string, mixed> $evdata
     * @dataProvider provideLoginPaths
     */
    public function testEveryPasswordLoginNeedsTurnstile(array $evdata): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = '1x00000000000000000000AA';
        $conf['plugin']['cloudflare']['turnstile_secret'] = '1x0000000000000000000000000000000AA';
        $this->reloadPlugins();

        $ok = \dokuwiki\Extension\Event::createAndTrigger('AUTH_LOGIN_CHECK', $evdata, 'auth_login_wrapper');
        $this->assertFalse($ok);

        // control: the same credentials work without Turnstile
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->reloadPlugins();
        $ok = \dokuwiki\Extension\Event::createAndTrigger('AUTH_LOGIN_CHECK', $evdata, 'auth_login_wrapper');
        $this->assertTrue($ok);
    }

    public function testLoginWithoutTurnstileIsRejected(): void
    {
        global $conf;
        global $INPUT;
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = '1x00000000000000000000AA';
        $conf['plugin']['cloudflare']['turnstile_secret'] = '1x0000000000000000000000000000000AA';
        $this->reloadPlugins();

        $request = new TestRequest();
        $request->post(['do' => 'login', 'u' => 'testuser', 'p' => 'testpass', 'id' => 'start']);
        $this->assertEquals('', $INPUT->server->str('REMOTE_USER'));
    }

    /**
     * Re-register event hooks with the current settings
     */
    protected function reloadPlugins(): void
    {
        global $EVENT_HANDLER;
        $EVENT_HANDLER = new \dokuwiki\Extension\EventHandler();
    }

    /**
     * @param array<string, mixed>|null $answer
     * @param int $calls counts the checks that were sent to Cloudflare
     * @param array<string, string>|null $sent the data of the last check
     * @return \action_plugin_cloudflare_turnstile an action plugin whose Turnstile check goes to this fake answer
     */
    protected function actionWith(?array $answer, int &$calls = 0, &$sent = null): \action_plugin_cloudflare_turnstile
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = 'site';
        $conf['plugin']['cloudflare']['turnstile_secret'] = 'real-secret';
        $conf['plugin']['cloudflare']['turnstile_forms'] = 'login, register,resendpwd , edit';
        $transport = function (array $post) use ($answer, &$calls, &$sent) {
            $calls++;
            $sent = $post;
            return $answer === null ? null : (string)json_encode($answer);
        };
        return new class ($transport) extends \action_plugin_cloudflare_turnstile {
            /** @var callable */
            private $transport;

            public function __construct(callable $transport)
            {
                $this->transport = $transport;
            }

            protected function turnstile(): Turnstile
            {
                return new Turnstile('real-secret', $this->transport);
            }
        };
    }

    /**
     * What Cloudflare answers for a good widget on this wiki
     *
     * @param string $action
     * @return array<string, mixed>
     */
    protected function good(string $action): array
    {
        return ['success' => true, 'action' => $action, 'hostname' => Turnstile::hostname()];
    }

    /**
     * @param string $user
     * @param string $token the widget's response in the POST
     */
    protected function asRequest(string $user, string $token = 'widget-token'): void
    {
        global $INPUT;
        $_POST['cf-turnstile-response'] = $_REQUEST['cf-turnstile-response'] = $token;
        $_SERVER['REMOTE_ADDR'] = '203.0.113.9';
        $_SERVER['REMOTE_USER'] = $user;
        if ($user === '') unset($_SERVER['REMOTE_USER']);
        $INPUT = new Input();
    }

    public function testWidgetMarkup(): void
    {
        $html = Turnstile::widgetHtml('key"<1>', 'log&in');
        $dom = new \DOMDocument();
        $dom->loadHTML('<html><body>' . $html . '</body></html>', LIBXML_NOERROR);
        $xpath = new \DOMXPath($dom);

        $box = $xpath->query('//body/div[@class="plugin_cloudflare_turnstile"]');
        $this->assertNotFalse($box);
        $this->assertSame(1, $box->length);
        $root = $box->item(0);
        $this->assertInstanceOf(\DOMElement::class, $root);
        $widget = $xpath->query('.//div[@class="cf-turnstile"]', $root);
        $this->assertNotFalse($widget);
        $this->assertSame(1, $widget->length);
        $div = $widget->item(0);
        $this->assertInstanceOf(\DOMElement::class, $div);
        $this->assertSame('key"<1>', $div->getAttribute('data-sitekey'), 'escaped, not cut short');
        $this->assertSame('log&in', $div->getAttribute('data-action'));
        $this->assertSame('cf-turnstile-response', $div->getAttribute('data-response-field-name'));

        $script = $xpath->query('.//script', $root);
        $this->assertNotFalse($script);
        $this->assertSame(1, $script->length);
        $tag = $script->item(0);
        $this->assertInstanceOf(\DOMElement::class, $tag);
        $this->assertStringStartsWith('<div class="plugin_cloudflare_turnstile">', $html);
        $this->assertStringEndsWith('</div>', $html, 'the box is closed');
        $this->assertSame(Turnstile::SCRIPT, $tag->getAttribute('src'));
        $this->assertTrue($tag->hasAttribute('async'));
        $this->assertTrue($tag->hasAttribute('defer'));
        $this->assertStringNotContainsString('key"<1>', $html, 'the key is escaped in the markup');
    }

    public function testTheWidgetOnlyAppliesToTheConfiguredForms(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile_forms'] = ' login , edit';
        $plugin = $this->actionWith(null);
        $conf['plugin']['cloudflare']['turnstile_forms'] = ' login , edit';

        foreach (['login' => true, 'register' => false, 'resendpwd' => false, 'edit' => true] as $form => $expected) {
            $this->asRequest('');
            $f = new Form();
            $f->addButton('do[x]', 'Go');
            $plugin->handleFormOutput(new Event('FORM_OUTPUT', $f), $form);
            $this->assertSame($expected, str_contains($f->toHTML(), 'cf-turnstile'), $form);
        }

        // edits only for anonymous users
        $this->asRequest('someone');
        $f = new Form();
        $plugin->handleFormOutput(new Event('FORM_OUTPUT', $f), 'edit');
        $this->assertStringNotContainsString('cf-turnstile', $f->toHTML());
        $plugin->handleFormOutput(new Event('FORM_OUTPUT', $f), 'login');
        $this->assertStringContainsString('cf-turnstile', $f->toHTML(), 'logins are checked whoever asks');
    }

    public function testTheWidgetSitsAboveTheSubmitButtonOrAtTheEnd(): void
    {
        $plugin = $this->actionWith(null);
        $this->asRequest('');

        $f = new Form();
        $f->addTextInput('u', 'User');
        $f->addButton('do[login]', 'Log in');
        $plugin->handleFormOutput(new Event('FORM_LOGIN_OUTPUT', $f), 'login');
        $html = $f->toHTML();
        $this->assertLessThan(strpos($html, '<button'), strpos($html, 'cf-turnstile'));
        $this->assertGreaterThan(strpos($html, 'name="u"'), strpos($html, 'cf-turnstile'));

        $f = new Form();
        $f->addTextInput('u', 'User');
        $f->addTextInput('v', 'Other');
        $plugin->handleFormOutput(new Event('FORM_LOGIN_OUTPUT', $f), 'login');
        $html = $f->toHTML();
        $this->assertGreaterThan(strpos($html, 'name="v"'), strpos($html, 'cf-turnstile'), 'no button: last');
    }

    /**
     * @param array<string, mixed> $extra
     * @return Event
     */
    protected function loginEvent(array $extra = []): Event
    {
        $data = $extra + ['user' => 'testuser', 'password' => 'secret', 'sticky' => false, 'silent' => false];
        return new Event('AUTH_LOGIN_CHECK', $data);
    }

    public function testAPasswordLoginPassesWithAGoodWidgetAndIsSentToCloudflare(): void
    {
        $calls = 0;
        $sent = null;
        $plugin = $this->actionWith($this->good('login'), $calls, $sent);
        $this->asRequest('');
        $event = $this->loginEvent();
        $plugin->handleLogin($event);
        $this->assertSame(1, $calls);
        $this->assertSame(
            ['secret' => 'real-secret', 'response' => 'widget-token', 'remoteip' => '203.0.113.9'],
            $sent
        );
        $this->assertNull($event->result);
        $this->assertTrue($event->mayRunDefault(), 'core goes on to check the password');
    }

    public function testAFailedWidgetStopsTheLoginAndForgetsTheSession(): void
    {
        $GLOBALS['MSG'] = [];
        $calls = 0;
        $plugin = $this->actionWith(['success' => false], $calls);
        $this->asRequest('stale-session-user');
        $event = $this->loginEvent();
        $plugin->handleLogin($event);
        $this->assertFalse($event->result);
        $this->assertFalse($event->mayRunDefault(), 'no password is checked');
        $this->assertSame('error', $GLOBALS['MSG'][0]['lvl']);
        $this->assertSame($plugin->getLang('turnstile_failed'), $GLOBALS['MSG'][0]['msg']);
        $this->assertSame('', $GLOBALS['INPUT']->server->str('REMOTE_USER'), 'nobody stays logged in');
    }

    public function testNoAnswerFromCloudflareIsNotBlamedOnTheVisitor(): void
    {
        $GLOBALS['MSG'] = [];
        $plugin = $this->actionWith(null);
        $this->asRequest('');
        $event = $this->loginEvent();
        $plugin->handleLogin($event);
        $this->assertFalse($event->result);
        $this->assertSame($plugin->getLang('turnstile_unanswered'), $GLOBALS['MSG'][0]['msg']);
    }

    public function testLoginsWithoutAPasswordCheckAreNotAskedForAWidget(): void
    {
        global $conf;
        $calls = 0;
        $plugin = $this->actionWith(['success' => false], $calls);
        $this->asRequest('');

        $event = $this->loginEvent(['user' => '']); // a session or cookie
        $plugin->handleLogin($event);
        $this->assertNull($event->result);
        $this->assertTrue($event->mayRunDefault());

        $event = $this->loginEvent();
        $event->preventDefault(); // someone else (Access) already logged the user in
        $plugin->handleLogin($event);
        $this->assertNull($event->result);

        $conf['plugin']['cloudflare']['turnstile_forms'] = 'register';
        $event = $this->loginEvent();
        $plugin->handleLogin($event);
        $this->assertNull($event->result, 'Turnstile is not switched on for logins');
        $this->assertSame(0, $calls);
    }

    public function testRegisterAndPasswordResetNeedAGoodWidgetOnSubmit(): void
    {
        global $INPUT;
        foreach (['register', 'resendpwd'] as $act) {
            $GLOBALS['MSG'] = [];
            $calls = 0;
            $plugin = $this->actionWith(['success' => false], $calls);
            $this->asRequest('');
            $_POST['save'] = $_REQUEST['save'] = '1';
            $INPUT = new Input();
            $data = $act;
            $plugin->handleAction(new Event('ACTION_ACT_PREPROCESS', $data));
            $this->assertSame(1, $calls, $act);
            $this->assertFalse($INPUT->post->bool('save'), "$act: the form is shown again");
            $this->assertSame('error', $GLOBALS['MSG'][0]['lvl']);

            // a good widget: the request goes on
            $plugin = $this->actionWith($this->good($act), $calls);
            $_POST['save'] = $_REQUEST['save'] = '1';
            $INPUT = new Input();
            $plugin->handleAction(new Event('ACTION_ACT_PREPROCESS', $data));
            $this->assertTrue($INPUT->post->bool('save'));

            // only a submit is checked, not showing the form
            $calls = 0;
            $plugin = $this->actionWith(['success' => false], $calls);
            unset($_POST['save'], $_REQUEST['save']);
            $INPUT = new Input();
            $plugin->handleAction(new Event('ACTION_ACT_PREPROCESS', $data));
            $this->assertSame(0, $calls);
        }
    }

    public function testRegisterIsLeftAloneWhenTurnstileIsNotSwitchedOnForIt(): void
    {
        global $conf;
        global $INPUT;
        $calls = 0;
        $plugin = $this->actionWith(['success' => false], $calls);
        $conf['plugin']['cloudflare']['turnstile_forms'] = 'login';
        $this->asRequest('');
        $_POST['save'] = $_REQUEST['save'] = '1';
        $INPUT = new Input();
        $data = 'register';
        $plugin->handleAction(new Event('ACTION_ACT_PREPROCESS', $data));
        $this->assertSame(0, $calls);
        $this->assertTrue($INPUT->post->bool('save'));
    }

    public function testAnonymousSavesAndRevertsNeedAGoodWidget(): void
    {
        foreach (['save', 'revert'] as $act) {
            $calls = 0;
            $plugin = $this->actionWith(['success' => false], $calls);
            $this->asRequest('');
            $data = $act;
            $GLOBALS['MSG'] = [];
            $event = new Event('ACTION_ACT_PREPROCESS', $data);
            $plugin->handleAction($event);
            $this->assertSame('preview', $event->data, "$act: the text is kept, the form shown again");
            $this->assertSame(1, $calls);
            $this->assertSame('error', $GLOBALS['MSG'][0]['lvl'], "$act: the user is told");
            $this->assertSame($plugin->getLang('turnstile_failed'), $GLOBALS['MSG'][0]['msg']);

            $plugin = $this->actionWith($this->good('edit'), $calls);
            $data = $act;
            $event = new Event('ACTION_ACT_PREPROCESS', $data);
            $plugin->handleAction($event);
            $this->assertSame($act, $event->data);
        }
    }

    public function testNothingElseIsCheckedOnAction(): void
    {
        $calls = 0;
        $plugin = $this->actionWith(['success' => false], $calls);
        $this->asRequest('');
        foreach (['show', 'edit', 'login', 'preview'] as $act) {
            $data = $act;
            $event = new Event('ACTION_ACT_PREPROCESS', $data);
            $plugin->handleAction($event);
            $this->assertSame($act, $event->data);
        }
        // logged-in users do not meet Turnstile when saving
        $this->asRequest('someone');
        $data = 'save';
        $event = new Event('ACTION_ACT_PREPROCESS', $data);
        $plugin->handleAction($event);
        $this->assertSame('save', $event->data);
        $this->assertSame(0, $calls);
    }

    public function testActionsAreHookedUpWhenTurnstileIsActive(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 1;
        $conf['plugin']['cloudflare']['turnstile_sitekey'] = 'site';
        $conf['plugin']['cloudflare']['turnstile_secret'] = 'real-secret';
        $conf['plugin']['cloudflare']['turnstile_forms'] = 'edit';
        $this->reloadPlugins();
        $this->asRequest('');
        $data = 'save';
        Event::createAndTrigger('ACTION_ACT_PREPROCESS', $data);
        $this->assertSame('preview', $data, 'an anonymous save without a widget response goes back to the form');
    }

    public function testVerifyChecksSizeSecretAndEmptiness(): void
    {
        $ok = fn(string $secret = 's') => new Turnstile($secret, fn() => (string)json_encode(['success' => true]));
        $this->assertTrue($ok()->verify(str_repeat('x', 2048)));
        $this->assertFalse($ok()->verify(str_repeat('x', 2049)));
        $this->assertFalse($ok()->verify(''));
        $this->assertFalse($ok('')->verify('x'), 'no secret, no verification');
        $this->assertFalse($ok('')->verify(str_repeat('x', 2049)));
    }

    public function testNoAnswerIsLoggedAsAnError(): void
    {
        $this->captureLogs();
        $this->assertFalse($this->turnstile(null)->verify('resp'));
        $this->assertCount(1, $this->loggedMessages());
        $this->assertStringContainsString('no answer from Cloudflare', $this->loggedMessages()[0]);
        $this->assertFalse((new Turnstile('s', fn() => 'not json'))->verify('resp'));
        $this->assertCount(2, $this->loggedMessages());
    }

    public function testActionAndHostnameAreOnlyCheckedWhenThereIsSomethingToCheck(): void
    {
        $answer = ['success' => true, 'action' => 'register', 'hostname' => 'elsewhere.example'];
        // nothing expected: any action and host will do
        $this->assertTrue($this->turnstile($answer)->verify('resp'));
        $this->assertTrue($this->turnstile($answer)->verify('resp', '', '', ''));
        // the answer says nothing about them: nothing to hold against it
        $this->assertTrue($this->turnstile(['success' => true])->verify('resp', '', 'login', 'wiki.example.net'));
        $emptyAction = $this->turnstile(['success' => true, 'action' => '']);
        $this->assertTrue($emptyAction->verify('resp', '', 'login', 'wiki.example.net'));
        // expected and different
        $this->assertFalse($this->turnstile($answer)->verify('resp', '', 'login'));
        $this->assertFalse($this->turnstile($answer)->verify('resp', '', '', 'wiki.example.net'));
        $this->assertTrue($this->turnstile($answer)->verify('resp', '', 'register', 'elsewhere.example'));
    }

    public function testTheWikisHostIsThatOfItsUrl(): void
    {
        $this->assertSame(parse_url(DOKU_URL, PHP_URL_HOST), Turnstile::hostname());
        $this->assertNotSame('', Turnstile::hostname());
    }

    /**
     * @param FakeHttpClient $client what the verifier talks to instead of Cloudflare
     * @return Turnstile
     */
    protected function turnstileOver(FakeHttpClient $client): Turnstile
    {
        return new class ('real-secret', $client) extends Turnstile {
            public function __construct(string $secret, private FakeHttpClient $fake)
            {
                parent::__construct($secret);
            }

            protected function httpClient(): \dokuwiki\HTTP\DokuHTTPClient
            {
                return $this->fake;
            }
        };
    }

    public function testTheAnswerIsAskedOfCloudflareWithoutEchoingTheSecretOrFollowingRedirects(): void
    {
        $client = new FakeHttpClient('200', (string)json_encode(['success' => true]));
        $this->assertTrue($this->turnstileOver($client)->verify('widget-token', '203.0.113.9'));
        $this->assertSame(Turnstile::SITEVERIFY, $client->requested);
        $this->assertSame(
            ['secret' => 'real-secret', 'response' => 'widget-token', 'remoteip' => '203.0.113.9'],
            $client->posted
        );
        $this->assertFalse($client->debug, 'the request holds the secret: never echo it');
        $this->assertSame(0, $client->max_redirect);
        $this->assertGreaterThan(0, $client->timeout);

        $client = new FakeHttpClient('200', (string)json_encode(['success' => true]));
        $this->turnstileOver($client)->verify('widget-token');
        $this->assertArrayNotHasKey('remoteip', (array)$client->posted, 'no address, none sent');
    }

    public function testACloudflareThatCannotBeReachedMeansNo(): void
    {
        $this->captureLogs();
        $this->assertFalse($this->turnstileOver(new FakeHttpClient('500', false))->verify('widget-token'));
        $this->assertFalse($this->turnstileOver(new FakeHttpClient('200', '<html>'))->verify('widget-token'));
        $this->assertCount(2, $this->loggedMessages());
    }
}
