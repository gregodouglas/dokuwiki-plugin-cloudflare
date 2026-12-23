<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\ApiException;
use dokuwiki\plugin\cloudflare\CloudflareApi;
use DokuWikiTest;

/**
 * The Cloudflare API client: what it sends, how it reads the answer, how it pages and what it throws
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class CloudflareApiTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/FakeHttpClient.php';
    }

    /**
     * @param array<string, mixed>|callable $answer the envelope, or a function making one from [method, path, body]
     * @param list<array{string, string, array<mixed>|null}> $calls receives the requests
     * @return CloudflareApi
     */
    protected function api($answer, &$calls = []): CloudflareApi
    {
        return new CloudflareApi('', function ($method, $path, $body) use ($answer, &$calls) {
            $calls[] = [$method, $path, $body];
            return is_callable($answer) ? $answer($method, $path, $body) : $answer;
        });
    }

    /**
     * An API client that goes through this fake HTTP client
     *
     * @param FakeHttpClient $client
     * @param string $token
     * @return CloudflareApi
     */
    protected function httpApi(FakeHttpClient $client, string $token = 'secret-token'): CloudflareApi
    {
        return new class ($token, $client) extends CloudflareApi {
            public function __construct(string $token, private FakeHttpClient $fake)
            {
                parent::__construct($token);
            }

            protected function httpClient(): \dokuwiki\HTTP\DokuHTTPClient
            {
                return $this->fake;
            }
        };
    }

    public function testATokenIsNeededUnlessSomethingElseAnswers(): void
    {
        $this->assertInstanceOf(CloudflareApi::class, new CloudflareApi('token'));
        $this->assertInstanceOf(CloudflareApi::class, new CloudflareApi('', fn() => []));
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('No Cloudflare API token configured');
        new CloudflareApi('');
    }

    public function testTheResultOfASuccessfulCallIsReturned(): void
    {
        $api = $this->api(['success' => true, 'result' => ['id' => 'x']], $calls);
        $this->assertSame(['id' => 'x'], $api->request('POST', '/zones/z/things', ['a' => 1]));
        $this->assertSame([['POST', '/zones/z/things', ['a' => 1]]], $calls);
        $this->assertNull($this->api(['success' => true])->request('GET', '/x'), 'no result member');
    }

    public function testAFailedCallThrowsWithTheStatusAndEveryError(): void
    {
        $api = $this->api([
            'success' => false,
            '__status' => 403,
            'errors' => [
                ['code' => 10000, 'message' => 'Authentication error'],
                ['code' => 9109, 'message' => 'Invalid'],
            ],
        ]);
        try {
            $api->request('GET', '/zones/z/settings');
            $this->fail('no exception');
        } catch (ApiException $e) {
            $expected = 'GET /zones/z/settings: HTTP 403 10000 Authentication error; 9109 Invalid';
            $this->assertSame($expected, $e->getMessage());
            $this->assertSame(403, $e->getCode());
        }

        try {
            $failing = ['success' => false, '__status' => '500', 'errors' => [['message' => 'boom']]];
            $this->api($failing)->request('GET', '/x');
            $this->fail('no exception');
        } catch (ApiException $e) {
            $this->assertSame('GET /x: HTTP 500  boom', $e->getMessage(), 'a missing code is left empty');
            $this->assertSame(500, $e->getCode(), 'the status is a number');
        }

        $this->expectException(ApiException::class);
        $this->api(['success' => false])->request('GET', '/x');
    }

    public function testListsAreReadPageByPage(): void
    {
        $calls = [];
        $api = $this->api(function ($method, $path) {
            $page = (int)substr($path, (int)strpos($path, 'page=') + 5);
            $count = $page < 3 ? 100 : 30;
            return ['success' => true, 'result' => array_map(static fn($i) => "p{$page}i$i", range(1, $count))];
        }, $calls);
        $all = $api->requestAll('/accounts/a/access/apps');
        $this->assertCount(230, $all);
        $this->assertSame('p1i1', $all[0]);
        $this->assertSame('p3i30', $all[229]);
        $this->assertSame([
            ['GET', '/accounts/a/access/apps?page=1&per_page=100', null],
            ['GET', '/accounts/a/access/apps?page=2&per_page=100', null],
            ['GET', '/accounts/a/access/apps?page=3&per_page=100', null],
        ], $calls);
    }

    public function testAQueryAlreadyInThePathIsExtended(): void
    {
        $this->api(['success' => true, 'result' => []], $calls)->requestAll('/x?type=a', 7);
        $this->assertSame([['GET', '/x?type=a&page=1&per_page=7', null]], $calls);
    }

    public function testAFullLastPageMeansAskingForOneMore(): void
    {
        $calls = [];
        $api = $this->api(function ($method, $path) {
            return ['success' => true, 'result' => str_contains($path, 'page=1&') ? [1, 2] : []];
        }, $calls);
        $this->assertSame([1, 2], $api->requestAll('/x', 2));
        $this->assertCount(2, $calls);
    }

    public function testAnEmptyAnswerIsAnEmptyList(): void
    {
        $this->assertSame([], $this->api(['success' => true, 'result' => null])->requestAll('/x'));
    }

    public function testListsAreCutOffAtFiftyPages(): void
    {
        $calls = [];
        $api = $this->api(['success' => true, 'result' => [1]], $calls);
        $this->assertCount(50, $api->requestAll('/x', 1), 'a runaway list stops');
        $this->assertCount(50, $calls);
        $this->assertSame('/x?page=50&per_page=1', $calls[49][1]);
    }

    public function testNotFoundIsNullAndNothingElseIs(): void
    {
        $this->assertNull($this->api(['success' => false, '__status' => 404])->getOrNull('/x'));
        $this->assertSame(['a'], $this->api(['success' => true, 'result' => ['a']])->getOrNull('/x'));
        foreach ([500, 403, 401] as $status) {
            try {
                $this->api(['success' => false, '__status' => $status])->getOrNull('/x');
                $this->fail("$status was swallowed");
            } catch (ApiException $e) {
                $this->assertSame($status, $e->getCode());
            }
        }
    }

    // region over HTTP

    public function testTheRequestCarriesTheTokenOnlyInTheHeaderToTheApiHost(): void
    {
        $client = new FakeHttpClient('200', (string)json_encode(['success' => true, 'result' => ['ok' => true]]));
        $result = $this->httpApi($client)->request('PATCH', '/zones/z/rules/r', ['expression' => '/lib/exe/css.php']);

        $this->assertSame(['ok' => true], $result);
        $this->assertSame(CloudflareApi::BASE . '/zones/z/rules/r', $client->requested);
        $this->assertSame('PATCH', $client->sentMethod);
        $this->assertSame('{"expression":"/lib/exe/css.php"}', $client->sentData, 'slashes stay readable');
        $this->assertSame('Bearer secret-token', $client->headers['Authorization']);
        $this->assertSame('application/json', $client->headers['Accept']);
        $this->assertSame('application/json', $client->headers['Content-Type']);
        $this->assertFalse($client->debug, 'the request holds the token: never echo it');
        $this->assertSame(0, $client->max_redirect, 'the token never follows a redirect to another host');
        $this->assertFalse($client->keep_alive);
        $this->assertGreaterThan(0, $client->timeout);
    }

    public function testARequestWithoutABodyHasNoContentType(): void
    {
        $client = new FakeHttpClient('200', (string)json_encode(['success' => true, 'result' => []]));
        $this->httpApi($client)->request('GET', '/zones');
        $this->assertSame('', $client->sentData);
        $this->assertArrayNotHasKey('Content-Type', $client->headers);
        $this->assertSame('GET', $client->sentMethod);
    }

    public function testABodyThatCannotBeEncodedIsRefusedBeforeAnythingIsSent(): void
    {
        $client = new FakeHttpClient('200', '{}');
        try {
            $this->httpApi($client)->request('POST', '/x', ['bad' => "\xB1\x31"]);
            $this->fail('sent');
        } catch (ApiException $e) {
            $this->assertStringContainsString('request body is not valid JSON', $e->getMessage());
            $this->assertSame(0, $e->getCode());
        }
        $this->assertSame('', $client->requested);
    }

    public function testAnAnswerThatIsNotJsonIsAnErrorWithTheStatusAndNeverTheToken(): void
    {
        $client = new FakeHttpClient('502', '<html>Bad gateway</html>');
        $client->answerError = 'upstream';
        try {
            $this->httpApi($client)->request('GET', '/zones');
            $this->fail('no exception');
        } catch (ApiException $e) {
            $this->assertSame('GET /zones: HTTP 502 (upstream)', $e->getMessage());
            $this->assertSame(502, $e->getCode());
            $this->assertStringNotContainsString('secret-token', $e->getMessage());
        }

        $client = new FakeHttpClient('0', false);
        try {
            $this->httpApi($client)->request('GET', '/zones');
            $this->fail('no exception');
        } catch (ApiException $e) {
            $this->assertSame('GET /zones: HTTP 0', $e->getMessage());
        }
    }

    public function testAnErrorEnvelopeOverHttpUsesTheHttpStatus(): void
    {
        $client = new FakeHttpClient('404', (string)json_encode([
            'success' => false, 'errors' => [['code' => 10003, 'message' => 'not found']],
        ]));
        $api = $this->httpApi($client);
        $this->assertNull($api->getOrNull('/accounts/a/access/organizations'));
        try {
            $api->request('GET', '/x');
            $this->fail('no exception');
        } catch (ApiException $e) {
            $this->assertSame('GET /x: HTTP 404 10003 not found', $e->getMessage());
        }
    }

    // endregion
}
