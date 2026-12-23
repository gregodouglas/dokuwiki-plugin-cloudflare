<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\HTTP\DokuHTTPClient;

/**
 * Minimal Cloudflare API v4 client
 *
 * The token is only ever sent in the Authorization header; it never appears in
 * exceptions or logs.
 *
 * @license MIT
 */
class CloudflareApi
{
    public const BASE = 'https://api.cloudflare.com/client/v4';

    /** @var callable|null fn(string $method, string $path, ?array<string, mixed> $body): array<string, mixed>, replaces HTTP (tests) */
    protected $transport;

    /**
     * @param string $token API token
     * @param callable|null $transport replaces the HTTP calls; must return the decoded response envelope
     */
    public function __construct(protected string $token, ?callable $transport = null)
    {
        if ($token === '' && !$transport) throw new \InvalidArgumentException('No Cloudflare API token configured');
        $this->transport = $transport;
    }

    /**
     * Call the API and return the envelope's result
     *
     * @param string $method GET|POST|PUT|PATCH|DELETE
     * @param string $path e.g. /zones/{id}/settings
     * @param array<mixed>|null $body JSON body
     * @return mixed the "result" member
     * @throws ApiException
     */
    public function request(string $method, string $path, ?array $body = null): mixed
    {
        if ($this->transport) {
            $data = ($this->transport)($method, $path, $body);
            $status = (int)($data['__status'] ?? 200);
        } else {
            $http = $this->httpClient();
            $http->timeout = 20;
            $http->keep_alive = false;
            $http->debug = false; // never echo the request (it has the token), even with allowdebug
            $http->max_redirect = 0; // don't carry the token to another host
            $http->headers['Authorization'] = 'Bearer ' . $this->token;
            $http->headers['Accept'] = 'application/json';
            $payload = '';
            if ($body !== null) {
                $http->headers['Content-Type'] = 'application/json';
                $payload = json_encode($body, JSON_UNESCAPED_SLASHES);
                if ($payload === false) throw new ApiException("$method $path: request body is not valid JSON", 0);
            }
            $http->sendRequest(self::BASE . $path, $payload, $method);
            $status = (int)$http->status; // the client reports a string
            $data = json_decode((string)$http->resp_body, true);
            if (!is_array($data)) {
                $error = $http->error ? " ({$http->error})" : '';
                throw new ApiException("$method $path: HTTP $status$error", $status);
            }
        }

        if (empty($data['success'])) {
            $errors = array_map(
                static fn($e) => ($e['code'] ?? '') . ' ' . ($e['message'] ?? ''),
                $data['errors'] ?? []
            );
            throw new ApiException("$method $path: HTTP $status " . implode('; ', $errors), (int)$status);
        }
        return $data['result'] ?? null;
    }

    /**
     * The HTTP client for talking to Cloudflare (replaced in tests)
     *
     * @return DokuHTTPClient
     */
    protected function httpClient(): DokuHTTPClient
    {
        return new DokuHTTPClient();
    }

    /**
     * GET every page of a paginated list
     *
     * @param string $path
     * @param int $perPage
     * @return array<mixed> all results
     * @throws ApiException
     */
    public function requestAll(string $path, int $perPage = 100): array
    {
        $all = [];
        for ($page = 1; $page <= 50; $page++) {
            $sep = str_contains($path, '?') ? '&' : '?';
            $result = $this->request('GET', $path . $sep . "page=$page&per_page=$perPage") ?? [];
            $all = array_merge($all, $result);
            if (count($result) < $perPage) break;
        }
        return $all;
    }

    /**
     * GET that returns null on 404 instead of throwing
     *
     * @param string $path
     * @return mixed
     * @throws ApiException
     */
    public function getOrNull(string $path): mixed
    {
        try {
            return $this->request('GET', $path);
        } catch (ApiException $e) {
            if ($e->getCode() === 404) return null;
            throw $e;
        }
    }
}
