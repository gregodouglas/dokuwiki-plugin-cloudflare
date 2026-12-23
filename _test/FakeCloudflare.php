<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\CloudflareApi;

/**
 * A made-up Cloudflare zone and Access account behind a fake API transport
 *
 * Call setUpCloudflare() from setUp(). Edit $this->cf to change what the "API" answers;
 * $this->sent records every request.
 */
trait FakeCloudflare
{
    protected const HOST = 'wiki.example.net';
    protected const ZONE = 'zone123';
    protected const ACCOUNT = 'acct123';
    protected const APP_AUD = 'a1b2c3d4e5f6a7b8c9d0e1f2';

    /** @var bool make the Access applications call fail */
    protected bool $failApps = false;

    /** @var string[] GET requests whose path ends like this fail with a 500 */
    protected array $failing = [];

    /** @var array<string, mixed> the fake API state */
    protected array $cf;

    /** @var list<array{string, string, array<mixed>|null}> requests sent: [method, path, body] */
    protected array $sent;

    /**
     * Configure the plugin for the fake zone and reset the fake API state
     */
    protected function setUpCloudflare(): void
    {
        global $conf;
        AccessJwt::resetMemo();
        $this->failApps = false;
        $this->failing = [];
        $conf['plugin']['cloudflare']['zone_id'] = self::ZONE;
        $conf['plugin']['cloudflare']['account_id'] = self::ACCOUNT;
        $conf['plugin']['cloudflare']['hostname'] = self::HOST;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $this->sent = [];

        // in the shape Cloudflare's API answers
        $this->cf = [
            'settings' => [
                ['id' => 'ssl', 'value' => 'flexible'],
                ['id' => 'email_obfuscation', 'value' => 'on'],
                ['id' => 'rocket_loader', 'value' => 'on'],
                ['id' => 'min_tls_version', 'value' => '1.2'],
                ['id' => 'always_use_https', 'value' => 'off'],
                ['id' => 'http3', 'value' => 'on'],
            ],
            'http_config_settings' => [
                'id' => 'rs-config',
                'rules' => [
                    [
                        'id' => 'rule-other',
                        'action' => 'set_config',
                        'expression' => '(http.host eq "other.example.net")',
                        'action_parameters' => ['ssl' => 'off', 'rocket_loader' => true],
                        'enabled' => true,
                    ],
                    [
                        'id' => 'rule-wiki',
                        'description' => 'settings for the wiki',
                        'action' => 'set_config',
                        'expression' => '(http.host eq "' . self::HOST . '")',
                        'action_parameters' => ['email_obfuscation' => false, 'ssl' => 'strict'],
                        'enabled' => true,
                    ],
                ],
            ],
            'http_request_cache_settings' => [
                'id' => 'rs-cache',
                'rules' => [[
                    'id' => 'rule-cache',
                    'description' => 'wiki assets',
                    'action' => 'set_cache_settings',
                    'expression' => '(http.host eq "' . self::HOST . '" and http.request.uri.path in '
                        . '{"/lib/exe/css.php" "/lib/exe/js.php"})',
                    'action_parameters' => ['cache' => true, 'edge_ttl' => ['mode' => 'respect_origin']],
                    'enabled' => true,
                ]],
            ],
            'apps' => [[
                'name' => 'Wiki',
                'type' => 'self_hosted',
                'domain' => self::HOST,
                'aud' => self::APP_AUD,
                'policies' => [['decision' => 'allow']],
            ]],
            'widget' => null, // the Turnstile widget, as Cloudflare returns it
            'org' => ['auth_domain' => 'team.cloudflareaccess.com'],
            // one of each kind: an identity provider, email one-time PIN, Cloudflare account members
            'idps' => [
                ['id' => 'idp-okta', 'name' => 'Company login', 'type' => 'okta'],
                ['id' => 'idp-otp', 'name' => '', 'type' => 'onetimepin'],
                ['id' => 'idp-cf', 'name' => 'Cloudflare account members', 'type' => 'cloudflare'],
            ],
        ];
    }

    /**
     * @return CloudflareApi the fake Cloudflare API
     */
    protected function fakeApi(): CloudflareApi
    {
        return new CloudflareApi('', function ($method, $path, $body) {
            $this->sent[] = [$method, $path, $body];
            $path = explode('?', $path, 2)[0];
            $ok = fn($result) => ['success' => true, 'result' => $result];
            $notFound = [
                'success' => false,
                '__status' => 404,
                'errors' => [['code' => 10003, 'message' => 'not found']],
            ];
            $z = '/zones/' . self::ZONE;
            $a = '/accounts/' . self::ACCOUNT;
            if ($method === 'GET') {
                foreach ($this->failing as $suffix) {
                    if (str_ends_with($path, $suffix)) {
                        return [
                            'success' => false,
                            '__status' => 500,
                            'errors' => [['code' => 7, 'message' => 'down']],
                        ];
                    }
                }
                if ($this->failApps && str_ends_with($path, '/access/apps')) {
                    return ['success' => false, '__status' => 500, 'errors' => [['code' => 1, 'message' => 'boom']]];
                }
                if (str_starts_with($path, "$a/challenges/widgets/")) {
                    return $this->cf['widget'] ? $ok($this->cf['widget']) : $notFound;
                }
                return match ($path) {
                    "$z/settings" => $ok($this->cf['settings']),
                    "$z/rulesets/phases/http_config_settings/entrypoint" =>
                        $this->cf['http_config_settings'] ? $ok($this->cf['http_config_settings']) : $notFound,
                    "$z/rulesets/phases/http_request_cache_settings/entrypoint" =>
                        $this->cf['http_request_cache_settings']
                            ? $ok($this->cf['http_request_cache_settings'])
                            : $notFound,
                    "$a/access/apps" => $ok($this->cf['apps']),
                    "$a/access/organizations" => $ok($this->cf['org']),
                    "$a/access/identity_providers" => $ok($this->cf['idps']),
                    default => $notFound,
                };
            }
            return $ok([]);
        });
    }
}
