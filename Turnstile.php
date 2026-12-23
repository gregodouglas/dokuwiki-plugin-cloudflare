<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\HTTP\DokuHTTPClient;
use dokuwiki\Logger;

/**
 * Cloudflare Turnstile widget and server-side check
 *
 * @license MIT
 */
class Turnstile
{
    public const SITEVERIFY = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
    public const SCRIPT = 'https://challenges.cloudflare.com/turnstile/v0/api.js';

    /** @var string Cloudflare's documented test secrets start like this; they report the host example.com */
    protected const TEST_SECRET_PREFIX = '/^[123]x0{30,}AA$/';

    /** @var callable|null fn(array $post): ?string, replaces the HTTP call (tests) */
    protected $transport;

    /** @var bool the last check failed because Cloudflare gave no answer, not because of the visitor */
    protected bool $unanswered = false;

    /**
     * @param string $secret the widget's secret key
     * @param callable|null $transport replaces the HTTP call
     */
    public function __construct(protected string $secret, ?callable $transport = null)
    {
        $this->transport = $transport;
    }

    /**
     * The widget markup
     *
     * @param string $sitekey
     * @param string $action reported back in the verification, checked server side
     * @return string
     */
    public static function widgetHtml(string $sitekey, string $action): string
    {
        return '<div class="plugin_cloudflare_turnstile">'
            . '<div class="cf-turnstile" data-sitekey="' . hsc($sitekey) . '" data-action="' . hsc($action) . '"'
            . ' data-response-field-name="cf-turnstile-response"></div>'
            . '<script src="' . self::SCRIPT . '" async defer></script>'
            . '</div>';
    }

    /**
     * @return string this wiki's host name
     */
    public static function hostname(): string
    {
        return (string)parse_url(DOKU_URL, PHP_URL_HOST);
    }

    /**
     * The HTTP client for asking Cloudflare (replaced in tests)
     *
     * @return DokuHTTPClient
     */
    protected function httpClient(): DokuHTTPClient
    {
        return new DokuHTTPClient();
    }

    /**
     * @return bool the last check failed because Cloudflare gave no answer
     */
    public function isUnanswered(): bool
    {
        return $this->unanswered;
    }

    /**
     * Check a widget response with Cloudflare
     *
     * @param string $response the cf-turnstile-response form value
     * @param string $remoteip the client IP
     * @param string $action expected widget action ('' to skip the check)
     * @param string $hostname expected host name ('' to skip the check)
     * @return bool
     */
    public function verify(string $response, string $remoteip = '', string $action = '', string $hostname = ''): bool
    {
        $this->unanswered = false;
        if ($response === '' || strlen($response) > 2048 || $this->secret === '') return false;

        $post = ['secret' => $this->secret, 'response' => $response];
        if ($remoteip !== '') $post['remoteip'] = $remoteip;

        if ($this->transport) {
            $body = ($this->transport)($post);
        } else {
            $http = $this->httpClient();
            $http->timeout = 10;
            $http->debug = false; // never echo the request (it contains the secret), even with allowdebug
            $http->max_redirect = 0;
            $body = $http->post(self::SITEVERIFY, $post);
        }
        $result = is_string($body) ? json_decode($body, true) : null;
        if (!is_array($result)) {
            Logger::error('cloudflare: Turnstile verification failed: no answer from Cloudflare');
            $this->unanswered = true;
            return false;
        }
        if (empty($result['success'])) {
            Logger::debug('cloudflare: Turnstile rejected', $result['error-codes'] ?? []);
            return false;
        }
        if ($action !== '' && isset($result['action']) && $result['action'] !== '' && $result['action'] !== $action) {
            return false;
        }
        $allowedHosts = [$hostname];
        if (preg_match(self::TEST_SECRET_PREFIX, $this->secret)) $allowedHosts[] = 'example.com';
        if ($hostname !== '' && isset($result['hostname']) && !in_array($result['hostname'], $allowedHosts, true)) {
            return false;
        }
        return true;
    }
}
