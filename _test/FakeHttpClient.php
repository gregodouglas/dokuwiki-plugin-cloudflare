<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\HTTP\DokuHTTPClient;

/**
 * An HTTP client that answers every request with a prepared status and body, and remembers what it was asked
 */
class FakeHttpClient extends DokuHTTPClient
{
    /** @var string the status the fake server answers with (a string, like DokuHTTPClient's) */
    public string $answerStatus = '200';

    /** @var string|false the body the fake server answers with, false for no answer */
    public $answerBody = false;

    /** @var string the URL of the last request */
    public string $requested = '';

    /** @var array<string, string>|null the data of the last POST */
    public ?array $posted = null;

    /** @var string the body and method of the last sendRequest() */
    public string $sentData = '';
    public string $sentMethod = '';

    /** @var string the error text sendRequest() leaves behind */
    public string $answerError = '';

    /**
     * @param string $status
     * @param string|false $body
     */
    public function __construct(string $status = '200', $body = false)
    {
        parent::__construct();
        $this->answerStatus = $status;
        $this->answerBody = $body;
    }

    /**
     * @param string $url
     * @param bool $sloppy304
     * @return string|false
     */
    public function get($url, $sloppy304 = false)
    {
        $this->requested = $url;
        $this->status = $this->answerStatus;
        return $this->answerBody;
    }

    /**
     * @param string $url
     * @param array<string, string> $data
     * @param array<string, string> $headers
     * @return string|false
     */
    public function post($url, $data, $headers = [])
    {
        $this->requested = $url;
        $this->posted = $data;
        $this->status = $this->answerStatus;
        return $this->answerBody;
    }

    /**
     * @param string $url
     * @param string|array<string, string> $data
     * @param string $method
     * @return bool
     */
    public function sendRequest($url, $data = '', $method = 'GET')
    {
        $this->requested = $url;
        $this->sentData = is_array($data) ? (string)json_encode($data) : $data;
        $this->sentMethod = $method;
        $this->status = $this->answerStatus;
        $this->resp_body = (string)$this->answerBody;
        $this->error = $this->answerError;
        return $this->answerBody !== false;
    }
}
