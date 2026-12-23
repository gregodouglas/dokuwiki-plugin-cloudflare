<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\cloudflare\CloudflareApi;

/**
 * What every part of the settings check shares: the plugin, the API client, the
 * kind of request, the host and IDs from the settings, and the memoized API state
 *
 * @license MIT
 */
class Context
{
    /** @var array<string, mixed> memoized API state (only ever complete, successful answers) */
    public array $state = [];

    /**
     * @param PluginInterface $plugin for settings and language strings
     * @param CloudflareApi|null $api null when no API token is configured
     * @param bool $isWebRequest false on the CLI: request-dependent checks are skipped
     */
    public function __construct(
        public readonly PluginInterface $plugin,
        public readonly ?CloudflareApi $api = null,
        public readonly bool $isWebRequest = true
    ) {
    }

    /**
     * @return string the wiki's host name
     */
    public function hostname(): string
    {
        $host = trim((string)$this->plugin->getConf('hostname'));
        return $host !== '' ? strtolower($host) : strtolower((string)parse_url(DOKU_URL, PHP_URL_HOST));
    }

    /**
     * The API client; fails closed (as requireZone() does) when no token is configured
     *
     * @return CloudflareApi
     * @throws \RuntimeException
     */
    public function api(): CloudflareApi
    {
        if (!$this->api) throw new \RuntimeException($this->lang('note_token'));
        return $this->api;
    }

    /**
     * @return string
     */
    public function zoneId(): string
    {
        return trim((string)$this->plugin->getConf('zone_id'));
    }

    /**
     * @return string
     */
    public function accountId(): string
    {
        return trim((string)$this->plugin->getConf('account_id'));
    }

    /**
     * @throws \RuntimeException
     */
    public function requireZone(): void
    {
        if (!$this->api) throw new \RuntimeException($this->lang('note_token'));
        if (!$this->zoneId()) throw new \RuntimeException($this->lang('note_zone'));
        $this->safeHostname();
        // on the command line without baseurl, the "host" is the server's own name: never act on that
        if (!str_contains($this->hostname(), '.')) throw new \RuntimeException($this->lang('note_hostname'));
    }

    /**
     * The host name, for use inside a rule expression
     *
     * @return string
     * @throws \RuntimeException when it is not a plain host name (it would end up in the expression)
     */
    public function safeHostname(): string
    {
        $host = $this->hostname();
        if (!preg_match('/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/', $host)) {
            throw new \RuntimeException($this->lang('note_hostname_invalid'));
        }
        return $host;
    }

    /**
     * @param mixed $value
     * @return string
     */
    public function onoff(mixed $value): string
    {
        return $value ? 'on' : 'off';
    }

    /**
     * @param string $key
     * @param mixed ...$args
     * @return string
     */
    public function lang(string $key, ...$args): string
    {
        $str = $this->plugin->getLang($key);
        if ($str === '') $str = $key;
        return $args ? vsprintf($str, $args) : $str;
    }
}
