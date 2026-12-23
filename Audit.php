<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\Extension\PluginInterface;
use dokuwiki\plugin\cloudflare\Audit\AccessChecks;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Audit\CloudflareChecks;
use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiChecks;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiConfig;
use dokuwiki\plugin\cloudflare\Audit\TurnstileChecks;

/**
 * Checks DokuWiki and Cloudflare against the recommended setup, and fixes items on request
 *
 * This class runs the checks and Apply; the checks themselves live in the Audit\ folder,
 * one class per group (DokuWiki, Cloudflare zone, Access, Turnstile). Cloudflare changes
 * are scoped to the wiki's host name (see Audit\CloudflareChecks). Every change is recorded
 * by Audit\ChangeLog.
 *
 * @license MIT
 */
class Audit
{
    /** @var string[] the check IDs apply() knows how to fix */
    protected const APPLICABLE = [
        'dw.securecookie',
        'dw.compress',
        'dw.sso',
        'dw.access_enforce',
        'cf.ssl',
        'cf.email_obfuscation',
        'cf.rocket_loader',
        'cf.cache_assets',
        'access.app',
        'turnstile.enabled',
    ];

    protected Context $context;
    protected DokuWikiConfig $config;
    protected DokuWikiChecks $dokuwiki;
    protected CloudflareChecks $cloudflare;
    protected AccessChecks $access;
    protected TurnstileChecks $turnstile;

    /**
     * @param PluginInterface $plugin for settings and language strings
     * @param CloudflareApi|null $api null when no API token is configured
     * @param bool $isWebRequest false on the CLI: request-dependent checks are skipped
     */
    public function __construct(
        protected PluginInterface $plugin,
        protected ?CloudflareApi $api = null,
        protected bool $isWebRequest = true
    ) {
        $this->context = new Context($plugin, $api, $isWebRequest);
        $this->config = new DokuWikiConfig($this->context);
        $this->dokuwiki = new DokuWikiChecks($this->context, $this->config);
        $this->cloudflare = new CloudflareChecks($this->context);
        $this->access = new AccessChecks($this->context, $this->config);
        $this->turnstile = new TurnstileChecks($this->context, $this->access);
    }

    /**
     * Create an Audit with the configured API token (if any)
     *
     * @param PluginInterface $plugin
     * @param bool $isWebRequest
     * @return self
     */
    public static function fromConfig(PluginInterface $plugin, bool $isWebRequest = true): self
    {
        $token = Secrets::get($plugin, 'apitoken');
        $api = $token !== '' ? new CloudflareApi($token) : null;
        return new self($plugin, $api, $isWebRequest);
    }

    /**
     * @return string the wiki's host name
     */
    public function hostname(): string
    {
        return $this->context->hostname();
    }

    /**
     * @return CloudflareApi|null
     */
    public function getApi(): ?CloudflareApi
    {
        return $this->api;
    }

    /**
     * Run all checks
     *
     * @return Check[]
     */
    public function run(): array
    {
        $checks = $this->dokuwiki->checks();

        if (!$this->api) {
            $checks[] = new Check(
                'cf.token',
                'cloudflare',
                $this->context->lang('val_notset'),
                '',
                Check::INFO,
                false,
                $this->context->lang('note_token')
            );
            // Turnstile can still be judged from the request (Access token present or not)
            return array_merge($checks, $this->turnstile->checks());
        }
        if (!$this->context->zoneId()) {
            $checks[] = new Check(
                'cf.zone',
                'cloudflare',
                $this->context->lang('val_notset'),
                '',
                Check::WARN,
                false,
                $this->context->lang('note_zone')
            );
        } else {
            $checks = array_merge($checks, $this->guard('cf.api', fn() => $this->cloudflare->checks()));
        }
        if (!$this->context->accountId()) {
            $checks[] = new Check(
                'access.account',
                'access',
                $this->context->lang('val_notset'),
                '',
                Check::INFO,
                false,
                $this->context->lang('note_account')
            );
        } else {
            $checks = array_merge($checks, $this->guard('access.api', fn() => $this->access->checks()));
        }
        $checks = array_merge($checks, $this->guard('turnstile.api', fn() => $this->turnstile->checks()));
        return $checks;
    }

    /**
     * Is the wiki behind Cloudflare Access?
     *
     * @return string|null 'app', 'request', 'bypass' or null: see AccessChecks::accessProtection()
     */
    public function accessProtection(): ?string
    {
        return $this->access->accessProtection();
    }

    /**
     * @return bool Turnstile is pointless here because Access gates the whole site
     */
    public function turnstileRedundant(): bool
    {
        return $this->turnstile->redundant();
    }

    /**
     * Run a group of checks, turning an API failure into one error line
     *
     * @param string $id
     * @param callable $fn
     * @return Check[]
     */
    protected function guard(string $id, callable $fn): array
    {
        try {
            return $fn();
        } catch (ApiException $e) {
            return [new Check($id, 'cloudflare', '', '', Check::ERROR, false, $e->getMessage())];
        }
    }

    // region Apply

    /**
     * Fix one check
     *
     * @param string $id check ID
     * @return string what was done
     * @throws \Exception
     */
    public function apply(string $id): string
    {
        if (!$this->isApplicable($id)) {
            throw new \InvalidArgumentException('Nothing to apply for ' . $id);
        }
        // never build Cloudflare rules from a host name that isn't one
        if (str_starts_with($id, 'cf.') || str_starts_with($id, 'access.')) $this->context->requireZone();
        // the POST names the id, the plugin decides: only what the check reports as fixable right now
        $this->requireFixable($id);

        $done = match ($id) {
            'dw.securecookie' => $this->config->set('securecookie', 1),
            'dw.compress' => $this->config->set('compress', 1),
            'dw.sso' => $this->config->set('plugin____cloudflare____sso', 1),
            'dw.access_enforce' => $this->dokuwiki->applyEnforce(),
            'cf.ssl' => $this->cloudflare->setHostConfig('ssl', 'strict'),
            'cf.email_obfuscation' => $this->cloudflare->setHostConfig('email_obfuscation', false),
            'cf.rocket_loader' => $this->cloudflare->setHostConfig('rocket_loader', false),
            'cf.cache_assets' => $this->cloudflare->addAssetCacheRule($this->docBase()),
            'access.app' => $this->access->applyAccessApp(),
            'turnstile.enabled' => $this->config->set(
                'plugin____cloudflare____turnstile',
                $this->turnstileRedundant() ? 0 : 1
            ),
            default => throw new \InvalidArgumentException('Nothing to apply for ' . $id),
        };
        ChangeLog::record($id, $done);
        return $done;
    }

    /**
     * @param string $id
     * @return bool apply() knows how to fix this check
     */
    protected function isApplicable(string $id): bool
    {
        return in_array($id, self::APPLICABLE, true);
    }

    /**
     * Refuse unless the check currently reports this ID as fixable
     *
     * @param string $id
     * @throws \RuntimeException
     */
    protected function requireFixable(string $id): void
    {
        foreach ($this->run() as $check) {
            if ($check->id === $id && $check->fixable) return;
        }
        throw new \RuntimeException(
            sprintf($this->context->lang('apply_notfixable'), Check::label($this->plugin, $id))
        );
    }

    /**
     * Switch off access_enforce (from the command line, when it locked everybody out)
     *
     * @return string
     * @throws \Exception
     */
    public function disableEnforce(): string
    {
        $done = $this->config->set('plugin____cloudflare____access_enforce', 0);
        ChangeLog::record('dw.access_enforce', $done);
        return $done;
    }

    /**
     * Purge this host from the Cloudflare cache
     *
     * @return string
     * @throws ApiException
     */
    public function purge(): string
    {
        $this->cloudflare->purge();
        ChangeLog::record('purge', 'purged ' . $this->hostname());
        return $this->context->lang('purged', $this->hostname());
    }

    /**
     * @return string DokuWiki's base path as configured (a seam for tests)
     */
    protected function docBase(): string
    {
        return DOKU_BASE;
    }

    // endregion
}
