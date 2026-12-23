<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\plugin\cloudflare\ApiException;
use dokuwiki\plugin\cloudflare\Check;
use dokuwiki\plugin\cloudflare\Secrets;

/**
 * The Turnstile side of the settings check: on or off depending on Access, keys, widget
 *
 * @license MIT
 */
class TurnstileChecks
{
    /**
     * @param Context $context
     * @param AccessChecks $access tells whether Access already gates the site
     */
    public function __construct(protected Context $context, protected AccessChecks $access)
    {
    }

    /**
     * @return bool Turnstile is pointless here because Access gates the whole site
     */
    public function redundant(): bool
    {
        return in_array($this->access->accessProtection(), ['app', 'request'], true);
    }

    /**
     * @return Check[]
     * @throws ApiException
     */
    public function checks(): array
    {
        $ctx = $this->context;
        $on = (bool)$ctx->plugin->getConf('turnstile');
        $sitekey = trim((string)$ctx->plugin->getConf('turnstile_sitekey'));
        $secret = Secrets::get($ctx->plugin, 'turnstile_secret');
        $hasKeys = $sitekey !== '' && $secret !== '';

        // behind Access: recommend off, warn if on
        if ($this->redundant()) {
            return [new Check(
                'turnstile.enabled',
                'turnstile',
                $ctx->onoff($on),
                $ctx->onoff(0),
                $on ? Check::WARN : Check::OK,
                $on,
                $ctx->lang('note_turnstile_redundant', $ctx->lang('prot_' . $this->access->accessProtection()))
            )];
        }

        // without the API and outside a web request, there is no way to tell whether Access is in front
        $protection = $this->access->accessProtection();
        $unknown = $protection === null
            && ($this->access->protectionUnknown() || (!$ctx->isWebRequest && (!$ctx->api || !$ctx->accountId())));
        $note = match (true) {
            $unknown => $ctx->lang('note_turnstile_unknown'),
            $protection === 'bypass' => $ctx->lang('note_turnstile_bypass'),
            default => $ctx->lang('note_turnstile_public'),
        };
        $checks = [new Check(
            'turnstile.enabled',
            'turnstile',
            $ctx->onoff($on),
            $unknown ? '' : $ctx->onoff(1),
            $on ? Check::OK : Check::INFO,
            !$on && $hasKeys && !$this->access->protectionUnknown(),
            $on ? '' : $note . ($hasKeys ? '' : ' ' . $ctx->lang('note_turnstile_keys'))
        )];
        if (!$on) return $checks;

        if (!$hasKeys) {
            $checks[] = new Check(
                'turnstile.widget',
                'turnstile',
                $ctx->lang('val_notset'),
                '',
                Check::ERROR,
                false,
                $ctx->lang('note_turnstile_keys')
            );
            return $checks;
        }
        if (!$ctx->api || !$ctx->accountId()) return $checks; // can't look the widget up

        $path = '/accounts/' . $ctx->accountId() . '/challenges/widgets/' . rawurlencode($sitekey);
        $widget = $ctx->api()->getOrNull($path);
        if (!$widget) {
            $checks[] = new Check('turnstile.widget', 'turnstile', $ctx->lang('val_none'), $sitekey, Check::ERROR);
            return $checks;
        }
        $domains = array_map(strtolower(...), $widget['domains'] ?? []);
        $host = $ctx->hostname();
        $covered = false;
        foreach ($domains as $d) {
            if ($host === $d || str_ends_with($host, '.' . $d)) $covered = true;
        }
        $checks[] = new Check(
            'turnstile.widget',
            'turnstile',
            ($widget['name'] ?? $sitekey) . ': ' . implode(', ', $domains),
            $host,
            $covered ? Check::OK : Check::WARN
        );
        return $checks;
    }
}
