<?php

use dokuwiki\plugin\cloudflare\Audit;

/**
 * The admin screen with its Audit (and so its Cloudflare API) supplied by the test
 */
class admin_plugin_cloudflare_double extends admin_plugin_cloudflare
{
    /** @var Audit|null the audit to work with, null for the configured one */
    public ?Audit $audit = null;

    protected function audit(): Audit
    {
        return $this->audit ?? parent::audit();
    }

    /**
     * @return string what html() prints
     */
    public function render(): string
    {
        ob_start();
        try {
            $this->html();
        } finally {
            $out = (string)ob_get_clean();
        }
        return $out;
    }
}
