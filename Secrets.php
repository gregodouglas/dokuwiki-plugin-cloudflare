<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\Extension\PluginInterface;

/**
 * Where this plugin's secrets come from
 *
 * With the security plugin installed, its secrets helper decides: environment variable
 * (DOKUWIKI_CLOUDFLARE_APITOKEN), then a file outside the web root, then the configuration.
 * Without it: the configuration ($conf['plugin']['cloudflare'][...] in local.protected.php).
 *
 * @license MIT
 */
class Secrets
{
    /**
     * @param PluginInterface $plugin this plugin (any component)
     * @param string $key apitoken | turnstile_secret
     * @return string empty when not set
     */
    public static function get(PluginInterface $plugin, string $key): string
    {
        $helper = plugin_isdisabled('security') ? null : plugin_load('helper', 'security');
        if (is_object($helper) && method_exists($helper, 'secret')) {
            return (string)$helper->secret('cloudflare.' . $key);
        }
        return trim((string)$plugin->getConf($key, ''));
    }
}
