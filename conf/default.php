<?php

/**
 * Default settings for the cloudflare plugin
 *
 * Secrets are not settings here: put them in conf/local.protected.php so the
 * configuration manager never shows or rewrites them:
 *   $conf['plugin']['cloudflare']['apitoken'] = '...';          // Cloudflare API token
 *   $conf['plugin']['cloudflare']['turnstile_secret'] = '...';  // Turnstile secret key
 * With the security plugin, an environment variable or a secrets file wins (see Secrets.php).
 */

// Cloudflare Access single sign-on
$conf['sso'] = 0;
$conf['access_team'] = '';
$conf['access_aud'] = '';
$conf['sso_logout'] = 1;
$conf['frame_protection'] = 1;
$conf['access_enforce'] = 0;

// Cloudflare API (settings check, cache purge)
$conf['zone_id'] = '';
$conf['account_id'] = '';
$conf['hostname'] = '';

// Turnstile
$conf['turnstile'] = 0;
$conf['turnstile_sitekey'] = '';
$conf['turnstile_forms'] = 'login,register,resendpwd';
