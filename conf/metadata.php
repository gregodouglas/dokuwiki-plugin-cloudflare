<?php

/**
 * Configuration metadata for the cloudflare plugin
 *
 * apitoken and turnstile_secret deliberately have no entry: set them in
 * conf/local.protected.php (see conf/default.php).
 */

$meta['sso'] = ['onoff'];
$meta['access_team'] = ['string', '_pattern' => '/^([a-z0-9][a-z0-9-]*(\.cloudflareaccess\.com)?)?$/i'];
$meta['access_aud'] = ['string', '_pattern' => '/^([a-f0-9]{20,}(\s*,\s*[a-f0-9]{20,})*)?$/i'];
$meta['sso_logout'] = ['onoff'];
$meta['frame_protection'] = ['onoff'];
$meta['access_enforce'] = ['onoff'];

$meta['zone_id'] = ['string', '_pattern' => '/^[a-f0-9]{0,32}$/i'];
$meta['account_id'] = ['string', '_pattern' => '/^[a-f0-9]{0,32}$/i'];
$meta['hostname'] = ['string', '_pattern' => '/^[a-z0-9.-]*$/i'];

$meta['turnstile'] = ['onoff'];
$meta['turnstile_sitekey'] = ['string', '_pattern' => '/^[A-Za-z0-9_-]*$/'];
$meta['turnstile_forms'] = ['multicheckbox', '_choices' => ['login', 'register', 'resendpwd', 'edit']];
