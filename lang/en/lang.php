<?php

/**
 * English strings for the cloudflare plugin
 */

$lang['menu'] = 'Cloudflare';

// admin page
$lang['summary'] = 'Host: %s · API token: %s';
$lang['token_set'] = 'set';
$lang['token_notset'] = 'not set (Cloudflare checks skipped)';
$lang['grp_access'] = 'Access single sign-on';
$lang['grp_cloudflare'] = 'Cloudflare (this host)';
$lang['grp_dokuwiki'] = 'DokuWiki';
$lang['grp_turnstile'] = 'Turnstile';
$lang['grp_purge'] = 'Cache';
$lang['grp_changes'] = 'Recent changes by this plugin';
$lang['col_setting'] = 'Setting';
$lang['col_current'] = 'Current';
$lang['col_recommended'] = 'Recommended';
$lang['col_status'] = 'Status';
$lang['col_action'] = '';
$lang['status_ok'] = 'OK';
$lang['status_warn'] = 'Change';
$lang['status_info'] = 'Optional';
$lang['status_error'] = 'Problem';
$lang['btn_apply'] = 'Apply';
$lang['btn_purge'] = 'Purge cache';
$lang['purge_intro'] = 'Removes everything Cloudflare has cached for %s. Not needed after a theme or setting change: the cached CSS and JavaScript URLs change on their own.';
$lang['purge_needs'] = 'The button for it appears here once the API token and the zone ID are set.';
$lang['purged'] = 'Cloudflare cache purged for %s.';
$lang['nochanges'] = 'None yet.';
$lang['apply_ok'] = '%s: %s';
$lang['apply_fail'] = 'Not applied: %s';
$lang['apply_notfixable'] = '"%s" has nothing to change right now, or can\'t be changed from here.';
$lang['turnstile_greyed'] = 'Cloudflare Access protects this site, so every visitor has already signed in: Turnstile would add nothing. It becomes available if the site is opened up (no Access app, or one with a Bypass policy).';
$lang['conflocked'] = 'The configuration file is locked (not writable).';
$lang['confprotected'] = '%s is set in conf/local.protected.php; change it there.';

$lang['mail_in_use'] = 'This email address already belongs to another user. With Cloudflare Access sign-on, every email may only belong to one user.';

// Turnstile
$lang['turnstile_failed'] = 'The security check (Cloudflare Turnstile) was not passed. Please try again.';
$lang['turnstile_unanswered'] = 'Cloudflare doesn\'t answer, so its security check (Turnstile) can\'t be done. It isn\'t you: please try again in a few minutes.';

// check labels
$lang['chk_cf_token'] = 'Cloudflare API token';
$lang['chk_cf_zone'] = 'Cloudflare zone ID';
$lang['chk_cf_api'] = 'Cloudflare API';
$lang['chk_access_account'] = 'Cloudflare account ID';
$lang['chk_access_api'] = 'Access API';
$lang['chk_turnstile_api'] = 'Turnstile API';
$lang['chk_dw_https'] = 'Wiki URL uses HTTPS';
$lang['chk_dw_clientip'] = 'Real visitor IP reaches DokuWiki';
$lang['chk_dw_securecookie'] = 'Secure cookies (securecookie)';
$lang['chk_dw_compress'] = 'Compact CSS and JavaScript (compress)';
$lang['chk_dw_sso'] = 'Access single sign-on';
$lang['chk_dw_ssotoken'] = 'Access token on this request';
$lang['chk_dw_access_enforce'] = 'Refuse requests that bypass Access';
$lang['chk_cf_ssl'] = 'SSL/TLS mode to origin';
$lang['chk_cf_email_obfuscation'] = 'Email obfuscation';
$lang['chk_cf_rocket_loader'] = 'Rocket Loader';
$lang['chk_cf_min_tls_version'] = 'Minimum TLS version';
$lang['chk_cf_always_use_https'] = 'Always Use HTTPS';
$lang['chk_cf_http3'] = 'HTTP/3';
$lang['chk_cf_cache_assets'] = 'Edge cache for css.php / js.php';
$lang['chk_cf_cache_html'] = 'Rules that could cache wiki pages (best effort)';
$lang['chk_access_app'] = 'Access application for this host';
$lang['chk_access_login_methods'] = 'Login methods that reach the wiki';
$lang['chk_turnstile_enabled'] = 'Turnstile';
$lang['chk_turnstile_widget'] = 'Turnstile widget';

// values
$lang['val_notset'] = 'not set';
$lang['val_none'] = 'none';
$lang['val_nocf'] = 'request did not come through Cloudflare';
$lang['val_notoken'] = 'none';
$lang['val_validtoken'] = 'valid (%s)';
$lang['val_rule'] = 'rule "%s"';
$lang['val_cacherule'] = 'cache rule, respect origin TTL';
$lang['val_strong_idp'] = 'only your identity provider with MFA';
$lang['val_appinsettings'] = 'its AUD and team in the plugin settings';
$lang['src_zone'] = 'zone default';
$lang['src_rule'] = 'host rule';
$lang['prot_app'] = 'an Access application covers this host';
$lang['prot_request'] = 'this request came through Access';

// notes
$lang['note_token'] = 'Set a Cloudflare API token to check and fix the Cloudflare side: $conf[\'plugin\'][\'cloudflare\'][\'apitoken\'] in conf/local.protected.php, or with the security plugin the env var DOKUWIKI_CLOUDFLARE_APITOKEN or a secrets file (the permissions it needs: docs/settings-check.md in the plugin\'s folder).';
$lang['note_hostname'] = 'The wiki\'s host name is unknown (no dot in it). Set the plugin\'s hostname setting, or DokuWiki\'s baseurl, before changing Cloudflare.';
$lang['note_hostname_invalid'] = 'The wiki\'s host name contains characters that don\'t belong in a host name, so it will not be put into a Cloudflare rule. Check the plugin\'s hostname setting and DokuWiki\'s baseurl.';
$lang['note_basepath'] = 'DokuWiki\'s base path contains a quote, backslash or control character, so it will not be put into a Cloudflare rule.';
$lang['note_zone'] = 'Set the zone ID in the plugin settings.';
$lang['note_account'] = 'Set the account ID in the plugin settings to check Access and Turnstile.';
$lang['note_clientip'] = 'DokuWiki sees Cloudflare\'s address instead of the visitor\'s: logs, edits and IP-based ACLs are wrong. Restore the real IP in the web server (nginx real_ip / Apache mod_remoteip with Cloudflare\'s ranges).';
$lang['note_notoken'] = 'SSO is configured but this request has no Access token: the site may not be behind Access.';
$lang['note_badtoken'] = 'Check the team domain and AUD settings.';
$lang['note_enforce_off'] = 'Requests that reach this server without passing Access are served. Allowing only Cloudflare\'s IP addresses doesn\'t stop them: every Cloudflare customer\'s traffic comes from those addresses. This request\'s Access token validates, so switching it on is safe. For defence in depth, also use Authenticated Origin Pulls with a certificate of your own (not Cloudflare\'s shared one) or a Cloudflare Tunnel.';
$lang['note_enforce_notoken'] = 'Can only be switched on from a request that came through Access with a valid token (open this page through Access), so it can\'t lock everybody out.';
$lang['note_enforce_web'] = 'Switch it on from Admin → Cloudflare in the browser: the page checks that your own Access token validates first.';
$lang['note_enforce_unconfigured'] = 'Needs the Access team domain and AUD. Without them nothing is refused.';
$lang['note_sso_unconfigured'] = 'SSO is on but the team domain or AUD is missing, so nobody is logged in by Access.';
$lang['note_zonewide'] = 'Zone-wide setting: affects every site on the zone, so the plugin only reports it.';
$lang['note_always_https'] = 'Zone-wide setting, only reported. Off is fine if the origin redirects HTTP to HTTPS itself.';
$lang['note_cache_html'] = 'These rules make whole pages cacheable. Wiki pages differ per user and per ACL, so one user\'s page could be served to another. Restrict them to static paths. This check reads cache rules only (not Page Rules or Workers) and can miss complex expressions.';
$lang['note_login_methods_weak'] = 'Email one-time PIN can reach the wiki. With single sign-on, anyone who can read the mailbox of a wiki user, admins included, is logged in as that user, without your identity provider\'s MFA or conditional access. In Cloudflare Zero Trust, limit this app to your identity provider (Login methods), or require that login method in its allow policy.';
$lang['note_login_methods_several'] = 'With single sign-on, every login method here is a way into the matching wiki account. Make sure each one is as strong as you want admin logins to be (MFA).';
$lang['note_noapp'] = 'No Cloudflare Access application covers %s: SSO cannot work, and the site is public.';
$lang['note_turnstile_keys'] = 'Needs the site key (plugin settings) and the secret key ($conf[\'plugin\'][\'cloudflare\'][\'turnstile_secret\'] in conf/local.protected.php, or with the security plugin the env var DOKUWIKI_CLOUDFLARE_TURNSTILE_SECRET or a secrets file).';
$lang['note_turnstile_redundant'] = 'Not needed: %s, so every visitor has already signed in.';
$lang['note_turnstile_bypass'] = 'The Access application has a Bypass policy, so part of the site is public: Turnstile protects its forms from bots.';
$lang['note_turnstile_unknown'] = 'Can\'t tell from here whether Cloudflare Access protects the site (no API token, and the command line has no request). Turnstile is only useful if the site is public.';
$lang['note_turnstile_public'] = 'The site is public: Turnstile protects the login, register and password forms from bots.';
