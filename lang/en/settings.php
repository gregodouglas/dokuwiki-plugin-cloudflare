<?php

/**
 * English strings for the cloudflare plugin settings
 */

$lang['sso'] = 'Cloudflare Access single sign-on: log in the DokuWiki user whose email matches the Access identity, so users who passed Access don\'t log in again. Needs the team domain and application AUD below. <strong>Every login method your Access app accepts then becomes a way into the wiki, admins included:</strong> allow only strong ones (your identity provider with MFA, not email one-time PIN). Admin → Cloudflare shows which methods can get in.';
$lang['access_team'] = 'Zero Trust team domain, e.g. <code>yourteam.cloudflareaccess.com</code> (or just <code>yourteam</code>).';
$lang['access_aud'] = 'Application Audience (AUD) tag of the Access application that protects this wiki. Several may be given, comma separated. The admin page can fill this in from the API.';
$lang['sso_logout'] = 'On logout, also end the Cloudflare Access session (otherwise Access logs you straight back in).';

$lang['frame_protection'] = 'While SSO is on, forbid other sites from showing the wiki in a frame (<code>Content-Security-Policy: frame-ancestors \'self\'</code>). The Access cookie would otherwise log users in inside such frames (clickjacking).';
$lang['access_enforce'] = 'Refuse every web request that didn\'t come through this site\'s Access application (no valid Access token): 403 before DokuWiki does anything. Allowing only Cloudflare\'s IP addresses at the server isn\'t enough, since every Cloudflare customer\'s traffic comes from them. Needs the team domain and AUD; Access service tokens keep working. <strong>Turn it on from Admin → Cloudflare</strong>, which only offers it when this request proves the settings are right. Locked out? <code>php bin/plugin.php cloudflare enforce-off</code> on the server.';

$lang['zone_id'] = 'Cloudflare zone ID (Overview page of the domain). The API token goes in <code>conf/local.protected.php</code>, see <code>docs/settings.md</code> in the plugin\'s folder.';
$lang['account_id'] = 'Cloudflare account ID, for the Access and Turnstile checks.';
$lang['hostname'] = 'Host name of this wiki at Cloudflare. Empty: taken from the wiki URL. Cloudflare changes are limited to this host.';

$lang['turnstile'] = 'Cloudflare Turnstile on the forms below. Not useful while Cloudflare Access protects the whole site. The secret key goes in <code>conf/local.protected.php</code>.';
$lang['turnstile_sitekey'] = 'Turnstile site key.';
$lang['turnstile_forms'] = 'Forms that show Turnstile (edit: anonymous edits only).';
