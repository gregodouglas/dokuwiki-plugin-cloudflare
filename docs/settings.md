[← Cloudflare](../README.md)

# Settings and secrets

## Settings

All of them are in **Admin → Configuration Settings → Cloudflare**.

| Setting             | Default                    | Meaning                                                                              |
| ------------------- | -------------------------- | ------------------------------------------------------------------------------------ |
| `sso`               | off                        | Log in the user whose email matches the Access identity.                             |
| `access_team`       | _empty_                    | Access team name (`yourteam`) or domain (`yourteam.cloudflareaccess.com`).           |
| `access_aud`        | _empty_                    | The Access application's AUD tag (several: comma-separated).                         |
| `sso_logout`        | on                         | Logging out also ends the Access session.                                            |
| `frame_protection`  | on                         | While SSO is on, forbid framing by other sites.                                      |
| `access_enforce`    | off                        | Refuse every request without a valid Access token. Switch it on from the admin page. |
| `zone_id`           | _empty_                    | Cloudflare zone ID.                                                                  |
| `account_id`        | _empty_                    | Cloudflare account ID (Access and Turnstile checks).                                 |
| `hostname`          | _empty_                    | The wiki's host name (empty: taken from the wiki URL).                               |
| `turnstile`         | off                        | Turnstile on the forms below.                                                        |
| `turnstile_sitekey` | _empty_                    | Turnstile site key.                                                                  |
| `turnstile_forms`   | login, register, resendpwd | Forms to protect (also: `edit` for anonymous edits).                                 |

## With and without the security plugin

The plugin works on its own. With the [security plugin](https://github.com/gregodouglas/dokuwiki-plugin-security) beside it, more is recorded and guessing passwords has a limit:

|                                        | With the security plugin                            | Without it                    |
| -------------------------------------- | --------------------------------------------------- | ----------------------------- |
| **Access sign-ons**                    | In the audit log, refused ones as well              | Not recorded                  |
| **Requests enforcement refuses**       | In the audit log and in DokuWiki's error log        | In DokuWiki's error log       |
| **Guessing passwords**                 | An address is blocked after repeated failures       | No limit: DokuWiki has none   |
| **The API token and Turnstile secret** | Can live in the environment or outside the web root | In `conf/local.protected.php` |

## Secrets

The API token and the Turnstile secret are never Configuration Manager settings, so the Configuration Manager can't show or rewrite them.

**With the [security plugin](https://github.com/gregodouglas/dokuwiki-plugin-security)** (recommended), keep them outside the wiki folder. They're read in this order:

1. an environment variable: `DOKUWIKI_CLOUDFLARE_APITOKEN`, `DOKUWIKI_CLOUDFLARE_TURNSTILE_SECRET` (e.g. `env[…]` in the PHP-FPM pool);
2. a file outside the web root: `cloudflare.apitoken`, `cloudflare.turnstile_secret` in the security plugin's secrets folder;
3. the configuration (below).

Check where a secret comes from with `php bin/plugin.php security secrets cloudflare.apitoken`.

**Without it**, put them in `conf/local.protected.php`:

```php
<?php
$conf['plugin']['cloudflare']['apitoken'] = '...';          // Cloudflare API token (optional)
$conf['plugin']['cloudflare']['turnstile_secret'] = '...';  // only if you use Turnstile
```
