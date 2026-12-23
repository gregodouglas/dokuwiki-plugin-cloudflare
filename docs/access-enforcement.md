[← Cloudflare](../README.md)

# Refuse requests that bypass Access

> [!CAUTION]
> Allowing only Cloudflare's IP addresses at your server isn't enough. **Every Cloudflare customer's traffic comes from those addresses.** Only the Access token proves a request passed _your_ Access application.

With `access_enforce` on, every web request without a valid Access token for this application gets `403` before DokuWiki logs anyone in or does any other work. That covers pages, the API, `fetch.php`, `css.php` and `js.php`. The command line is never affected. Access **service tokens** get such a token too, so scripts that authenticate to Access keep working. A DokuWiki API token alone no longer gets in from outside.

The check runs at the `INIT_LANG_LOAD` event, the last step of DokuWiki's start-up before `auth_setup()`, so a refused request can't attempt a password, Basic-auth or cookie login. What still runs first: the configuration, the plugin and event setup, and the start of the PHP session (a refused request can receive a session cookie).

> [!NOTE]
> The complete control is to refuse these requests before PHP starts: an Access policy on every path (at the edge) or a rule in nginx. This plugin is defence in depth for the case where one of those is missing.

**Switching it on.** Use **Admin → Cloudflare**, row _Refuse requests that bypass Access_. Apply is offered only when the page itself came through Access with a token that validates under the current settings, so the switch can't lock everyone out. Setting it in the Configuration Manager also works, but skips that check. If the team domain or AUD is empty, nothing is refused.

**Locked out?** On the server:

```sh
php bin/plugin.php cloudflare enforce-off
```

- Paths covered by an Access **Bypass** policy carry no token, so they're refused too.
- Refusals go to DokuWiki's error log and to the security plugin's audit log (`access_enforced`), once an hour per address and reason.
- **Defence in depth:** this works at the application level. To stop other Cloudflare traffic at the TLS level too, use [Authenticated Origin Pulls](https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/) with a certificate of your own (not Cloudflare's shared one), or a [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/), so the origin has no public port.
