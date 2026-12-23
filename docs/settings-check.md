[← Cloudflare](../README.md)

# Settings check and cache purge

## Settings check

**Admin → Cloudflare**, or `php bin/plugin.php cloudflare check` (exit code 2 when something should change).

| Check                                                       | Recommended                                                      | Apply                                                             |
| ----------------------------------------------------------- | ---------------------------------------------------------------- | ----------------------------------------------------------------- |
| SSL/TLS mode to origin                                      | Full (strict)                                                    | host rule                                                         |
| Email obfuscation                                           | off (it rewrites DokuWiki's markup)                              | host rule                                                         |
| Rocket Loader                                               | off (it breaks DokuWiki's script loading)                        | host rule                                                         |
| Edge cache for `css.php` and `js.php`                       | cache rule, respecting the origin's TTL (the URLs are versioned) | cache rule                                                        |
| Rules that could cache wiki pages                           | none (pages differ per user and ACL)                             | report only; best effort (cache rules, not Page Rules or Workers) |
| Minimum TLS, Always Use HTTPS, HTTP/3                       | TLS 1.2+, on, on                                                 | report only (zone-wide)                                           |
| Access application for this host                            | its AUD and team in the settings                                 | fills in the settings                                             |
| Login methods that reach the wiki                           | only your identity provider with MFA                             | report only (Access configuration)                                |
| Single sign-on, and the Access token on this request        | on, valid                                                        | `sso`                                                             |
| Refuse requests that bypass Access                          | on                                                               | `access_enforce`, only with a valid token on this request         |
| HTTPS wiki URL, real visitor IP, `securecookie`, `compress` | yes, yes, on, on                                                 | `securecookie`, `compress`                                        |
| Turnstile                                                   | off behind Access, on for public sites                           | toggles                                                           |

**Changes stay on the wiki's host name.** The plugin writes configuration rules and cache rules whose expression is `http.host eq "<host>"`, and reuses an existing enabled rule for exactly that host. Disabled rules are never touched. Zone-wide settings would affect every site on the zone, so it only reports them. Every change goes to `data/meta/_cloudflare.changes` and is listed on the admin page.

### API token permissions

Create a custom token, limited to the zone and account:

| Scope   | Permission (as named in the API)                           | For                                                |
| ------- | ---------------------------------------------------------- | -------------------------------------------------- |
| Zone    | Zone Settings Read                                         | reading zone defaults                              |
| Zone    | Config Settings Write                                      | SSL, email obfuscation, Rocket Loader (host rules) |
| Zone    | Cache Settings Write                                       | the `css.php`/`js.php` cache rule                  |
| Zone    | Cache Purge                                                | the Purge button                                   |
| Account | Access: Apps and Policies Read                             | finding the Access app, its AUD and login methods  |
| Account | Access: Organizations, Identity Providers, and Groups Read | the team domain, identity providers                |
| Account | Turnstile Sites Read                                       | checking the widget (only with Turnstile)          |

With read permissions only, the check still works; Apply reports the API error.

## Cache purge

**Admin → Cloudflare → Purge**, or `php bin/plugin.php cloudflare purge`, purges the wiki's host name only (`purge_cache` with `hosts`), not the whole zone. You rarely need it: DokuWiki versions its CSS and JavaScript URLs, and wiki pages shouldn't be cached at the edge.
