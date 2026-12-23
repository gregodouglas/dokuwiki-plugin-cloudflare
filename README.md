# Cloudflare for DokuWiki

**Run DokuWiki behind Cloudflare properly: single sign-on, a server that only answers to your Access application, and settings that fit together.**

For a wiki whose host name is proxied by Cloudflare. Use one part or all of them; each is a setting of its own.

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![DokuWiki](https://img.shields.io/badge/DokuWiki-2024--02--06%20%22Kaos%22%20or%20later-2ea44f.svg)](https://www.dokuwiki.org/changes)
[![PHP](https://img.shields.io/badge/PHP-8.2%2B-777bb4.svg)](https://www.php.net/supported-versions.php)

## Features

- **Access single sign-on.** Whoever signed in through [Cloudflare Access](https://developers.cloudflare.com/cloudflare-one/policies/access/) is logged in to DokuWiki as the user with the same email.
- **Access enforcement.** Requests that didn't come through your Access application are refused, which "allow only Cloudflare's IPs" can't do.
- **Settings check.** Compares Cloudflare and DokuWiki with the recommended setup. **Apply** fixes one item at a time, for the wiki's host name only.
- **Cache purge** for just the wiki.
- **Turnstile,** Cloudflare's CAPTCHA alternative, on login, registration, password reset and anonymous edits.

## Requirements

- DokuWiki 2024-02-06 "Kaos" or later. Tested on 2024-02-06, 2025-05-14 "Librarian", 2026-07-14 "Mort" and the development version.
- PHP 8.2 or later, with OpenSSL.
- A site proxied by Cloudflare. For single sign-on and enforcement, an Access application that covers the wiki's host name.
- Optional: a Cloudflare API token, for the settings check, Apply and cache purge.

## Installation

In **Admin → Extension Manager → Manual Install**, install from this address:

```text
https://github.com/gregodouglas/dokuwiki-plugin-cloudflare/archive/refs/heads/main.zip
```

Or clone it on the server:

```sh
cd /path/to/dokuwiki/lib/plugins
git clone https://github.com/gregodouglas/dokuwiki-plugin-cloudflare.git cloudflare
```

The folder must be called `cloudflare`: under any other name, DokuWiki won't load it.

## Getting started

1. **Let DokuWiki see real visitor addresses:** nginx `real_ip` or Apache `mod_remoteip` with [Cloudflare's ranges](https://www.cloudflare.com/ips/).
2. **Optional:** create an [API token](docs/settings-check.md#api-token-permissions), store it as a [secret](docs/settings.md#secrets), and set `zone_id` and `account_id`.
3. Open **Admin → Cloudflare** and **Apply** what's recommended. With an API token, that also fills in your Access team and application.
4. Read the warning below, then switch on `sso`.
5. Once that works, switch on **Refuse requests that bypass Access** on the same page.

> [!WARNING]
> **With single sign-on, every login method your Access application accepts becomes a way into the wiki, admin accounts included.** Before you switch it on, allow only identity providers you trust, and turn off **One-time PIN**. [What to check, step by step](docs/single-sign-on.md)

## Documentation

| Page                                                             | What's in it                                     |
| ---------------------------------------------------------------- | ------------------------------------------------ |
| [Access single sign-on](docs/single-sign-on.md)                  | How sign-in works, and what to secure first      |
| [Refuse requests that bypass Access](docs/access-enforcement.md) | Switching it on, and the way back in             |
| [Settings check and cache purge](docs/settings-check.md)         | What is checked, and the API token's permissions |
| [Turnstile](docs/turnstile.md)                                   | Which forms it covers, and what it doesn't       |
| [Settings and secrets](docs/settings.md)                         | Every setting, and where the API token goes      |
| [Command line](docs/command-line.md)                             | The same checks from the server                  |
| [Troubleshooting](docs/troubleshooting.md)                       | When something doesn't work                      |
| [Development](docs/development.md)                               | Tests, checks and how to build                   |

## Works well with

It needs no other plugin, and works with any template. This one adds something:

| Extension                                                            | What it adds                                                                                                  |
| -------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------- |
| [Security](https://github.com/gregodouglas/dokuwiki-plugin-security) | Records sign-ons and refused requests, limits password guessing, and keeps the API token outside the web root |

## Help and contributing

- **Something isn't working?** See [Troubleshooting](docs/troubleshooting.md), then [open an issue](https://github.com/gregodouglas/dokuwiki-plugin-cloudflare/issues).
- **Want to change something?** [Development](docs/development.md) has the setup, the tests and the checks.
- **Found a vulnerability?** Please don't open a public issue. [SECURITY.md](SECURITY.md) says how to report it.

## License

MIT © 2026 Gregory Douglas. See [LICENSE](LICENSE).
