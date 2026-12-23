[← Cloudflare](../README.md)

# Access single sign-on

> [!WARNING]
> **With single sign-on, every login method your Access application accepts becomes a way into the wiki, admin accounts included.**
>
> The plugin logs in whichever wiki user has the email in the Access token. The token doesn't say _how_ the person signed in, so the plugin can't tell a strong login from a weak one. The Access configuration is the only control.
>
> **Email one-time PIN** is the usual weak spot. It only proves that someone can read the mailbox: a mail forwarding rule, a shared or delegated mailbox, or an open mail app on a phone is enough. It also skips your identity provider's MFA and conditional access.
>
> **Before you switch SSO on**, in Cloudflare Zero Trust → Access → Applications → _your wiki app_:
>
> 1. Under **Login methods**, allow only the identity providers you trust for admin logins (e.g. Microsoft Entra ID or Google Workspace with MFA). Turn off **One-time PIN** unless you really need it.
> 2. If other methods must stay for other people, add a **Require → Login Methods** rule to the allow policy for wiki users, or put admins in a separate policy that requires the strong method.
> 3. Check the result on **Admin → Cloudflare**: the row _Login methods that reach the wiki_ lists what can get in. It turns red while SSO is on and one-time PIN can reach the wiki.
>
> The same applies to any other method on the app, such as "Cloudflare account members" or social logins. Each one is only as strong as its own sign-in.

Cloudflare Access adds a signed token (`Cf-Access-Jwt-Assertion`) to every request it lets through. When `sso` is on, the plugin does this on each request:

1. It checks the token's RS256 signature against your team's keys. The keys come from `https://<team>.cloudflareaccess.com/cdn-cgi/access/certs` and are cached for an hour. They're refetched at most once a minute, by one request at a time, and cached keys bridge an outage of up to 24 hours.
2. It checks the issuer (your team, always on `cloudflareaccess.com`), the audience (your application's AUD tag), that it's an application token, and the expiry.
3. It logs in the **one** DokuWiki user whose email matches the token's `email`.

Groups and ACLs stay in DokuWiki. Nothing is stored in a cookie, so the DokuWiki login ends with the Access session. The email-to-user lookup is reused for 5 minutes, so directory backends (LDAP, AD) aren't searched on every request. For the same reason, inside an existing session a deleted user or a changed email can keep working for up to 5 minutes after the change.

The normal login form works as before when:

- the request has no token, or the token is invalid;
- no user has the email, or more than one does;
- the token belongs to a service token (it has no email).

API Bearer tokens are checked before this, so they're unaffected.

**While SSO is on, the plugin also:**

- **ends both sessions on logout.** Logging out also ends the Access session (`/cdn-cgi/access/logout`); otherwise Access would log you straight back in. Setting: `sso_logout`.
- **keeps emails unique.** Core lets users set any email in their profile. With SSO that would let them block someone's sign-on or receive it, so a change that gives a second user the same email is refused.
- **forbids framing by other sites** (`Content-Security-Policy: frame-ancestors 'self'`, setting `frame_protection`). The Access cookie logs users in even inside a frame on another site, which would allow clickjacking.
- **reports sign-ons.** New and refused Access sessions are recorded in the [security plugin's](https://github.com/gregodouglas/dokuwiki-plugin-security) audit log, via the event `PLUGIN_SECURITY_AUDIT`. Without that plugin they aren't recorded anywhere.

Test a token from the command line (the value of the `CF_Authorization` cookie). Reading it from standard input keeps it out of your shell history:

```sh
echo '<token>' | php bin/plugin.php cloudflare ssotest -
```
