[← Cloudflare](../README.md)

# Turnstile

Set `turnstile`, `turnstile_sitekey` and `turnstile_forms`, and store the secret key as a [secret](settings.md#secrets). The widget sits above the submit button. Each form has its own action, which is verified on the server together with the host name.

- **Login:** every password login is checked, however the password arrives: the form, URL parameters, HTTP basic auth, or the API's `core.login`. Basic auth and `core.login` can't show a widget, so they stop working while Turnstile covers logins. API access with a Bearer token is unaffected.
- **Register, resend password:** checked on submit.
- **Edit:** anonymous saves and reverts are checked. Logged-in users aren't.
- **When Cloudflare can't be asked** (an outage, or no outgoing HTTPS), the check counts as not passed: nobody signs in with a password, and the form says that Cloudflare doesn't answer. Access sign-ons and API tokens aren't affected.
- **Not covered:** anonymous saves through the JSON-RPC API and media uploads don't go through the form action that Turnstile checks. If the site must stay open to anonymous editors, restrict those with ACLs.

Behind Cloudflare Access every visitor has already signed in, so Turnstile adds nothing: the admin page greys it out, and warns if it's on. An Access app with a **Bypass** policy leaves part of the site public, so then Turnstile is offered again. `example.com` site keys are accepted only with Cloudflare's published test secrets.
