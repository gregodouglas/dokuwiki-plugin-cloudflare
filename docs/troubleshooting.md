[← Cloudflare](../README.md)

# Troubleshooting

<details>
<summary><b>SSO doesn't log me in</b></summary>

Open **Admin → Cloudflare**. The row _Access token on this request_ shows whether your request carries a token, and why it's refused. Then check:

- that exactly one wiki user has your Access email;
- that `access_team` and `access_aud` match the application (the `access.app` row can fill them in);
- the server's clock (tokens carry expiry times; 60 seconds of skew are allowed).

</details>

<details>
<summary><b>Locked out after switching on enforcement</b></summary>

Run `php bin/plugin.php cloudflare enforce-off` on the server, then open the admin page through Access and switch it on from there: Apply checks your own token first.
</details>

<details>
<summary><b>"Not authorized" from the API after enforcement</b></summary>

Scripts must send Access service-token headers (`CF-Access-Client-Id`, `CF-Access-Client-Secret`) as well as the DokuWiki Bearer token, and the Access app needs a Service Auth policy for that token.
</details>

<details>
<summary><b>Apply fails with an API error</b></summary>

The token lacks a permission: compare it with the [table](settings-check.md#api-token-permissions). Every attempt is listed on the admin page.
</details>
