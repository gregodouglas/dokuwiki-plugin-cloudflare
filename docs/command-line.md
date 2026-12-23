[← Cloudflare](../README.md)

# Command line

Run these as the site user, from the DokuWiki folder: `php bin/plugin.php cloudflare <command>`.

| Command       | Does                                                                       | Exit code                      |
| ------------- | -------------------------------------------------------------------------- | ------------------------------ |
| `check`       | The settings check (request-dependent rows are skipped).                   | 2 when something should change |
| `apply <id>`  | Fix one check item, e.g. `apply cf.ssl`.                                   |                                |
| `purge`       | Purge the wiki's host name from the cache.                                 |                                |
| `ssotest -`   | Validate an Access token from standard input and show the user it maps to. | 1 if invalid                   |
| `enforce-off` | Stop refusing requests without an Access token: the way back in.           |                                |
