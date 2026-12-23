[← Cloudflare](../README.md)

# Development

In a DokuWiki checkout from git, with the plugin in `lib/plugins/cloudflare` and the test tools installed once (`composer install` in `_test/`):

```sh
cd _test && php vendor/bin/phpunit --group plugin_cloudflare
```

The tests need no network and no other plugin. They sign Access tokens with a key pair generated during the test, and use a fake API transport with a made-up zone. Code follows PSR-12.
