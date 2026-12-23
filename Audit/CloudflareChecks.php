<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\plugin\cloudflare\ApiException;
use dokuwiki\plugin\cloudflare\Check;

/**
 * The Cloudflare zone side of the settings check: SSL, email obfuscation, Rocket Loader,
 * zone-wide settings (report only), cache rules, and the cache purge
 *
 * Changes are scoped to the wiki's host name: they go into configuration and cache rules
 * whose expression matches this host, never into zone-wide settings, so other sites on the
 * same zone are not affected. An existing rule for exactly this host is reused rather than
 * duplicated.
 *
 * @license MIT
 */
class CloudflareChecks
{
    /** @var string rule description for rules this plugin creates */
    public const RULE_DESCRIPTION = '%s: DokuWiki settings (managed by the DokuWiki cloudflare plugin)';
    public const CACHE_RULE_DESCRIPTION = '%s: cache DokuWiki css.php/js.php (versioned, origin sets max-age)';

    /**
     * @param Context $context
     */
    public function __construct(protected Context $context)
    {
    }

    /**
     * @return Check[]
     * @throws ApiException
     */
    public function checks(): array
    {
        $checks = [];
        $zone = $this->zoneSettings();

        // host-scoped settings (configuration rules)
        [$ssl, $src] = $this->effective('ssl');
        $checks[] = new Check(
            'cf.ssl',
            'cloudflare',
            $this->sourced($ssl, $src),
            'strict',
            in_array($ssl, ['strict', 'origin_pull'], true) ? Check::OK : Check::WARN,
            true
        );
        [$eo, $src] = $this->effective('email_obfuscation');
        $checks[] = new Check(
            'cf.email_obfuscation',
            'cloudflare',
            $this->sourced($eo, $src),
            'off',
            $eo === 'off' ? Check::OK : Check::WARN,
            true
        );
        [$rl, $src] = $this->effective('rocket_loader');
        $checks[] = new Check(
            'cf.rocket_loader',
            'cloudflare',
            $this->sourced($rl, $src),
            'off',
            $rl === 'off' ? Check::OK : Check::WARN,
            true
        );

        // zone-wide settings: reported, never changed (they affect every site on the zone)
        $tls = (string)($zone['min_tls_version'] ?? '');
        $checks[] = new Check(
            'cf.min_tls_version',
            'cloudflare',
            $tls,
            '1.2+',
            version_compare($tls, '1.2', '>=') ? Check::OK : Check::WARN,
            false,
            $this->context->lang('note_zonewide')
        );
        $https = (string)($zone['always_use_https'] ?? '');
        $checks[] = new Check(
            'cf.always_use_https',
            'cloudflare',
            $https,
            'on',
            $https === 'on' ? Check::OK : Check::INFO,
            false,
            $this->context->lang('note_always_https')
        );
        $h3 = (string)($zone['http3'] ?? '');
        $checks[] = new Check(
            'cf.http3',
            'cloudflare',
            $h3,
            'on',
            $h3 === 'on' ? Check::OK : Check::INFO,
            false,
            $this->context->lang('note_zonewide')
        );

        // caching
        $assetRule = $this->findAssetCacheRule();
        $checks[] = new Check(
            'cf.cache_assets',
            'cloudflare',
            $assetRule ? $this->context->lang(
                'val_rule',
                $assetRule['description'] ?? $assetRule['id']
            ) : $this->context->lang('val_none'),
            $this->context->lang('val_cacherule'),
            $assetRule ? Check::OK : Check::WARN,
            true
        );
        $broad = $this->findBroadCacheRules();
        $checks[] = new Check(
            'cf.cache_html',
            'cloudflare',
            $broad ? implode(
                ', ',
                array_map(static fn($r) => $r['description'] ?? $r['id'], $broad)
            ) : $this->context->lang('val_none'),
            $this->context->lang('val_none'),
            $broad ? Check::WARN : Check::OK,
            false,
            $broad ? $this->context->lang('note_cache_html') : ''
        );

        return $checks;
    }

    /**
     * Purge this host from the Cloudflare cache
     *
     * @throws ApiException
     */
    public function purge(): void
    {
        $this->context->requireZone();
        $this->context->api()->request(
            'POST',
            '/zones/' . $this->context->zoneId() . '/purge_cache',
            ['hosts' => [$this->context->hostname()]]
        );
    }

    /**
     * Set one configuration-rule setting for this host
     *
     * @param string $setting e.g. ssl
     * @param mixed $value
     * @return string
     * @throws ApiException
     */
    public function setHostConfig(string $setting, mixed $value): string
    {
        $this->context->requireZone();
        $zone = $this->context->zoneId();
        $ruleset = $this->entrypoint('http_config_settings');
        $rule = $this->findHostConfigRule();

        if ($rule) {
            if (!$ruleset || !isset($ruleset['id'], $rule['id'])) {
                throw new \RuntimeException('Could not identify the configuration rule to change');
            }
            $params = $rule['action_parameters'] ?? [];
            $before = $params[$setting] ?? null;
            $params[$setting] = $value;
            $this->context->api()->request('PATCH', "/zones/$zone/rulesets/{$ruleset['id']}/rules/{$rule['id']}", [
                'action' => 'set_config',
                'action_parameters' => $params,
                'expression' => $rule['expression'],
                'description' => $rule['description'] ?? '',
                'enabled' => true,
            ]);
            $what = sprintf(
                '%s: %s → %s (rule "%s")',
                $setting,
                json_encode($before),
                json_encode($value),
                $rule['description'] ?? $rule['id']
            );
        } else {
            $new = [
                'action' => 'set_config',
                'action_parameters' => [$setting => $value],
                'expression' => $this->hostExpression(),
                'description' => sprintf(self::RULE_DESCRIPTION, $this->context->hostname()),
                'enabled' => true,
            ];
            $this->addRule('http_config_settings', $ruleset, $new);
            $what = sprintf('%s → %s (new rule)', $setting, json_encode($value));
        }
        $this->context->state = [];
        return $what;
    }

    /**
     * DokuWiki's base path without the trailing slash, for use inside a rule expression
     *
     * @param string $docBase DokuWiki's base path as configured
     * @return string
     * @throws \RuntimeException when it holds characters that would break out of the expression's quotes
     */
    protected function basePath(string $docBase): string
    {
        $base = rtrim($docBase, '/');
        if (preg_match('/["\\\\\x00-\x1f]/', $base)) throw new \RuntimeException($this->context->lang('note_basepath'));
        return $base;
    }

    /**
     * Add the cache rule for css.php/js.php
     *
     * @param string $docBase DokuWiki's base path as configured
     * @return string
     * @throws ApiException
     */
    public function addAssetCacheRule(string $docBase): string
    {
        $this->context->requireZone();
        if ($this->findAssetCacheRule()) return 'already present';
        $base = $this->basePath($docBase);
        $rule = [
            'action' => 'set_cache_settings',
            'action_parameters' => [
                'cache' => true,
                'edge_ttl' => ['mode' => 'respect_origin'],
                'browser_ttl' => ['mode' => 'respect_origin'],
            ],
            'expression' => sprintf(
                '(http.host eq "%s" and http.request.uri.path in {"%s/lib/exe/css.php" "%s/lib/exe/js.php"})',
                $this->context->safeHostname(),
                $base,
                $base
            ),
            'description' => sprintf(self::CACHE_RULE_DESCRIPTION, $this->context->safeHostname()),
            'enabled' => true,
        ];
        $this->addRule('http_request_cache_settings', $this->entrypoint('http_request_cache_settings'), $rule);
        $this->context->state = [];
        return 'cache rule added';
    }

    /**
     * Add a rule to a phase entrypoint, creating the entrypoint if needed
     *
     * @param string $phase
     * @param array<string, mixed>|null $ruleset the entrypoint, null if it doesn't exist
     * @param array<string, mixed> $rule
     * @throws ApiException
     */
    protected function addRule(string $phase, ?array $ruleset, array $rule): void
    {
        $zone = $this->context->zoneId();
        if ($ruleset) {
            if (!isset($ruleset['id'])) throw new \RuntimeException('Could not identify the ruleset to change');
            $this->context->api()->request('POST', "/zones/$zone/rulesets/{$ruleset['id']}/rules", $rule);
        } else {
            $this->context->api()->request(
                'PUT',
                "/zones/$zone/rulesets/phases/$phase/entrypoint",
                ['rules' => [$rule]]
            );
        }
    }

    /**
     * @return array<string,mixed> setting id => value
     * @throws ApiException
     */
    protected function zoneSettings(): array
    {
        if (!isset($this->context->state['settings'])) {
            $list = $this->context->api()->request('GET', '/zones/' . $this->context->zoneId() . '/settings') ?? [];
            $this->context->state['settings'] = array_column($list, 'value', 'id');
        }
        return $this->context->state['settings'];
    }

    /**
     * @param string $phase
     * @return array<string, mixed>|null the zone's entrypoint ruleset for the phase
     * @throws ApiException
     */
    protected function entrypoint(string $phase): ?array
    {
        if (!array_key_exists("phase:$phase", $this->context->state)) {
            $path = '/zones/' . $this->context->zoneId() . "/rulesets/phases/$phase/entrypoint";
            $this->context->state["phase:$phase"] = $this->context->api()->getOrNull($path);
        }
        return $this->context->state["phase:$phase"];
    }

    /**
     * The value in effect for this host: the zone setting, overridden by enabled
     * configuration rules that match exactly this host (later rules win)
     *
     * @param string $setting
     * @return array{string, string} [value, source] source is 'zone' or 'rule'
     * @throws ApiException
     */
    public function effective(string $setting): array
    {
        $value = $this->zoneSettings()[$setting] ?? null;
        $source = 'zone';
        foreach ($this->entrypoint('http_config_settings')['rules'] ?? [] as $rule) {
            if (($rule['enabled'] ?? true) === false) continue;
            if (($rule['action'] ?? '') !== 'set_config') continue;
            if (!$this->isHostExpression($rule['expression'] ?? '')) continue;
            if (!array_key_exists($setting, $rule['action_parameters'] ?? [])) continue;
            $value = $rule['action_parameters'][$setting];
            $source = 'rule';
        }
        if (is_bool($value)) $value = $value ? 'on' : 'off';
        return [(string)$value, $source];
    }

    /**
     * @return array<string, mixed>|null the last enabled set_config rule for exactly this host
     * @throws ApiException
     */
    protected function findHostConfigRule(): ?array
    {
        $found = null;
        foreach ($this->entrypoint('http_config_settings')['rules'] ?? [] as $rule) {
            // a disabled rule was switched off on purpose: never reuse (and so re-enable) it
            if (($rule['enabled'] ?? true) === false) continue;
            if (($rule['action'] ?? '') !== 'set_config') continue;
            if (!$this->isHostExpression($rule['expression'] ?? '')) continue;
            $found = $rule;
        }
        return $found;
    }

    /**
     * @return array<string, mixed>|null an enabled cache rule covering css.php and js.php on this host
     * @throws ApiException
     */
    protected function findAssetCacheRule(): ?array
    {
        foreach ($this->entrypoint('http_request_cache_settings')['rules'] ?? [] as $rule) {
            if (($rule['enabled'] ?? true) === false) continue;
            if (($rule['action'] ?? '') !== 'set_cache_settings') continue;
            if (empty($rule['action_parameters']['cache'])) continue;
            $expr = (string)preg_replace('/\s+/', ' ', $rule['expression'] ?? '');
            $hostTest = '/http\.host (eq|==) "' . preg_quote($this->context->hostname(), '/') . '"/i';
            if (!preg_match($hostTest, $expr) || str_contains($expr, ' or ') || str_contains($expr, 'not ')) continue;
            if (str_contains($expr, 'lib/exe/css.php') && str_contains($expr, 'lib/exe/js.php')) return $rule;
        }
        return null;
    }

    /**
     * Cache rules that make this host cache-eligible without restricting the path
     *
     * Wiki pages are per-user HTML; caching them at the edge would show one user's
     * page (and ACL-protected content) to others.
     *
     * @return list<array<string, mixed>>
     * @throws ApiException
     */
    protected function findBroadCacheRules(): array
    {
        $broad = [];
        foreach ($this->entrypoint('http_request_cache_settings')['rules'] ?? [] as $rule) {
            if (($rule['enabled'] ?? true) === false) continue;
            if (($rule['action'] ?? '') !== 'set_cache_settings') continue;
            if (empty($rule['action_parameters']['cache'])) continue;
            $expr = $rule['expression'] ?? '';
            $mentionsHost = str_contains($expr, '"' . $this->context->hostname() . '"');
            $isCatchAll = trim($expr, " ()") === 'true';
            if (!$mentionsHost && !$isCatchAll) continue;
            if (str_contains($expr, 'http.request.uri.path') || str_contains($expr, 'http.request.uri')) continue;
            $broad[] = $rule;
        }
        return $broad;
    }

    /**
     * @return string the expression of a rule for exactly this host
     */
    public function hostExpression(): string
    {
        return '(http.host eq "' . $this->context->safeHostname() . '")';
    }

    /**
     * Does the rule expression match exactly this host (and nothing else)?
     *
     * @param string $expression
     * @return bool
     */
    public function isHostExpression(string $expression): bool
    {
        $norm = (string)preg_replace('/\s+/', ' ', trim($expression));
        while (str_starts_with($norm, '(') && str_ends_with($norm, ')')) $norm = trim(substr($norm, 1, -1));
        return (bool)preg_match('/^http\.host (eq|==) "' . preg_quote($this->context->hostname(), '/') . '"$/i', $norm);
    }

    /**
     * @param string $value
     * @param string $source zone|rule
     * @return string
     */
    protected function sourced(string $value, string $source): string
    {
        return $value . ' (' . $this->context->lang('src_' . $source) . ')';
    }
}
