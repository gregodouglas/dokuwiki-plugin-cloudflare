<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\plugin\config\core\Configuration;

/**
 * Changes DokuWiki (and plugin) settings through the configuration manager
 *
 * @license MIT
 */
class DokuWikiConfig
{
    /**
     * @param Context $context
     */
    public function __construct(protected Context $context)
    {
    }

    /**
     * Set a DokuWiki (or plugin) setting through the configuration manager
     *
     * Only the one setting object is changed: updateSettings() would reset every
     * on/off setting missing from its input.
     *
     * @param string $key config manager key (plugin settings: plugin____<name>____<key>)
     * @param mixed $value
     * @return string
     * @throws \Exception
     */
    public function set(string $key, mixed $value): string
    {
        return $this->setAll([$key => $value]);
    }

    /**
     * Set several settings in one Configuration save (all or none)
     *
     * @param array<string, mixed> $values config manager key => value
     * @return string
     * @throws \Exception
     */
    public function setAll(array $values): string
    {
        if (plugin_isdisabled('config')) throw new \RuntimeException('The config plugin is disabled');
        $config = new Configuration();
        if ($config->isLocked()) throw new \RuntimeException($this->context->lang('conflocked'));
        $settings = $config->getSettings();
        $done = [];
        foreach ($values as $key => $value) {
            if (!isset($settings[$key])) throw new \RuntimeException('Unknown setting ' . $key);
            if ($settings[$key]->isProtected()) {
                throw new \RuntimeException($this->context->lang('confprotected', $key));
            }
            $settings[$key]->update($value);
            if ($settings[$key]->hasError()) throw new \RuntimeException('Invalid value for ' . $key);
            $done[] = "$key = " . var_export($value, true);
        }
        try {
            $config->save();
        } catch (\Exception $e) {
            // core writes no local.php without a single changed setting in it: it has moved the old
            // file to local.php.bak.php and left local.php empty by then, so every setting is at its
            // default, which includes what was asked (enforce-off on a wiki with nothing else set)
            if ($e->getMessage() !== 'empty config') throw $e;
        }
        $config->touch();
        return implode(', ', $done);
    }
}
