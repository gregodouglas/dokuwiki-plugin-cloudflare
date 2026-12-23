<?php

namespace dokuwiki\plugin\cloudflare;

use dokuwiki\Extension\PluginInterface;

/**
 * One line of the settings check
 *
 * @license MIT
 */
class Check
{
    public const OK = 'ok';
    public const WARN = 'warn';
    public const INFO = 'info';
    public const ERROR = 'error';

    /**
     * @param string $id e.g. cf.ssl; the label is the lang string "chk_<id with . replaced by _>"
     * @param string $group dokuwiki|cloudflare|access|turnstile
     * @param string $current the current value, as shown
     * @param string $recommended the recommended value, as shown
     * @param string $status one of the constants
     * @param bool $fixable Apply can fix it
     * @param string $note extra explanation (plain text)
     */
    public function __construct(
        public string $id,
        public string $group,
        public string $current,
        public string $recommended,
        public string $status,
        public bool $fixable = false,
        public string $note = ''
    ) {
        // only offer Apply when something is wrong
        if ($status === self::OK) $this->fixable = false;
    }

    /**
     * The label of a check: the lang string "chk_<id with . replaced by _>", the ID itself without one
     *
     * @param PluginInterface $plugin
     * @param string $id
     * @return string
     */
    public static function label(PluginInterface $plugin, string $id): string
    {
        $label = $plugin->getLang('chk_' . str_replace('.', '_', $id));
        return $label !== '' ? $label : $id;
    }
}
