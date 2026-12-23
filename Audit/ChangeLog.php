<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\Extension\Event;
use dokuwiki\Logger;

/**
 * The record of changes made by the settings check: data/meta/_cloudflare.changes,
 * plus a cf_change entry in the security plugin's audit log
 *
 * @license MIT
 */
class ChangeLog
{
    /**
     * Record a change in data/meta/_cloudflare.changes (one JSON object per line)
     *
     * @param string $id
     * @param string $what
     */
    public static function record(string $id, string $what): void
    {
        global $INPUT;
        $user = $INPUT->server->str('REMOTE_USER') ?: (PHP_SAPI === 'cli' ? 'cli' : '');
        $line = json_encode([
            'time' => date('c'),
            'user' => $user,
            'check' => $id,
            'change' => $what,
        ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        io_saveFile(self::file(), $line . "\n", true);

        // also into the security plugin's hash-chained audit log (harmless without it)
        try {
            $data = [
                'event' => 'cf_change',
                'result' => 'success',
                'user' => $user,
                'via' => 'cloudflare',
                'detail' => ['check' => $id, 'change' => $what],
            ];
            Event::createAndTrigger('PLUGIN_SECURITY_AUDIT', $data);
        } catch (\Throwable $e) {
            // the change is made and in the change file: don't report it as failed
            Logger::error('cloudflare: could not write the audit entry for ' . $id . ': ' . $e->getMessage());
        }
    }

    /**
     * @return string
     */
    public static function file(): string
    {
        global $conf;
        return $conf['metadir'] . '/_cloudflare.changes';
    }

    /**
     * @param int $count
     * @return list<array<string, mixed>> newest first
     */
    public static function recent(int $count = 15): array
    {
        $file = self::file();
        if (!file_exists($file)) return [];
        $all = file($file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
        if ($all === false) return [];
        $lines = array_slice($all, -$count);
        return array_reverse(array_values(array_filter(array_map(static fn($l) => json_decode($l, true), $lines))));
    }
}
