<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Extension\Event;

/**
 * Lets a test see what the code under test wrote to DokuWiki's log (and keeps it off the test output)
 */
trait CapturesLogs
{
    /** @var list<array{facility: string, message: string, details: mixed}> */
    protected array $logged = [];

    /**
     * Start collecting log entries; call once per test
     */
    protected function captureLogs(): void
    {
        global $EVENT_HANDLER;
        $this->logged = [];
        $EVENT_HANDLER->register_hook(
            'LOGGER_DATA_FORMAT',
            'BEFORE',
            null,
            function (Event $event) {
                $this->logged[] = [
                    'facility' => (string)$event->data['facility'],
                    'message' => (string)$event->data['message'],
                    'details' => $event->data['details'],
                ];
                $event->data['loglines'] = []; // nothing to write
                $event->preventDefault();
            }
        );
    }

    /**
     * @param string $facility error|debug|...
     * @return string[] the messages logged so far
     */
    protected function loggedMessages(string $facility = 'error'): array
    {
        $messages = [];
        foreach ($this->logged as $entry) {
            if ($entry['facility'] === $facility) $messages[] = $entry['message'];
        }
        return $messages;
    }
}
