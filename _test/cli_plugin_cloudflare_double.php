<?php

use splitbrain\phpcli\Options;

/**
 * The command line plugin (cli.php must be loaded first), its output and exit recorded
 * instead of written and executed
 *
 * (The class name keeps the plugin's name, so settings and language strings load as usual.)
 */
class cli_plugin_cloudflare_double extends cli_plugin_cloudflare
{
    /** @var list<array{string, string}> [level, message] of everything logged (success, info, critical, ...) */
    public array $logged = [];

    /** @var string what "standard input" holds */
    public string $stdin = '';

    public function __construct()
    {
        parent::__construct(false);
    }

    /**
     * Run a command as the command line would
     *
     * @param string ...$words command and arguments
     * @return array{int, string} the exit code and what was printed with echo
     */
    public function runCommand(string ...$words): array
    {
        global $argv;
        $argv = ['plugin.php', ...$words];
        $options = new Options($this->colors);
        $this->setup($options);
        $options->parseOptions();
        $options->checkArguments(); // as the real command line does before it runs a command
        ob_start();
        try {
            $code = $this->dispatch($options);
        } finally {
            $out = (string)ob_get_clean();
        }
        return [$code, $out];
    }

    /**
     * Print the table of an audit the way "check" does
     *
     * @param \dokuwiki\plugin\cloudflare\Audit $audit
     * @return array{int, string} the number of checks that need a change, and what was printed
     */
    public function tableFor(\dokuwiki\plugin\cloudflare\Audit $audit): array
    {
        ob_start();
        try {
            $bad = $this->cmdCheck($audit);
        } finally {
            $out = (string)ob_get_clean();
        }
        return [$bad, $out];
    }

    /**
     * @param string $level
     * @param string $message
     * @param array<mixed> $context
     */
    protected function logMessage($level, $message, array $context = []): void
    {
        $this->logged[] = [$level, $this->interpolate($message, $context)];
    }

    /**
     * @return list<string> the messages logged at this level
     */
    public function messages(string $level): array
    {
        return array_values(array_map(
            fn($entry) => $entry[1],
            array_filter($this->logged, fn($entry) => $entry[0] === $level)
        ));
    }

    /**
     * Log the error and carry on (the real one ends the process)
     *
     * @param \Exception|string $error
     * @param array<mixed> $context
     */
    public function fatal($error, array $context = []): void
    {
        $this->logged[] = ['critical', $error instanceof \Exception ? $error->getMessage() : $error];
    }

    protected function readStdin(): string
    {
        return $this->stdin;
    }
}
