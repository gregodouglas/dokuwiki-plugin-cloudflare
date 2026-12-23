<?php

use dokuwiki\Extension\AuthPlugin;
use dokuwiki\Extension\CLIPlugin;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Check;
use splitbrain\phpcli\Colors;
use splitbrain\phpcli\Options;
use splitbrain\phpcli\TableFormatter;

/**
 * Cloudflare from the command line: php bin/plugin.php cloudflare <command>
 *
 * @license MIT
 */
class cli_plugin_cloudflare extends CLIPlugin
{
    /** @inheritdoc */
    protected function setup(Options $options)
    {
        $options->setHelp(
            'Check and align the Cloudflare and DokuWiki settings, purge the cache, test Access sign-on.'
        );

        $options->registerCommand('check', 'Run the settings check (request-dependent checks are skipped)');
        $options->registerCommand('apply', 'Fix one check');
        $options->registerArgument('id', 'Check ID, as shown by "check"', true, 'apply');
        $options->registerCommand('purge', 'Purge this wiki\'s host from the Cloudflare cache');
        $options->registerCommand(
            'ssotest',
            'Validate an Access token (CF_Authorization cookie value) and show the user it maps to'
        );
        $options->registerArgument(
            'jwt',
            'The token, or - to read it from standard input (keeps it out of shell history)',
            true,
            'ssotest'
        );
        $options->registerCommand(
            'enforce-off',
            'Stop refusing requests without an Access token (setting access_enforce): '
            . 'the way back in if it locked you out. Switch it on from Admin → Cloudflare.'
        );
    }

    /** @inheritdoc */
    protected function main(Options $options)
    {
        $code = $this->dispatch($options);
        if ($code !== 0) exit($code);
    }

    /**
     * Run the chosen command
     *
     * (Split from main() so tests can see the exit code instead of the process ending.)
     *
     * @param Options $options
     * @return int the exit code
     */
    protected function dispatch(Options $options): int
    {
        $audit = Audit::fromConfig($this, false);
        $args = $options->getArgs();

        try {
            switch ($options->getCmd()) {
                case 'check':
                    // exit code 2 when something should be changed, for scripts and monitoring
                    return $this->cmdCheck($audit) > 0 ? 2 : 0;
                case 'apply':
                    $this->success($audit->apply($args[0]));
                    break;
                case 'purge':
                    $this->success($audit->purge());
                    break;
                case 'ssotest':
                    $jwt = $args[0] === '-' ? trim($this->readStdin()) : $args[0];
                    return $this->cmdSsoTest($jwt) ? 0 : 1;
                case 'enforce-off':
                    $this->success($audit->disableEnforce());
                    break;
                default:
                    echo $options->help();
            }
        } catch (\Exception $e) {
            $this->fatal($e->getMessage());
            return 1; // fatal() ends the process; only a test double returns
        }
        return 0;
    }

    /**
     * @return string everything on standard input
     */
    protected function readStdin(): string
    {
        return (string)stream_get_contents(STDIN);
    }

    /**
     * @param Audit $audit
     * @return int number of checks that need a change
     */
    protected function cmdCheck(Audit $audit): int
    {
        $colors = [
            Check::OK => Colors::C_GREEN,
            Check::WARN => Colors::C_YELLOW,
            Check::INFO => Colors::C_CYAN,
            Check::ERROR => Colors::C_RED,
        ];
        $tf = new TableFormatter($this->colors);
        $tf->setBorder(' ');
        $widths = ['22', '*', '18', '6', '5'];
        // @phpstan-ignore argument.type (TableFormatter accepts '*' as a width, its docblock says int[])
        echo $tf->format($widths, ['ID', 'Current', 'Recommended', 'Status', 'Fix']);
        $bad = 0;
        foreach ($audit->run() as $check) {
            if (in_array($check->status, [Check::WARN, Check::ERROR], true)) $bad++;
            echo $tf->format(
                // @phpstan-ignore argument.type (same as above)
                $widths,
                [$check->id, $check->current, $check->recommended, $check->status, $check->fixable ? 'yes' : ''],
                [Colors::C_RESET, Colors::C_RESET, Colors::C_RESET, $colors[$check->status], Colors::C_RESET]
            );
            if ($check->note !== '') echo '    ' . wordwrap($check->note, $tf->getMaxWidth() - 6, "\n    ") . "\n";
        }
        return $bad;
    }

    /**
     * @param string $jwt
     * @return bool the token maps to a user (or is a service token)
     */
    protected function cmdSsoTest(string $jwt): bool
    {
        $validator = new AccessJwt($this->getConf('access_team'), $this->getConf('access_aud'));
        $claims = $validator->validate($jwt);
        $this->success('Valid token from ' . $validator->getIssuer());
        $email = (string)($claims['email'] ?? '');
        if ($email === '') {
            $cn = $claims['common_name'] ?? '?';
            $this->info("Service token (common_name $cn): no user, left to the normal login");
            return true;
        }
        $this->info('Identity: ' . $email . ', expires ' . date('c', (int)$claims['exp']));

        auth_setup();
        global $auth;
        if (!$auth instanceof AuthPlugin) throw new \RuntimeException('No auth backend');
        /** @var action_plugin_cloudflare_sso $sso */
        $sso = plugin_load('action', 'cloudflare_sso');
        $user = $sso->findUserByEmail($email);
        if ($user === null) {
            $this->warning('No single DokuWiki user has this email: Access sign-on falls back to the login form');
            return false;
        }
        $this->success('Maps to DokuWiki user: ' . $user);
        return true;
    }
}
