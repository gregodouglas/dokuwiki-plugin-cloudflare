<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Check;
use DokuWikiTest;

/**
 * The command line: check, apply, purge, ssotest and the way back in, enforce-off
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class CliTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
        require_once __DIR__ . '/../cli.php';
        require_once __DIR__ . '/cli_plugin_cloudflare_double.php';
    }

    /** @var string the local configuration as the test found it */
    protected string $localBefore = '';

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $this->localBefore = (string)file_get_contents($this->localConf());
        AccessJwt::resetMemo();
        @unlink(ChangeLog::file());
        $conf['useacl'] = 1;
        $conf['superuser'] = '@admin';
        $conf['plugin']['cloudflare']['access_team'] = AccessJwtTest::TEAM;
        $conf['plugin']['cloudflare']['access_aud'] = AccessJwtTest::AUD;
        // seed the certificate cache, so no network is needed
        (new AccessJwt(AccessJwtTest::TEAM, AccessJwtTest::AUD))->storeCertificates(AccessJwtTest::certs());
    }

    public function tearDown(): void
    {
        // the config manager saves into the real local.php of the test wiki: leave it as found
        file_put_contents($this->localConf(), $this->localBefore);
        parent::tearDown();
    }

    /**
     * @return \cli_plugin_cloudflare_double
     */
    protected function cli(): \cli_plugin_cloudflare_double
    {
        return new \cli_plugin_cloudflare_double();
    }

    /**
     * @return string the main local configuration file
     */
    protected function localConf(): string
    {
        global $config_cascade;
        return $config_cascade['main']['local'][0];
    }

    // region help

    public function testNoCommandShowsTheHelpAndSucceeds(): void
    {
        [$code, $out] = $this->cli()->runCommand();
        $this->assertSame(0, $code);
        foreach (['check', 'apply', 'purge', 'ssotest', 'enforce-off'] as $command) {
            $this->assertStringContainsString($command, $out);
        }
        $this->assertStringContainsString('Check and align the Cloudflare and DokuWiki settings', $out);
    }

    // endregion
    // region check

    public function testCheckPrintsATableAndExitsWithTwoWhenSomethingNeedsAChange(): void
    {
        global $conf;
        $conf['securecookie'] = 0; // a warning, fixable
        [$code, $out] = $this->cli()->runCommand('check');
        $this->assertSame(2, $code, 'for scripts and monitoring');
        $this->assertMatchesRegularExpression('/ID\s+Current\s+Recommended\s+Status\s+Fix/', $out);
        $this->assertMatchesRegularExpression('/dw\.securecookie\s+\S+.*\s+warn\s+yes/', $out);
        // no API token: the Cloudflare half says so, as information (it needs no change)
        $this->assertMatchesRegularExpression('/cf\.token\s.*info/', $out);
    }

    public function testCheckExitsWithZeroWhenNothingNeedsAChange(): void
    {
        global $conf;
        $conf['securecookie'] = 1;
        $conf['compress'] = 1;
        $conf['plugin']['cloudflare']['sso'] = 1;
        $conf['plugin']['cloudflare']['access_enforce'] = 1;
        [$code, $out] = $this->cli()->runCommand('check');
        $this->assertDoesNotMatchRegularExpression('/\s(warn|error)\s/', $out, $out);
        $this->assertSame(0, $code);
    }

    public function testTheHelpDescribesEachCommandAndItsArguments(): void
    {
        [, $out] = $this->cli()->runCommand();
        $out = (string)preg_replace('/\s+/', ' ', $out);
        $this->assertStringContainsString('Run the settings check', $out);
        $this->assertStringContainsString('Fix one check', $out);
        $this->assertStringContainsString('Check ID, as shown by "check"', $out);
        $this->assertStringContainsString('Purge this wiki\'s host from the Cloudflare cache', $out);
        $this->assertStringContainsString('The token, or - to read it from standard input', $out);
        $this->assertStringContainsString('the way back in if it locked you out', $out);
        $this->assertStringContainsString('Switch it on from Admin → Cloudflare', $out);
        $this->assertStringContainsString('(setting access_enforce): the way back', $out, 'one sentence');
    }

    /**
     * @param Check[] $checks
     * @return Audit an audit that reports just these
     */
    protected function auditOf(array $checks): Audit
    {
        return new class (AccessJwtTest::loadPlugin('admin'), null, false, $checks) extends Audit {
            /**
             * @param \dokuwiki\Extension\PluginInterface $plugin
             * @param null $api
             * @param bool $web
             * @param Check[] $checks
             */
            public function __construct($plugin, $api, $web, private array $checks)
            {
                parent::__construct($plugin, $api, $web);
            }

            public function run(): array
            {
                return $this->checks;
            }
        };
    }

    public function testOnlyWarningsAndErrorsNeedAChange(): void
    {
        $cli = $this->cli();
        $ok = new Check('a.ok', 'g', 'x', 'x', Check::OK);
        $info = new Check('a.info', 'g', 'x', 'y', Check::INFO);
        [$bad] = $cli->tableFor($this->auditOf([$ok, $info]));
        $this->assertSame(0, $bad);
        [$bad] = $cli->tableFor($this->auditOf([$ok, new Check('a.warn', 'g', 'x', 'y', Check::WARN), $info]));
        $this->assertSame(1, $bad);
        [$bad] = $cli->tableFor($this->auditOf([new Check('a.err', 'g', 'x', 'y', Check::ERROR)]));
        $this->assertSame(1, $bad);
        [$bad] = $cli->tableFor($this->auditOf([
            new Check('a.warn', 'g', 'x', 'y', Check::WARN),
            new Check('a.err', 'g', 'x', 'y', Check::ERROR),
        ]));
        $this->assertSame(2, $bad);
    }

    public function testEachCheckIsOneRowWithItsFixAndANoteUnderneath(): void
    {
        $note = 'A long explanation of what is wrong. ' . str_repeat('It goes on and on and on. ', 12);
        [, $out] = $this->cli()->tableFor($this->auditOf([
            new Check('cf.demo', 'g', 'current value', 'wanted value', Check::WARN, true, $note),
            new Check('cf.other', 'g', 'fine', 'fine', Check::OK),
        ]));
        $lines = explode("\n", rtrim($out, "\n"));
        $this->assertMatchesRegularExpression('/^ID\s+Current\s+Recommended\s+Status\s+Fix\s*$/', $lines[0]);
        $this->assertMatchesRegularExpression('/^cf\.demo\s+current value\s+wanted value\s+warn\s+yes\s*$/', $lines[1]);

        $noteLines = [];
        foreach (array_slice($lines, 2) as $i => $line) {
            if (str_starts_with($line, 'cf.other')) break;
            $noteLines[] = $line;
        }
        $this->assertGreaterThan(1, count($noteLines), 'a long note is wrapped');
        $width = (new \splitbrain\phpcli\TableFormatter())->getMaxWidth();
        foreach ($noteLines as $line) {
            $this->assertStringStartsWith('    ', $line);
            $this->assertLessThanOrEqual($width - 2, strlen($line), 'wrapped to fit the terminal');
        }
        $this->assertSame(
            trim(preg_replace('/\s+/', ' ', $note) ?? ''),
            trim(preg_replace('/\s+/', ' ', implode(' ', $noteLines)) ?? '')
        );
        $this->assertMatchesRegularExpression('/^cf\.other\s+fine\s+fine\s+ok\s*$/', end($lines));
    }

    public function testAShortNoteIsOneIndentedLineAndNoNoteIsNoLine(): void
    {
        [, $out] = $this->cli()->tableFor($this->auditOf([
            new Check('a.one', 'g', 'x', 'y', Check::INFO, false, 'Short note.'),
            new Check('a.two', 'g', 'x', 'y', Check::INFO),
        ]));
        $lines = explode("\n", rtrim($out, "\n"));
        $this->assertCount(4, $lines);
        $this->assertSame('    Short note.', $lines[2]);
        $this->assertStringStartsWith('a.two', $lines[3]);
    }

    public function testApplyAndSsoTestNeedTheirArgument(): void
    {
        foreach (['apply', 'ssotest'] as $command) {
            try {
                $this->cli()->runCommand($command);
                $this->fail("$command ran without its argument");
            } catch (\splitbrain\phpcli\Exception $e) {
                $this->assertSame(\splitbrain\phpcli\Exception::E_OPT_ARG_REQUIRED, $e->getCode(), $command);
            }
        }
    }

    // endregion
    // region apply

    public function testApplyWritesTheSettingLogsAndReportsIt(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['sso'] = 0;
        $cli = $this->cli();
        [$code] = $cli->runCommand('apply', 'dw.sso');
        $this->assertSame(0, $code);
        $this->assertStringContainsString(
            "\$conf['plugin']['cloudflare']['sso'] = 1;",
            (string)file_get_contents($this->localConf())
        );
        $this->assertCount(1, $cli->messages('success'));
        $this->assertStringContainsString('sso', $cli->messages('success')[0]);
        $changes = ChangeLog::recent();
        $this->assertSame('dw.sso', $changes[0]['check']);
        $this->assertStringContainsString('sso', $changes[0]['change']);
    }

    public function testApplyOfAnUnknownCheckIsAFatalError(): void
    {
        $cli = $this->cli();
        $before = (string)file_get_contents($this->localConf());
        [$code] = $cli->runCommand('apply', 'no.such.check');
        $this->assertSame(1, $code);
        $this->assertSame(['Nothing to apply for no.such.check'], $cli->messages('critical'));
        $this->assertSame([], $cli->messages('success'));
        $this->assertSame($before, (string)file_get_contents($this->localConf()));
        $this->assertSame([], ChangeLog::recent());
    }

    public function testApplyOfACheckThatNeedsNothingIsRefused(): void
    {
        global $conf;
        $conf['securecookie'] = 1; // already right: not offered, so not applied
        $cli = $this->cli();
        [$code] = $cli->runCommand('apply', 'dw.securecookie');
        $this->assertSame(1, $code);
        $this->assertCount(1, $cli->messages('critical'));
        $this->assertSame([], ChangeLog::recent());
    }

    // endregion
    // region purge

    public function testPurgeWithoutAnApiTokenIsAFatalError(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand('purge');
        $this->assertSame(1, $code);
        $this->assertSame([$cli->getLang('note_token')], $cli->messages('critical'));
        $this->assertSame([], ChangeLog::recent(), 'nothing was purged, so nothing is logged');
    }

    // endregion
    // region ssotest

    public function testSsoTestOfAValidTokenNamesTheUser(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', AccessJwtTest::token(['exp' => 2000000000]));
        $this->assertSame(0, $code);
        $this->assertSame(
            ['Valid token from ' . AccessJwtTest::ISSUER, 'Maps to DokuWiki user: testuser'],
            $cli->messages('success')
        );
        $this->assertSame(['Identity: arthur@example.com, expires ' . date('c', 2000000000)], $cli->messages('info'));
    }

    public function testSsoTestWarnsAndFailsWhenNoUserHasTheEmail(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', AccessJwtTest::token(['email' => 'ford@example.com']));
        $this->assertSame(1, $code);
        $this->assertCount(1, $cli->messages('warning'));
        $this->assertStringContainsString('No single DokuWiki user has this email', $cli->messages('warning')[0]);
        $this->assertSame(['Valid token from ' . AccessJwtTest::ISSUER], $cli->messages('success'));
    }

    public function testSsoTestOfAServiceTokenHasNoUserAndIsFine(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand(
            'ssotest',
            AccessJwtTest::token(['email' => null, 'common_name' => 'abc.access'])
        );
        $this->assertSame(0, $code);
        $this->assertStringContainsString('Service token (common_name abc.access)', $cli->messages('info')[0]);
        $this->assertSame([], $cli->messages('warning'));
    }

    public function testSsoTestOfABadTokenIsAFatalError(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', AccessJwtTest::token(['aud' => ['other']]));
        $this->assertSame(1, $code);
        $this->assertCount(1, $cli->messages('critical'));
        $this->assertSame([], $cli->messages('success'));
    }

    public function testSsoTestReadsTheTokenFromStandardInputForADash(): void
    {
        $cli = $this->cli();
        $cli->stdin = AccessJwtTest::token() . "\n";
        [$code] = $cli->runCommand('ssotest', '-');
        $this->assertSame(0, $code);
        $this->assertContains('Maps to DokuWiki user: testuser', $cli->messages('success'));
    }

    public function testSsoTestWithEmptyStandardInputIsFatal(): void
    {
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', '-');
        $this->assertSame(1, $code);
        $this->assertCount(1, $cli->messages('critical'));
    }

    public function testSsoTestSetsUpTheAuthBackendItselfAndSaysWhenThereIsNone(): void
    {
        global $auth, $conf;
        $auth = null;
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', AccessJwtTest::token());
        $this->assertSame(0, $code);
        $this->assertContains('Maps to DokuWiki user: testuser', $cli->messages('success'));

        $conf['useacl'] = 0;
        $auth = null;
        $cli = $this->cli();
        [$code] = $cli->runCommand('ssotest', AccessJwtTest::token());
        $this->assertSame(1, $code);
        $this->assertSame(['No auth backend'], $cli->messages('critical'));
    }

    // endregion
    // region enforce-off

    public function testEnforceOffSwitchesTheSettingOffAndLogsIt(): void
    {
        $local = "<?php\n\$conf['title'] = 'Test';\n\$conf['plugin']['cloudflare']['access_enforce'] = 1;\n";
        file_put_contents($this->localConf(), $local);
        $cli = $this->cli();
        [$code] = $cli->runCommand('enforce-off');
        $this->assertSame(0, $code);
        $after = (string)file_get_contents($this->localConf());
        // off is the default, so the Configuration Manager drops the line instead of writing a 0
        $this->assertStringNotContainsString('access_enforce', $after);
        $this->assertStringContainsString("\$conf['title'] = 'Test';", $after, 'the other settings stay');
        $this->assertCount(1, $cli->messages('success'));
        $this->assertStringContainsString('access_enforce', $cli->messages('success')[0]);
        $changes = ChangeLog::recent();
        $this->assertSame('dw.access_enforce', $changes[0]['check']);
    }

    public function testEnforceOffNeedsNoApiTokenNorAccessToken(): void
    {
        // the recovery has to work when everything else is broken: no token, no team, nothing
        global $conf;
        $conf['plugin']['cloudflare']['access_team'] = '';
        $conf['plugin']['cloudflare']['access_aud'] = '';
        $cli = $this->cli();
        [$code] = $cli->runCommand('enforce-off');
        $this->assertSame(0, $code);
        $this->assertSame([], $cli->messages('critical'));
    }

    public function testEnforceOffFailsLoudlyWhenTheConfigPluginIsDisabled(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['access_enforce'] = 1;
        $before = (string)file_get_contents($this->localConf());
        plugin_disable('config');
        try {
            $cli = $this->cli();
            [$code] = $cli->runCommand('enforce-off');
        } finally {
            plugin_enable('config');
        }
        $this->assertSame(1, $code, 'the exit code says it did not work');
        $this->assertSame(['The config plugin is disabled'], $cli->messages('critical'));
        $this->assertSame($before, (string)file_get_contents($this->localConf()));
        $this->assertSame([], ChangeLog::recent());
    }

    // endregion
}
