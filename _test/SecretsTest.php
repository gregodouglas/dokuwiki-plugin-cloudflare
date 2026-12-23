<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Secrets;
use DokuWikiTest;

/**
 * Secrets come from the security plugin's helper when it is installed, else the configuration
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class SecretsTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'security'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
    }

    public function setUp(): void
    {
        global $conf;
        parent::setUp();
        $conf['plugin']['cloudflare']['apitoken'] = 'from-conf';
        putenv('DOKUWIKI_CLOUDFLARE_APITOKEN');
    }

    public function tearDown(): void
    {
        putenv('DOKUWIKI_CLOUDFLARE_APITOKEN');
        parent::tearDown();
    }

    public function testConfigurationWhenNothingElseIsSet(): void
    {
        $this->assertSame('from-conf', Secrets::get(AccessJwtTest::loadPlugin('action', 'cloudflare_sso'), 'apitoken'));
    }

    public function testSecurityHelperEnvironmentWins(): void
    {
        if (!is_dir(DOKU_PLUGIN . 'security')) $this->markTestSkipped('the security plugin is not installed');
        putenv('DOKUWIKI_CLOUDFLARE_APITOKEN=from-env');
        $this->assertSame('from-env', Secrets::get(AccessJwtTest::loadPlugin('action', 'cloudflare_sso'), 'apitoken'));
    }

    public function testWithoutSecurityPlugin(): void
    {
        global $plugin_controller;
        putenv('DOKUWIKI_CLOUDFLARE_APITOKEN=from-env');
        $plugin_controller->disable('security');
        try {
            $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_sso');
            $this->assertSame('from-conf', Secrets::get($plugin, 'apitoken'));
        } finally {
            $plugin_controller->enable('security');
        }
    }

    public function testConfiguredSecretsAreTrimmedWithoutTheSecurityPlugin(): void
    {
        global $conf, $plugin_controller;
        $conf['plugin']['cloudflare']['apitoken'] = "  from-conf \n";
        $plugin_controller->disable('security');
        try {
            $plugin = AccessJwtTest::loadPlugin('action', 'cloudflare_sso');
            $this->assertSame('from-conf', Secrets::get($plugin, 'apitoken'));
            $conf['plugin']['cloudflare']['apitoken'] = '   ';
            $this->assertSame('', Secrets::get($plugin, 'apitoken'));
        } finally {
            $plugin_controller->enable('security');
        }
    }
}
