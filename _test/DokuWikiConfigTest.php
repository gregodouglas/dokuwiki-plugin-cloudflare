<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Audit\Context;
use dokuwiki\plugin\cloudflare\Audit\DokuWikiConfig;
use DokuWikiTest;

/**
 * Changing DokuWiki's settings through the configuration manager
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class DokuWikiConfigTest extends DokuWikiTest
{
    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
    }

    /**
     * @return DokuWikiConfig
     */
    protected function config(): DokuWikiConfig
    {
        return new DokuWikiConfig(new Context(AccessJwtTest::loadPlugin('admin'), null, false));
    }

    /**
     * @return string the file the configuration manager writes
     */
    protected function localFile(): string
    {
        global $config_cascade;
        return $config_cascade['main']['local'][0];
    }

    /**
     * @param string $key
     * @param mixed ...$args
     * @return string
     */
    protected function lang(string $key, ...$args): string
    {
        $text = AccessJwtTest::loadPlugin('admin')->getLang($key);
        return $args ? vsprintf($text, $args) : $text;
    }

    public function testSettingsAreSavedTogetherAndReported(): void
    {
        $file = $this->localFile();
        $original = (string)file_get_contents($file);
        file_put_contents($file, "<?php\n\$conf['title'] = 'Test';\n");
        touch($file, time() - 1000);
        clearstatcache();
        try {
            $done = $this->config()->setAll([
                'plugin____cloudflare____access_team' => 'team.cloudflareaccess.com',
                'plugin____cloudflare____sso' => 1,
            ]);
            $this->assertSame(
                "plugin____cloudflare____access_team = 'team.cloudflareaccess.com', plugin____cloudflare____sso = 1",
                $done
            );
            $saved = (string)file_get_contents($file);
            $this->assertStringContainsString(
                "\$conf['plugin']['cloudflare']['access_team'] = 'team.cloudflareaccess.com';",
                $saved
            );
            $this->assertStringContainsString("\$conf['plugin']['cloudflare']['sso'] = 1;", $saved);
            clearstatcache();
            $this->assertGreaterThan(time() - 100, filemtime($file), 'caches are told the settings changed');
        } finally {
            file_put_contents($file, $original);
        }
    }

    public function testASingleSetting(): void
    {
        $file = $this->localFile();
        $original = (string)file_get_contents($file);
        try {
            $done = $this->config()->set('plugin____cloudflare____access_enforce', 1);
            $this->assertSame('plugin____cloudflare____access_enforce = 1', $done);
        } finally {
            file_put_contents($file, $original);
        }
    }

    public function testNothingIsSavedWhenOneSettingIsRefused(): void
    {
        $file = $this->localFile();
        $original = (string)file_get_contents($file);
        file_put_contents($file, "<?php\n\$conf['title'] = 'Test';\n");
        try {
            try {
                $this->config()->setAll(['plugin____cloudflare____sso' => 1, 'plugin____cloudflare____nope' => 1]);
                $this->fail('accepted an unknown setting');
            } catch (\RuntimeException $e) {
                $this->assertSame('Unknown setting plugin____cloudflare____nope', $e->getMessage());
            }
            $this->assertStringNotContainsString('sso', (string)file_get_contents($file), 'all or none');
        } finally {
            file_put_contents($file, $original);
        }
    }

    public function testAValueTheSettingRefusesIsReported(): void
    {
        $file = $this->localFile();
        $original = (string)file_get_contents($file);
        try {
            $this->config()->set('plugin____cloudflare____access_aud', 'not hex at all');
            $this->fail('accepted');
        } catch (\RuntimeException $e) {
            $this->assertSame('Invalid value for plugin____cloudflare____access_aud', $e->getMessage());
        } finally {
            file_put_contents($file, $original);
        }
    }

    public function testASettingFixedInAProtectedFileIsRefused(): void
    {
        global $config_cascade;
        $protected = $config_cascade['main']['protected'][0] ?? null;
        $this->assertIsString($protected);
        $original = file_exists($protected) ? (string)file_get_contents($protected) : null;
        file_put_contents($protected, "<?php\n\$conf['plugin']['cloudflare']['sso'] = 0;\n");
        try {
            $this->config()->set('plugin____cloudflare____sso', 1);
            $this->fail('changed a protected setting');
        } catch (\RuntimeException $e) {
            $this->assertSame($this->lang('confprotected', 'plugin____cloudflare____sso'), $e->getMessage());
        } finally {
            if ($original === null) {
                unlink($protected);
            } else {
                file_put_contents($protected, $original);
            }
        }
    }

    public function testNothingIsSavedWhenTheConfigurationCannotBeWritten(): void
    {
        global $config_cascade;
        $before = $config_cascade['main']['local'];
        $config_cascade['main']['local'] = ['/nonexistent-folder/local.php'];
        try {
            $this->config()->set('plugin____cloudflare____sso', 1);
            $this->fail('saved');
        } catch (\RuntimeException $e) {
            $this->assertSame($this->lang('conflocked'), $e->getMessage());
        } finally {
            $config_cascade['main']['local'] = $before;
        }
    }

    public function testNothingHappensWhileTheConfigurationManagerIsDisabled(): void
    {
        global $plugin_controller;
        $plugin_controller->disable('config');
        try {
            $this->config()->set('plugin____cloudflare____sso', 1);
            $this->fail('changed settings without the config plugin');
        } catch (\RuntimeException $e) {
            $this->assertSame('The config plugin is disabled', $e->getMessage());
        } finally {
            $plugin_controller->enable('config');
        }
    }
}
