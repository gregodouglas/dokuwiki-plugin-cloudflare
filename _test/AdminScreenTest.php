<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use DokuWikiTest;

// phpcs:disable PSR1.Files.SideEffects.FoundWithSymbols -- the trait must exist before the class is declared
require_once __DIR__ . '/FakeCloudflare.php';

/**
 * The admin screen read as a document: its structure, not its exact markup
 *
 * @group plugin_cloudflare
 * @group plugins
 */
class AdminScreenTest extends DokuWikiTest
{
    use FakeCloudflare;

    /** @var string[] */
    protected $pluginsEnabled = ['cloudflare', 'config'];

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();
        require_once __DIR__ . '/AccessJwtTest.php';
        require_once __DIR__ . '/../admin.php';
        require_once __DIR__ . '/admin_plugin_cloudflare_double.php';
    }

    public function setUp(): void
    {
        parent::setUp();
        $this->setUpCloudflare();
        @unlink(ChangeLog::file());
    }

    /**
     * @param bool $api
     * @return \DOMXPath the screen as a document
     */
    protected function screen(bool $api = true): \DOMXPath
    {
        $admin = new \admin_plugin_cloudflare_double();
        $admin->audit = new \dokuwiki\plugin\cloudflare\Audit(
            AccessJwtTest::loadPlugin('admin'),
            $api ? $this->fakeApi() : null,
            true
        );
        $html = $admin->render();
        $dom = new \DOMDocument();
        $previous = libxml_use_internal_errors(true);
        try {
            $loaded = $dom->loadXML('<root>' . str_replace('&nbsp;', '&#160;', $html) . '</root>');
            $errors = libxml_get_errors();
        } finally {
            libxml_clear_errors();
            libxml_use_internal_errors($previous);
        }
        $this->assertTrue($loaded, 'the screen is well-formed: ' . ($errors[0]->message ?? ''));
        $this->assertSame([], $errors);
        return new \DOMXPath($dom);
    }

    /**
     * @param \DOMXPath $x
     * @param string $query
     * @param \DOMNode|null $context
     * @return list<string> the text of every match
     */
    protected function texts(\DOMXPath $x, string $query, ?\DOMNode $context = null): array
    {
        $found = $x->query($query, $context);
        $this->assertNotFalse($found);
        $out = [];
        foreach ($found as $node) {
            $this->assertInstanceOf(\DOMNode::class, $node);
            $out[] = trim((string)$node->textContent);
        }
        return $out;
    }

    /**
     * @param \DOMXPath $x
     * @param string $query
     * @return string the one match's text
     */
    protected function text(\DOMXPath $x, string $query): string
    {
        $texts = $this->texts($x, $query);
        $this->assertCount(1, $texts, $query);
        return $texts[0];
    }

    /**
     * @param string $key
     * @return string
     */
    protected function lang(string $key): string
    {
        return AccessJwtTest::loadPlugin('admin')->getLang($key);
    }

    /**
     * @param \DOMXPath $x
     * @param string $id the check's id
     * @return \DOMElement the table row that has the apply button of that check
     */
    protected function applyRow(\DOMXPath $x, string $id): \DOMElement
    {
        return $this->one($x, '//tr[.//input[@name="cf_apply" and @value="' . $id . '"]]');
    }

    /**
     * @param \DOMXPath $x
     * @param string $query
     * @param \DOMNode|null $context
     * @return \DOMElement the one element found
     */
    protected function one(\DOMXPath $x, string $query, ?\DOMNode $context = null): \DOMElement
    {
        $found = $x->query($query, $context);
        $this->assertNotFalse($found);
        $this->assertSame(1, $found->length, $query);
        $node = $found->item(0);
        $this->assertInstanceOf(\DOMElement::class, $node);
        return $node;
    }

    /**
     * @param \DOMXPath $x
     * @param \DOMElement $form
     * @return array<string, string> the fields of a form, by name
     */
    protected function fields(\DOMXPath $x, \DOMElement $form): array
    {
        $fields = [];
        $inputs = $x->query('.//input', $form);
        $this->assertNotFalse($inputs);
        foreach ($inputs as $input) {
            $this->assertInstanceOf(\DOMElement::class, $input);
            $fields[$input->getAttribute('name')] = $input->getAttribute('value');
        }
        return $fields;
    }

    public function testTheSummarySaysWhichHostAndWhetherATokenIsSet(): void
    {
        $x = $this->screen();
        $this->assertSame('Host: ' . self::HOST . ' · API token: set', $this->text($x, '//p[@class="summary"]'));
        $this->assertSame(self::HOST, $this->text($x, '//p[@class="summary"]/code'));

        $x = $this->screen(false);
        $this->assertSame('not set (Cloudflare checks skipped)', $this->text($x, '//p[@class="summary"]/strong'));
    }

    public function testWithoutATokenThePurgeSectionSaysWhyItHasNoButton(): void
    {
        $section = '//section[contains(@class,"group_purge")]';
        $x = $this->screen(false);
        $this->assertContains($this->lang('purge_needs'), $this->texts($x, $section . '/p'));
        $this->assertSame([], $this->texts($x, $section . '//button'));

        $x = $this->screen();
        $this->assertNotContains($this->lang('purge_needs'), $this->texts($x, $section . '/p'));
        $this->assertSame([$this->lang('btn_purge')], $this->texts($x, $section . '//button'));
    }

    public function testEachGroupIsASectionWithATitleAndATableOfFiveColumns(): void
    {
        $x = $this->screen();
        foreach (['access', 'cloudflare', 'dokuwiki', 'turnstile'] as $group) {
            $columns = ['setting', 'current', 'recommended', 'status', 'action'];
            $section = $this->one($x, '//section[contains(@class,"group_' . $group . '")]');
            $this->assertSame([$this->lang('grp_' . $group)], $this->texts($x, './h2', $section));
            $this->assertSame(
                array_map(fn($col) => $this->lang('col_' . $col), $columns),
                $this->texts($x, './/thead/tr/th', $section)
            );
            $rows = $x->query('.//tbody/tr', $section);
            $this->assertNotFalse($rows);
            $this->assertGreaterThan(0, $rows->length);
            foreach ($rows as $row) {
                $this->assertInstanceOf(\DOMElement::class, $row);
                $this->assertMatchesRegularExpression('/^status_(ok|warn|info|error)$/', $row->getAttribute('class'));
                $cells = $x->query('./td', $row);
                $this->assertNotFalse($cells);
                $this->assertSame(5, $cells->length);
            }
        }
    }

    public function testARowShowsLabelValuesStatusAndItsOwnApplyForm(): void
    {
        $x = $this->screen();
        $row = $this->applyRow($x, 'cf.rocket_loader');
        $this->assertSame('status_warn', $row->getAttribute('class'));
        $this->assertSame($this->lang('chk_cf_rocket_loader'), $this->texts($x, './td[1]/text()', $row)[0]);
        $this->assertSame(['on (' . $this->lang('src_zone') . ')'], $this->texts($x, './td[2]/code', $row));
        $this->assertSame(['off'], $this->texts($x, './td[3]/code', $row));
        $this->assertSame([$this->lang('status_warn')], $this->texts($x, './td[4]/span[@class="badge"]', $row));

        $form = $this->one($x, './td[5]/form', $row);
        $this->assertSame('post', strtolower($form->getAttribute('method')));
        $this->assertStringContainsString('apply', $form->getAttribute('class'));
        $fields = $this->fields($x, $form);
        $this->assertSame('admin', $fields['do']);
        $this->assertSame('cloudflare', $fields['page']);
        $this->assertSame('cf.rocket_loader', $fields['cf_apply']);
        $this->assertArrayHasKey('sectok', $fields);
        $button = $this->one($x, './/button', $form);
        $this->assertSame('submit', $button->getAttribute('type'));
        $this->assertSame($this->lang('btn_apply'), trim($button->textContent));
    }

    public function testANoteSitsUnderTheLabelAndOnlyWhenThereIsOne(): void
    {
        $x = $this->screen();
        $label = $this->lang('chk_cf_always_use_https');
        $row = $this->one($x, '//tr[td[1][starts-with(normalize-space(.), "' . $label . '")]]');
        $this->assertSame([$this->lang('note_always_https')], $this->texts($x, './td[1]/div[@class="note"]', $row));
        $ssl = $this->one($x, '//tr[td[1][starts-with(normalize-space(.), "' . $this->lang('chk_cf_ssl') . '")]]');
        $this->assertSame([], $this->texts($x, './td[1]/div', $ssl));
    }

    public function testAValueThatHasNoRecommendationHasNoCodeCell(): void
    {
        $x = $this->screen(false);
        $row = $this->one($x, '//tr[td[1][starts-with(normalize-space(.), "' . $this->lang('chk_cf_token') . '")]]');
        $this->assertSame([], $this->texts($x, './td[3]/code', $row));
        $this->assertSame([$this->lang('val_notset')], $this->texts($x, './td[2]/code', $row));
        $this->assertSame('status_info', $row->getAttribute('class'));
    }

    public function testNoApplyFormsOnTheGreyedTurnstileSection(): void
    {
        global $conf;
        $conf['plugin']['cloudflare']['turnstile'] = 0;
        $x = $this->screen();
        $section = $this->one($x, '//section[contains(@class,"group_turnstile")]');
        $this->assertStringContainsString('greyed', $section->getAttribute('class'));
        $this->assertSame([$this->lang('turnstile_greyed')], $this->texts($x, './p[@class="greyed_note"]', $section));
        $forms = $x->query('.//form', $section);
        $this->assertNotFalse($forms);
        $this->assertSame(0, $forms->length);
    }

    public function testThePurgeSectionHasAFormThatPostsTheRightFields(): void
    {
        $x = $this->screen();
        $section = $this->one($x, '//section[contains(@class,"group_purge")]');
        $this->assertSame([$this->lang('grp_purge')], $this->texts($x, './h2', $section));
        $this->assertSame([self::HOST], $this->texts($x, './p/code', $section));
        $form = $this->one($x, './/form', $section);
        $this->assertSame('post', strtolower($form->getAttribute('method')));
        $fields = $this->fields($x, $form);
        $this->assertSame('admin', $fields['do']);
        $this->assertSame('cloudflare', $fields['page']);
        $this->assertSame('1', $fields['cf_purge']);
        $this->assertArrayHasKey('sectok', $fields);
        $this->assertSame($this->lang('btn_purge'), trim($this->one($x, './/button', $form)->textContent));
    }

    public function testTheChangesAreListedWithTimeUserCheckAndWhatChanged(): void
    {
        $x = $this->screen();
        $section = $this->one($x, '//section[contains(@class,"group_changes")]');
        $this->assertSame([$this->lang('grp_changes')], $this->texts($x, './h2', $section));
        $this->assertSame([$this->lang('nochanges')], $this->texts($x, './p', $section));

        $_SERVER['REMOTE_USER'] = 'ada<d>';
        $GLOBALS['INPUT'] = new \dokuwiki\Input\Input();
        ChangeLog::record('cf.ssl', 'ssl = <i>strict</i>');
        unset($_SERVER['REMOTE_USER']);

        $x = $this->screen();
        $section = $this->one($x, '//section[contains(@class,"group_changes")]');
        $item = $this->one($x, './ul[@class="changes"]/li', $section);
        $time = $this->texts($x, './span[@class="time"]', $item)[0];
        $this->assertEqualsWithDelta(time(), strtotime($time), 5);
        $this->assertSame(['ada<d>'], $this->texts($x, './span[@class="user"]', $item));
        $this->assertSame(['cf.ssl'], $this->texts($x, './code', $item));
        $this->assertSame('ssl = <i>strict</i>', trim($this->texts($x, './text()[last()]', $item)[0]));
        $this->assertSame([], $this->texts($x, './/i', $item), 'what was changed is text, not markup');
    }
}
