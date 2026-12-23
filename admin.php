<?php

use dokuwiki\Extension\AdminPlugin;
use dokuwiki\Form\Form;
use dokuwiki\plugin\cloudflare\Audit;
use dokuwiki\plugin\cloudflare\Audit\ChangeLog;
use dokuwiki\plugin\cloudflare\Check;

/**
 * Cloudflare admin page: settings check with per-item Apply, cache purge, change log
 *
 * @license MIT
 */
class admin_plugin_cloudflare extends AdminPlugin
{
    /** @var string[] display order of the check groups */
    protected const GROUPS = ['access', 'cloudflare', 'dokuwiki', 'turnstile'];

    /** @inheritdoc */
    public function forAdminOnly()
    {
        return true;
    }

    /** @inheritdoc */
    public function getMenuSort()
    {
        return 300;
    }

    /** @inheritdoc */
    public function handle(): void
    {
        global $INPUT;
        global $ID;

        if ($INPUT->server->str('REQUEST_METHOD') !== 'POST') return;
        $apply = $INPUT->post->str('cf_apply');
        $purge = $INPUT->post->bool('cf_purge');
        if ($apply === '' && !$purge) return;
        if (!checkSecurityToken()) return;

        $audit = $this->audit();
        try {
            if ($purge) {
                msg(hsc($audit->purge()), 1);
            } else {
                $done = self::outcome($audit->apply($apply));
                msg(hsc(sprintf($this->getLang('apply_ok'), $this->checkLabel($apply), $done)), 1);
            }
        } catch (\Exception $e) {
            msg(hsc(sprintf($this->getLang('apply_fail'), $e->getMessage())), -1);
        }

        // post/redirect/get, so a reload doesn't repeat the change
        send_redirect(wl($ID, ['do' => 'admin', 'page' => 'cloudflare'], true, '&'));
    }

    /**
     * What a change comes down to, for the message: "on" for "plugin____x____y = 1"
     *
     * The change list and the audit log keep the setting's own name.
     *
     * @param string $done what apply() returned
     * @return string
     */
    protected static function outcome(string $done): string
    {
        // one setting of the Configuration Manager; anything else is a sentence already
        if (!preg_match('/^\w+ = (\'[^\']*\'|[^\s,\']+)$/', $done, $match)) return $done;
        return match ($match[1]) {
            '1', 'true' => 'on',
            '0', 'false' => 'off',
            default => trim($match[1], "'"),
        };
    }

    /** @inheritdoc */
    public function html(): void
    {
        $audit = $this->audit();
        $checks = $audit->run();

        echo '<div class="plugin_cloudflare">';
        echo '<h1>' . hsc($this->getLang('menu')) . '</h1>';
        echo $this->locale_xhtml('intro');

        echo '<p class="summary">' . sprintf(
            $this->getLang('summary'),
            '<code>' . hsc($audit->hostname()) . '</code>',
            $audit->getApi()
                ? hsc($this->getLang('token_set'))
                : '<strong>' . hsc($this->getLang('token_notset')) . '</strong>'
        ) . '</p>';

        $grouped = [];
        foreach ($checks as $check) $grouped[$check->group][] = $check;

        foreach (self::GROUPS as $group) {
            if (empty($grouped[$group])) continue;
            $greyed = $group === 'turnstile' && $audit->turnstileRedundant() && !$this->getConf('turnstile');
            echo '<section class="group group_' . $group . ($greyed ? ' greyed' : '') . '">';
            echo '<h2>' . hsc($this->getLang('grp_' . $group)) . '</h2>';
            if ($greyed) {
                echo '<p class="greyed_note">' . hsc($this->getLang('turnstile_greyed')) . '</p>';
            }
            $this->printTable($grouped[$group], $greyed);
            echo '</section>';
        }

        $this->printPurge($audit);
        $this->printChanges();
        echo '</div>';
    }

    /**
     * @return Audit the checks and fixes, with the configured API token (a seam for tests)
     */
    protected function audit(): Audit
    {
        return Audit::fromConfig($this);
    }

    /**
     * @param Check[] $checks
     * @param bool $greyed disable the Apply buttons
     */
    protected function printTable(array $checks, bool $greyed): void
    {
        echo '<div class="table"><table class="inline">';
        echo '<thead><tr>';
        foreach (['setting', 'current', 'recommended', 'status', 'action'] as $col) {
            echo '<th>' . hsc($this->getLang('col_' . $col)) . '</th>';
        }
        echo '</tr></thead><tbody>';
        foreach ($checks as $check) {
            echo '<tr class="status_' . $check->status . '">';
            echo '<td>' . hsc($this->checkLabel($check->id));
            if ($check->note !== '') echo '<div class="note">' . hsc($check->note) . '</div>';
            echo '</td>';
            echo '<td><code>' . hsc($check->current) . '</code></td>';
            echo '<td>' . ($check->recommended !== '' ? '<code>' . hsc($check->recommended) . '</code>' : '') . '</td>';
            echo '<td><span class="badge">' . hsc($this->getLang('status_' . $check->status)) . '</span></td>';
            echo '<td>';
            if ($check->fixable && !$greyed) $this->printApplyButton($check->id);
            echo '</td>';
            echo '</tr>';
        }
        echo '</tbody></table></div>';
    }

    /**
     * @param string $id
     */
    protected function printApplyButton(string $id): void
    {
        $form = new Form(['method' => 'POST', 'class' => 'apply']);
        $form->setHiddenField('do', 'admin');
        $form->setHiddenField('page', 'cloudflare');
        $form->setHiddenField('cf_apply', $id);
        $form->addButton('submit', $this->getLang('btn_apply'))->attr('type', 'submit');
        echo $form->toHTML();
    }

    /**
     * @param Audit $audit
     */
    protected function printPurge(Audit $audit): void
    {
        echo '<section class="group group_purge">';
        echo '<h2>' . hsc($this->getLang('grp_purge')) . '</h2>';
        $host = '<code>' . hsc($audit->hostname()) . '</code>';
        echo '<p>' . sprintf(hsc($this->getLang('purge_intro')), $host) . '</p>';
        if ($audit->getApi() && $this->getConf('zone_id')) {
            $form = new Form(['method' => 'POST']);
            $form->setHiddenField('do', 'admin');
            $form->setHiddenField('page', 'cloudflare');
            $form->setHiddenField('cf_purge', '1');
            $form->addButton('submit', $this->getLang('btn_purge'))->attr('type', 'submit');
            echo $form->toHTML();
        } else {
            echo '<p>' . hsc($this->getLang('purge_needs')) . '</p>';
        }
        echo '</section>';
    }

    protected function printChanges(): void
    {
        echo '<section class="group group_changes">';
        echo '<h2>' . hsc($this->getLang('grp_changes')) . '</h2>';
        $changes = ChangeLog::recent();
        if (!$changes) {
            echo '<p>' . hsc($this->getLang('nochanges')) . '</p>';
        } else {
            echo '<ul class="changes">';
            foreach ($changes as $c) {
                echo '<li><span class="time">' . hsc($c['time'] ?? '') . '</span> '
                    . '<span class="user">' . hsc($c['user'] ?? '') . '</span> '
                    . '<code>' . hsc($c['check'] ?? '') . '</code> '
                    . hsc($c['change'] ?? '') . '</li>';
            }
            echo '</ul>';
        }
        echo '</section>';
    }

    /**
     * @param string $id
     * @return string
     */
    protected function checkLabel(string $id): string
    {
        return Check::label($this, $id);
    }
}
