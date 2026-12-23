<?php

use dokuwiki\Extension\ActionPlugin;
use dokuwiki\Extension\Event;
use dokuwiki\Extension\EventHandler;
use dokuwiki\Form\Form;
use dokuwiki\plugin\cloudflare\Secrets;
use dokuwiki\plugin\cloudflare\Turnstile;

/**
 * Cloudflare Turnstile on the login, register, resend-password and (anonymous) edit forms
 *
 * Off by default (setting "turnstile"). Needs the site key in the plugin settings and
 * the secret in conf/local.protected.php:
 *   $conf['plugin']['cloudflare']['turnstile_secret'] = '...';
 *
 * @license MIT
 */
class action_plugin_cloudflare_turnstile extends ActionPlugin
{
    /** @var bool the last check couldn't be done: no answer from Cloudflare */
    protected bool $unanswered = false;

    /** @inheritdoc */
    public function register(EventHandler $controller): void
    {
        if (!$this->isActive()) return;

        foreach (['LOGIN', 'REGISTER', 'RESENDPWD', 'EDIT'] as $form) {
            $controller->register_hook("FORM_{$form}_OUTPUT", 'BEFORE', $this, 'handleFormOutput', strtolower($form));
        }
        $controller->register_hook('AUTH_LOGIN_CHECK', 'BEFORE', $this, 'handleLogin');
        $controller->register_hook('ACTION_ACT_PREPROCESS', 'BEFORE', $this, 'handleAction');
    }

    /**
     * @return bool Turnstile is switched on and configured
     */
    protected function isActive(): bool
    {
        return $this->getConf('turnstile')
            && $this->getConf('turnstile_sitekey') !== ''
            && Secrets::get($this, 'turnstile_secret') !== '';
    }

    /**
     * @param string $form login|register|resendpwd|edit
     * @return bool Turnstile applies to this form for the current user
     */
    protected function appliesTo(string $form): bool
    {
        global $INPUT;
        $forms = array_map(trim(...), explode(',', (string)$this->getConf('turnstile_forms')));
        if (!in_array($form, $forms, true)) return false;
        // edits: only for anonymous users
        if ($form === 'edit' && $INPUT->server->str('REMOTE_USER') !== '') return false;
        return true;
    }

    /**
     * Add the widget above the form's submit button
     *
     * @param Event $event
     * @param string $form
     */
    public function handleFormOutput(Event $event, $form): void
    {
        if (!$this->appliesTo($form)) return;

        /** @var Form $f */
        $f = $event->data;
        $pos = $f->findPositionByType('button');
        if ($pos === false) $pos = -1;

        $f->addHTML(Turnstile::widgetHtml($this->getConf('turnstile_sitekey'), $form), $pos);
    }

    /**
     * Check the widget on every password login
     *
     * Core accepts a user name and password from the form, from GET parameters, from
     * HTTP basic auth and from the API's core.login; all of them are checked, so none
     * can be used to guess passwords around Turnstile. Basic auth and core.login can't
     * show a widget, so they fail while Turnstile covers logins. (API Bearer tokens
     * and cookie sessions don't pass through here with a user name.)
     *
     * @param Event $event
     */
    public function handleLogin(Event $event): void
    {
        if (!$event->mayRunDefault()) return; // already logged in by Access
        if ((string)$event->data['user'] === '') return; // session or cookie, no password check
        if (!$this->appliesTo('login')) return;

        if ($this->verify('login')) return;

        $this->explain();
        auth_logoff();
        $event->result = false;
        $event->preventDefault();
    }

    /**
     * Check the widget when a register, resend-password or anonymous save is submitted
     *
     * @param Event $event
     */
    public function handleAction(Event $event): void
    {
        global $INPUT;
        $act = act_clean($event->data);

        if (in_array($act, ['register', 'resendpwd'], true)) {
            if (!$INPUT->post->bool('save') || !$this->appliesTo($act)) return;
            if ($this->verify($act)) return;
            $this->explain();
            $INPUT->post->set('save', false); // show the form again
            return;
        }

        // revert also writes a page
        if (in_array($act, ['save', 'revert'], true) && $this->appliesTo('edit')) {
            if ($this->verify('edit')) return;
            $this->explain();
            $event->data = 'preview'; // keep the text, show the form again
        }
    }

    /**
     * @return Turnstile the verifier, with the secret from the settings (replaced in tests)
     */
    protected function turnstile(): Turnstile
    {
        return new Turnstile(Secrets::get($this, 'turnstile_secret'));
    }

    /**
     * @param string $action the widget action the token must carry
     * @return bool
     */
    protected function verify(string $action): bool
    {
        global $INPUT;
        $turnstile = $this->turnstile();
        $passed = $turnstile->verify(
            $INPUT->post->str('cf-turnstile-response'),
            clientIP(true),
            $action,
            Turnstile::hostname()
        );
        $this->unanswered = $turnstile->isUnanswered();
        return $passed;
    }

    /**
     * Say why it didn't pass: trying again at once is no use while Cloudflare can't be asked
     */
    protected function explain(): void
    {
        msg($this->getLang($this->unanswered ? 'turnstile_unanswered' : 'turnstile_failed'), -1);
    }
}
