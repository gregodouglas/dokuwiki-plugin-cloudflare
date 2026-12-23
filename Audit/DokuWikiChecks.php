<?php

namespace dokuwiki\plugin\cloudflare\Audit;

use dokuwiki\Ip;
use dokuwiki\plugin\cloudflare\AccessJwt;
use dokuwiki\plugin\cloudflare\Check;

/**
 * The DokuWiki side of the settings check: HTTPS, client IP, cookies, compression,
 * Access sign-on and Access enforcement
 *
 * @license MIT
 */
class DokuWikiChecks
{
    /**
     * @param Context $context
     * @param DokuWikiConfig $config
     */
    public function __construct(protected Context $context, protected DokuWikiConfig $config)
    {
    }

    /**
     * Did this request come over HTTPS? DokuWiki has had its own class for this since 2026-07-14
     */
    protected static function isSsl(): bool
    {
        // @phpstan-ignore function.alreadyNarrowedType (true here, not on older releases)
        return method_exists(Ip::class, 'isSsl') ? Ip::isSsl() : is_ssl();
    }

    /**
     * @return Check[]
     */
    public function checks(): array
    {
        global $conf;
        global $INPUT;
        $checks = [];

        if ($this->context->isWebRequest) {
            $url = $this->wikiUrl();
            $https = self::isSsl() && str_starts_with($url, 'https://');
            $checks[] = new Check('dw.https', 'dokuwiki', $url, 'https://', $https ? Check::OK : Check::WARN);

            $cfip = $INPUT->server->str('HTTP_CF_CONNECTING_IP');
            if ($cfip === '') {
                $checks[] = new Check('dw.clientip', 'dokuwiki', $this->context->lang('val_nocf'), '', Check::INFO);
            } else {
                $ip = clientIP(true);
                $checks[] = new Check(
                    'dw.clientip',
                    'dokuwiki',
                    $ip,
                    $cfip,
                    $ip === $cfip ? Check::OK : Check::WARN,
                    false,
                    $ip === $cfip ? '' : $this->context->lang('note_clientip')
                );
            }
        }

        $checks[] = new Check(
            'dw.securecookie',
            'dokuwiki',
            $this->context->onoff($conf['securecookie']),
            $this->context->onoff(1),
            $conf['securecookie'] ? Check::OK : Check::WARN,
            true
        );
        $checks[] = new Check(
            'dw.compress',
            'dokuwiki',
            $this->context->onoff($conf['compress']),
            $this->context->onoff(1),
            $conf['compress'] ? Check::OK : Check::INFO,
            true
        );

        $checks = array_merge($checks, $this->ssoChecks());
        return $checks;
    }

    /**
     * @return string the absolute base URL of this wiki (replaced in tests)
     */
    protected function wikiUrl(): string
    {
        return DOKU_URL;
    }

    /**
     * @return Check[]
     */
    protected function ssoChecks(): array
    {
        global $INPUT;
        $checks = [];
        $plugin = $this->context->plugin;
        $on = (bool)$plugin->getConf('sso');
        $configured = trim((string)$plugin->getConf('access_team')) !== ''
            && trim((string)$plugin->getConf('access_aud')) !== '';

        $checks[] = new Check(
            'dw.sso',
            'access',
            $this->context->onoff($on),
            $this->context->onoff(1),
            $on ? ($configured ? Check::OK : Check::ERROR) : Check::INFO,
            !$on && $configured,
            $on && !$configured ? $this->context->lang('note_sso_unconfigured') : ''
        );

        // on a web request, show what this request's Access token resolves to
        if ($this->context->isWebRequest && $configured) {
            $jwt = $INPUT->server->str(AccessJwt::SERVER_KEY);
            if ($jwt === '') {
                $checks[] = new Check(
                    'dw.ssotoken',
                    'access',
                    $this->context->lang('val_notoken'),
                    '',
                    Check::WARN,
                    false,
                    $this->context->lang('note_notoken')
                );
            } else {
                try {
                    $validator = new AccessJwt(
                        $plugin->getConf('access_team'),
                        $plugin->getConf('access_aud')
                    );
                    $claims = $validator->validate($jwt);
                    $tokenValid = true;
                    $email = (string)($claims['email'] ?? '');
                    $checks[] = new Check(
                        'dw.ssotoken',
                        'access',
                        $this->context->lang('val_validtoken', $email ?: '-'),
                        '',
                        Check::OK
                    );
                } catch (\Throwable $e) {
                    $checks[] = new Check(
                        'dw.ssotoken',
                        'access',
                        $e->getMessage(),
                        '',
                        Check::ERROR,
                        false,
                        $this->context->lang('note_badtoken')
                    );
                }
            }
        }

        $checks[] = $this->enforceCheck($configured, $tokenValid ?? false);
        return $checks;
    }

    /**
     * Refuse requests that didn't come through Access?
     *
     * Apply is only offered on a web request whose own Access token validates with the
     * current settings: proof that switching it on won't lock everybody out.
     *
     * @param bool $configured team domain and AUD are set
     * @param bool $tokenValid this (web) request carries a valid Access token
     * @return Check
     */
    protected function enforceCheck(bool $configured, bool $tokenValid): Check
    {
        $ctx = $this->context;
        $on = (bool)$ctx->plugin->getConf('access_enforce');
        if ($on) {
            return new Check(
                'dw.access_enforce',
                'access',
                $ctx->onoff(1),
                $ctx->onoff(1),
                $configured ? Check::OK : Check::ERROR,
                false,
                $configured ? '' : $ctx->lang('note_enforce_unconfigured')
            );
        }
        $note = match (true) {
            !$configured => $ctx->lang('note_enforce_unconfigured'),
            !$ctx->isWebRequest => $ctx->lang('note_enforce_web'),
            !$tokenValid => $ctx->lang('note_enforce_notoken'),
            default => $ctx->lang('note_enforce_off'),
        };
        return new Check(
            'dw.access_enforce',
            'access',
            $ctx->onoff(0),
            $ctx->onoff(1),
            $configured ? Check::WARN : Check::INFO,
            $configured && $ctx->isWebRequest && $tokenValid,
            $note
        );
    }

    /**
     * Switch on access_enforce, after proving this request's own Access token validates
     *
     * @return string
     * @throws \Exception
     */
    public function applyEnforce(): string
    {
        global $INPUT;
        if (!$this->context->isWebRequest) throw new \RuntimeException($this->context->lang('note_enforce_web'));
        // throws when the token is missing or doesn't validate with the current settings
        (new AccessJwt(
            (string)$this->context->plugin->getConf('access_team'),
            (string)$this->context->plugin->getConf('access_aud')
        ))->validate($INPUT->server->str(AccessJwt::SERVER_KEY));
        return $this->config->set('plugin____cloudflare____access_enforce', 1);
    }
}
