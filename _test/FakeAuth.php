<?php

namespace dokuwiki\plugin\cloudflare\test;

use dokuwiki\Extension\AuthPlugin;

/**
 * An auth backend that lists a prepared set of users in a prepared shape, and knows nothing else
 */
class FakeAuth extends AuthPlugin
{
    /** @var array{int, int, array<string, string>}|null the arguments of the last retrieveUsers() */
    public ?array $asked = null;

    /** @var array<string, mixed>|false what getUserData() returns, false for "cannot read it" */
    public $userData = ['name' => 'Fake', 'mail' => 'arthur@example.com', 'grps' => ['user']];

    /**
     * @param array<int|string, mixed> $listing what retrieveUsers() returns
     * @param bool $canList whether it claims to be able to list users
     */
    public function __construct(private array $listing, private bool $canList = true)
    {
        parent::__construct();
    }

    /** @inheritdoc */
    public function canDo($cap)
    {
        return $cap === 'getUsers' && $this->canList;
    }

    /**
     * @param int $start
     * @param int $limit
     * @param array<string, string> $filter
     * @return array<int|string, mixed>
     */
    public function retrieveUsers($start = 0, $limit = 0, $filter = [])
    {
        $this->asked = [$start, $limit, $filter];
        return $this->listing;
    }

    /**
     * @param string $user
     * @param bool $requireGroups
     * @return array<string, mixed>|false
     */
    public function getUserData($user, $requireGroups = true)
    {
        return $this->userData;
    }
}
