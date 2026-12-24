<?php

declare(strict_types=1);

namespace EmailValidator;

class Policy
{
    /**
     * @var bool
     */
    private bool $checkBannedListedEmail;

    /**
     * @var bool
     */
    private bool $checkDisposableEmail;

    /**
     * @var bool
     */
    private bool $checkFreeEmail;

    /**
     * @var array<string>
     */
    private array $bannedList;

    /**
     * @var bool
     */
    private bool $checkMxRecords;

    /**
     * @var array<string>
     */
    private array $disposableList;

    /**
     * @var array<string>
     */
    private array $freeList;

    /**
     * @var bool
     */
    private bool $localDisposableOnly;

    /**
     * @var bool
     */
    private bool $localFreeOnly;

    /**
     * @var bool
     */
    private bool $allowImplicitMx;

    public function __construct(array $config = [])
    {
        $this->checkMxRecords = (bool) ($config['checkMxRecords'] ?? true);
        $this->checkBannedListedEmail = (bool) ($config['checkBannedListedEmail'] ?? false);
        $this->checkDisposableEmail = (bool) ($config['checkDisposableEmail'] ?? false);
        $this->checkFreeEmail = (bool) ($config['checkFreeEmail'] ?? false);
        $this->localDisposableOnly = (bool) ($config['LocalDisposableOnly'] ?? false);
        $this->localFreeOnly = (bool) ($config['LocalFreeOnly'] ?? false);
        $this->allowImplicitMx = (bool) ($config['allowImplicitMx'] ?? false);

        $this->bannedList = $config['bannedList'] ?? [];
        $this->disposableList = $config['disposableList'] ?? [];
        $this->freeList = $config['freeList'] ?? [];
    }

    /**
     * Accept a domain without MX records that has an A or AAAA record?
     *
     * @return bool
     * @since 2.2.0
     */
    public function allowImplicitMx(): bool
    {
        return $this->allowImplicitMx;
    }

    /**
     * Validate MX records?
     *
     * @return bool
     */
    public function validateMxRecord(): bool
    {
        return $this->checkMxRecords;
    }

    /**
     * Check domain if it is on the banned list?
     *
     * @return bool
     */
    public function checkBannedListedEmail(): bool
    {
        return $this->checkBannedListedEmail;
    }

    /**
     * Check if the domain is used by a disposable email site?
     *
     * @return bool
     */
    public function checkDisposableEmail(): bool
    {
        return $this->checkDisposableEmail;
    }

    /**
     * Check if the domain is used by a free email site?
     *
     * @return bool
     */
    public function checkFreeEmail(): bool
    {
        return $this->checkFreeEmail;
    }

    /**
     * Check if only a local copy of disposable email address domains should be used. Saves the overhead of
     * making HTTP requests to get the list the first time that validation is called.
     *
     * @return bool
     */
    public function checkDisposableLocalListOnly(): bool
    {
        return $this->localDisposableOnly;
    }

    /**
     * Check if only a local copy of free email address domains should be used. Saves the overhead of
     * making HTTP requests to get the list the first time that validation is called.
     *
     * @return bool
     */
    public function checkFreeLocalListOnly(): bool
    {
        return $this->localFreeOnly;
    }

    /**
     * Returns the list of banned domains.
     *
     * @return array<string>
     */
    public function getBannedList(): array
    {
        return $this->bannedList;
    }

    /**
     * Returns the list of free email provider domains.
     *
     * @return array<string>
     */
    public function getFreeList(): array
    {
        return $this->freeList;
    }

    /**
     * Returns the list of disposable email domains.
     *
     * @return array<string>
     */
    public function getDisposableList(): array
    {
        return $this->disposableList;
    }
}
