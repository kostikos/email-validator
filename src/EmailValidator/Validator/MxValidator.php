<?php

declare(strict_types=1);

namespace EmailValidator\Validator;

use EmailValidator\EmailAddress;
use EmailValidator\Policy;

/**
 * Validates that the domain of an email address can receive email
 *
 * The domain passes when it has at least one MX record pointing at a host, or,
 * when it has no MX record at all, an A or AAAA record (the "implicit MX" of
 * RFC 5321, section 5.1). A domain whose only MX record is a "null MX"
 * (RFC 7505: preference 0, target ".") declares that it accepts no email and
 * fails, even when it has an address.
 *
 * A lookup that fails (the resolver timed out or returned an error) says
 * nothing about the domain. The address fails then too, but lookupFailed()
 * returns true, so the caller can tell it apart from a domain that cannot
 * receive email.
 *
 * The validation is only performed if enabled in the policy.
 */
class MxValidator extends AValidator
{
    /**
     * Looks up the DNS records of one type for a host
     *
     * Takes a fully qualified host name and a DNS_* constant and returns what
     * dns_get_record() returns: a list of records, an empty list when there
     * are none, or false when the lookup failed.
     *
     * @var callable
     */
    private $resolver;

    /**
     * Whether the last validation failed because a DNS lookup failed
     *
     * @var bool
     */
    private bool $lookupFailed = false;

    /**
     * @param Policy $policy The validation policy to use
     * @param callable|null $resolver Replaces dns_get_record(), for tests. It
     *     takes a host name and a DNS_* constant and returns a list of records
     *     or false when the lookup failed.
     */
    public function __construct(Policy $policy, ?callable $resolver = null)
    {
        parent::__construct($policy);
        // An array, not a closure, so that the validator can be serialized.
        $this->resolver = $resolver ?? [self::class, 'getRecords'];
    }

    /**
     * Validates that the domain of an email address can receive email
     *
     * @param EmailAddress $email The email address to validate
     * @return bool True if the domain can receive email or validation is
     *     disabled; false otherwise, including when a lookup failed
     */
    public function validate(EmailAddress $email): bool
    {
        $this->lookupFailed = false;

        if (!$this->policy->validateMxRecord()) {
            return true;
        }

        $domain = (string) $email->getDomain();
        $ascii = $domain === '' ? false : idn_to_ascii($domain, 0, INTL_IDNA_VARIANT_UTS46);
        if ($ascii === false || $ascii === '') {
            // Not a name that can exist in DNS.
            return false;
        }
        $host = rtrim($ascii, '.') . '.';

        $mxRecords = ($this->resolver)($host, DNS_MX);
        if ($mxRecords === false) {
            return $this->failLookup();
        }
        if ($mxRecords !== []) {
            foreach ($mxRecords as $record) {
                if (rtrim((string) ($record['target'] ?? ''), '.') !== '') {
                    return true;
                }
            }

            // Only a null MX: the domain accepts no email (RFC 7505). Its
            // address is not a fallback then.
            return false;
        }

        // No MX record: email is delivered to the address of the domain
        // itself (RFC 5321, section 5.1).
        foreach ([DNS_A, DNS_AAAA] as $type) {
            $addresses = ($this->resolver)($host, $type);
            if ($addresses === false) {
                return $this->failLookup();
            }
            if ($addresses !== []) {
                return true;
            }
        }

        return false;
    }

    /**
     * Tells whether the last validation failed because a DNS lookup failed
     *
     * When true, the domain may well receive email: the resolver did not
     * answer, so nothing is known about it.
     *
     * @return bool
     * @since 2.2.0
     */
    public function lookupFailed(): bool
    {
        return $this->lookupFailed;
    }

    /**
     * Records a failed lookup and fails the address
     *
     * @return bool Always false
     */
    private function failLookup(): bool
    {
        $this->lookupFailed = true;

        return false;
    }

    /**
     * Asks the resolver of this machine
     *
     * @param string $host The fully qualified host name
     * @param int $type A DNS_* constant
     * @return array<int, array<string, mixed>>|false The records, or false
     *     when the lookup failed
     */
    private static function getRecords(string $host, int $type)
    {
        // dns_get_record() raises a warning when it returns false. The false
        // is all that is needed here.
        set_error_handler(static function (): bool {
            return true;
        }, E_WARNING);
        try {
            return dns_get_record($host, $type);
        } finally {
            restore_error_handler();
        }
    }
}
