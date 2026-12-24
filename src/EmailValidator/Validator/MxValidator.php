<?php

declare(strict_types=1);

namespace EmailValidator\Validator;

use EmailValidator\EmailAddress;
use EmailValidator\Policy;

/**
 * Validates that the domain of an email address can receive email
 *
 * The domain passes when it has at least one MX record pointing at a host. A
 * domain whose only MX records are "null MX" records (RFC 7505: target ".")
 * declares that it accepts no email and fails.
 *
 * A domain with no MX record at all fails, unless the policy allows the
 * "implicit MX" of RFC 5321, section 5.1: then an A or AAAA record is enough.
 * It is off by default, because a mistyped domain parked on a web server
 * (gmial.com, hotmial.com) has an A record but no MX record.
 *
 * A lookup that fails (the resolver timed out, returned an error, or gave an
 * answer that is not a list of records) says nothing about the domain. The
 * address fails then too, unless another lookup finds a record, and
 * lookupFailed() returns true, so the caller can tell it apart from a domain
 * that cannot receive email.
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
     *     takes a host name and a DNS_* constant and returns a list of records,
     *     an empty list when there are none, or false when the lookup failed.
     *     Any other answer is treated as a failed lookup.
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
        if (!self::isRecordList($mxRecords)) {
            return $this->failLookup();
        }
        if ($mxRecords !== []) {
            foreach ($mxRecords as $record) {
                if (!is_string($record['target'] ?? null)) {
                    // Not an MX record as dns_get_record() returns it.
                    return $this->failLookup();
                }
            }
            foreach ($mxRecords as $record) {
                if (rtrim($record['target'], '.') !== '') {
                    return true;
                }
            }

            // Only a null MX: the domain accepts no email (RFC 7505). Its
            // address is not a fallback then.
            return false;
        }

        if (!$this->policy->allowImplicitMx()) {
            return false;
        }

        // No MX record: email is delivered to the address of the domain
        // itself (RFC 5321, section 5.1). Both types are asked even when the
        // first lookup fails, so a domain with only an AAAA record can pass.
        $failed = false;
        foreach ([DNS_A, DNS_AAAA] as $type) {
            $addresses = ($this->resolver)($host, $type);
            if (!self::isRecordList($addresses)) {
                $failed = true;
            } elseif ($addresses !== []) {
                return true;
            }
        }

        return $failed ? $this->failLookup() : false;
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
     * Tells whether a resolver answer is a list of records
     *
     * @param mixed $answer What the resolver returned
     * @return bool True for an array whose elements are all arrays
     */
    private static function isRecordList($answer): bool
    {
        if (!is_array($answer)) {
            return false;
        }
        foreach ($answer as $record) {
            if (!is_array($record)) {
                return false;
            }
        }

        return true;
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
