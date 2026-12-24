<?php

namespace EmailValidator\Tests\Validator;

use EmailValidator\Validator\MxValidator;
use EmailValidator\EmailAddress;
use EmailValidator\Policy;
use PHPUnit\Framework\TestCase;

class MxValidatorTest extends TestCase
{
    public function testValidate(): void
    {
        $resolver = function (): array {
            self::fail('DNS must not be asked when the MX check is off.');
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => false]), $resolver);

        self::assertTrue($validator->validate(new EmailAddress('user@example.com')));
        self::assertFalse($validator->lookupFailed());
    }

    /**
     * @group network
     */
    public function testValidateDns(): void
    {
        $policy = [
            'checkMxRecords' => true
        ];
        $validator = new MxValidator(new Policy($policy));
        self::assertTrue($validator->validate(new EmailAddress('stymiee@gmail.com')));
    }

    /**
     * @dataProvider recordsProvider
     *
     * @param array<int, mixed> $records The answer for each record type; a
     *     type that is left out has no records
     * @param bool $implicitMx The allowImplicitMx policy setting
     * @param bool $expected Whether the address is valid
     * @param array<int, string> $asked The record types looked up, in order
     * @param bool $lookupFailed Whether a lookup is reported as failed
     */
    public function testValidateRecords(
        array $records,
        bool $implicitMx,
        bool $expected,
        array $asked,
        bool $lookupFailed = false
    ): void {
        $questions = [];
        $resolver = static function (string $host, int $type) use ($records, &$questions) {
            self::assertSame('school.example.', $host);
            $questions[] = [DNS_MX => 'MX', DNS_A => 'A', DNS_AAAA => 'AAAA'][$type];

            return array_key_exists($type, $records) ? $records[$type] : [];
        };
        $policy = new Policy(['checkMxRecords' => true, 'allowImplicitMx' => $implicitMx]);
        $validator = new MxValidator($policy, $resolver);

        self::assertSame($expected, $validator->validate(new EmailAddress('user@school.example')));
        self::assertSame($asked, $questions);
        self::assertSame($lookupFailed, $validator->lookupFailed());
    }

    /**
     * @return array<string, array{0: array<int, mixed>, 1: bool, 2: bool, 3: array<int, string>, 4?: bool}>
     */
    public function recordsProvider(): array
    {
        return [
            'MX record' => [
                [DNS_MX => [['target' => 'mx.school.example']]],
                false,
                true,
                ['MX'],
            ],
            'null MX' => [
                [DNS_MX => [['target' => '']], DNS_A => [['ip' => '192.0.2.1']]],
                true,
                false,
                ['MX'],
            ],
            'null MX written with a dot' => [
                [DNS_MX => [['target' => '.']]],
                false,
                false,
                ['MX'],
            ],
            'null MX next to a real MX record' => [
                [DNS_MX => [['target' => ''], ['target' => 'mx.school.example']]],
                false,
                true,
                ['MX'],
            ],
            'no MX record, an A record, implicit MX off' => [
                [DNS_A => [['ip' => '192.0.2.1']]],
                false,
                false,
                ['MX'],
            ],
            'no MX record, an A record, implicit MX on' => [
                [DNS_A => [['ip' => '192.0.2.1']]],
                true,
                true,
                ['MX', 'A'],
            ],
            'no MX record, an AAAA record only' => [
                [DNS_AAAA => [['ipv6' => '2001:db8::1']]],
                true,
                true,
                ['MX', 'A', 'AAAA'],
            ],
            'no records at all' => [
                [],
                true,
                false,
                ['MX', 'A', 'AAAA'],
            ],
            'MX lookup failed' => [
                [DNS_MX => false],
                true,
                false,
                ['MX'],
                true,
            ],
            'MX lookup failed, implicit MX off' => [
                [DNS_MX => false],
                false,
                false,
                ['MX'],
                true,
            ],
            'A lookup failed, no AAAA record' => [
                [DNS_A => false],
                true,
                false,
                ['MX', 'A', 'AAAA'],
                true,
            ],
            'A lookup failed, an AAAA record' => [
                [DNS_A => false, DNS_AAAA => [['ipv6' => '2001:db8::1']]],
                true,
                true,
                ['MX', 'A', 'AAAA'],
            ],
            'AAAA lookup failed' => [
                [DNS_AAAA => false],
                true,
                false,
                ['MX', 'A', 'AAAA'],
                true,
            ],
            'resolver answers null' => [
                [DNS_MX => null],
                false,
                false,
                ['MX'],
                true,
            ],
            'resolver answers a string' => [
                [DNS_MX => 'mx.school.example'],
                false,
                false,
                ['MX'],
                true,
            ],
            'MX record without a target' => [
                [DNS_MX => [['pri' => 10]]],
                false,
                false,
                ['MX'],
                true,
            ],
            'MX target with a trailing dot' => [
                [DNS_MX => [['target' => 'mx.school.example.']]],
                false,
                true,
                ['MX'],
            ],
            'real MX record next to a broken one' => [
                [DNS_MX => [['target' => 'mx.school.example'], 'mx2.school.example']],
                false,
                false,
                ['MX'],
                true,
            ],
            'A and AAAA lookups both failed' => [
                [DNS_A => false, DNS_AAAA => false],
                true,
                false,
                ['MX', 'A', 'AAAA'],
                true,
            ],
            'A lookup answers a list with false in it' => [
                [DNS_A => [false]],
                true,
                false,
                ['MX', 'A', 'AAAA'],
                true,
            ],
            'A lookup answers true' => [
                [DNS_A => true],
                true,
                false,
                ['MX', 'A', 'AAAA'],
                true,
            ],
        ];
    }

    public function testInternationalDomainIsAskedAsPunycode(): void
    {
        $hosts = [];
        $resolver = static function (string $host) use (&$hosts): array {
            $hosts[] = $host;

            return [['target' => 'mx.example']];
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => true]), $resolver);

        self::assertTrue($validator->validate(new EmailAddress('user@münchen.de')));
        self::assertSame(['xn--mnchen-3ya.de.'], $hosts);
    }

    public function testDefaultResolverCanBeSerialized(): void
    {
        $resolver = new \ReflectionProperty(MxValidator::class, 'resolver');
        $resolver->setAccessible(true);
        $validator = unserialize(serialize(new MxValidator(new Policy(['checkMxRecords' => true]))));

        self::assertInstanceOf(MxValidator::class, $validator);
        self::assertSame([MxValidator::class, 'getRecords'], $resolver->getValue($validator));
    }

    public function testLookupFailedIsResetByTheNextValidation(): void
    {
        $answers = [false, [['target' => 'mx.school.example']]];
        $resolver = static function () use (&$answers) {
            return array_shift($answers);
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => true]), $resolver);

        self::assertFalse($validator->validate(new EmailAddress('user@school.example')));
        self::assertTrue($validator->lookupFailed());
        self::assertTrue($validator->validate(new EmailAddress('user@school.example')));
        self::assertFalse($validator->lookupFailed());
    }

    public function testValidateNameThatCannotExist(): void
    {
        $resolver = function (): array {
            self::fail('DNS must not be asked about a name that cannot exist.');
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => true]), $resolver);

        // An invalid punycode label, and a label longer than 63 characters.
        foreach (['user@xn--a.com', 'user@' . str_repeat('a', 64) . '.com'] as $address) {
            self::assertFalse($validator->validate(new EmailAddress($address)), $address);
            self::assertFalse($validator->lookupFailed(), $address);
        }
    }
}
