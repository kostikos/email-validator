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
        $policy = [
            'checkMxRecords' => false
        ];
        $validator = new MxValidator(new Policy($policy));
        self::assertTrue($validator->validate(new EmailAddress('user@example.com')));
    }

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
     * @param array<int, array<int, array<string, string>>|false> $records The
     *     records of each type; a type that is left out has none
     * @param bool $expected Whether the address is valid
     * @param array<int, string> $asked The record types looked up, in order
     */
    public function testValidateRecords(array $records, bool $expected, array $asked): void
    {
        $questions = [];
        $resolver = static function (string $host, int $type) use ($records, &$questions) {
            self::assertSame('school.example.', $host);
            $questions[] = [DNS_MX => 'MX', DNS_A => 'A', DNS_AAAA => 'AAAA'][$type];

            return $records[$type] ?? [];
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => true]), $resolver);

        self::assertSame($expected, $validator->validate(new EmailAddress('user@school.example')));
        self::assertSame($asked, $questions);
    }

    /**
     * @return array<string, array{array<int, mixed>, bool, array<int, string>}>
     */
    public function recordsProvider(): array
    {
        return [
            'MX record' => [
                [DNS_MX => [['target' => 'mx.school.example']]],
                true,
                ['MX'],
            ],
            'null MX' => [
                [DNS_MX => [['target' => '']], DNS_A => [['ip' => '192.0.2.1']]],
                false,
                ['MX'],
            ],
            'null MX written with a dot' => [
                [DNS_MX => [['target' => '.']]],
                false,
                ['MX'],
            ],
            'null MX next to a real MX record' => [
                [DNS_MX => [['target' => ''], ['target' => 'mx.school.example']]],
                true,
                ['MX'],
            ],
            'no MX record, an A record' => [
                [DNS_A => [['ip' => '192.0.2.1']]],
                true,
                ['MX', 'A'],
            ],
            'no MX record, an AAAA record only' => [
                [DNS_AAAA => [['ipv6' => '2001:db8::1']]],
                true,
                ['MX', 'A', 'AAAA'],
            ],
            'no records at all' => [
                [],
                false,
                ['MX', 'A', 'AAAA'],
            ],
            'MX lookup failed' => [
                [DNS_MX => false],
                true,
                ['MX'],
            ],
            'A lookup failed' => [
                [DNS_A => false],
                true,
                ['MX', 'A'],
            ],
        ];
    }

    public function testValidateNameThatCannotExist(): void
    {
        $resolver = function (): array {
            self::fail('DNS must not be asked about a name that cannot exist.');
        };
        $validator = new MxValidator(new Policy(['checkMxRecords' => true]), $resolver);

        self::assertFalse($validator->validate(new EmailAddress('user@xn--a.com')));
        self::assertFalse($validator->validate(new EmailAddress('user@ab--cd.com')));
    }
}
