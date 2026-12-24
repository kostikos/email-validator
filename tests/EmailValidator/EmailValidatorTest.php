<?php

namespace EmailValidator\Tests;

use EmailValidator\EmailAddress;
use EmailValidator\EmailValidator;
use EmailValidator\Policy;
use EmailValidator\Validator\BannedListValidator;
use EmailValidator\Validator\BasicValidator;
use EmailValidator\Validator\DisposableEmailValidator;
use EmailValidator\Validator\FreeEmailValidator;
use EmailValidator\Validator\MxValidator;
use EmailValidator\Validator\Rfc5322Validator;
use PHPUnit\Framework\TestCase;
use ReflectionException;

class EmailValidatorTest extends TestCase
{
    public function validateDataProvider(): array
    {
        return [
            [EmailValidator::FAIL_BASIC, false, true, true, true, true, true],
            [EmailValidator::FAIL_RFC5322, true, false, true, true, true, true],
            [EmailValidator::FAIL_MX_RECORD, true, true, false, true, true, true],
            [EmailValidator::FAIL_BANNED_DOMAIN, true, true, true, false, true, true],
            [EmailValidator::FAIL_DISPOSABLE_DOMAIN, true, true, true, true, false, true],
            [EmailValidator::FAIL_FREE_PROVIDER, true, true, true, true, true, false],
            [EmailValidator::NO_ERROR, true, true, true, true, true, true],
        ];
    }

    /**
     * @dataProvider validateDataProvider
     * @param int $errCode
     * @param bool $basic
     * @param bool $rfc5322
     * @param bool $mx
     * @param bool $banned
     * @param bool $disposable
     * @param bool $free
     * @throws ReflectionException
     */
    public function testValidate(int $errCode, bool $basic, bool $rfc5322, bool $mx, bool $banned, bool $disposable, bool $free): void
    {
        $emailValidator = new EmailValidator();

        $basicValidator = $this->createMock(BasicValidator::class);
        $basicValidator->method('validate')
            ->willReturn($basic);
        $bValidator = new \ReflectionProperty($emailValidator, 'basicValidator');
        $bValidator->setAccessible(true);
        $bValidator->setValue($emailValidator, $basicValidator);

        $rfc5322Validator = $this->createMock(Rfc5322Validator::class);
        $rfc5322Validator->method('validate')
            ->willReturn($rfc5322);
        $rValidator = new \ReflectionProperty($emailValidator, 'rfc5322Validator');
        $rValidator->setAccessible(true);
        $rValidator->setValue($emailValidator, $rfc5322Validator);

        $mxValidator = $this->createMock(MxValidator::class);
        $mxValidator->method('validate')
            ->willReturn($mx);
        $mValidator = new \ReflectionProperty($emailValidator, 'mxValidator');
        $mValidator->setAccessible(true);
        $mValidator->setValue($emailValidator, $mxValidator);

        $bannedValidator = $this->createMock(BannedListValidator::class);
        $bannedValidator->method('validate')
            ->willReturn($banned);
        $bnValidator = new \ReflectionProperty($emailValidator, 'bannedListValidator');
        $bnValidator->setAccessible(true);
        $bnValidator->setValue($emailValidator, $bannedValidator);

        $disposableValidator = $this->createMock(DisposableEmailValidator::class);
        $disposableValidator->method('validate')
            ->willReturn($disposable);
        $dValidator = new \ReflectionProperty($emailValidator, 'disposableEmailValidator');
        $dValidator->setAccessible(true);
        $dValidator->setValue($emailValidator, $disposableValidator);

        $freeValidator = $this->createMock(FreeEmailValidator::class);
        $freeValidator->method('validate')
            ->willReturn($free);
        $fValidator = new \ReflectionProperty($emailValidator, 'freeEmailValidator');
        $fValidator->setAccessible(true);
        $fValidator->setValue($emailValidator, $freeValidator);

        $reason = new \ReflectionProperty($emailValidator, 'reason');
        $reason->setAccessible(true);
        $emailValidator->validate('user@example.com');

        self::assertEquals($errCode, $reason->getValue($emailValidator));
    }

    public function errorReasonDataProvider(): array
    {
        return [
            [EmailValidator::FAIL_BASIC, 'Invalid format'],
            [EmailValidator::FAIL_RFC5322, 'Does not comply with RFC 5322'],
            [EmailValidator::FAIL_MX_RECORD, 'Domain does not accept email'],
            [EmailValidator::FAIL_BANNED_DOMAIN, 'Domain is banned'],
            [EmailValidator::FAIL_DISPOSABLE_DOMAIN, 'Domain is used by disposable email providers'],
            [EmailValidator::FAIL_FREE_PROVIDER, 'Domain is used by free email providers'],
            [EmailValidator::FAIL_MX_LOOKUP, 'Domain could not be looked up'],
            [EmailValidator::NO_ERROR, ''],
        ];
    }

    /**
     * @dataProvider errorReasonDataProvider
     * @param int $errorCode
     * @param string $errorMsg
     */
    public function testGetErrorReason(int $errorCode, string $errorMsg): void
    {
        $emailValidator = new EmailValidator();

        $reason = new \ReflectionProperty(EmailValidator::class, 'reason');
        $reason->setAccessible(true);
        $reason->setValue($emailValidator, $errorCode);

        self::assertEquals($errorMsg, $emailValidator->getErrorReason());
    }

    public function testGetErrorCode(): void
    {
        self::assertEquals(EmailValidator::NO_ERROR, (new EmailValidator())->getErrorCode());
    }

    /**
     * @return array<string, array{array<string, mixed>, bool, int}>
     */
    public function lookupFailedDataProvider(): array
    {
        return [
            'every other check passes' => [[], false, EmailValidator::FAIL_MX_LOOKUP],
            'banned domain' => [['checkBannedListedEmail' => true, 'bannedList' => ['school.example']], false, EmailValidator::FAIL_BANNED_DOMAIN],
            'disposable domain' => [['checkDisposableEmail' => true, 'disposableList' => ['school.example'], 'LocalDisposableOnly' => true], false, EmailValidator::FAIL_DISPOSABLE_DOMAIN],
            'free provider' => [['checkFreeEmail' => true, 'freeList' => ['school.example'], 'LocalFreeOnly' => true], false, EmailValidator::FAIL_FREE_PROVIDER],
            'custom validator' => [[], true, EmailValidator::FAIL_CUSTOM],
        ];
    }

    /**
     * A failed lookup does not stop the other checks, and is reported only
     * when none of them fails.
     *
     * @dataProvider lookupFailedDataProvider
     * @param array<string, mixed> $config
     * @param bool $customFails
     * @param int $errCode
     * @throws ReflectionException
     */
    public function testValidateWhenLookupFailed(array $config, bool $customFails, int $errCode): void
    {
        $config += ['checkMxRecords' => true];
        $emailValidator = new EmailValidator($config);

        $resolver = static function () {
            return false;
        };
        $mValidator = new \ReflectionProperty($emailValidator, 'mxValidator');
        $mValidator->setAccessible(true);
        $mValidator->setValue($emailValidator, new MxValidator(new Policy($config), $resolver));

        $custom = $this->createMock(\EmailValidator\Validator\AValidator::class);
        $custom->method('validate')->willReturn(!$customFails);
        $emailValidator->registerValidator($custom);

        self::assertFalse($emailValidator->validate('user@school.example'));
        self::assertSame($errCode, $emailValidator->getErrorCode());
    }

    public function testFailedLookupThenSuccessOnTheSameValidator(): void
    {
        $emailValidator = new EmailValidator(['checkMxRecords' => true]);
        $answers = [false, [['target' => 'mx.school.example']]];
        $resolver = static function () use (&$answers) {
            return array_shift($answers);
        };
        $mValidator = new \ReflectionProperty($emailValidator, 'mxValidator');
        $mValidator->setAccessible(true);
        $mValidator->setValue($emailValidator, new MxValidator(new Policy(['checkMxRecords' => true]), $resolver));

        self::assertFalse($emailValidator->validate('user@school.example'));
        self::assertSame(EmailValidator::FAIL_MX_LOOKUP, $emailValidator->getErrorCode());
        self::assertTrue($emailValidator->validate('user@school.example'));
        self::assertSame(EmailValidator::NO_ERROR, $emailValidator->getErrorCode());
    }

    /**
     * @return array<string, array{bool, int}>
     */
    public function implicitMxDataProvider(): array
    {
        return [
            'off by default' => [false, EmailValidator::FAIL_MX_RECORD],
            'on' => [true, EmailValidator::NO_ERROR],
        ];
    }

    /**
     * @dataProvider implicitMxDataProvider
     * @param bool $implicitMx
     * @param int $errCode
     * @throws ReflectionException
     */
    public function testImplicitMx(bool $implicitMx, int $errCode): void
    {
        $config = ['checkMxRecords' => true, 'allowImplicitMx' => $implicitMx];
        $emailValidator = new EmailValidator($config);
        $resolver = static function (string $host, int $type): array {
            return $type === DNS_A ? [['ip' => '192.0.2.1']] : [];
        };
        $mValidator = new \ReflectionProperty($emailValidator, 'mxValidator');
        $mValidator->setAccessible(true);
        $mValidator->setValue($emailValidator, new MxValidator(new Policy($config), $resolver));

        self::assertSame($errCode === EmailValidator::NO_ERROR, $emailValidator->validate('user@school.example'));
        self::assertSame($errCode, $emailValidator->getErrorCode());
    }

    public function testCanBeSerialized(): void
    {
        $emailValidator = unserialize(serialize(new EmailValidator(['checkMxRecords' => false])));

        self::assertInstanceOf(EmailValidator::class, $emailValidator);
        self::assertTrue($emailValidator->validate('user@example.com'));
    }
}
