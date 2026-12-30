<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Functional;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Sritterkh\OAuthTestKit\Clock\FrozenClock;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OpenIdBundle\Command\AssessCommand;
use Sritterkh\OpenIdBundle\SritterkhOpenIdBundle;
use Sritterkh\OpenIdBundle\Tests\Functional\App\TestKernel;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Tester\CommandTester;

#[CoversClass(AssessCommand::class)]
#[CoversClass(SritterkhOpenIdBundle::class)]
final class AssessCommandTest extends KernelTestCase
{
    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    #[Test]
    public function theProvidersAreAssessed(): void
    {
        $kernel = self::bootKernel();
        self::getContainer()->set('test.provider', new FakeOpenIdProvider('https://op.test', new FrozenClock(new DateTimeImmutable()))
            ->registerClient('symfony', TestKernel::CLIENT_SECRET, ['http://localhost/openid/op/callback']));
        $tester = new CommandTester(new Application($kernel)->find('sritterkh:openid:assess'));

        self::assertSame(0, $tester->execute([]));
        $output = $tester->getDisplay();
        self::assertStringContainsString('http://localhost/openid/op/callback', $output);
        self::assertStringContainsString('http://localhost/second/op/callback', $output, 'every set of routes is listed');
        self::assertStringContainsString('client_secret_basic', $output);
        self::assertMatchesRegularExpression('/Grade [A-F] \(\d+ of 100 points\)/', $output);

        self::assertSame(1, $tester->execute(['--min-grade' => 'A']), 'a client secret is not grade A');
        self::assertSame(1, $tester->execute(['provider' => ['unknown']]));
    }
}
