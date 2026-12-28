<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OpenIdBundle\Http\TargetPath;

#[CoversClass(TargetPath::class)]
final class TargetPathTest extends TestCase
{
    /**
     * @return iterable<string, array{mixed, string|null}>
     */
    public static function targets(): iterable
    {
        yield 'path' => ['/account?tab=1', '/account?tab=1'];
        yield 'absolute URL' => ['https://evil.example/', null];
        yield 'protocol-relative' => ['//evil.example/', null];
        yield 'backslash' => ['/\\evil.example', null];
        yield 'control character' => ["/a\nLocation: x", null];
        yield 'relative' => ['account', null];
        yield 'empty' => ['', null];
        yield 'not a string' => [['/'], null];
    }

    #[Test]
    #[DataProvider('targets')]
    public function onlyPathsOfTheApplicationAreAccepted(mixed $target, ?string $expected): void
    {
        self::assertSame($expected, TargetPath::sanitize($target));
    }
}
