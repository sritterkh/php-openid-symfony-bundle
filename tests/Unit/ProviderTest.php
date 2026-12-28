<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Unit;

use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use PHPUnit\Framework\TestCase;
use Sritterkh\OpenIdBundle\Provider\Provider;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;

#[CoversClass(Provider::class)]
#[CoversClass(ProviderRegistry::class)]
final class ProviderTest extends TestCase
{
    #[Test]
    public function secretsResolvedByTheContainerBecomeReferences(): void
    {
        $provider = Provider::fromArray('op', [
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => ['secret' => 'resolved-secret', 'key' => "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 'key_passphrase' => 'env://PASSPHRASE']],
            'title' => 'Company',
            'user_identifier_claim' => 'email',
            'logout_at_provider' => false,
        ]);

        self::assertSame('Company', $provider->title);
        self::assertSame('email', $provider->userIdentifierClaim);
        self::assertFalse($provider->logoutAtProvider);
        self::assertSame([
            'issuer' => 'https://op.test',
            'client' => ['id' => 'app', 'authentication' => [
                'secret' => 'plain:resolved-secret',
                'key' => "inline:-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----",
                'key_passphrase' => 'env://PASSPHRASE',
            ]],
        ], $provider->protocol, 'bundle keys are not passed to the libraries');
    }

    #[Test]
    public function rolesAreMappedFromClaims(): void
    {
        $provider = Provider::fromArray('op', ['issuer' => 'https://op.test', 'roles' => [
            'default' => ['ROLE_USER'],
            'mapping' => [
                ['claim' => 'groups', 'value' => 'admins', 'role' => 'ROLE_ADMIN'],
                ['claim' => 'email_verified', 'value' => true, 'role' => 'ROLE_VERIFIED'],
                ['claim' => 'department', 'value' => 'sales', 'role' => 'ROLE_SALES'],
            ],
        ]]);

        self::assertSame(['ROLE_USER', 'ROLE_ADMIN', 'ROLE_VERIFIED'], $provider->rolesFor(['groups' => ['members', 'admins'], 'email_verified' => true, 'department' => 'it']));
        self::assertSame(['ROLE_USER'], $provider->rolesFor([]));
    }

    #[Test]
    public function theRegistryCreatesTheProvidersOnce(): void
    {
        $registry = new ProviderRegistry(['a' => ['issuer' => 'https://a.test'], 'b' => ['issuer' => 'https://b.test']]);

        self::assertSame(['a', 'b'], $registry->identifiers());
        self::assertSame($registry->find('a'), $registry->all()['a']);
        self::assertSame('a', $registry->all()['a']->title, 'the identifier is the default title');
        self::assertNull($registry->find('c'));
    }
}
