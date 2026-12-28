<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Symfony\Component\Security\Core\User\EquatableInterface;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * A user that exists only in the session, created from the claims of the login ({@see ClaimsUserLoader}).
 */
final class OpenIdUser implements UserInterface, EquatableInterface
{
    /**
     * @param non-empty-string     $identifier
     * @param list<string>         $roles
     * @param array<string, mixed> $claims
     */
    public function __construct(
        private readonly string $identifier,
        private readonly array $roles,
        public readonly string $provider,
        public readonly string $issuer,
        public readonly string $subject,
        public readonly array $claims = [],
    ) {}

    public function getUserIdentifier(): string
    {
        return $this->identifier;
    }

    /**
     * @return list<string>
     */
    public function getRoles(): array
    {
        return $this->roles;
    }

    public function claim(string $name): mixed
    {
        return $this->claims[$name] ?? null;
    }

    public function isEqualTo(UserInterface $user): bool
    {
        return $user instanceof self && $user->issuer === $this->issuer && $user->subject === $this->subject && $user->roles === $this->roles;
    }

    /**
     * Nothing to erase: the user has no credentials.
     */
    public function eraseCredentials(): void {}
}
