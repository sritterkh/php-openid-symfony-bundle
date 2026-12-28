<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Symfony\Component\Security\Core\Exception\UnsupportedUserException;
use Symfony\Component\Security\Core\Exception\UserNotFoundException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Core\User\UserProviderInterface;

/**
 * The user provider for {@see OpenIdUser}: users exist only in the session and are created at the login by
 * {@see ClaimsUserLoader}.
 *
 * @implements UserProviderInterface<OpenIdUser>
 */
final class OpenIdUserProvider implements UserProviderInterface
{
    public function refreshUser(UserInterface $user): OpenIdUser
    {
        if (!$user instanceof OpenIdUser) {
            throw new UnsupportedUserException(\sprintf('Users of class "%s" are not supported.', $user::class));
        }

        return $user;
    }

    public function supportsClass(string $class): bool
    {
        return $class === OpenIdUser::class;
    }

    public function loadUserByIdentifier(string $identifier): never
    {
        $exception = new UserNotFoundException('Users of login providers can only be loaded at the login.');
        $exception->setUserIdentifier($identifier);

        throw $exception;
    }
}
