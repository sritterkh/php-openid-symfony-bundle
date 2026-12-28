<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;

/**
 * Loads (and, if desired, creates or updates) the user of a login, e.g. by issuer and subject from the database.
 * Configure the service as "user_loader" of the authenticator; without one, the user provider of the firewall loads
 * the user by the identifier claim.
 */
interface OpenIdUserLoader
{
    /**
     * @throws AuthenticationException to refuse the login, e.g. a CustomUserMessageAccountStatusException
     */
    public function loadUser(OpenIdLogin $login): UserInterface;
}
