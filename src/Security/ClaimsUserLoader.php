<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

/**
 * Creates an {@see OpenIdUser} from the claims, with the default and mapped roles of the provider; for applications
 * without users of their own. Use it with the user provider {@see OpenIdUserProvider}.
 */
final class ClaimsUserLoader implements OpenIdUserLoader
{
    /**
     * Claims kept in the session; other claims (e.g. large group lists) are not stored.
     */
    private const STORED_CLAIMS = ['sub', 'name', 'given_name', 'family_name', 'preferred_username', 'email', 'email_verified', 'locale', 'picture'];

    public function loadUser(OpenIdLogin $login): OpenIdUser
    {
        $claims = $login->claims();
        return new OpenIdUser(
            $login->userIdentifier,
            $login->provider->rolesFor($login->claimSet()),
            $login->provider->identifier,
            $login->issuer(),
            $login->subject(),
            array_intersect_key($claims, array_flip(self::STORED_CLAIMS)),
        );
    }
}
