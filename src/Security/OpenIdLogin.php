<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\OpenIdBundle\Provider\Provider;
use Sritterkh\OpenIdConnect\AuthenticationResult;

/**
 * A successful login at a provider, passed to user loaders; available as passport attribute
 * {@see OpenIdAuthenticator::LOGIN_ATTRIBUTE}.
 */
final readonly class OpenIdLogin
{
    /**
     * @param non-empty-string $userIdentifier
     */
    public function __construct(
        public Provider $provider,
        public AuthenticationResult $result,
        public string $userIdentifier,
    ) {}

    /**
     * The claims of ID token and UserInfo response.
     *
     * @return array<string, mixed>
     */
    public function claims(): array
    {
        return $this->result->claims()->all();
    }

    /**
     * The claims by reference, including those of one source ("access_token:roles", "userinfo:department").
     */
    public function claimSet(): ClaimSet
    {
        return ClaimSet::fromResult($this->result);
    }

    public function issuer(): string
    {
        return $this->result->idToken->issuer();
    }

    public function subject(): string
    {
        return $this->result->idToken->subject();
    }
}
