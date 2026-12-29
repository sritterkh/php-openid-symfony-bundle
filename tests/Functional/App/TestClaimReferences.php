<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Functional\App;

use Sritterkh\OpenIdBundle\Provider\ClaimReferenceProvider;

/**
 * Mapping rules of an integration built on the bundle that refer to the access token of provider "op".
 */
final class TestClaimReferences implements ClaimReferenceProvider
{
    public function claimReferences(string $provider): array
    {
        return $provider === 'op' ? ['access_token:realm_access.roles'] : [];
    }
}
