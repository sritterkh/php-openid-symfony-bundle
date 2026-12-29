<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Provider;

/**
 * Claims that other parts of the application refer to, e.g. mapping rules of an integration built on the bundle. If one
 * of them refers to the access token ("access_token:roles"), its claims are read for that provider. Services
 * implementing this interface are registered automatically (tag "sritterkh_openid.claim_references").
 */
interface ClaimReferenceProvider
{
    /**
     * @return list<string> claim references, see {@see \Sritterkh\IntegrationKit\Claims\ClaimSet}
     */
    public function claimReferences(string $provider): array;
}
