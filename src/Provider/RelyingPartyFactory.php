<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Provider;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Jar\CacheRequestObjectPublisher;
use Sritterkh\OpenIdConnect\RelyingParty;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * Creates the relying party of a provider with the URLs of the application (routes of the bundle).
 */
final class RelyingPartyFactory
{
    public const ROUTE_LOGIN = 'sritterkh_openid_login';
    public const ROUTE_CALLBACK = 'sritterkh_openid_callback';
    public const ROUTE_INITIATE = 'sritterkh_openid_initiate';
    public const ROUTE_LOGGED_OUT = 'sritterkh_openid_logged_out';
    public const ROUTE_REQUEST_OBJECT = 'sritterkh_openid_request_object';

    /** @var array<string, RelyingParty> */
    private array $relyingParties = [];

    public function __construct(
        public readonly Environment $environment,
        private readonly UrlGeneratorInterface $urls,
    ) {}

    /**
     * @throws OAuthException
     */
    public function create(Provider $provider): RelyingParty
    {
        return $this->relyingParties[$provider->identifier] ??= RelyingParty::create(
            $provider->relyingPartyConfiguration($this->redirectUri($provider), $this->postLogoutRedirectUri($provider), $this->requestObjects($provider)),
            $this->environment,
        );
    }

    /**
     * The start of the login with a provider.
     */
    public function loginUrl(string $provider): string
    {
        return $this->urls->generate(self::ROUTE_LOGIN, ['provider' => $provider]);
    }

    public function redirectUri(Provider $provider): string
    {
        return $this->url(self::ROUTE_CALLBACK, $provider);
    }

    public function postLogoutRedirectUri(Provider $provider): string
    {
        return $this->url(self::ROUTE_LOGGED_OUT, $provider);
    }

    /**
     * The URLs to register at the provider.
     *
     * @return array<string, string>
     */
    public function registration(Provider $provider): array
    {
        return [
            'redirect_uris' => $this->redirectUri($provider),
            'post_logout_redirect_uris' => $this->postLogoutRedirectUri($provider),
            'initiate_login_uri' => $this->url(self::ROUTE_INITIATE, $provider),
        ];
    }

    /**
     * Request objects passed by reference: kept in the cache until they expire, served by the route
     * {@see self::ROUTE_REQUEST_OBJECT}.
     */
    public function requestObjects(Provider $provider): CacheRequestObjectPublisher
    {
        return new CacheRequestObjectPublisher($this->environment->cache, $this->url(self::ROUTE_REQUEST_OBJECT, $provider, ['id' => 'ID']), $this->environment->clock);
    }

    /**
     * @param array<string, string> $parameters
     */
    private function url(string $route, Provider $provider, array $parameters = []): string
    {
        $url = $this->urls->generate($route, ['provider' => $provider->identifier] + $parameters, UrlGeneratorInterface::ABSOLUTE_URL);

        return isset($parameters['id']) ? substr($url, 0, -\strlen($parameters['id'])) : $url;
    }
}
