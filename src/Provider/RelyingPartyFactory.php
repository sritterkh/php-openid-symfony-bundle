<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Provider;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OAuth\Jar\CacheRequestObjectPublisher;
use Sritterkh\OpenIdConnect\RelyingParty;
use Symfony\Component\Routing\Exception\RouteNotFoundException;
use Symfony\Component\Routing\Generator\UrlGeneratorInterface;

/**
 * Creates the relying party of a provider with the URLs of the application.
 *
 * The URLs come from a set of routes named "{prefix}_login", "{prefix}_callback", … — by default those of the bundle
 * (prefix "sritterkh_openid"). Applications with several firewalls, e.g. a frontend and a backend, define a set of
 * routes per firewall and name its prefix in the option "routes" of the authenticator.
 */
final class RelyingPartyFactory
{
    public const DEFAULT_ROUTES = 'sritterkh_openid';

    public const ROUTE_LOGIN = self::DEFAULT_ROUTES . self::LOGIN;
    public const ROUTE_CALLBACK = self::DEFAULT_ROUTES . self::CALLBACK;
    public const ROUTE_INITIATE = self::DEFAULT_ROUTES . self::INITIATE;
    public const ROUTE_LOGGED_OUT = self::DEFAULT_ROUTES . self::LOGGED_OUT;
    public const ROUTE_REQUEST_OBJECT = self::DEFAULT_ROUTES . self::REQUEST_OBJECT;
    public const ROUTE_BACK_CHANNEL_LOGOUT = self::DEFAULT_ROUTES . self::BACK_CHANNEL_LOGOUT;
    public const ROUTE_FRONT_CHANNEL_LOGOUT = self::DEFAULT_ROUTES . self::FRONT_CHANNEL_LOGOUT;

    /** Suffixes of the route names of a set. */
    public const LOGIN = '_login';
    public const CALLBACK = '_callback';
    public const INITIATE = '_initiate';
    public const LOGGED_OUT = '_logged_out';
    public const REQUEST_OBJECT = '_request_object';
    public const BACK_CHANNEL_LOGOUT = '_backchannel_logout';
    public const FRONT_CHANNEL_LOGOUT = '_frontchannel_logout';

    private const SUFFIXES = [self::LOGIN, self::CALLBACK, self::INITIATE, self::LOGGED_OUT, self::REQUEST_OBJECT, self::BACK_CHANNEL_LOGOUT, self::FRONT_CHANNEL_LOGOUT];

    /** @var array<string, RelyingParty> */
    private array $relyingParties = [];

    /**
     * @param iterable<ClaimReferenceProvider> $claimReferences claims referenced outside the provider configuration
     */
    public function __construct(
        public readonly Environment $environment,
        private readonly UrlGeneratorInterface $urls,
        private readonly iterable $claimReferences = [],
    ) {}

    /**
     * @throws OAuthException
     */
    public function create(Provider $provider, string $routes = self::DEFAULT_ROUTES): RelyingParty
    {
        $references = [];
        foreach ($this->claimReferences as $contributor) {
            array_push($references, ...$contributor->claimReferences($provider->identifier));
        }

        return $this->relyingParties[$provider->identifier . "\0" . $routes] ??= RelyingParty::create(
            $provider->relyingPartyConfiguration($this->redirectUri($provider, $routes), $this->postLogoutRedirectUri($provider, $routes), $this->requestObjects($provider, $routes), $references),
            $this->environment,
        );
    }

    /**
     * The start of the login with a provider.
     *
     * @param array<string, string> $parameters additional query parameters, e.g. "_target_path"
     */
    public function loginUrl(string $provider, string $routes = self::DEFAULT_ROUTES, array $parameters = []): string
    {
        return $this->urls->generate($routes . self::LOGIN, ['provider' => $provider] + $parameters);
    }

    public function redirectUri(Provider $provider, string $routes = self::DEFAULT_ROUTES): string
    {
        return $this->url($routes . self::CALLBACK, $provider);
    }

    public function postLogoutRedirectUri(Provider $provider, string $routes = self::DEFAULT_ROUTES): string
    {
        return $this->url($routes . self::LOGGED_OUT, $provider);
    }

    /**
     * The URLs to register at the provider.
     *
     * @return array<string, string>
     */
    public function registration(Provider $provider, string $routes = self::DEFAULT_ROUTES): array
    {
        $urls = [
            'redirect_uris' => $this->redirectUri($provider, $routes),
            'post_logout_redirect_uris' => $this->postLogoutRedirectUri($provider, $routes),
            'initiate_login_uri' => $this->url($routes . self::INITIATE, $provider),
        ];
        // route sets defined before back- and front-channel logout existed may lack these routes
        foreach (['backchannel_logout_uri' => self::BACK_CHANNEL_LOGOUT, 'frontchannel_logout_uri' => self::FRONT_CHANNEL_LOGOUT] as $key => $suffix) {
            try {
                $urls[$key] = $this->url($routes . $suffix, $provider);
            } catch (RouteNotFoundException) {
            }
        }

        return $urls;
    }

    /**
     * Request objects passed by reference: kept in the cache until they expire, served by the route
     * "{prefix}_request_object".
     */
    public function requestObjects(Provider $provider, string $routes = self::DEFAULT_ROUTES): CacheRequestObjectPublisher
    {
        return new CacheRequestObjectPublisher($this->environment->cache, $this->url($routes . self::REQUEST_OBJECT, $provider, ['id' => 'ID']), $this->environment->clock);
    }

    /**
     * The prefix of the set of routes a route belongs to, e.g. "sritterkh_openid" for "sritterkh_openid_callback".
     */
    public static function routesOf(mixed $route): string
    {
        if (\is_string($route)) {
            foreach (self::SUFFIXES as $suffix) {
                if (str_ends_with($route, $suffix)) {
                    return substr($route, 0, -\strlen($suffix));
                }
            }
        }

        return self::DEFAULT_ROUTES;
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
