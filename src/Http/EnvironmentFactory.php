<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Http;

use Nyholm\Psr7\Factory\Psr17Factory;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Psr\Http\Client\ClientInterface;
use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\Jose\WebToken\WebTokenJoseProvider;
use Sritterkh\OAuth\Http\Environment;
use Symfony\Bridge\PsrHttpMessage\Factory\PsrHttpFactory;
use Symfony\Component\Cache\Psr16Cache;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpClient\Psr18Client;
use Symfony\Contracts\HttpClient\HttpClientInterface;

/**
 * The environment of the libraries from the services of the application: Symfony's HTTP client, a cache pool, the
 * clock and the logger.
 */
final class EnvironmentFactory
{
    private function __construct() {}

    /**
     * @param ClientInterface|null     $client     a PSR-18 client replacing Symfony's HTTP client
     * @param HttpClientInterface|null $httpClient the "http_client" service of the framework
     */
    public static function create(
        ?ClientInterface $client,
        ?HttpClientInterface $httpClient,
        CacheItemPoolInterface $cache,
        ?ClockInterface $clock = null,
        ?LoggerInterface $logger = null,
    ): Environment {
        $factory = new Psr17Factory();

        return new Environment(
            $client ?? new Psr18Client($httpClient ?? HttpClient::create(), $factory, $factory),
            $factory,
            $factory,
            new Psr16Cache($cache),
            new WebTokenJoseProvider(),
            $clock ?? new NativeClock(),
            logger: $logger ?? new NullLogger(),
        );
    }

    /**
     * The logouts of provider sessions (back- and front-channel logout), kept in a cache pool that survives
     * deployments.
     */
    public static function sessionRevocations(CacheItemPoolInterface $cache, int $retention = SessionRevocations::DEFAULT_RETENTION): SessionRevocations
    {
        return new SessionRevocations(new Psr16Cache($cache), $retention);
    }

    public static function psrHttpFactory(): PsrHttpFactory
    {
        $factory = new Psr17Factory();

        return new PsrHttpFactory($factory, $factory, $factory, $factory);
    }
}
