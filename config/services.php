<?php

declare(strict_types=1);

use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\OAuth\Http\Environment;
use Sritterkh\OpenIdBundle\Command\AssessCommand;
use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Sritterkh\OpenIdBundle\Http\EnvironmentFactory;
use Sritterkh\OpenIdBundle\Http\TransactionCookies;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Sritterkh\OpenIdBundle\Security\ClaimsUserLoader;
use Sritterkh\OpenIdBundle\Security\Factory\OpenIdFactory;
use Sritterkh\OpenIdBundle\Security\LogoutSubscriber;
use Sritterkh\OpenIdBundle\Security\OpenIdAuthenticator;
use Sritterkh\OpenIdBundle\Security\OpenIdUserProvider;
use Sritterkh\OpenIdBundle\Security\SessionGuard;
use Symfony\Bridge\PsrHttpMessage\Factory\PsrHttpFactory;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;

use function Symfony\Component\DependencyInjection\Loader\Configurator\abstract_arg;
use function Symfony\Component\DependencyInjection\Loader\Configurator\param;
use function Symfony\Component\DependencyInjection\Loader\Configurator\service;
use function Symfony\Component\DependencyInjection\Loader\Configurator\tagged_iterator;

return static function (ContainerConfigurator $container): void {
    $services = $container->services();
    $logger = service('logger')->nullOnInvalid();

    $services->set('sritterkh_openid.environment', Environment::class)
        ->factory([EnvironmentFactory::class, 'create'])
        ->args([
            abstract_arg('PSR-18 client replacing the HTTP client (sritterkh_openid.http_client)'),
            service('http_client')->nullOnInvalid(),
            abstract_arg('cache pool (sritterkh_openid.cache)'),
            service('clock')->nullOnInvalid(),
            $logger,
        ]);

    $services->set('sritterkh_openid.psr_http_factory', PsrHttpFactory::class)
        ->factory([EnvironmentFactory::class, 'psrHttpFactory']);

    $services->set(ProviderRegistry::class)
        ->args([abstract_arg('providers (sritterkh_openid.providers)')]);

    $services->set(RelyingPartyFactory::class)
        ->args([service('sritterkh_openid.environment'), service('router'), tagged_iterator('sritterkh_openid.claim_references')]);

    $services->set(TransactionCookies::class)
        ->args([param('kernel.secret'), service('clock')->nullOnInvalid()])
        ->factory([TransactionCookies::class, 'create']);

    $services->set(OpenIdController::class)
        ->args([
            service(ProviderRegistry::class),
            service(RelyingPartyFactory::class),
            service(TransactionCookies::class),
            service('sritterkh_openid.psr_http_factory'),
            $logger,
            service(SessionRevocations::class),
            abstract_arg('target after the logout (sritterkh_openid.logout_target)'),
        ])
        ->tag('controller.service_arguments');

    $services->set(SessionRevocations::class)
        ->factory([EnvironmentFactory::class, 'sessionRevocations'])
        ->args([abstract_arg('cache pool (sritterkh_openid.session_revocations.cache)'), abstract_arg('retention (sritterkh_openid.session_revocations.retention)')]);

    $services->set(OpenIdFactory::SESSION_GUARD, SessionGuard::class)
        ->args([service('security.token_storage'), service(SessionRevocations::class), $logger]);

    $services->set(OpenIdFactory::AUTHENTICATOR, OpenIdAuthenticator::class)
        ->abstract()
        ->args([
            '$providers' => service(ProviderRegistry::class),
            '$relyingParties' => service(RelyingPartyFactory::class),
            '$cookies' => service(TransactionCookies::class),
            '$psr' => service('sritterkh_openid.psr_http_factory'),
            '$httpUtils' => service('security.http_utils'),
            '$logger' => $logger,
            '$options' => abstract_arg('options'),
            '$userLoader' => null,
            '$failureHandler' => null,
        ]);

    $services->set(LogoutSubscriber::class)
        ->args([service(ProviderRegistry::class), service(RelyingPartyFactory::class), service(TransactionCookies::class), $logger])
        ->tag('kernel.event_subscriber');

    $services->set('sritterkh_openid.user_loader.claims', ClaimsUserLoader::class);
    $services->alias(ClaimsUserLoader::class, 'sritterkh_openid.user_loader.claims');
    $services->set('sritterkh_openid.user_provider', OpenIdUserProvider::class);
    $services->alias(OpenIdUserProvider::class, 'sritterkh_openid.user_provider');

    $services->set(AssessCommand::class)
        ->args([service(ProviderRegistry::class), service(RelyingPartyFactory::class), service('router')->nullOnInvalid()])
        ->tag('console.command');
};
