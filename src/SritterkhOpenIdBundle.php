<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle;

use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Sritterkh\OpenIdBundle\Provider\ClaimReferenceProvider;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Security\Factory\OpenIdFactory;
use Symfony\Bundle\SecurityBundle\DependencyInjection\SecurityExtension;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

/**
 * OpenID Connect login for Symfony.
 *
 *     # config/packages/sritterkh_openid.yaml
 *     sritterkh_openid:
 *         providers:
 *             keycloak:
 *                 title: Company account
 *                 issuer: 'https://id.example.com/realms/company'
 *                 client:
 *                     id: symfony
 *                     authentication: { secret: '%env(OIDC_CLIENT_SECRET)%' }
 *                 scopes: [profile, email]
 */
final class SritterkhOpenIdBundle extends AbstractBundle
{
    protected string $extensionAlias = 'sritterkh_openid';

    public function configure(DefinitionConfigurator $definition): void
    {
        $definition->rootNode()
            ->children()
                ->scalarNode('http_client')
                    ->info('Service ID of a PSR-18 client for the requests to the providers; default: the "http_client" service.')
                    ->defaultNull()
                ->end()
                ->scalarNode('cache')
                    ->info('Service ID of the cache pool for metadata and keys of the providers.')
                    ->defaultValue('cache.app')
                ->end()
                ->arrayNode('session_revocations')
                    ->info('Logouts of provider sessions (back- and front-channel logout); logins bound to them end with their next request.')
                    ->addDefaultsIfNotSet()
                    ->children()
                        ->scalarNode('cache')
                            ->info('Service ID of the cache pool; default: the pool of "cache". It must survive deployments, or logouts are forgotten.')
                            ->defaultNull()
                        ->end()
                        ->integerNode('retention')
                            ->info('Seconds a logout is kept; at least the longest lifetime of a login (session, remember me).')
                            ->defaultValue(SessionRevocations::DEFAULT_RETENTION)
                            ->min(3600)
                        ->end()
                    ->end()
                ->end()
                ->scalarNode('logout_target')
                    ->info('Path after returning from the logout at the provider, unless the logout names one ("_target_path").')
                    ->defaultValue('/')
                ->end()
                ->arrayNode('providers')
                    ->info('The OpenID Providers, keyed by identifier. Besides the keys below, each provider takes the array schema of sritterkh/openid-connect (client, scopes, profiles, settings, extensions, openid_connect).')
                    ->useAttributeAsKey('identifier')
                    ->normalizeKeys(false)
                    ->arrayPrototype()
                        ->ignoreExtraKeys(false)
                        ->normalizeKeys(false)
                        ->children()
                            ->scalarNode('issuer')->isRequired()->cannotBeEmpty()->end()
                            ->scalarNode('title')->defaultNull()->end()
                            ->scalarNode('user_identifier_claim')
                                ->info('The claim identifying the user for the user provider (e.g. "email" or "preferred_username").')
                                ->defaultValue('sub')
                            ->end()
                            ->booleanNode('logout_at_provider')->defaultTrue()->end()
                            ->arrayNode('access')
                                ->info('Who may sign in: conditions on claims, e.g. {claim: groups, value: admins}; "*" requires the claim to be present.')
                                ->children()
                                    ->enumNode('match')->values(['any', 'all'])->defaultValue('any')->end()
                                    ->arrayNode('rules')
                                        ->arrayPrototype()
                                            ->children()
                                                ->scalarNode('claim')->isRequired()->end()
                                                ->scalarNode('value')->isRequired()->end()
                                            ->end()
                                        ->end()
                                    ->end()
                                ->end()
                            ->end()
                            ->arrayNode('roles')
                                ->info('Roles of users created from claims (user loader sritterkh_openid.user_loader.claims).')
                                ->addDefaultsIfNotSet()
                                ->children()
                                    ->arrayNode('default')->scalarPrototype()->end()->defaultValue(['ROLE_USER'])->end()
                                    ->arrayNode('mapping')
                                        ->arrayPrototype()
                                            ->children()
                                                ->scalarNode('claim')->isRequired()->end()
                                                ->scalarNode('value')->isRequired()->end()
                                                ->scalarNode('role')->isRequired()->end()
                                            ->end()
                                        ->end()
                                    ->end()
                                ->end()
                            ->end()
                        ->end()
                    ->end()
                ->end()
            ->end();
    }

    /**
     * @param array<array-key, mixed> $config the configuration of {@see configure()}
     */
    public function loadExtension(array $config, ContainerConfigurator $container, ContainerBuilder $builder): void
    {
        $container->import('../config/services.php');
        $services = $container->services();
        $httpClient = \is_string($config['http_client'] ?? null) ? $config['http_client'] : null;
        $services->get('sritterkh_openid.environment')
            ->arg(0, $httpClient !== null ? new Reference($httpClient) : null)
            ->arg(2, new Reference(\is_string($config['cache'] ?? null) ? $config['cache'] : 'cache.app'));
        $services->get(ProviderRegistry::class)->arg(0, \is_array($config['providers'] ?? null) ? $config['providers'] : []);
        $services->get(OpenIdController::class)->arg(6, \is_string($config['logout_target'] ?? null) ? $config['logout_target'] : '/');
        $revocations = \is_array($config['session_revocations'] ?? null) ? $config['session_revocations'] : [];
        $services->get(SessionRevocations::class)
            ->arg(0, new Reference(\is_string($revocations['cache'] ?? null) ? $revocations['cache'] : (\is_string($config['cache'] ?? null) ? $config['cache'] : 'cache.app')))
            ->arg(1, \is_int($revocations['retention'] ?? null) ? $revocations['retention'] : SessionRevocations::DEFAULT_RETENTION);
        $builder->registerForAutoconfiguration(ClaimReferenceProvider::class)->addTag('sritterkh_openid.claim_references');
    }

    public function build(ContainerBuilder $container): void
    {
        parent::build($container);
        if ($container->hasExtension('security')) {
            $extension = $container->getExtension('security');
            if ($extension instanceof SecurityExtension) {
                $extension->addAuthenticatorFactory(new OpenIdFactory());
            }
        }
    }
}
