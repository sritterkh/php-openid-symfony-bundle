<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security\Factory;

use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\AuthenticatorFactoryInterface;
use Symfony\Bundle\SecurityBundle\DependencyInjection\Security\Factory\FirewallListenerFactoryInterface;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\NodeDefinition;
use Symfony\Component\DependencyInjection\ChildDefinition;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Reference;

/**
 * The authenticator "openid" of security.yaml:
 *
 *     firewalls:
 *         main:
 *             openid:
 *                 providers: [keycloak]          # default: all providers
 *                 user_loader: App\Security\UserLoader
 *                 default_target_path: /
 *                 login_path: /login             # page with the login buttons; default: start the login at once
 *                 routes: sritterkh_openid       # prefix of the route names; one set of routes per firewall
 */
final class OpenIdFactory implements AuthenticatorFactoryInterface, FirewallListenerFactoryInterface
{
    public const KEY = 'openid';
    public const AUTHENTICATOR = 'sritterkh_openid.security.authenticator';
    public const SESSION_GUARD = 'sritterkh_openid.security.session_guard';

    public function getPriority(): int
    {
        return 0;
    }

    public function getKey(): string
    {
        return self::KEY;
    }

    public function addConfiguration(NodeDefinition $builder): void
    {
        \assert($builder instanceof ArrayNodeDefinition);
        $builder
            ->children()
                ->arrayNode('providers')
                    ->info('The providers of this firewall; default: all configured providers.')
                    ->scalarPrototype()->end()
                ->end()
                ->scalarNode('user_loader')
                    ->info('Service ID of an OpenIdUserLoader; default: the user provider of the firewall loads the user by the identifier claim.')
                    ->defaultNull()
                ->end()
                ->scalarNode('default_target_path')->defaultValue('/')->end()
                ->scalarNode('failure_path')
                    ->info('Path or route after a failed login; default: login_path, or "/". The error is available through AuthenticationUtils.')
                    ->defaultNull()
                ->end()
                ->scalarNode('failure_handler')->defaultNull()->end()
                ->scalarNode('login_path')
                    ->info('Path or route of the page with the login buttons; default: the entry point starts the login with the (first) provider.')
                    ->defaultNull()
                ->end()
                ->scalarNode('routes')
                    ->info('Prefix of the names of the routes this firewall handles ("{prefix}_login", "{prefix}_callback", …); one set of routes per firewall.')
                    ->defaultValue('sritterkh_openid')
                    ->cannotBeEmpty()
                ->end()
            ->end();
    }

    /**
     * @param array<string, mixed> $config the configuration of {@see addConfiguration()}
     */
    public function createAuthenticator(ContainerBuilder $container, string $firewallName, array $config, string $userProviderId): string
    {
        $string = static fn(string $key): ?string => \is_string($config[$key] ?? null) && $config[$key] !== '' ? $config[$key] : null;
        $providers = \is_array($config['providers'] ?? null) ? array_values(array_filter($config['providers'], \is_string(...))) : [];

        $id = self::AUTHENTICATOR . '.' . $firewallName;
        $container->setDefinition($id, new ChildDefinition(self::AUTHENTICATOR))
            ->replaceArgument('$options', [
                'providers' => $providers,
                'default_target_path' => $string('default_target_path') ?? '/',
                'failure_path' => $string('failure_path'),
                'login_path' => $string('login_path'),
                'routes' => $string('routes') ?? 'sritterkh_openid',
            ])
            ->replaceArgument('$userLoader', ($loader = $string('user_loader')) !== null ? new Reference($loader) : null)
            ->replaceArgument('$failureHandler', ($handler = $string('failure_handler')) !== null ? new Reference($handler) : null);

        return $id;
    }

    /**
     * Ends logins of the firewall whose provider session was logged out (back- and front-channel logout).
     *
     * @param array<string, mixed> $config
     *
     * @return list<string>
     */
    public function createListeners(ContainerBuilder $container, string $firewallName, array $config): array
    {
        return [self::SESSION_GUARD];
    }
}
