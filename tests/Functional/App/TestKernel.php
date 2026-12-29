<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Functional\App;

use Psr\Log\NullLogger;
use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Sritterkh\OpenIdBundle\SritterkhOpenIdBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\FrameworkBundle\Kernel\MicroKernelTrait;
use Symfony\Bundle\SecurityBundle\SecurityBundle;
use Symfony\Component\Cache\Adapter\ArrayAdapter;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Kernel;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Attribute\CurrentUser;

/**
 * An application with a firewall using the bundle; the provider is a fake OpenID Provider (service
 * "test.provider", set by the tests).
 */
final class TestKernel extends Kernel
{
    use MicroKernelTrait;

    public const CLIENT_SECRET = 'a-client-secret-with-at-least-32-bytes!';

    public function registerBundles(): iterable
    {
        yield new FrameworkBundle();
        yield new SecurityBundle();
        yield new SritterkhOpenIdBundle();
    }

    public function getProjectDir(): string
    {
        return __DIR__;
    }

    public function getCacheDir(): string
    {
        return sys_get_temp_dir() . '/sritterkh-openid-bundle-tests/' . getmypid() . '/cache';
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir() . '/sritterkh-openid-bundle-tests/' . getmypid() . '/log';
    }

    /**
     * The page behind the firewall: identifier and roles of the user.
     */
    public function protectedPage(#[CurrentUser] UserInterface $user): Response
    {
        return new Response($user->getUserIdentifier() . ' ' . implode(',', $user->getRoles()));
    }

    protected function configureContainer(ContainerConfigurator $container): void
    {
        $container->extension('framework', [
            'secret' => 'a-kernel-secret-for-the-functional-tests',
            'test' => true,
            'http_method_override' => false,
            'handle_all_throwables' => true,
            'session' => ['storage_factory_id' => 'session.storage.factory.mock_file'],
            'router' => ['utf8' => true],
            'php_errors' => ['log' => true],
        ]);
        $container->extension('security', [
            'providers' => ['openid' => ['id' => 'sritterkh_openid.user_provider']],
            'firewalls' => [
                // A second firewall with its own set of routes, as in applications with a frontend and a backend.
                'second' => [
                    'pattern' => '^/second',
                    'lazy' => true,
                    'provider' => 'openid',
                    'openid' => ['user_loader' => 'sritterkh_openid.user_loader.claims', 'routes' => 'second', 'providers' => ['op'], 'failure_path' => '/second/failed'],
                    'logout' => ['path' => '/second/logout', 'target' => '/second/goodbye'],
                ],
                'main' => [
                    'lazy' => true,
                    'provider' => 'openid',
                    'openid' => ['user_loader' => 'sritterkh_openid.user_loader.claims'],
                    'logout' => ['path' => '/logout', 'target' => '/'],
                ],
            ],
            'access_control' => [
                ['path' => '^/admin', 'roles' => 'ROLE_ADMIN'],
                ['path' => '^/protected', 'roles' => 'ROLE_USER'],
                ['path' => '^/second/area', 'roles' => 'ROLE_USER'],
            ],
        ]);
        $container->extension('sritterkh_openid', [
            'http_client' => 'test.provider',
            'cache' => 'cache.app',
            'providers' => [
                'op' => [
                    'title' => 'Test provider',
                    'issuer' => 'https://op.test',
                    'client' => ['id' => 'symfony', 'authentication' => ['method' => 'client_secret_basic', 'secret' => self::CLIENT_SECRET]],
                    'scopes' => ['profile', 'email'],
                    'user_identifier_claim' => 'email',
                    'access' => ['rules' => [['claim' => 'groups', 'value' => 'members']]],
                    'roles' => ['mapping' => [['claim' => 'groups', 'value' => 'admins', 'role' => 'ROLE_ADMIN']]],
                ],
                // Roles only in the access token, as with Keycloak.
                'kc' => [
                    'issuer' => 'https://op.test',
                    'client' => ['id' => 'symfony', 'authentication' => ['method' => 'client_secret_basic', 'secret' => self::CLIENT_SECRET]],
                    'scopes' => ['profile', 'email'],
                    'user_identifier_claim' => 'id_token:email',
                    'access' => ['rules' => [['claim' => 'access_token:realm_access.roles', 'value' => 'member']]],
                    'roles' => ['mapping' => [['claim' => 'access_token:realm_access.roles', 'value' => 'admin', 'role' => 'ROLE_ADMIN']]],
                ],
            ],
        ]);
        $container->services()->set('test.provider')->synthetic()->public();
        $container->services()->set(TestClaimReferences::class)->autoconfigure();
        $container->services()->set('logger', NullLogger::class);
        $container->services()->set('cache.app', ArrayAdapter::class);
    }

    protected function configureRoutes(RoutingConfigurator $routes): void
    {
        $routes->import('@SritterkhOpenIdBundle/config/routes.php')->prefix('/openid');
        $routes->add('protected', '/protected')->controller([self::class, 'protectedPage']);
        $routes->add('admin', '/admin')->controller([self::class, 'protectedPage']);
        $routes->add('logout', '/logout')->methods(['GET']);
        foreach (['login' => 'login', 'callback' => 'callback', 'logged_out' => 'loggedOut'] as $name => $action) {
            $routes->add('second_' . $name, '/second/{provider}/' . str_replace('_', '-', $name))->controller([OpenIdController::class, $action]);
        }
        $routes->add('second_initiate', '/second/{provider}/initiate')->controller([OpenIdController::class, 'initiate']);
        $routes->add('second_request_object', '/second/{provider}/request-object/{id}')->controller([OpenIdController::class, 'requestObject']);
        $routes->add('second_area', '/second/area')->controller([self::class, 'protectedPage']);
        $routes->add('second_logout', '/second/logout')->methods(['GET']);
    }
}
