<?php

/**
 * The routes of the bundle. Import them with a prefix covered by the firewall:
 *
 *     # config/routes/sritterkh_openid.yaml
 *     sritterkh_openid:
 *         resource: '@SritterkhOpenIdBundle/config/routes.php'
 *         prefix: /openid
 */

declare(strict_types=1);

use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Symfony\Component\Routing\Loader\Configurator\RoutingConfigurator;

return static function (RoutingConfigurator $routes): void {
    $requirements = ['provider' => '[A-Za-z0-9_-]+'];

    $routes->add('sritterkh_openid_login', '/{provider}/login')
        ->controller([OpenIdController::class, 'login'])->methods(['GET'])->requirements($requirements);
    $routes->add('sritterkh_openid_initiate', '/{provider}/initiate')
        ->controller([OpenIdController::class, 'initiate'])->methods(['GET', 'POST'])->requirements($requirements);
    $routes->add('sritterkh_openid_callback', '/{provider}/callback')
        ->controller([OpenIdController::class, 'callback'])->methods(['GET', 'POST'])->requirements($requirements);
    $routes->add('sritterkh_openid_logged_out', '/{provider}/logged-out')
        ->controller([OpenIdController::class, 'loggedOut'])->methods(['GET'])->requirements($requirements);
    $routes->add('sritterkh_openid_request_object', '/{provider}/request-object/{id}')
        ->controller([OpenIdController::class, 'requestObject'])->methods(['GET'])->requirements($requirements + ['id' => '[A-Za-z0-9_-]+']);
    $routes->add('sritterkh_openid_backchannel_logout', '/{provider}/backchannel-logout')
        ->controller([OpenIdController::class, 'backChannelLogout'])->methods(['POST'])->requirements($requirements);
    $routes->add('sritterkh_openid_frontchannel_logout', '/{provider}/frontchannel-logout')
        ->controller([OpenIdController::class, 'frontChannelLogout'])->methods(['GET'])->requirements($requirements);
};
