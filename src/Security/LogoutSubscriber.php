<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Http\TargetPath;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdBundle\Http\TransactionCookies;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Sritterkh\OpenIdConnect\Logout\LogoutRequest;
use Symfony\Component\EventDispatcher\EventSubscriberInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Http\Event\LogoutEvent;

/**
 * RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0): logging out of the application also ends the session
 * at the provider the user signed in with, if the provider supports it and "logout_at_provider" is enabled. The
 * user returns to the route "sritterkh_openid_logged_out" and from there to the target of the logout.
 *
 * The subscriber runs after the other logout listeners: where the application or framework redirects after the logout
 * (the target of the firewall, a referer, the login page of an administration) becomes the target after the return
 * from the provider.
 */
final readonly class LogoutSubscriber implements EventSubscriberInterface
{
    public function __construct(
        private ProviderRegistry $providers,
        private RelyingPartyFactory $relyingParties,
        private TransactionCookies $cookies,
        private LoggerInterface $logger,
    ) {}

    public static function getSubscribedEvents(): array
    {
        // After the listeners that decide where the user goes after the logout, e.g. the default one of the firewall.
        return [LogoutEvent::class => ['onLogout', -128]];
    }

    public function onLogout(LogoutEvent $event): void
    {
        $token = $event->getToken();
        if ($token === null || !$token->hasAttribute(OpenIdAuthenticator::TOKEN_PROVIDER)) {
            return;
        }
        $identifier = $token->getAttribute(OpenIdAuthenticator::TOKEN_PROVIDER);
        $idToken = $token->hasAttribute(OpenIdAuthenticator::TOKEN_ID_TOKEN) ? $token->getAttribute(OpenIdAuthenticator::TOKEN_ID_TOKEN) : null;
        $routes = $token->hasAttribute(OpenIdAuthenticator::TOKEN_ROUTES) ? $token->getAttribute(OpenIdAuthenticator::TOKEN_ROUTES) : null;
        $routes = \is_string($routes) ? $routes : RelyingPartyFactory::DEFAULT_ROUTES;
        try {
            $provider = \is_string($identifier) ? $this->providers->find($identifier) : null;
            if ($provider === null || !$provider->logoutAtProvider) {
                return;
            }
            $logout = $this->relyingParties->create($provider, $routes)->logout();
            if (!$logout->isSupported()) {
                return;
            }
            $redirect = $logout->start(new LogoutRequest(\is_string($idToken) ? $idToken : null, $this->relyingParties->postLogoutRedirectUri($provider, $routes)));
        } catch (OAuthException $exception) {
            $this->logger->warning('The logout at provider "{provider}" cannot be started: {message}', ['provider' => $identifier, 'message' => $exception->getMessage()]);

            return;
        }

        $request = $event->getRequest();
        $response = new RedirectResponse($redirect->url);
        if ($redirect->state !== null) {
            $target = TargetPath::sanitize($request->query->get('_target_path')) ?? self::targetOf($event->getResponse(), $request) ?? '';
            $this->cookies->writeLogout(['state' => $redirect->state, 'target' => $target], $request, $response);
        }
        $event->setResponse($response);
    }

    /**
     * The path of the application a previous listener redirects to after the logout.
     */
    private static function targetOf(?Response $response, Request $request): ?string
    {
        if (!$response instanceof RedirectResponse) {
            return null;
        }
        $url = $response->getTargetUrl();
        $host = parse_url($url, \PHP_URL_HOST);
        if (\is_string($host) && strcasecmp($host, $request->getHost()) !== 0) {
            return null;
        }
        $path = parse_url($url, \PHP_URL_PATH);
        $query = parse_url($url, \PHP_URL_QUERY);

        return TargetPath::sanitize(\is_string($path) ? $path . (\is_string($query) ? '?' . $query : '') : null);
    }
}
