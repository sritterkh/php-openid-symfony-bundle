<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Controller;

use LogicException;
use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Http\TargetPath;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdBundle\Http\TransactionCookies;
use Sritterkh\OpenIdBundle\Provider\Provider;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Sritterkh\OpenIdConnect\Exception\InvalidLogoutTokenException;
use Sritterkh\OpenIdConnect\Logout\FrontChannelLogout;
use Sritterkh\OpenIdConnect\Request\AuthenticationRequest;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\HttpKernel\Exception\ServiceUnavailableHttpException;

/**
 * The endpoints of the bundle besides the callback, which the authenticator handles.
 */
final readonly class OpenIdController
{
    public const TARGET_PARAMETER = '_target_path';

    public function __construct(
        private ProviderRegistry $providers,
        private RelyingPartyFactory $relyingParties,
        private TransactionCookies $cookies,
        private HttpMessageFactoryInterface $psr,
        private LoggerInterface $logger,
        private SessionRevocations $revocations,
        private string $logoutTarget = '/',
    ) {}

    /**
     * Starts the login: redirects to the provider. "_target_path" names the page after the login.
     */
    public function login(Request $request, string $provider): Response
    {
        $provider = $this->provider($provider);
        $routes = RelyingPartyFactory::routesOf($request->attributes->get('_route'));
        $authenticationRequest = new AuthenticationRequest();
        if ($request->query->get('register') === '1') {
            $authenticationRequest = $authenticationRequest->forRegistration();
        }

        return $this->start($request, $provider, $routes, $authenticationRequest, TargetPath::sanitize($request->query->get(self::TARGET_PARAMETER)));
    }

    /**
     * Third-party initiated login (OpenID Connect Core 1.0, section 4): only targets of this application are
     * accepted.
     */
    public function initiate(Request $request, string $provider): Response
    {
        $provider = $this->provider($provider);
        $routes = RelyingPartyFactory::routesOf($request->attributes->get('_route'));
        try {
            $login = $this->relyingParties->create($provider, $routes)->initiateLogin($this->psr->createRequest($request), [$request->getSchemeAndHttpHost() . $request->getBasePath() . '/']);
        } catch (OAuthException $exception) {
            $this->logger->notice('A third-party initiated login of provider "{provider}" was refused: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage()]);

            throw new NotFoundHttpException('The login cannot be started.', $exception);
        }
        $target = parse_url($login->targetLinkUri ?? '', \PHP_URL_PATH);

        return $this->start($request, $provider, $routes, $login->authenticationRequest(), TargetPath::sanitize($target));
    }

    /**
     * The callback is handled by the authenticator of the firewall; reaching the controller means it is missing.
     */
    public function callback(string $provider): never
    {
        throw new LogicException(\sprintf('The callback of provider "%s" was not handled. Add the authenticator "openid" to the firewall covering the routes of the bundle.', $provider));
    }

    /**
     * The user returns from RP-initiated logout at the provider.
     */
    public function loggedOut(Request $request, string $provider): Response
    {
        $provider = $this->provider($provider);
        $pending = $this->cookies->readLogout($request);
        $target = $this->logoutTarget;
        if ($pending !== null && isset($pending['state'])) {
            try {
                $this->relyingParties->create($provider, RelyingPartyFactory::routesOf($request->attributes->get('_route')))->logout()->verifyReturn($this->psr->createRequest($request), $pending['state']);
                $target = TargetPath::sanitize($pending['target'] ?? null) ?? $target;
            } catch (OAuthException) {
                $this->logger->notice('Return from the logout at provider "{provider}" with an unknown state.', ['provider' => $provider->identifier]);
            }
        }

        return $this->cookies->clearLogout($request, new RedirectResponse($target));
    }

    /**
     * Request objects passed by reference (RFC 9101, section 5.2), fetched by the provider.
     */
    public function requestObject(Request $request, string $provider, string $id): Response
    {
        $requestObject = $this->relyingParties->requestObjects($this->provider($provider), RelyingPartyFactory::routesOf($request->attributes->get('_route')))->find($id);
        if ($requestObject === null) {
            throw new NotFoundHttpException('Unknown request object.');
        }

        return new Response($requestObject, 200, ['Content-Type' => 'application/oauth-authz-req+jwt', 'Cache-Control' => 'no-store']);
    }

    /**
     * OpenID Connect Back-Channel Logout 1.0: the provider posts a logout token when a session ends; logins bound to
     * that session (or all logins of the user until now) end with their next request.
     */
    public function backChannelLogout(Request $request, string $provider): Response
    {
        $headers = ['Cache-Control' => 'no-store'];
        $context = ['provider' => $provider];
        try {
            $configuration = $this->providers->find($provider);
            if ($configuration === null) {
                return new JsonResponse(['error' => 'invalid_request'], 404, $headers);
            }
            $token = $this->relyingParties->create($configuration, RelyingPartyFactory::routesOf($request->attributes->get('_route')))->backChannelLogout()->handle($this->psr->createRequest($request));
        } catch (InvalidLogoutTokenException $exception) {
            $this->logger->warning('Rejected a back-channel logout of provider "{provider}": {message}', $context + ['message' => $exception->getMessage()]);

            return new JsonResponse(['error' => 'invalid_request', 'error_description' => 'The logout token is invalid.'], 400, $headers);
        } catch (OAuthException $exception) {
            // e.g. the keys of the provider cannot be loaded: the provider may retry
            $this->logger->error('Back-channel logout of provider "{provider}" failed: {message}', $context + ['message' => $exception->getMessage()]);

            return new Response('', 503, $headers);
        }

        $this->revocations->revoke($token->issuer, $token->subject, $token->sessionId, $this->relyingParties->environment->clock->now()->getTimestamp());
        $this->logger->info('Back-channel logout of provider "{provider}".', $context);

        return new Response('', 200, $headers);
    }

    /**
     * OpenID Connect Front-Channel Logout 1.0: the provider embeds this page in an iframe; logins bound to the named
     * provider session end with their next request.
     */
    public function frontChannelLogout(Request $request, string $provider): Response
    {
        $headers = ['Content-Type' => 'text/html; charset=UTF-8'] + FrontChannelLogout::RESPONSE_HEADERS;
        $provider = $this->provider($provider);
        try {
            $logout = $this->relyingParties->create($provider, RelyingPartyFactory::routesOf($request->attributes->get('_route')))->frontChannelLogout()->handle($this->psr->createRequest($request));
        } catch (InvalidLogoutTokenException|OAuthException $exception) {
            $this->logger->warning('Rejected a front-channel logout of provider "{provider}": {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage()]);

            return new Response('', 400, $headers);
        }
        $this->revocations->revoke($logout['issuer'], null, $logout['sessionId'], $this->relyingParties->environment->clock->now()->getTimestamp());

        return new Response('<!DOCTYPE html><title>Logout</title>', 200, $headers);
    }

    private function start(Request $request, Provider $provider, string $routes, AuthenticationRequest $authenticationRequest, ?string $target): Response
    {
        try {
            $redirect = $this->relyingParties->create($provider, $routes)->authorize($authenticationRequest);
        } catch (OAuthException $exception) {
            $this->logger->error('Starting the login with provider "{provider}" failed: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage(), 'exception' => $exception]);

            throw new ServiceUnavailableHttpException(null, 'The login provider is not available.', $exception);
        }

        $cookie = $this->cookies->transactions($request);
        $cookie->saveWithData($redirect->transaction, ['target' => $target]);

        return $this->cookies->applyTransactions($cookie, $request, new RedirectResponse($redirect->url));
    }

    private function provider(string $identifier): Provider
    {
        try {
            return $this->providers->find($identifier) ?? throw new NotFoundHttpException('Unknown login provider.');
        } catch (OAuthException $exception) {
            $this->logger->error('The configuration of provider "{provider}" is invalid: {message}', ['provider' => $identifier, 'message' => $exception->getMessage()]);

            throw new ServiceUnavailableHttpException(null, 'The login provider is not available.', $exception);
        }
    }
}
