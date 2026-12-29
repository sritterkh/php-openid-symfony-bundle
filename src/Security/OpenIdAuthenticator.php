<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Psr\Log\LoggerInterface;
use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\IntegrationKit\Http\TargetPath;
use Sritterkh\IntegrationKit\Http\TransactionCookie;
use Sritterkh\OAuth\Exception\ErrorCode;
use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdBundle\Http\TransactionCookies;
use Sritterkh\OpenIdBundle\Provider\Provider;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Symfony\Bridge\PsrHttpMessage\HttpMessageFactoryInterface;
use Symfony\Component\HttpFoundation\RedirectResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAccountStatusException;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Security\Http\Authentication\AuthenticationFailureHandlerInterface;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;
use Symfony\Component\Security\Http\EntryPoint\AuthenticationEntryPointInterface;
use Symfony\Component\Security\Http\HttpUtils;
use Symfony\Component\Security\Http\SecurityRequestAttributes;
use Symfony\Component\Security\Http\Util\TargetPathTrait;

/**
 * Completes the login at the callback route of the bundle: validates the response of the provider (state, PKCE,
 * issuer, ID token), checks the access conditions and loads the user. As entry point, it starts the login.
 */
final class OpenIdAuthenticator extends AbstractAuthenticator implements AuthenticationEntryPointInterface
{
    use TargetPathTrait;

    public const LOGIN_ATTRIBUTE = 'sritterkh_openid.login';

    /** Token attributes of a login, e.g. for the logout at the provider. */
    public const TOKEN_PROVIDER = 'sritterkh_openid.provider';
    public const TOKEN_ID_TOKEN = 'sritterkh_openid.id_token';
    public const TOKEN_ISSUER = 'sritterkh_openid.issuer';
    public const TOKEN_SUBJECT = 'sritterkh_openid.subject';
    public const TOKEN_SESSION = 'sritterkh_openid.sid';
    public const TOKEN_ROUTES = 'sritterkh_openid.routes';
    /** Unix time of the login, compared with back-channel logouts of all sessions of the user. */
    public const TOKEN_LOGIN_TIME = 'sritterkh_openid.login_time';

    private const COOKIE_ATTRIBUTE = '_sritterkh_openid_cookie';
    private const TARGET_ATTRIBUTE = '_sritterkh_openid_target';

    /**
     * @param array{providers: list<string>, default_target_path: string, failure_path: string|null, login_path: string|null, routes?: string} $options
     */
    public function __construct(
        private readonly ProviderRegistry $providers,
        private readonly RelyingPartyFactory $relyingParties,
        private readonly TransactionCookies $cookies,
        private readonly HttpMessageFactoryInterface $psr,
        private readonly HttpUtils $httpUtils,
        private readonly LoggerInterface $logger,
        private readonly array $options,
        private readonly ?OpenIdUserLoader $userLoader = null,
        private readonly ?AuthenticationFailureHandlerInterface $failureHandler = null,
    ) {}

    public function supports(Request $request): bool
    {
        return $request->attributes->get('_route') === $this->routes() . RelyingPartyFactory::CALLBACK;
    }

    public function authenticate(Request $request): Passport
    {
        $provider = $this->provider($request->attributes->get('provider'));
        $cookie = $this->cookies->transactions($request);
        $request->attributes->set(self::COOKIE_ATTRIBUTE, $cookie);
        $parameters = $request->isMethod('POST') ? $request->request->all() : $request->query->all();
        $state = \is_string($parameters['state'] ?? null) ? $parameters['state'] : null;

        try {
            $result = $this->relyingParties->create($provider, $this->routes())->handleCallback($this->psr->createRequest($request), $cookie);
        } catch (OAuthException $exception) {
            $this->logger->warning('Login with provider "{provider}" failed: {message}', ['provider' => $provider->identifier, 'message' => $exception->getMessage(), 'code' => $exception->errorCode()->value]);

            throw new CustomUserMessageAuthenticationException(match ($exception->errorCode()) {
                ErrorCode::AccessDenied => 'The sign-in was cancelled.',
                ErrorCode::TransactionNotFound, ErrorCode::TransactionExpired => 'The sign-in took too long or was started in another browser. Please try again.',
                default => 'Signing in with the login provider failed. Please try again.',
            }, [], 0, $exception);
        } finally {
            $data = $state !== null ? $cookie->dataOf($state) : null;
            $request->attributes->set(self::TARGET_ATTRIBUTE, TargetPath::sanitize($data['target'] ?? null));
        }
        if ($result->transaction?->redirectUri !== $this->relyingParties->redirectUri($provider, $this->routes())) {
            throw new CustomUserMessageAuthenticationException('Signing in with the login provider failed. Please try again.');
        }

        $claims = ClaimSet::fromResult($result);
        if (!$provider->access->allows($claims)) {
            $this->logger->notice('Login with provider "{provider}" refused by the access conditions.', ['provider' => $provider->identifier]);

            throw new CustomUserMessageAccountStatusException('Your account at the login provider does not have access to this application.');
        }
        $identifier = $claims->get($provider->userIdentifierClaim);
        if (!\is_string($identifier) || $identifier === '') {
            $this->logger->warning('The ID token of provider "{provider}" has no claim "{claim}" to identify the user.', ['provider' => $provider->identifier, 'claim' => $provider->userIdentifierClaim]);

            throw new CustomUserMessageAuthenticationException('Signing in with the login provider failed. Please try again.');
        }

        $login = new OpenIdLogin($provider, $result, $identifier);
        $loader = $this->userLoader;
        $passport = new SelfValidatingPassport(new UserBadge($identifier, $loader === null ? null : static fn(): UserInterface => $loader->loadUser($login)));
        $passport->setAttribute(self::LOGIN_ATTRIBUTE, $login);

        return $passport;
    }

    public function createToken(Passport $passport, string $firewallName): TokenInterface
    {
        $token = parent::createToken($passport, $firewallName);
        $login = $passport->getAttribute(self::LOGIN_ATTRIBUTE);
        if ($login instanceof OpenIdLogin) {
            $token->setAttributes([
                self::TOKEN_PROVIDER => $login->provider->identifier,
                self::TOKEN_ID_TOKEN => $login->result->idToken->raw,
                self::TOKEN_ISSUER => $login->issuer(),
                self::TOKEN_SUBJECT => $login->subject(),
                self::TOKEN_SESSION => $login->result->idToken->sessionId(),
                self::TOKEN_ROUTES => $this->routes(),
                self::TOKEN_LOGIN_TIME => $this->relyingParties->environment->clock->now()->getTimestamp(),
            ]);
        }

        return $token;
    }

    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): Response
    {
        $target = $request->attributes->get(self::TARGET_ATTRIBUTE);
        if (!\is_string($target) && $request->hasSession()) {
            $saved = $this->getTargetPath($request->getSession(), $firewallName);
            $target = $saved !== null ? TargetPath::sanitize(self::pathOf($saved)) : null;
            $this->removeTargetPath($request->getSession(), $firewallName);
        }

        return $this->withCookie($request, $this->httpUtils->createRedirectResponse($request, \is_string($target) ? $target : $this->options['default_target_path']));
    }

    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): Response
    {
        if ($this->failureHandler !== null) {
            return $this->withCookie($request, $this->failureHandler->onAuthenticationFailure($request, $exception));
        }
        if ($request->hasSession()) {
            $request->getSession()->set(SecurityRequestAttributes::AUTHENTICATION_ERROR, $exception);
        }
        // Without a failure page: back to the page where the login started, e.g. a page with a login form.
        $target = $request->attributes->get(self::TARGET_ATTRIBUTE);
        $path = $this->options['failure_path'] ?? $this->options['login_path'] ?? (\is_string($target) ? $target : '/');

        return $this->withCookie($request, $this->httpUtils->createRedirectResponse($request, $path));
    }

    /**
     * Without a login page: the login with the only (or first allowed) provider starts at once.
     */
    public function start(Request $request, ?AuthenticationException $authException = null): Response
    {
        if ($this->options['login_path'] !== null) {
            return $this->httpUtils->createRedirectResponse($request, $this->options['login_path']);
        }
        $allowed = $this->options['providers'] !== [] ? $this->options['providers'] : $this->providers->identifiers();

        return new RedirectResponse($this->relyingParties->loginUrl($allowed[0] ?? '', $this->routes()));
    }

    /**
     * The prefix of the set of routes this authenticator handles.
     */
    private function routes(): string
    {
        return $this->options['routes'] ?? RelyingPartyFactory::DEFAULT_ROUTES;
    }

    private function provider(mixed $identifier): Provider
    {
        $allowed = $this->options['providers'];
        try {
            $provider = \is_string($identifier) && ($allowed === [] || \in_array($identifier, $allowed, true)) ? $this->providers->find($identifier) : null;
        } catch (OAuthException $exception) {
            $this->logger->error('The configuration of provider "{provider}" is invalid: {message}', ['provider' => $identifier, 'message' => $exception->getMessage()]);
            $provider = null;
        }

        return $provider ?? throw new CustomUserMessageAuthenticationException('Signing in with the login provider failed. Please try again.');
    }

    /**
     * The path and query of a saved target URL (the target path of the firewall is an absolute URL).
     */
    private static function pathOf(string $url): ?string
    {
        $path = parse_url($url, \PHP_URL_PATH);
        $query = parse_url($url, \PHP_URL_QUERY);

        return \is_string($path) ? $path . (\is_string($query) ? '?' . $query : '') : null;
    }

    private function withCookie(Request $request, Response $response): Response
    {
        $cookie = $request->attributes->get(self::COOKIE_ATTRIBUTE);

        return $cookie instanceof TransactionCookie ? $this->cookies->applyTransactions($cookie, $request, $response) : $response;
    }
}
