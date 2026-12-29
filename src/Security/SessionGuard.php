<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Security;

use Psr\Log\LoggerInterface;
use Psr\Log\NullLogger;
use Sritterkh\IntegrationKit\Logout\SessionRevocations;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\Security\Core\Authentication\Token\Storage\TokenStorageInterface;
use Symfony\Component\Security\Http\Firewall\AbstractListener;

/**
 * Ends logins whose provider session was logged out by back- or front-channel logout. Runs in every firewall with
 * the authenticator "openid", after the token was loaded from the session and before access control: the request
 * continues without the token, and the firewall removes it from the session.
 */
final class SessionGuard extends AbstractListener
{
    public function __construct(
        private readonly TokenStorageInterface $tokenStorage,
        private readonly SessionRevocations $revocations,
        private readonly LoggerInterface $logger = new NullLogger(),
    ) {}

    public function supports(Request $request): ?bool
    {
        // lazy: the token is only checked when the application uses it
        return null;
    }

    public function authenticate(RequestEvent $event): void
    {
        $token = $this->tokenStorage->getToken();
        if ($token === null || !$token->hasAttribute(OpenIdAuthenticator::TOKEN_ISSUER)) {
            return;
        }
        $issuer = $token->getAttribute(OpenIdAuthenticator::TOKEN_ISSUER);
        $subject = $token->hasAttribute(OpenIdAuthenticator::TOKEN_SUBJECT) ? $token->getAttribute(OpenIdAuthenticator::TOKEN_SUBJECT) : null;
        $sessionId = $token->hasAttribute(OpenIdAuthenticator::TOKEN_SESSION) ? $token->getAttribute(OpenIdAuthenticator::TOKEN_SESSION) : null;
        $loginTime = $token->hasAttribute(OpenIdAuthenticator::TOKEN_LOGIN_TIME) ? $token->getAttribute(OpenIdAuthenticator::TOKEN_LOGIN_TIME) : 0;
        if (!\is_string($issuer) || !\is_string($subject)) {
            return;
        }

        if ($this->revocations->isRevoked($issuer, $subject, \is_string($sessionId) ? $sessionId : null, \is_int($loginTime) ? $loginTime : 0)) {
            $this->tokenStorage->setToken(null);
            $this->logger->info('Ended a login of user "{user}": the provider session was logged out.', ['user' => $token->getUserIdentifier()]);
        }
    }

    public static function getPriority(): int
    {
        // after the context listener and the authenticators (0), before logout (-127) and access control (-255)
        return -16;
    }
}
