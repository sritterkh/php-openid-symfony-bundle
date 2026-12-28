<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Http;

use Psr\Clock\ClockInterface;
use SensitiveParameter;
use Sritterkh\IntegrationKit\Crypto\SecretBox;
use Sritterkh\IntegrationKit\Http\StateCookie;
use Sritterkh\IntegrationKit\Http\TransactionCookie;
use Symfony\Component\Clock\NativeClock;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Pending authorization transactions in an encrypted cookie bound to the browser, and the state of an RP-initiated
 * logout. A cookie instead of the session: the provider may return with a cross-site POST (response mode
 * "form_post"), which carries no SameSite=Lax session cookie. The keys are derived from kernel.secret.
 */
final class TransactionCookies
{
    public const TRANSACTIONS = 'sritterkh_openid_tx';
    public const LOGOUT = 'sritterkh_openid_logout';
    public const MAX_PENDING = 3;

    private readonly SecretBox $transactions;
    private readonly SecretBox $logout;

    public static function create(#[SensitiveParameter] string $secret, ?ClockInterface $clock = null): self
    {
        return new self($secret, $clock ?? new NativeClock());
    }

    public function __construct(#[SensitiveParameter] string $secret, private readonly ClockInterface $clock)
    {
        $this->transactions = new SecretBox($secret, 'transactions', 'sritterkh-openid-tx:', 'sritterkh_openid', 'The cookie cannot be decrypted; was kernel.secret changed?');
        $this->logout = new SecretBox($secret, 'logout', 'sritterkh-openid-logout:', 'sritterkh_openid', 'The cookie cannot be decrypted; was kernel.secret changed?');
    }

    public function transactions(Request $request): TransactionCookie
    {
        $value = $request->cookies->get(self::TRANSACTIONS);

        return new TransactionCookie(self::TRANSACTIONS, $this->transactions, self::MAX_PENDING)->load(\is_string($value) ? $value : null, $this->now());
    }

    /**
     * Writes the transaction cookie if transactions were added or taken.
     */
    public function applyTransactions(TransactionCookie $cookie, Request $request, Response $response): Response
    {
        $header = $cookie->header($request->isSecure());
        if ($header !== null) {
            $response->headers->set('Set-Cookie', $header, false);
        }

        return $response;
    }

    public function logoutCookie(): StateCookie
    {
        return new StateCookie(self::LOGOUT, $this->logout);
    }

    /**
     * @return array<string, string>|null state and target of the logout
     */
    public function readLogout(Request $request): ?array
    {
        $value = $request->cookies->get(self::LOGOUT);

        return $this->logoutCookie()->read(\is_string($value) ? $value : null, $this->now());
    }

    /**
     * @param array<string, string> $data
     */
    public function writeLogout(array $data, Request $request, Response $response): Response
    {
        $response->headers->set('Set-Cookie', $this->logoutCookie()->header($data, $this->now(), $request->isSecure()), false);

        return $response;
    }

    public function clearLogout(Request $request, Response $response): Response
    {
        $response->headers->set('Set-Cookie', $this->logoutCookie()->clearHeader($request->isSecure()), false);

        return $response;
    }

    private function now(): int
    {
        return $this->clock->now()->getTimestamp();
    }
}
