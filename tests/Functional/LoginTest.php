<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Tests\Functional;

use DateTimeImmutable;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\Attributes\Test;
use Sritterkh\OAuthTestKit\Clock\FrozenClock;
use Sritterkh\OAuthTestKit\Provider\FakeOpenIdProvider;
use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Sritterkh\OpenIdBundle\Http\TransactionCookies;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Sritterkh\OpenIdBundle\Security\LogoutSubscriber;
use Sritterkh\OpenIdBundle\Security\OpenIdAuthenticator;
use Sritterkh\OpenIdBundle\Security\SessionGuard;
use Sritterkh\OpenIdBundle\Tests\Functional\App\TestKernel;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\SecurityRequestAttributes;

#[CoversClass(OpenIdAuthenticator::class)]
#[CoversClass(OpenIdController::class)]
#[CoversClass(LogoutSubscriber::class)]
#[CoversClass(SessionGuard::class)]
#[CoversClass(TransactionCookies::class)]
final class LoginTest extends WebTestCase
{
    private KernelBrowser $browser;

    private FakeOpenIdProvider $provider;

    protected static function getKernelClass(): string
    {
        return TestKernel::class;
    }

    protected function setUp(): void
    {
        $this->browser = self::createClient();
        $this->browser->disableReboot();
        $this->provider = new FakeOpenIdProvider('https://op.test', new FrozenClock(new DateTimeImmutable()))
            ->registerClient('symfony', TestKernel::CLIENT_SECRET, ['http://localhost/openid/op/callback', 'http://localhost/openid/kc/callback', 'http://localhost/second/op/callback'])
            ->allowPostLogoutRedirect('symfony', 'http://localhost/openid/op/logged-out')
            ->addUser('alice', ['email' => 'alice@example.org', 'email_verified' => true, 'name' => 'Alice', 'groups' => ['members']])
            ->addUser('admin', ['email' => 'admin@example.org', 'email_verified' => true, 'groups' => ['members', 'admins']])
            ->addUser('guest', ['email' => 'guest@example.org', 'email_verified' => true, 'groups' => []]);
        self::getContainer()->set('test.provider', $this->provider);
    }

    #[Test]
    public function protectedPagesStartTheLoginAndReturnAfterIt(): void
    {
        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');

        $this->signIn('alice');
        self::assertResponseRedirects('/protected');

        $this->browser->request('GET', '/protected');
        self::assertResponseIsSuccessful();
        self::assertSame('alice@example.org ROLE_USER', $this->browser->getResponse()->getContent());
    }

    #[Test]
    public function rolesAreMappedFromClaims(): void
    {
        $this->signIn('admin', '/admin');
        self::assertResponseRedirects('/admin');

        $this->browser->request('GET', '/admin');
        self::assertSame('admin@example.org ROLE_USER,ROLE_ADMIN', $this->browser->getResponse()->getContent());
    }

    #[Test]
    public function rolesAndAccessConditionsCanUseTheClaimsOfTheAccessToken(): void
    {
        $this->provider->issueJwtAccessTokens(['admin' => ['realm_access' => ['roles' => ['member', 'admin']]], 'alice' => ['realm_access' => ['roles' => ['guest']]]]);

        $this->browser->request('GET', '/openid/kc/login?_target_path=/admin');
        $this->browser->request('GET', $this->provider->authorize((string) $this->browser->getResponse()->headers->get('Location'), 'admin'));
        self::assertResponseRedirects('/admin');
        $this->browser->request('GET', '/admin');
        self::assertSame('admin@example.org ROLE_USER,ROLE_ADMIN', $this->browser->getResponse()->getContent());

        $this->browser->request('GET', '/logout');
        $this->browser->getCookieJar()->clear();
        $this->browser->request('GET', '/openid/kc/login');
        $this->browser->request('GET', $this->provider->authorize((string) $this->browser->getResponse()->headers->get('Location'), 'alice'));
        self::assertResponseRedirects('/', message: 'alice lacks the role "member" in the access token');
    }

    #[Test]
    public function accessConditionsRefuseUsers(): void
    {
        $this->signIn('guest');
        self::assertResponseRedirects('/');

        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login', message: 'the user is not signed in');
    }

    #[Test]
    public function failedLoginsReturnToThePageWhereTheyStarted(): void
    {
        $this->signIn('guest', '/protected');

        self::assertResponseRedirects('/protected');
    }

    #[Test]
    public function firewallsCanHaveTheirOwnSetOfRoutes(): void
    {
        $this->browser->request('GET', '/second/area');
        self::assertResponseRedirects('/second/op/login');

        $this->browser->request('GET', '/second/op/login?_target_path=/second/area');
        $location = (string) $this->browser->getResponse()->headers->get('Location');
        parse_str((string) parse_url($location, \PHP_URL_QUERY), $query);
        self::assertStringStartsWith('https://op.test/', $location);

        $this->browser->request('GET', $this->provider->authorize($location, 'alice'));
        self::assertResponseRedirects('/second/area');
        $this->browser->request('GET', '/second/area');
        self::assertSame('alice@example.org ROLE_USER', $this->browser->getResponse()->getContent());

        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login', message: 'the other firewall has its own login');

        $this->browser->request('GET', '/second/logout');
        $logout = (string) $this->browser->getResponse()->headers->get('Location');
        parse_str((string) parse_url($logout, \PHP_URL_QUERY), $logoutQuery);
        self::assertSame('http://localhost/second/op/logged-out', $logoutQuery['post_logout_redirect_uri'] ?? null);
        self::assertIsString($logoutQuery['state'] ?? null);

        // Back from the provider: to the target of the firewall's logout, which the logout at the provider replaced.
        $this->browser->request('GET', '/second/op/logged-out?state=' . rawurlencode($logoutQuery['state']));
        self::assertResponseRedirects('/second/goodbye');
    }

    #[Test]
    public function claimReferencesOfOtherServicesEnableAccessTokenClaims(): void
    {
        $factory = self::getContainer()->get(RelyingPartyFactory::class);
        self::assertInstanceOf(RelyingPartyFactory::class, $factory);
        $registry = self::getContainer()->get(ProviderRegistry::class);
        self::assertInstanceOf(ProviderRegistry::class, $registry);
        $provider = $registry->find('op');
        self::assertNotNull($provider);

        self::assertTrue($factory->create($provider)->configuration->extension->options->accessTokenClaims);
    }

    #[Test]
    public function callbacksWithoutTheTransactionAreRejected(): void
    {
        $this->browser->request('GET', '/openid/op/login');
        $callback = $this->provider->authorize((string) $this->browser->getResponse()->headers->get('Location'), 'alice');
        $this->browser->getCookieJar()->clear();

        $this->browser->request('GET', $callback);
        self::assertResponseRedirects('/');
        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');
    }

    #[Test]
    public function cancelledLoginsAreReportedToTheApplication(): void
    {
        $this->browser->request('GET', '/openid/op/login');
        $this->browser->request('GET', $this->provider->deny((string) $this->browser->getResponse()->headers->get('Location')));

        self::assertResponseRedirects('/');
        $error = $this->browser->getRequest()->getSession()->get(SecurityRequestAttributes::AUTHENTICATION_ERROR);
        self::assertInstanceOf(AuthenticationException::class, $error);
        self::assertSame('The sign-in was cancelled.', $error->getMessageKey());
    }

    #[Test]
    public function targetsOfOtherSitesAreIgnored(): void
    {
        $this->signIn('alice', 'https://evil.example/');
        self::assertResponseRedirects('/');
    }

    #[Test]
    public function loggingOutEndsTheSessionAtTheProvider(): void
    {
        $this->signIn('alice');
        $this->browser->request('GET', '/logout');

        $location = (string) $this->browser->getResponse()->headers->get('Location');
        self::assertStringStartsWith('https://op.test/logout?', $location);
        parse_str((string) parse_url($location, \PHP_URL_QUERY), $query);
        self::assertSame('http://localhost/openid/op/logged-out', $query['post_logout_redirect_uri'] ?? null);
        self::assertIsString($query['id_token_hint'] ?? null);
        self::assertIsString($query['state'] ?? null);

        $this->browser->request('GET', '/openid/op/logged-out?state=' . rawurlencode($query['state']));
        self::assertResponseRedirects('/');
        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');
    }

    #[Test]
    public function backChannelLogoutsEndTheLoginsOfTheProviderSession(): void
    {
        $this->signIn('alice');
        $this->browser->request('GET', '/protected');
        self::assertResponseIsSuccessful();

        $this->browser->request('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('symfony', 'alice', 'sid-alice')]);
        self::assertResponseStatusCodeSame(200);
        self::assertSame('no-store, private', $this->browser->getResponse()->headers->get('Cache-Control'));

        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');
    }

    #[Test]
    public function backChannelLogoutsOfTheUserEndAllItsLogins(): void
    {
        $this->signIn('alice');
        $this->browser->request('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('symfony', 'alice')]);
        self::assertResponseStatusCodeSame(200);

        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');
    }

    #[Test]
    public function backChannelLogoutsOfOtherSessionsKeepTheLogin(): void
    {
        $this->signIn('alice');
        $this->browser->request('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('symfony', 'alice', 'sid-other')]);
        self::assertResponseStatusCodeSame(200);

        $this->browser->request('GET', '/protected');
        self::assertResponseIsSuccessful();
    }

    #[Test]
    public function invalidLogoutTokensAreRejected(): void
    {
        $this->signIn('alice');
        $this->browser->request('POST', '/openid/op/backchannel-logout', ['logout_token' => $this->provider->logoutToken('other-client', 'alice', 'sid-alice')]);
        self::assertResponseStatusCodeSame(400);
        $this->browser->request('POST', '/openid/op/backchannel-logout');
        self::assertResponseStatusCodeSame(400);

        $this->browser->request('GET', '/protected');
        self::assertResponseIsSuccessful();
    }

    #[Test]
    public function frontChannelLogoutsEndTheLoginsOfTheProviderSession(): void
    {
        $this->signIn('alice');
        $this->browser->request('GET', '/openid/op/frontchannel-logout?' . http_build_query(['iss' => 'https://op.test', 'sid' => 'sid-alice']));
        self::assertResponseIsSuccessful();
        self::assertFalse($this->browser->getResponse()->headers->has('X-Frame-Options'));

        $this->browser->request('GET', '/protected');
        self::assertResponseRedirects('/openid/op/login');
    }

    #[Test]
    public function frontChannelLogoutsRequireTheProviderSession(): void
    {
        $this->signIn('alice');
        $this->browser->request('GET', '/openid/op/frontchannel-logout?' . http_build_query(['iss' => 'https://other.test', 'sid' => 'sid-alice']));
        self::assertResponseStatusCodeSame(400);
        $this->browser->request('GET', '/openid/op/frontchannel-logout');
        self::assertResponseStatusCodeSame(400);

        $this->browser->request('GET', '/protected');
        self::assertResponseIsSuccessful();
    }

    #[Test]
    public function unknownProvidersAreNotFound(): void
    {
        $this->browser->request('GET', '/openid/unknown/login');
        self::assertResponseStatusCodeSame(404);
    }

    /**
     * Starts the login, lets the provider authenticate the user and returns to the callback.
     */
    private function signIn(string $subject, ?string $target = null): void
    {
        $this->browser->request('GET', '/openid/op/login' . ($target !== null ? '?_target_path=' . rawurlencode($target) : ''));
        $location = (string) $this->browser->getResponse()->headers->get('Location');
        self::assertStringStartsWith('https://op.test/', $location);

        $this->browser->request('GET', $this->provider->authorize($location, $subject));
    }
}
