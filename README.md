# OpenID Connect for Symfony

**OpenID Connect login for Symfony 7.4 and 8: a security authenticator, secure by default.**

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). Built on
[`sritterkh/openid-connect`](https://github.com/sritterkh/php-openid-openid-connect): PKCE, issuer identification
(RFC 9207), pushed authorization requests and complete ID token validation are always on; security profiles
(OAuth 2.1, FAPI 2.0), signed request objects, DPoP and mutual TLS are a line of configuration away.

> [!WARNING]
> Under development, not yet released.

> [!NOTE]
> This is a read-only split of the php-openid monorepository. Please open issues and pull requests
> [there](https://github.com/sritterkh/php-openid).

## Installation

```bash
composer require sritterkh/symfony-bundle
```

Register `Sritterkh\OpenIdBundle\SritterkhOpenIdBundle` in `config/bundles.php` (after the SecurityBundle) and
import the routes:

```yaml
# config/routes/sritterkh_openid.yaml
sritterkh_openid:
    resource: '@SritterkhOpenIdBundle/config/routes.php'
    prefix: /openid
```

## Configuration

```yaml
# config/packages/sritterkh_openid.yaml
sritterkh_openid:
    providers:
        keycloak:
            title: Company account
            issuer: 'https://id.example.com/realms/company'
            client:
                id: symfony
                authentication: { secret: '%env(OIDC_CLIENT_SECRET)%' }
            scopes: [profile, email]
            user_identifier_claim: email
            access:                       # who may sign in (optional)
                rules: [{ claim: groups, value: staff }]
```

Each provider takes the array schema of `sritterkh/openid-connect` (`client`, `scopes`, `profiles`, `settings`,
`extensions`, `openid_connect`); the client authentication defaults to the strongest method the provider supports.

```yaml
# config/packages/security.yaml
security:
    providers:
        app_users:
            entity: { class: App\Entity\User, property: email }
    firewalls:
        main:
            lazy: true
            provider: app_users
            openid: ~
            logout: { path: /logout }
```

The authenticator completes the login at the callback route, checks the access conditions and loads the user by the
claim `user_identifier_claim` from the user provider of the firewall. Claims can also be taken from one source,
including the access token: `access_token:realm_access.roles`, `userinfo:department`, `id_token:email` (see
[docs/index.rst](docs/index.rst)). Alternatives:

- `openid: { user_loader: App\Security\OidcUserLoader }`: a service implementing `OpenIdUserLoader`, e.g. to find users
  by issuer and subject and create them at the first login.
- `openid: { user_loader: sritterkh_openid.user_loader.claims }` with the user provider `sritterkh_openid.user_provider`:
  users exist only in the session, with the roles of `roles.default` and `roles.mapping` (`{claim, value, role}`).

Links to start the login: `path('sritterkh_openid_login', {provider: 'keycloak', _target_path: '/account'})`. Without
`login_path`, the firewall starts the login with the (first) provider when a protected page is requested. Logging out
also ends the session at the provider (`logout_at_provider: false` to disable). The other way round works too: with
the back-channel logout URL registered at the provider, logging out there ends the login in the application at its
next request.

Register these URLs at the provider, and check the configuration:

```bash
bin/console sritterkh:openid:assess            # URLs, security grade, findings
bin/console sritterkh:openid:assess --min-grade B  # in pipelines
```

The complete reference is in [docs/index.rst](docs/index.rst).

## License

MIT, see [LICENSE](LICENSE).
