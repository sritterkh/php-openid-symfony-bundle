# OpenID Connect for Symfony

OpenID Connect login for Symfony 7.4 and 8, as a security authenticator.

[![CI](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/sritterkh/php-openid/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

Part of [php-openid](https://github.com/sritterkh/php-openid). Built on
[`sritterkh/openid-connect`](https://github.com/sritterkh/php-openid-openid-connect): PKCE, issuer identification
(RFC 9207), pushed authorization requests and full ID token validation are always on. Security profiles (OAuth 2.1,
FAPI 2.0), signed request objects, DPoP and mutual TLS each need one configuration entry.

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

## Protocol options

The providers take the array schema of `sritterkh/openid-connect`. The bundle sets the redirect and post-logout
URIs itself; secrets and keys from `%env()%` can be given as values in all of the options below.

| Feature | Configuration below `sritterkh_openid.providers.<id>` |
|---|---|
| Client authentication | `client.authentication.method`: `auto` (the default when a `secret` or `key` is given), `client_secret_basic`, `client_secret_post`, `client_secret_jwt`, `private_key_jwt` (with `key`, `key_passphrase`, `algorithm`), `tls_client_auth`, `self_signed_tls_client_auth`, `none` |
| Mutual TLS (client certificate, certificate-bound tokens) | `extensions.mtls`: `certificate` and `key` (paths), `passphrase` |
| Pushed authorization requests | used when the provider offers them; `settings.require_pushed_authorization_requests: true` makes them mandatory |
| Signed request objects | `extensions.jar`: `key`, `key_passphrase`, `algorithm`; `by_reference: true` passes them by reference |
| DPoP | `extensions.dpop`: `required` (default `true`), `key`, `algorithm` |
| Issuer identification (RFC 9207) | automatic; `settings.require_issuer_parameter: true` also requires it from providers that don't advertise it |
| Security profiles | `profiles`: `oauth21`, `fapi2-security`, `legacy`; the baseline (RFC 9700) is always active |
| Encrypted ID tokens and UserInfo | `openid_connect.id_token_decryption`: `key`, `key_passphrase`, `algorithms`, `content_algorithms` |
| UserInfo | `openid_connect.fetch_userinfo` (default `true`) |
| Authentication age | `openid_connect.default_max_age`, `openid_connect.require_auth_time` |
| Request objects by reference | served on the route `sritterkh_openid_request_object`, register it as `request_uris` |
| Sign-up at the provider | login link with `register=1`: `path('sritterkh_openid_login', {provider: 'keycloak', register: 1})` |
| Login initiated by the provider | route `sritterkh_openid_initiate`, register it as `initiate_login_uri` |
| Response mode `form_post` | the callback route accepts cross-site POSTs; the transaction is kept in an encrypted cookie |

`bin/console sritterkh:openid:assess` lists every URL to register. All features with their specifications and
conformance tests: [features](https://sritterkh.github.io/php-openid/features/).

## License

MIT, see [LICENSE](LICENSE).
