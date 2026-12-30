OpenID Connect for Symfony
==========================

The bundle signs users in with any OpenID Provider (Keycloak, Microsoft Entra ID, Google, Auth0, Bare.ID and others)
through a Symfony security authenticator. Without any extra configuration it uses PKCE, issuer identification
(RFC 9207), pushed authorization requests when the provider supports them, and full ID token validation.

Installation
------------

.. code-block:: terminal

    $ composer require sritterkh/symfony-bundle

Enable the bundle after the SecurityBundle:

.. code-block:: php

    // config/bundles.php
    return [
        // ...
        Symfony\Bundle\SecurityBundle\SecurityBundle::class => ['all' => true],
        Sritterkh\OpenIdBundle\SritterkhOpenIdBundle::class => ['all' => true],
    ];

Import the routes with a prefix covered by the firewall:

.. code-block:: yaml

    # config/routes/sritterkh_openid.yaml
    sritterkh_openid:
        resource: '@SritterkhOpenIdBundle/config/routes.php'
        prefix: /openid

========================================  ==========================================  ================================
Route                                     Path                                        Purpose
========================================  ==========================================  ================================
``sritterkh_openid_login``                ``/openid/{provider}/login``                starts the login
``sritterkh_openid_callback``             ``/openid/{provider}/callback``             redirect URI, handled by the
                                                                                      authenticator
``sritterkh_openid_initiate``             ``/openid/{provider}/initiate``             third-party initiated login
``sritterkh_openid_logged_out``           ``/openid/{provider}/logged-out``           return from the logout
``sritterkh_openid_request_object``       ``/openid/{provider}/request-object/{id}``  request objects by reference
``sritterkh_openid_backchannel_logout``   ``/openid/{provider}/backchannel-logout``   back-channel logout (POST)
``sritterkh_openid_frontchannel_logout``  ``/openid/{provider}/frontchannel-logout``  front-channel logout (iframe)
========================================  ==========================================  ================================

Configuration
-------------

.. code-block:: yaml

    # config/packages/sritterkh_openid.yaml
    sritterkh_openid:
        http_client: ~            # PSR-18 client service; default: the "http_client" service
        cache: cache.app          # cache pool for metadata and keys
        logout_target: /          # path after the logout at the provider
        session_revocations:
            cache: ~              # cache pool for back- and front-channel logouts; default: the pool of "cache"
            retention: 2592000    # seconds; at least the longest lifetime of a login
        providers:
            keycloak:
                title: Company account
                issuer: 'https://id.example.com/realms/company'
                client:
                    id: symfony
                    authentication:
                        method: auto                              # strongest supported method
                        secret: '%env(OIDC_CLIENT_SECRET)%'
                scopes: [profile, email]
                profiles: [oauth21]                               # or fapi2-security
                user_identifier_claim: email                      # default: sub
                logout_at_provider: true
                access:
                    match: any                                    # or all
                    rules:
                        - { claim: groups, value: staff }
                        - { claim: email_verified, value: true }
                roles:                                            # for users created from claims
                    default: [ROLE_USER]
                    mapping:
                        - { claim: groups, value: admins, role: ROLE_ADMIN }

Besides the keys above, a provider takes the complete array schema of ``sritterkh/openid-connect``: ``client``
(authentication with ``secret``, ``key`` or a certificate), ``scopes``, ``profiles``, ``settings``, ``extensions``
(``jar``, ``dpop``, ``mtls``) and ``openid_connect``. Secrets and keys resolved by the container
(``%env(...)%``) are used as they are; references such as ``file:///run/secrets/oidc`` work, too.

``user_identifier_claim``, the access conditions and the role mapping name claims. Claims come from the ID token and the UserInfo response combined. A prefix takes a claim from one source:
``id_token:groups``, ``userinfo:groups`` or ``access_token:roles``. Claims of the access token are available if the provider
issues access tokens as JWT (RFC 9068), e.g. Keycloak's ``access_token:realm_access.roles`` or the ``roles`` of Microsoft
Entra ID; they are then read automatically and verified with the keys of the provider. Nested claims are addressed
with dots; a claim whose name contains dots itself (a URL) takes precedence.

.. code-block:: yaml

    access:
        rules: [{ claim: 'access_token:realm_access.roles', value: symfony }]
    roles:
        mapping:
            - { claim: 'access_token:resource_access.symfony.roles', value: admin, role: ROLE_ADMIN }

Firewall
--------

.. code-block:: yaml

    # config/packages/security.yaml
    security:
        firewalls:
            main:
                lazy: true
                provider: app_users
                openid:
                    providers: [keycloak]        # default: all providers
                    user_loader: ~               # service implementing OpenIdUserLoader
                    default_target_path: /
                    failure_path: ~              # default: login_path, or the page where the login started
                    login_path: ~                # page with login buttons
                    routes: sritterkh_openid     # prefix of the route names, see below
                logout:
                    path: /logout

Several firewalls
~~~~~~~~~~~~~~~~~

Applications with several firewalls, such as a frontend and a backend, need a set of routes per firewall so that the
callback reaches the right one. Define routes named ``{prefix}_login``, ``{prefix}_callback``,
``{prefix}_initiate``, ``{prefix}_logged_out``, ``{prefix}_request_object``, ``{prefix}_backchannel_logout`` and
``{prefix}_frontchannel_logout`` with the actions of
``Sritterkh\OpenIdBundle\Controller\OpenIdController`` below the firewall's pattern, and name the prefix in
``routes``. Each set has its own redirect URIs at the provider.

.. code-block:: yaml

    # config/routes.yaml
    admin_openid_login:
        path: /admin/openid/{provider}/login
        controller: Sritterkh\OpenIdBundle\Controller\OpenIdController::login
    admin_openid_callback:
        path: /admin/openid/{provider}/callback
        controller: Sritterkh\OpenIdBundle\Controller\OpenIdController::callback
    # … _initiate, _logged_out, _request_object, _backchannel_logout, _frontchannel_logout

    # config/packages/security.yaml: firewalls.admin.openid.routes: admin_openid

Loading users
~~~~~~~~~~~~~

Without ``user_loader``, the user provider of the firewall loads the user by the claim ``user_identifier_claim``.
Implement ``Sritterkh\OpenIdBundle\Security\OpenIdUserLoader`` to link users by issuer and subject or to create them
at the first login:

.. code-block:: php

    use Sritterkh\OpenIdBundle\Security\OpenIdLogin;
    use Sritterkh\OpenIdBundle\Security\OpenIdUserLoader;

    final class OidcUserLoader implements OpenIdUserLoader
    {
        public function loadUser(OpenIdLogin $login): UserInterface
        {
            return $this->users->findByIdentity($login->issuer(), $login->subject())
                ?? $this->users->create($login->claims());
        }
    }

Services implementing ``Sritterkh\OpenIdBundle\Provider\ClaimReferenceProvider`` name the claims your own
mapping rules refer to; if one refers to the access token (``access_token:roles``), its claims are read for that
provider.

For applications without users of their own, ``sritterkh_openid.user_loader.claims`` creates an ``OpenIdUser``
from the claims, with the provider's roles; configure ``sritterkh_openid.user_provider`` as user provider.

Login links and errors
~~~~~~~~~~~~~~~~~~~~~~

.. code-block:: twig

    <a href="{{ path('sritterkh_openid_login', {provider: 'keycloak', _target_path: '/account'}) }}">Sign in</a>
    {% if error %}{{ error.messageKey|trans(error.messageData, 'security') }}{% endif %}

Errors are stored for ``AuthenticationUtils::getLastAuthenticationError()``. Targets must be paths of the
application. The token carries the attributes ``sritterkh_openid.provider``, ``.issuer``, ``.subject``, ``.sid``,
``.id_token``, ``.routes`` and ``.login_time``.

Logout
------

When a user who signed in with a provider logs out, the bundle redirects to the provider's end-session endpoint
(RP-initiated logout) and back to ``sritterkh_openid_logged_out``, then to ``_target_path`` of the logout request,
the target other logout listeners chose (e.g. ``logout.target`` of the firewall), or ``logout_target``.

The provider can also end logins on its own, when the user logs out elsewhere or an administrator ends the session.
Register ``sritterkh_openid_backchannel_logout`` as ``backchannel_logout_uri`` (Back-Channel Logout 1.0, preferred:
the provider posts a signed logout token) or ``sritterkh_openid_frontchannel_logout`` as ``frontchannel_logout_uri``
(Front-Channel Logout 1.0: the provider loads the page in an iframe, with ``iss`` and ``sid``). The bundle notes the
logout, and every firewall with the authenticator ``openid`` drops the login of that provider session with its next
request; a logout token without ``sid`` ends all logins of the user made until then.

The logouts are kept in ``session_revocations.cache``. Use a pool that survives deployments (Redis, database or a
filesystem pool outside ``var/cache``): a cleared pool forgets the logouts, and the affected logins stay valid. The
front-channel page must be embeddable by the provider; remove ``X-Frame-Options`` or ``frame-ancestors`` for its path
if your application sets them.

Checking the configuration
--------------------------

.. code-block:: terminal

    $ php bin/console sritterkh:openid:assess
    $ php bin/console sritterkh:openid:assess keycloak --min-grade B

The command shows the URLs to register at the provider, connects to it, and lists the security grade with findings
and recommendations; it fails if a provider cannot be used or its grade is worse than ``--min-grade``.
