# Changelog

All notable changes to `sritterkh/symfony-bundle` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.3.0] - 2026-12-30

### Fixed

- `sritterkh:openid:assess` lists the URLs of every set of routes of the application and no longer fails when the
  default routes of the bundle are not imported (e.g. in Contao).
- Keys and passphrases given as values (e.g. from `%env()%`) also work in `extensions.jar`, `extensions.dpop` and
  `openid_connect.id_token_decryption`, not only in `client.authentication`.

## [1.2.0] - 2026-12-29

First release.

### Added

- Bundle `SritterkhOpenIdBundle` for Symfony 7.4 and 8 with providers in the array schema of
  `sritterkh/openid-connect`; HTTP client, cache, clock and logger of the application.
- Security authenticator `openid` for `security.yaml`, also as entry point; access conditions on claims; users from
  the user provider of the firewall, from an `OpenIdUserLoader`, or from claims with role mapping.
- Routes for login, third-party initiated login, callback, return from logout and request objects by reference;
  transactions in an encrypted cookie bound to the browser; open redirect protection.
- RP-initiated logout at the provider.
- Command `sritterkh:openid:assess`: URLs to register, security grade and findings, `--min-grade` for pipelines.
- Claims from one source in access conditions, mappings and the user identifier: `id_token:…`, `userinfo:…` and
  `access_token:…` (access tokens issued as JWT, read automatically when referenced), nested claims with dots, e.g.
  `access_token:realm_access.roles`.
- Several firewalls with their own set of routes (option `routes` of the authenticator); failed logins return to the
  page where they started unless `failure_path` or `login_path` is set; `ClaimReferenceProvider` for claims referred
  to by mapping rules of integrations built on the bundle.
- The logout at the provider runs after the other logout listeners and keeps their target for the return, so
  applications and frameworks that redirect after the logout themselves (e.g. Contao) still end the provider session.
- German translations of the error messages (domain `security`).
- Back-channel and front-channel logout: routes `sritterkh_openid_backchannel_logout` and
  `sritterkh_openid_frontchannel_logout`; logins bound to a logged-out provider session (or all logins of a user up to
  a logout without `sid`) end with their next request in every firewall with the authenticator; the logouts are kept
  in a cache pool (`session_revocations`). The assess command lists both URLs.
