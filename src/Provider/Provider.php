<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Provider;

use Sritterkh\IntegrationKit\Access\AccessCondition;
use Sritterkh\IntegrationKit\Access\AccessRules;
use Sritterkh\IntegrationKit\Claims\ClaimSet;
use Sritterkh\OAuth\Exception\ConfigurationException;
use Sritterkh\OAuth\Exception\ProfileViolationException;
use Sritterkh\OAuth\Extension\ExtensionRegistry;
use Sritterkh\OAuth\Jar\Jar;
use Sritterkh\OAuth\Jar\RequestObjectPublisher;
use Sritterkh\OAuth\Mtls\Mtls;
use Sritterkh\OpenIdConnect\Configuration\RelyingPartyConfiguration;
use Symfony\Component\HttpClient\HttpClient;
use Symfony\Component\HttpClient\Psr18Client;

/**
 * A configured OpenID Provider: the protocol configuration (array schema of sritterkh/openid-connect) plus what the
 * bundle needs to sign users in.
 */
final readonly class Provider
{
    /**
     * @param array<string, mixed>                                    $protocol
     * @param list<string>                                            $defaultRoles
     * @param list<array{claim: string, value: string, role: string}> $roleMapping
     */
    public function __construct(
        public string $identifier,
        public string $title,
        public array $protocol,
        public AccessRules $access = new AccessRules(),
        public string $userIdentifierClaim = 'sub',
        public bool $logoutAtProvider = true,
        public array $defaultRoles = ['ROLE_USER'],
        public array $roleMapping = [],
    ) {}

    /**
     * @param array<array-key, mixed> $config the normalised bundle configuration of the provider
     *
     * @throws ConfigurationException
     */
    public static function fromArray(string $identifier, array $config): self
    {
        $string = static fn(string $key, string $default): string => \is_string($config[$key] ?? null) && $config[$key] !== '' ? $config[$key] : $default;
        $roles = \is_array($config['roles'] ?? null) ? $config['roles'] : [];
        $protocol = $config;
        unset($protocol['title'], $protocol['access'], $protocol['user_identifier_claim'], $protocol['logout_at_provider'], $protocol['roles']);

        return new self(
            $identifier,
            $string('title', $identifier),
            self::references(array_filter($protocol, static fn(mixed $value, int|string $key): bool => \is_string($key), \ARRAY_FILTER_USE_BOTH)),
            AccessRules::fromArray($config['access'] ?? null, 'providers.' . $identifier . '.access'),
            $string('user_identifier_claim', 'sub'),
            ($config['logout_at_provider'] ?? true) !== false,
            array_values(array_filter(\is_array($roles['default'] ?? null) ? $roles['default'] : ['ROLE_USER'], is_string(...))),
            self::roleMapping(\is_array($roles['mapping'] ?? null) ? $roles['mapping'] : []),
        );
    }

    /**
     * The protocol configuration for the given URLs of the application.
     *
     * @param list<string> $claimReferences claims referenced outside the provider configuration
     *
     * @throws ConfigurationException
     * @throws ProfileViolationException
     */
    public function relyingPartyConfiguration(string $redirectUri, ?string $postLogoutRedirectUri, ?RequestObjectPublisher $publisher = null, array $claimReferences = []): RelyingPartyConfiguration
    {
        // Claims of the access token ("access_token:roles") are read if the bundle configuration refers to them.
        $config = ClaimSet::enableAccessTokenClaims($this->protocol, [
            ...$this->access->references(),
            $this->userIdentifierClaim,
            ...array_map(static fn(array $rule): string => $rule['claim'], $this->roleMapping),
            ...$claimReferences,
        ]);
        $config['redirect_uris'] = [$redirectUri];
        if ($postLogoutRedirectUri !== null) {
            $options = \is_array($config['openid_connect'] ?? null) ? $config['openid_connect'] : [];
            $options['post_logout_redirect_uris'] = [$postLogoutRedirectUri];
            $config['openid_connect'] = $options;
        }

        return RelyingPartyConfiguration::fromArray('sritterkh-openid-' . $this->identifier, $config, extensions: self::extensions($publisher));
    }

    /**
     * Roles of a user: the default roles plus the mapped ones. Claims are references of {@see ClaimSet}, e.g.
     * "groups" or "access_token:realm_access.roles".
     *
     * @param ClaimSet|array<string, mixed> $claims
     *
     * @return list<string>
     */
    public function rolesFor(ClaimSet|array $claims): array
    {
        $roles = $this->defaultRoles;
        foreach ($this->roleMapping as $rule) {
            if (new AccessCondition($rule['claim'], $rule['value'])->matches($claims)) {
                $roles[] = $rule['role'];
            }
        }

        return array_values(array_unique($roles));
    }

    private static function text(bool|float|int|string $value): string
    {
        return \is_bool($value) ? ($value ? 'true' : 'false') : (string) $value;
    }

    /**
     * Secrets and keys resolved by the container (e.g. "%env(OIDC_CLIENT_SECRET)%") are plain values; the libraries
     * expect references.
     *
     * @param array<string, mixed> $protocol
     *
     * @return array<string, mixed>
     */
    private static function references(array $protocol): array
    {
        $client = \is_array($protocol['client'] ?? null) ? $protocol['client'] : [];
        $authentication = \is_array($client['authentication'] ?? null) ? $client['authentication'] : [];
        foreach (['secret', 'key_passphrase'] as $field) {
            if (\is_string($authentication[$field] ?? null) && $authentication[$field] !== '' && !self::isReference($authentication[$field])) {
                $authentication[$field] = 'plain:' . $authentication[$field];
            }
        }
        if (\is_string($authentication['key'] ?? null) && (str_starts_with(ltrim($authentication['key']), '-----BEGIN') || str_starts_with(ltrim($authentication['key']), '{'))) {
            $authentication['key'] = 'inline:' . trim($authentication['key']);
        }
        if ($authentication !== []) {
            $client['authentication'] = $authentication;
            $protocol['client'] = $client;
        }

        return $protocol;
    }

    /**
     * Options of the Symfony HTTP client presenting the client certificate.
     *
     * @param array<array-key, mixed> $options {"certificate": path, "key": path, "passphrase": secret}
     *
     * @return array<string, string>
     *
     * @throws ConfigurationException
     */
    private static function tlsOptions(array $options): array
    {
        $path = static fn(mixed $value): ?string => \is_string($value) && $value !== '' ? preg_replace('#^file://#', '', $value) : null;
        $certificate = $path($options['certificate'] ?? null) ?? throw ConfigurationException::invalid('Mutual TLS requires "certificate", the path of the client certificate.');
        $tls = ['local_cert' => $certificate];
        if (($key = $path($options['key'] ?? null)) !== null) {
            $tls['local_pk'] = $key;
        }
        if (\is_string($options['passphrase'] ?? null) && $options['passphrase'] !== '') {
            $tls['passphrase'] = preg_replace('/^plain:/', '', $options['passphrase']) ?? '';
        }

        return $tls;
    }

    private static function isReference(string $value): bool
    {
        return preg_match('/^(plain:|inline:|[a-z][a-z0-9+.-]*:\/\/)/i', $value) === 1;
    }

    /**
     * @param array<array-key, mixed> $rules
     *
     * @return list<array{claim: string, value: string, role: string}>
     */
    private static function roleMapping(array $rules): array
    {
        $mapping = [];
        foreach ($rules as $rule) {
            if (\is_array($rule) && \is_string($rule['claim'] ?? null) && \is_scalar($rule['value'] ?? null) && \is_string($rule['role'] ?? null)) {
                $mapping[] = ['claim' => $rule['claim'], 'value' => self::text($rule['value']), 'role' => $rule['role']];
            }
        }

        return $mapping;
    }

    /**
     * The built-in extensions, with request objects by reference served by the application and mutual TLS with the
     * HTTP client of Symfony.
     */
    private static function extensions(?RequestObjectPublisher $publisher): ExtensionRegistry
    {
        $registry = new ExtensionRegistry();
        $registry->register(Jar::KEY, static function (array $options) use ($publisher): Jar {
            $byReference = ($options['by_reference'] ?? false) === true;
            unset($options['by_reference']);
            $jar = Jar::fromArray($options);

            return $byReference && $publisher !== null ? Jar::byReference($publisher, $jar->key, $jar->algorithm) : $jar;
        });
        $registry->register(Mtls::KEY, static fn(array $options): Mtls => Mtls::withClient(new Psr18Client(HttpClient::create(self::tlsOptions($options)))));

        return $registry;
    }
}
