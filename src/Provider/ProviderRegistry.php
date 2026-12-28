<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Provider;

use Sritterkh\OAuth\Exception\ConfigurationException;

/**
 * The providers of the bundle configuration (sritterkh_openid.providers).
 */
final class ProviderRegistry
{
    /** @var array<string, Provider>|null */
    private ?array $providers = null;

    /**
     * @param array<string, array<array-key, mixed>> $config
     */
    public function __construct(private readonly array $config) {}

    /**
     * @return array<string, Provider>
     *
     * @throws ConfigurationException
     */
    public function all(): array
    {
        if ($this->providers === null) {
            $this->providers = [];
            foreach ($this->config as $identifier => $config) {
                $this->providers[$identifier] = Provider::fromArray($identifier, $config);
            }
        }

        return $this->providers;
    }

    /**
     * @throws ConfigurationException
     */
    public function find(string $identifier): ?Provider
    {
        return $this->all()[$identifier] ?? null;
    }

    /**
     * @return list<string>
     */
    public function identifiers(): array
    {
        return array_keys($this->config);
    }
}
