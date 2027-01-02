<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Command;

use Sritterkh\OAuth\Exception\OAuthException;
use Sritterkh\OpenIdBundle\Controller\OpenIdController;
use Sritterkh\OpenIdBundle\Provider\ProviderRegistry;
use Sritterkh\OpenIdBundle\Provider\RelyingPartyFactory;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;
use Symfony\Component\Routing\RouterInterface;

/**
 * Connects to the providers and assesses their configuration: the URLs to register, the security grade and the
 * findings. Fails if a provider cannot be used or its grade is below --min-grade (for pipelines).
 *
 * The URLs are listed for every set of routes of the application (one per firewall, see the option "routes" of the
 * authenticator); the assessment uses the first set.
 */
#[AsCommand(name: 'sritterkh:openid:assess', description: 'Tests the connection to the login providers and assesses the security of their configuration.')]
final class AssessCommand extends Command
{
    private const GRADES = ['A', 'B', 'C', 'D', 'F'];

    public function __construct(
        private readonly ProviderRegistry $providers,
        private readonly RelyingPartyFactory $relyingParties,
        private readonly ?RouterInterface $router = null,
    ) {
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('provider', InputArgument::OPTIONAL | InputArgument::IS_ARRAY, 'Identifiers of the providers; default: all')
            ->addOption('min-grade', null, InputOption::VALUE_REQUIRED, 'Fail if a grade is worse, e.g. "B"');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $requested = $input->getArgument('provider');
        $identifiers = \is_array($requested) && $requested !== [] ? array_values(array_filter($requested, \is_string(...))) : $this->providers->identifiers();
        $minimum = $input->getOption('min-grade');
        $limit = \is_string($minimum) ? array_search(strtoupper($minimum), self::GRADES, true) : false;
        $status = self::SUCCESS;

        foreach ($identifiers as $identifier) {
            $io->section($identifier);
            try {
                $provider = $this->providers->find($identifier);
                if ($provider === null) {
                    $io->error('Unknown provider.');
                    $status = self::FAILURE;
                    continue;
                }
                $routeSets = $this->routeSets();
                foreach ($routeSets as $routes) {
                    if (\count($routeSets) > 1) {
                        $io->text(\sprintf('Routes <info>%s</info>', $routes));
                    }
                    $urls = $this->relyingParties->registration($provider, $routes);
                    $io->definitionList(...\array_map(static fn(string $key, string $url): array => [$key => $url], array_keys($urls), $urls));
                }
                $report = $this->relyingParties->create($provider, $routeSets[0])->assessSecurity();
            } catch (OAuthException $exception) {
                $io->error('The provider cannot be used: ' . $exception->getMessage());
                $status = self::FAILURE;
                continue;
            }

            $rows = [];
            foreach ($report->findings as $finding) {
                $rows[] = [$finding->rating->value, $finding->message . ($finding->recommendation !== null ? "\n→ " . $finding->recommendation : ''), $finding->reference ?? ''];
            }
            $io->table(['Rating', 'Finding', 'Reference'], $rows);
            $grade = $report->grade();
            $io->writeln(\sprintf('Grade <info>%s</info> (%d of 100 points)', $grade, $report->score));
            $position = array_search($grade, self::GRADES, true);
            if ($limit !== false && ($position === false || $position > $limit)) {
                $io->error(\sprintf('The grade %s is worse than %s.', $grade, strtoupper((string) $minimum)));
                $status = self::FAILURE;
            }
        }

        return $status;
    }

    /**
     * The prefixes of the sets of routes handled by the controller of the bundle, found by their callback route.
     *
     * @return non-empty-list<string>
     */
    private function routeSets(): array
    {
        $sets = [];
        foreach ($this->router?->getRouteCollection()->all() ?? [] as $name => $route) {
            $controller = $route->getDefault('_controller');
            if (str_ends_with($name, RelyingPartyFactory::CALLBACK)
                && ($controller === [OpenIdController::class, 'callback'] || $controller === OpenIdController::class . '::callback')) {
                $sets[] = substr($name, 0, -\strlen(RelyingPartyFactory::CALLBACK));
            }
        }

        return $sets === [] ? [RelyingPartyFactory::DEFAULT_ROUTES] : $sets;
    }
}
