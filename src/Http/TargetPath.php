<?php

declare(strict_types=1);

namespace Sritterkh\OpenIdBundle\Http;

/**
 * Targets after login and logout are paths of the application: absolute URLs and protocol-relative paths are
 * refused (open redirect protection).
 */
final class TargetPath
{
    private function __construct() {}

    public static function sanitize(mixed $target): ?string
    {
        if (!\is_string($target) || $target === '' || !str_starts_with($target, '/') || str_starts_with($target, '//') || str_contains($target, '\\')) {
            return null;
        }
        if (preg_match('/[\x00-\x1f\x7f]/', $target) === 1) {
            return null;
        }

        return $target;
    }
}
