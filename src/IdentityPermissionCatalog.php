<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use RuntimeException;

/**
 * Gathers, normalizes, and validates code-owned permission manifests (JSON and PHP)
 * for syncing into Identity Platform via `POST /api/consumer-sync/v1/permissions.sync`.
 *
 * @api
 */
final class IdentityPermissionCatalog
{
    private const string KEY_PATTERN = '/^[a-z][a-z0-9._:-]{1,127}$/';

    private const string GROUP_PATTERN = '/^[a-z][a-z0-9._:-]{0,63}$/';

    /**
     * Collect and validate all permission entries for the given consumer (`default`, `vendor`, etc.).
     *
     * @return list<array{key: string, description: string, displayName: ?string, group: ?string}>
     */
    public function collect(string $consumer = 'default'): array
    {
        $patterns = $this->sourcePatternsFor($consumer);
        $files = $this->resolveFiles($patterns);

        /** @var array<string, array{entry: array{key: string, description: string, displayName: ?string, group: ?string}, source: string}> $byKey */
        $byKey = [];

        foreach ($files as $file) {
            $rawItems = $this->loadFile($file);
            $fallbackGroup = $this->inferGroupFromPath($file);

            foreach ($rawItems as $index => $item) {
                if (! is_array($item)) {
                    throw new RuntimeException("Permission entry #{$index} in [{$file}] must be an array.");
                }

                $normalized = $this->normalizeEntry($item, $fallbackGroup, $file, $index);
                $key = $normalized['key'];

                if (isset($byKey[$key])) {
                    throw new RuntimeException(sprintf(
                        'Duplicate permission key [%s] declared in [%s] and [%s].',
                        $key,
                        $byKey[$key]['source'],
                        $file,
                    ));
                }

                $byKey[$key] = ['entry' => $normalized, 'source' => $file];
            }
        }

        ksort($byKey);

        return array_values(array_map(
            static fn (array $row): array => $row['entry'],
            $byKey,
        ));
    }

    /**
     * @return list<string>
     */
    private function sourcePatternsFor(string $consumer): array
    {
        if ($consumer !== 'default') {
            $perConsumer = config("identity.permissions.consumer_sources.{$consumer}");
            if (! is_array($perConsumer) || $perConsumer === []) {
                throw new RuntimeException("No permission sources configured for Identity consumer [{$consumer}].");
            }

            return array_values(array_filter($perConsumer, static fn (mixed $v): bool => is_string($v) && $v !== ''));
        }

        $sources = config('identity.permissions.sources', []);
        if (! is_array($sources) || $sources === []) {
            return [];
        }

        return array_values(array_filter($sources, static fn (mixed $v): bool => is_string($v) && $v !== ''));
    }

    /**
     * @param  list<string>  $patterns
     * @return list<string>
     */
    private function resolveFiles(array $patterns): array
    {
        $files = [];
        foreach ($patterns as $pattern) {
            if (is_file($pattern)) {
                $files[] = $pattern;

                continue;
            }

            $matched = glob($pattern) ?: [];
            sort($matched);
            foreach ($matched as $path) {
                if (is_file($path)) {
                    $files[] = $path;
                }
            }
        }

        return array_values(array_unique($files));
    }

    /**
     * @return array<int, mixed>
     */
    private function loadFile(string $file): array
    {
        $extension = strtolower(pathinfo($file, PATHINFO_EXTENSION));

        if ($extension === 'php') {
            $data = require $file;
            if (! is_array($data)) {
                throw new RuntimeException("PHP permission manifest [{$file}] must return an array.");
            }

            return array_values($data);
        }

        if ($extension === 'json') {
            $raw = file_get_contents($file);
            if ($raw === false) {
                throw new RuntimeException("Unable to read permission manifest [{$file}].");
            }

            $data = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
            if (! is_array($data)) {
                throw new RuntimeException("JSON permission manifest [{$file}] must decode to an array.");
            }

            return array_values($data);
        }

        throw new RuntimeException("Unsupported permission manifest extension [{$extension}] for [{$file}].");
    }

    /**
     * @param  array<mixed, mixed>  $item
     * @return array{key: string, description: string, displayName: ?string, group: ?string}
     */
    private function normalizeEntry(array $item, ?string $fallbackGroup, string $file, int $index): array
    {
        $keyRaw = $item['key'] ?? $item['name'] ?? '';
        $key = is_string($keyRaw) ? trim($keyRaw) : '';
        if ($key === '' || preg_match(self::KEY_PATTERN, $key) !== 1) {
            throw new RuntimeException("Invalid permission key [{$key}] at entry #{$index} in [{$file}].");
        }

        $displayNameRaw = $item['displayName'] ?? $item['display_name'] ?? null;
        $displayName = is_string($displayNameRaw) && trim($displayNameRaw) !== ''
            ? mb_substr(trim($displayNameRaw), 0, 120)
            : null;

        $descriptionValue = $item['description'] ?? '';
        $descriptionRaw = is_string($descriptionValue) ? trim($descriptionValue) : '';
        $description = $descriptionRaw !== ''
            ? mb_substr($descriptionRaw, 0, 500)
            : ($displayName ?? $key);

        $groupRaw = $item['group'] ?? $item['scope'] ?? $item['module'] ?? $fallbackGroup;
        $group = is_string($groupRaw) && trim($groupRaw) !== ''
            ? strtolower(trim($groupRaw))
            : null;

        if ($group !== null && preg_match(self::GROUP_PATTERN, $group) !== 1) {
            throw new RuntimeException("Invalid permission group [{$group}] for [{$key}] in [{$file}].");
        }

        return [
            'key' => $key,
            'description' => $description,
            'displayName' => $displayName,
            'group' => $group,
        ];
    }

    private function inferGroupFromPath(string $file): ?string
    {
        if (preg_match('#/Modules/([^/]+)/shares/#', str_replace('\\', '/', $file), $matches) === 1) {
            return strtolower($matches[1]);
        }

        return null;
    }
}
