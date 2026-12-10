<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Console;

use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityPermissionCatalog;
use Illuminate\Console\Command;

/**
 * Sync code-owned permission manifests (JSON and PHP) into Identity Platform's
 * per-application catalog via `POST /api/consumer-sync/v1/permissions.sync`.
 */
final class SyncIdentityPermissionsCommand extends Command
{
    protected $signature = 'identity:sync-permissions
        {--consumer=default : Consumer profile to sync (e.g. default, vendor)}
        {--dry-run : Preview created/updated/pruned permissions without mutating Identity Platform}
        {--prune : Delete unreferenced stale permissions absent from local manifests}';

    protected $description = 'Upsert code-owned permission manifests (JSON/PHP) into Identity Platform';

    public function handle(IdentityPermissionCatalog $catalog, IdentityClient $client): int
    {
        $consumer = (string) ($this->option('consumer') ?: 'default');
        $dryRun = (bool) $this->option('dry-run');
        $prune = (bool) $this->option('prune');

        $permissions = $catalog->collect($consumer);
        if ($permissions === []) {
            $this->warn("No permissions found for consumer [{$consumer}].");

            return self::SUCCESS;
        }

        $result = $client->syncPermissions(
            permissions: $permissions,
            prune: $prune,
            dryRun: $dryRun,
            consumerName: $consumer,
        );

        $unchanged = $result['unchanged'] ?? 0;
        $total = $result['total'] ?? count($permissions);

        $this->line(json_encode([
            'consumer' => $consumer,
            'application_id' => $result['applicationId'] ?? null,
            'dry_run' => (bool) ($result['dryRun'] ?? $dryRun),
            'created' => count(is_array($result['created'] ?? null) ? $result['created'] : []),
            'updated' => count(is_array($result['updated'] ?? null) ? $result['updated'] : []),
            'unchanged' => is_numeric($unchanged) ? (int) $unchanged : 0,
            'pruned' => count(is_array($result['pruned'] ?? null) ? $result['pruned'] : []),
            'skipped_prune_in_use' => is_array($result['skippedPruneInUse'] ?? null) ? $result['skippedPruneInUse'] : [],
            'total' => is_numeric($total) ? (int) $total : count($permissions),
        ], JSON_THROW_ON_ERROR));

        return self::SUCCESS;
    }
}
