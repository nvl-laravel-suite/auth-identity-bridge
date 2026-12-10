<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Console;

use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Console\Command;
use Illuminate\Database\Eloquent\Collection;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Facades\Schema;

/**
 * Push local users into Identity Platform via `/api/consumer-sync/v1/profiles.import`
 * and save returned `identity_subject` IDs back onto `users`.
 */
final class ImportIdentityUsersCommand extends Command
{
    protected $signature = 'identity:import
        {--unlinked : Only import active users whose identity_subject is null}
        {--email= : Import a single local user by email}
        {--chunk=100 : Batch size per profiles.import call (max 100)}
        {--dry-run : Report how many users would be imported without calling Identity Platform}';

    protected $description = 'Bulk-import local users into Identity Platform and store identity_subject links';

    public function handle(IdentityUserSync $sync): int
    {
        $modelClass = $sync->userModelClass();
        $instance = new $modelClass;
        $query = $modelClass::query();

        if (Schema::hasColumn($instance->getTable(), 'deleted_at')) {
            $query->whereNull('deleted_at');
        }

        $email = $this->option('email');
        if (is_string($email) && $email !== '') {
            $query->whereRaw('LOWER(email) = ?', [mb_strtolower(trim($email))]);
        } elseif ($this->option('unlinked')) {
            $query->whereNull('identity_subject');
        }

        $total = (clone $query)->count();
        if ($this->option('dry-run')) {
            $this->line(json_encode(['dry_run' => true, 'candidates' => $total], JSON_THROW_ON_ERROR));

            return self::SUCCESS;
        }

        $chunkSize = max(1, min(100, (int) $this->option('chunk')));
        $batches = 0;
        $linked = 0;

        $query->orderBy($instance->getKeyName())->chunk($chunkSize, function (Collection $users) use ($sync, &$batches, &$linked): void {
            /** @var list<Model> $userList */
            $userList = $users->values()->all();
            $response = $sync->importUsers($userList);
            $mappings = is_array($response['mappings'] ?? null)
                ? $response['mappings']
                : (is_array($response['results'] ?? null) ? $response['results'] : []);

            $batches++;
            $linked += count($mappings);
        });

        $this->line(json_encode([
            'candidates' => $total,
            'batches' => $batches,
            'mapped' => $linked,
        ], JSON_THROW_ON_ERROR));

        return self::SUCCESS;
    }
}
