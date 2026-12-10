<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Console;

use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Console\Command;

/**
 * Pull and reconcile local Users with Identity Platform via `/api/consumer-sync/v1/*`.
 */
final class SyncIdentityUsersCommand extends Command
{
    protected $signature = 'identity:sync
        {--email= : Pull a single linked user by email via profiles.read}
        {--subject= : Pull a single linked user by Identity Platform subject ID via profiles.read}
        {--limit=100 : Page size per API call when reconciling all users}';

    protected $description = 'Reconcile local users with Identity Platform (zero extra tables)';

    public function handle(IdentityUserSync $sync): int
    {
        $email = $this->option('email');
        $subject = $this->option('subject');

        if ((is_string($email) && $email !== '') || (is_string($subject) && $subject !== '')) {
            if (is_string($subject) && $subject !== '') {
                $user = $sync->findBySubject($subject);
            } else {
                $modelClass = $sync->userModelClass();
                $user = $modelClass::query()
                    ->whereRaw('LOWER(email) = ?', [mb_strtolower(trim((string) $email))])
                    ->first();
            }

            if ($user === null) {
                $this->error('No matching local user found.');

                return self::FAILURE;
            }

            $updated = $sync->pullUser($user);
            $this->line(json_encode([
                'synced' => 1,
                'user_id' => $updated->getKey(),
                'email' => $updated->getAttribute('email'),
                'identity_subject' => $updated->getAttribute('identity_subject'),
                'active' => $updated->getAttribute('active'),
            ], JSON_THROW_ON_ERROR));

            return self::SUCCESS;
        }

        $result = $sync->reconcileAll((int) $this->option('limit'));

        $this->line(json_encode($result, JSON_THROW_ON_ERROR));

        return self::SUCCESS;
    }
}
