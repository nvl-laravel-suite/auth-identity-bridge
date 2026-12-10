<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Listeners;

use IdentityPlatform\Laravel\Events\IdentityEventReceived;
use IdentityPlatform\Laravel\IdentityAccess;
use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Log;
use Throwable;

/**
 * Built-in optional webhook listener that keeps local `users` and sessions
 * synchronized in real time when Identity Platform emits delivery webhooks.
 *
 * Toggle via `config('identity.webhook_auto_sync', true)`.
 *
 * Handled events (`packages/contracts/src/delivery.ts`):
 * - `profile.invalidated` / `invitation.accepted`: pulls fresh profile via `profiles.read`
 * - `grant.revoked` / `client.grants_revoked`: clears `identity_roles` / `identity_permissions`
 *   and deletes active database sessions for that user
 */
final class HandleIdentityWebhookSync
{
    public function __construct(
        private readonly IdentityUserSync $sync,
        private readonly IdentityAccess $access,
    ) {}

    public function handle(IdentityEventReceived $event): void
    {
        if (! config('identity.webhook_auto_sync', true)) {
            return;
        }

        $subject = $this->extractSubject($event->payload);
        if ($subject === null) {
            return;
        }

        $user = $this->sync->findBySubject($subject);

        try {
            if ($event->type === 'invitation.accepted') {
                if ($user !== null) {
                    $this->sync->pullUser($user);
                } else {
                    $this->sync->pullOrProvisionBySubject(
                        subject: $subject,
                        fallbackEmail: $this->extractString($event->payload, ['email', 'data.email', 'invitation.email']),
                        fallbackName: $this->extractString($event->payload, ['name', 'data.name']),
                    );
                }

                return;
            }

            if ($user === null) {
                return;
            }

            if ($event->type === 'profile.invalidated') {
                $this->sync->pullUser($user);
                $this->access->invalidateSubject($subject);

                return;
            }

            if (in_array($event->type, ['grant.created', 'grant.updated', 'role.updated'], true)) {
                $this->access->invalidateSubject($subject);

                return;
            }

            if (in_array($event->type, ['grant.revoked', 'client.grants_revoked'], true)) {
                $this->access->invalidateSubject($subject);
                $user->forceFill([
                    'identity_roles' => [],
                    'identity_permissions' => [],
                    'identity_synced_at' => now(),
                ])->saveQuietly();

                if (config('session.driver') === 'database') {
                    $sessionConnection = config('session.connection');
                    $sessionTable = config('session.table', 'sessions');
                    $db = is_string($sessionConnection) && $sessionConnection !== ''
                        ? DB::connection($sessionConnection)
                        : DB::connection();
                    $db->table(is_string($sessionTable) && $sessionTable !== '' ? $sessionTable : 'sessions')
                        ->where('user_id', $user->getKey())
                        ->delete();
                }
            }
        } catch (Throwable $e) {
            Log::warning('identity.webhook_auto_sync_failed', [
                'event' => $event->type,
                'subject' => $subject,
                'message' => $e->getMessage(),
            ]);
        }
    }

    /**
     * @param  array<string, mixed>  $payload
     * @param  list<string>  $paths
     */
    private function extractString(array $payload, array $paths): ?string
    {
        foreach ($paths as $path) {
            $value = data_get($payload, $path);
            if (is_string($value) && trim($value) !== '') {
                return trim($value);
            }
        }

        return null;
    }

    /**
     * @param  array<string, mixed>  $payload
     */
    private function extractSubject(array $payload): ?string
    {
        $nested = is_array($payload['data'] ?? null) ? $payload['data'] : [];
        $candidates = [
            $payload['subject'] ?? null,
            $payload['userId'] ?? null,
            $payload['acceptedSubjectId'] ?? null,
            $nested['subject'] ?? null,
            $nested['userId'] ?? null,
            $nested['acceptedSubjectId'] ?? null,
        ];

        foreach ($candidates as $candidate) {
            if (is_string($candidate) && $candidate !== '') {
                return $candidate;
            }
        }

        return null;
    }
}
