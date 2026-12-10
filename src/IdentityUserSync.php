<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel;

use BackedEnum;
use DateTimeInterface;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Support\Carbon;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;
use RuntimeException;
use Throwable;

/**
 * Simple 2-way Eloquent User synchronization between Identity Platform and local `users`.
 *
 * Uses JSON columns directly on `users` (`identity_subject`, `identity_roles`,
 * `identity_permissions`, `identity_organization_id`, `identity_synced_at`) —
 * zero extra tables, zero projection ledgers, zero Spatie dependency.
 *
 * @api
 */
final class IdentityUserSync
{
    public function __construct(
        private readonly IdentityClient $client,
    ) {}

    /**
     * Resolve (or link/provision) the local User on OIDC callback and apply fresh
     * profile claims + Identity Platform roles/permissions onto `users`.
     *
     * @param  array<string, mixed>  $claims  Verified ID token claims
     * @param  array<string, mixed>|null  $userinfo  Optional OIDC userinfo payload
     * @param  array<string, mixed>|null  $snapshot  Optional authorization snapshot (roles/permissions)
     */
    public function resolveForLogin(array $claims, ?array $userinfo = null, ?array $snapshot = null): Model&Authenticatable
    {
        $subject = is_string($claims['sub'] ?? null) ? $claims['sub'] : '';
        if ($subject === '') {
            throw new RuntimeException('Missing subject claim in ID token.');
        }

        $email = $this->normalizeEmail($userinfo['email'] ?? $claims['email'] ?? null);
        $emailVerified = (bool) ($userinfo['email_verified'] ?? $claims['email_verified'] ?? false);

        $modelClass = $this->userModelClass();

        /** @var (Model&Authenticatable)|null $user */
        $user = $this->findBySubject($subject);

        if ($user === null && $email !== null && $emailVerified && config('identity.auto_link_verified_email', true)) {
            /** @var (Model&Authenticatable)|null $matched */
            $matched = $modelClass::query()
                ->whereNull('identity_subject')
                ->whereRaw('LOWER(email) = ?', [$email])
                ->first();

            if ($matched !== null) {
                $matched->setAttribute('identity_subject', $subject);
                $user = $matched;
            }
        }

        if ($user === null) {
            if (! config('identity.provision_missing_users', false)) {
                throw new RuntimeException('No local user account matches this Identity Platform user.');
            }

            if ($email === null) {
                throw new RuntimeException('Cannot provision user without email.');
            }

            /** @var Model&Authenticatable $provisioned */
            $provisioned = new $modelClass;
            $displayName = is_string($userinfo['name'] ?? null) && $userinfo['name'] !== ''
                ? $userinfo['name']
                : (is_string($claims['name'] ?? null) && $claims['name'] !== '' ? $claims['name'] : $email);

            $provisioned->forceFill([
                'identity_subject' => $subject,
                'email' => $email,
                'name' => $displayName,
                'password' => Hash::make(Str::random(40)),
            ]);

            if ($this->supportsActiveAttribute($provisioned)) {
                $provisioned->setAttribute('active', true);
            }

            $user = $provisioned;
        }

        $this->applyClaims($user, $userinfo ?? $claims, $emailVerified);

        if ($snapshot !== null) {
            $this->applySnapshotColumns($user, $snapshot);
        }

        $user->save();

        return $user;
    }

    /**
     * Write Identity Platform roles/permissions/organization directly onto the User model's
     * JSON columns without touching any third-party permission tables.
     *
     * @param  array<string, mixed>  $snapshot
     */
    public function applyAuthorizationSnapshot(Model $user, array $snapshot): Model
    {
        $this->applySnapshotColumns($user, $snapshot);
        $user->save();

        return $user;
    }

    /**
     * Pull the latest profile for one linked user from Identity Platform.
     */
    public function pullUser(Model $user): Model
    {
        $subject = $user->getAttribute('identity_subject');
        if (! is_string($subject) || $subject === '') {
            throw new RuntimeException('User is not linked to an Identity Platform subject.');
        }

        $entry = $this->client->readSyncProfile($subject);

        $this->applySyncEntry($user, $entry);
        $user->setAttribute('identity_synced_at', now());
        $user->save();

        return $user;
    }

    /**
     * Find a local user linked to the given Identity Platform subject ID.
     */
    public function findBySubject(string $subject): ?Model
    {
        $query = $this->userModelClass()::query();
        $column = $query->getModel()->qualifyColumn('identity_subject');
        $query->getQuery()->where($column, '=', $subject);

        return $query->first();
    }

    /**
     * Resolve, link, or provision a local User from an Identity Platform subject ID
     * (used by `invitation.accepted` webhooks when an invited user has not signed in yet).
     */
    public function pullOrProvisionBySubject(
        string $subject,
        ?string $fallbackEmail = null,
        ?string $fallbackName = null,
    ): Model {
        if ($subject === '') {
            throw new RuntimeException('Identity Platform subject cannot be empty.');
        }

        $modelClass = $this->userModelClass();

        $user = $this->findBySubject($subject);

        $entry = null;
        try {
            $entry = $this->client->readSyncProfile($subject);
        } catch (Throwable) {
            // Fall back to webhook metadata if the sync profile read is unavailable.
        }

        /** @var array<string, mixed> $profile */
        $profile = is_array($entry['profile'] ?? null) ? $entry['profile'] : (is_array($entry) ? $entry : []);
        $email = $this->normalizeEmail($profile['email'] ?? $fallbackEmail);
        $name = is_string($profile['name'] ?? null) && $profile['name'] !== ''
            ? $profile['name']
            : ($fallbackName !== null && $fallbackName !== '' ? $fallbackName : ($email ?? $subject));

        if ($user === null && $email !== null) {
            /** @var Model|null $matched */
            $matched = $modelClass::query()
                ->whereNull('identity_subject')
                ->whereRaw('LOWER(email) = ?', [$email])
                ->first();
            if ($matched !== null) {
                $matched->setAttribute('identity_subject', $subject);
                $user = $matched;
            }
        }

        if ($user === null) {
            if ($email === null) {
                throw new RuntimeException("Cannot provision local user for subject [{$subject}] without an email.");
            }

            /** @var Model $provisioned */
            $provisioned = new $modelClass;
            $provisioned->forceFill([
                'identity_subject' => $subject,
                'email' => $email,
                'name' => $name,
                'password' => Hash::make(Str::random(40)),
                'email_verified_at' => now(),
            ]);

            if ($this->supportsActiveAttribute($provisioned)) {
                $provisioned->setAttribute('active', true);
            }

            $user = $provisioned;
        }

        if (is_array($entry)) {
            $this->applySyncEntry($user, $entry);
        }

        $user->setAttribute('identity_synced_at', now());
        $user->save();

        return $user;
    }

    /**
     * Pull all profiles from Identity Platform via `/api/consumer-sync/v1/profiles.list`
     * and update matching local users.
     *
     * @return array{synced: int, linked: int, skipped: int}
     */
    public function reconcileAll(int $pageSize = 100): array
    {
        $modelClass = $this->userModelClass();

        $cursor = null;
        $synced = 0;
        $linked = 0;
        $skipped = 0;

        do {
            $page = $this->client->listSyncProfiles($cursor, $pageSize);
            /** @var list<array<string, mixed>> $entries */
            $entries = is_array($page['profiles'] ?? null)
                ? $page['profiles']
                : (is_array($page['items'] ?? null) ? $page['items'] : []);

            foreach ($entries as $entry) {
                $subject = is_string($entry['subject'] ?? null)
                    ? $entry['subject']
                    : (is_string($entry['id'] ?? null) ? $entry['id'] : '');
                /** @var array<string, mixed> $profile */
                $profile = is_array($entry['profile'] ?? null) ? $entry['profile'] : $entry;
                if ($subject === '') {
                    $skipped++;

                    continue;
                }

                $user = $this->findBySubject($subject);

                if ($user === null && config('identity.auto_link_verified_email', true)) {
                    $email = $this->normalizeEmail($profile['email'] ?? null);
                    $verified = ! empty($profile['emailVerified']) || ! empty($profile['email_verified']);
                    if ($email !== null && $verified) {
                        /** @var Model|null $matched */
                        $matched = $modelClass::query()
                            ->whereNull('identity_subject')
                            ->whereRaw('LOWER(email) = ?', [$email])
                            ->first();
                        if ($matched !== null) {
                            $matched->setAttribute('identity_subject', $subject);
                            $user = $matched;
                            $linked++;
                        }
                    }
                }

                if ($user === null) {
                    $skipped++;

                    continue;
                }

                $this->applySyncEntry($user, $entry);
                $user->setAttribute('identity_synced_at', now());
                $user->save();
                $synced++;
            }

            $cursor = is_string($page['nextCursor'] ?? null) && $page['nextCursor'] !== ''
                ? $page['nextCursor']
                : null;
        } while ($cursor !== null);

        return ['synced' => $synced, 'linked' => $linked, 'skipped' => $skipped];
    }

    /**
     * Push local users into Identity Platform via `/api/consumer-sync/v1/profiles.import`
     * matching `consumerSyncImportInputSchema` and link returned `subject` IDs onto `users.identity_subject`.
     *
     * @param  iterable<int, Model>  $users
     * @return array<string, mixed>
     */
    public function importUsers(iterable $users): array
    {
        $byId = [];
        $byEmail = [];
        $payload = [];

        foreach ($users as $user) {
            $email = $this->normalizeEmail($user->getAttribute('email'));
            if ($email === null) {
                continue;
            }

            $key = $user->getKey();
            $sourceId = is_scalar($key) ? (string) $key : '';
            if ($sourceId !== '') {
                $byId[$sourceId] = $user;
            }
            $byEmail[$email] = $user;

            $rawType = $user->getAttribute('type');
            $accountType = $rawType instanceof BackedEnum
                ? (string) $rawType->value
                : (is_string($rawType) ? $rawType : 'individual');
            $configuredLocales = config('identity.import_locales', ['en', 'bg']);
            $allowedLocales = is_array($configuredLocales)
                ? array_values(array_filter($configuredLocales, static fn (mixed $v): bool => is_string($v) && $v !== ''))
                : ['en', 'bg'];
            if ($allowedLocales === []) {
                $allowedLocales = ['en', 'bg'];
            }
            $rawLocale = $user->getAttribute('locale');
            $locale = is_string($rawLocale) && in_array($rawLocale, $allowedLocales, true) ? $rawLocale : $allowedLocales[0];
            $rawTimezone = $user->getAttribute('timezone');
            $rawActive = $user->getAttribute('active');

            $entry = [
                'sourceUserId' => $sourceId,
                'email' => $email,
                'name' => is_string($user->getAttribute('name')) ? $user->getAttribute('name') : $email,
                'emailVerified' => $user->getAttribute('email_verified_at') !== null,
                'active' => $rawActive === null ? true : (bool) $rawActive,
                'locale' => $locale,
                'timezone' => is_string($rawTimezone) && $rawTimezone !== '' ? $rawTimezone : 'UTC',
                'accountType' => in_array($accountType, ['individual', 'company'], true) ? $accountType : 'individual',
            ];

            $dob = $user->getAttribute('date_of_birth');
            $socialLinks = $user->getAttribute('social_links');
            $tags = $user->getAttribute('tags');

            $optional = [
                'phone' => $this->nonEmptyString($user->getAttribute('phone')),
                'organizationName' => $this->nonEmptyString($user->getAttribute('organization')),
                'position' => $this->nonEmptyString($user->getAttribute('position')),
                'bio' => $this->nonEmptyString($user->getAttribute('bio')),
                'dateOfBirth' => $dob instanceof DateTimeInterface ? $dob->format('Y-m-d') : null,
                'gender' => $this->nonEmptyString($user->getAttribute('gender')),
                'country' => $this->nonEmptyString($user->getAttribute('country')),
                'socialLinks' => is_array($socialLinks) && $socialLinks !== [] ? $socialLinks : null,
                'adminNotes' => $this->nonEmptyString($user->getAttribute('admin_notes')),
                'tags' => is_array($tags) && $tags !== [] ? array_values($tags) : null,
            ];

            foreach ($optional as $fieldKey => $value) {
                if ($value !== null) {
                    $entry[$fieldKey] = $value;
                }
            }

            $payload[] = $entry;
        }

        if ($payload === []) {
            return ['mappings' => []];
        }

        $response = $this->client->importUsers($payload);

        $mappings = is_array($response['mappings'] ?? null)
            ? $response['mappings']
            : (is_array($response['results'] ?? null) ? $response['results'] : []);

        foreach ($mappings as $row) {
            if (! is_array($row)) {
                continue;
            }

            $subject = is_string($row['subject'] ?? null)
                ? $row['subject']
                : (is_string($row['userId'] ?? null) ? $row['userId'] : '');
            if ($subject === '') {
                continue;
            }

            $sourceId = is_string($row['sourceUserId'] ?? null) ? $row['sourceUserId'] : null;
            $rowProfile = is_array($row['profile'] ?? null) ? $row['profile'] : [];
            $email = $this->normalizeEmail($row['email'] ?? $rowProfile['email'] ?? null);
            $target = ($sourceId !== null && isset($byId[$sourceId]))
                ? $byId[$sourceId]
                : ($email !== null && isset($byEmail[$email]) ? $byEmail[$email] : null);

            if ($target !== null) {
                $target->forceFill([
                    'identity_subject' => $subject,
                    'identity_synced_at' => now(),
                ])->saveQuietly();
            }
        }

        return $response;
    }

    /**
     * Resolve the configured Eloquent Authenticatable User model class, falling back
     * to Laravel's default `auth.providers.users.model`.
     *
     * @return class-string<Model&Authenticatable>
     */
    public function userModelClass(): string
    {
        $configured = config('identity.user_model') ?: config('auth.providers.users.model');
        if (! is_string($configured) || ! class_exists($configured) || ! is_subclass_of($configured, Model::class) || ! is_subclass_of($configured, Authenticatable::class)) {
            throw new RuntimeException('Configured identity.user_model must be an Eloquent Authenticatable model.');
        }

        return $configured;
    }

    private function supportsActiveAttribute(Model $user): bool
    {
        return array_key_exists('active', $user->getAttributes())
            || in_array('active', $user->getFillable(), true)
            || $user->hasCast('active');
    }

    /**
     * @param  array<string, mixed>  $snapshot
     */
    private function applySnapshotColumns(Model $user, array $snapshot): void
    {
        $roles = is_array($snapshot['roles'] ?? null)
            ? array_values(array_unique(array_filter($snapshot['roles'], 'is_string')))
            : [];
        $permissions = is_array($snapshot['permissions'] ?? null)
            ? array_values(array_unique(array_filter($snapshot['permissions'], 'is_string')))
            : [];
        $orgId = is_string($snapshot['organization_id'] ?? null) && $snapshot['organization_id'] !== ''
            ? $snapshot['organization_id']
            : null;

        $user->setAttribute('identity_roles', $roles);
        $user->setAttribute('identity_permissions', $permissions);
        $user->setAttribute('identity_organization_id', $orgId);
        $user->setAttribute('identity_synced_at', now());
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function applyClaims(Model $user, array $claims, bool $emailVerified): void
    {
        if (is_string($claims['name'] ?? null) && $claims['name'] !== '') {
            $user->setAttribute('name', $claims['name']);
        }

        $email = $this->normalizeEmail($claims['email'] ?? null);
        if ($email !== null) {
            $user->setAttribute('email', $email);
        }

        if ($emailVerified && $user->getAttribute('email_verified_at') === null) {
            $user->setAttribute('email_verified_at', now());
        }
    }

    /**
     * @param  array<string, mixed>  $entry
     */
    private function applySyncEntry(Model $user, array $entry): void
    {
        $state = $entry['state'] ?? null;
        if (is_string($state)) {
            if ($this->supportsActiveAttribute($user)) {
                $user->setAttribute('active', $state === 'active');
            }

            if ($state === 'revoked' || $state === 'deleted') {
                $user->setAttribute('identity_roles', []);
                $user->setAttribute('identity_permissions', []);
            }
        }

        // Tombstone records (`revoked`/`deleted`) intentionally carry `profile: null`.
        if (array_key_exists('profile', $entry) && $entry['profile'] === null) {
            return;
        }

        /** @var array<string, mixed> $profile */
        $profile = is_array($entry['profile'] ?? null) ? $entry['profile'] : $entry;
        /** @var array<string, string> $fieldMap */
        $fieldMap = config('identity.sync_fields', []);

        foreach ($fieldMap as $remoteKey => $localColumn) {
            if (! array_key_exists($remoteKey, $profile)) {
                continue;
            }

            $value = $profile[$remoteKey];
            if ($remoteKey === 'email' && is_string($value)) {
                $value = mb_strtolower(trim($value));
            }
            if ($remoteKey === 'lastLoginAt' && is_string($value) && $value !== '') {
                $value = Carbon::parse($value);
            }

            $user->setAttribute($localColumn, $value);
        }

        if ((! empty($profile['emailVerified']) || ! empty($profile['email_verified'])) && $user->getAttribute('email_verified_at') === null) {
            $user->setAttribute('email_verified_at', now());
        }
    }

    private function normalizeEmail(mixed $value): ?string
    {
        if (! is_string($value)) {
            return null;
        }

        $normalized = mb_strtolower(trim($value));

        return $normalized !== '' ? $normalized : null;
    }

    private function nonEmptyString(mixed $value): ?string
    {
        return is_string($value) && $value !== '' ? $value : null;
    }
}
