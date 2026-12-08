<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Users;

use IdentityPlatform\Laravel\Authorization\Contract;
use IdentityPlatform\Laravel\Models\IdentityUser;
use IdentityPlatform\Laravel\Support\AvatarUrl;
use IdentityPlatform\Laravel\Support\ConsumerRegistry;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use IdentityPlatform\Laravel\Sync\UserSyncBinding;
use IdentityPlatform\Laravel\Sync\UserSyncState;
use Illuminate\Contracts\Auth\Authenticatable;
use Illuminate\Database\Eloquent\Model;

class EloquentNativeUserMapper implements NativeUserMapper
{
    private ?NativeMappingDefinition $preflightedDefinition = null;

    public function __construct(private IdentityConfig $config) {}

    /**
     * Reuse a preflighted mapping definition across a batch (for example UserImportBootstrap)
     * without bypassing subclass overrides of synchronize().
     *
     * @template T
     *
     * @param  callable(): T  $callback
     * @return T
     */
    public function withPreflightedDefinition(NativeMappingDefinition $definition, callable $callback): mixed
    {
        $previous = $this->preflightedDefinition;
        $this->preflightedDefinition = $definition;
        try {
            return $callback();
        } finally {
            $this->preflightedDefinition = $previous;
        }
    }

    public function synchronize(Authenticatable $user, IdentityUser $projection): void
    {
        Contract::require($user instanceof Model && $user->getConnection()->getName() === $projection->getConnection()->getName(), 'identity_user_connection_mismatch', 503);
        $connection = $user->getConnection();
        $standalone = $connection->transactionLevel() === 0;
        $work = function () use ($user, $projection, $standalone): void {
            if ($standalone) {
                $bindingId = $this->config->bindingHash();
                $now = now();
                UserSyncBinding::query()->insertOrIgnore([[
                    'id' => $bindingId,
                    'policy_version' => 0,
                    'created_at' => $now,
                    'updated_at' => $now,
                ]]);
                UserSyncBinding::query()->whereKey($bindingId)->lockForUpdate()->firstOrFail();
            }
            $native = $user->newQuery()->whereKey($user->getKey())->lockForUpdate()->first();
            Contract::require($native !== null, 'identity_user_conflict', 409);
            $current = IdentityUser::query()->whereKey($projection->id)->lockForUpdate()->firstOrFail();
            $ownership = new ProjectionOwnership($this->config, app(ConsumerRegistry::class));
            if (! $ownership->native($native, $current)) {
                return;
            }
            $native->forceFill($this->attributes($native, $current));
            if ($native->isDirty()) {
                $native->save();
            }
            $user->setRawAttributes($native->getAttributes(), true);
        };

        if ($standalone) {
            $connection->transaction($work);
        } else {
            $work();
        }
    }

    /**
     * @return array<string, mixed>
     */
    public function attributes(Model $user, IdentityUser $projection, ?NativeMappingDefinition $definition = null, bool $skipPreflight = false): array
    {
        $state = UserSyncState::query()->where('binding_hash', $this->config->bindingHash())->where('projection_id', $projection->id)->first();
        $profile = $state?->version > 0 ? $state->profile : $state?->jit_profile;
        $profile = is_array($profile) ? $profile : null;
        $policy = $this->config->value('users.lifecycle_policy', RetainedNativeLifecycle::class);
        Contract::require($policy !== null, 'identity_user_mapping_invalid', 503);
        (new $policy)->assertMappable($user, $state->state ?? 'active');
        if ($definition === null && $this->preflightedDefinition !== null) {
            $definition = $this->preflightedDefinition;
            $skipPreflight = true;
        }
        $definition ??= new NativeMappingDefinition($this->config->value('users'), $user);
        $facts = $profile ?? [];
        if (array_key_exists('email_verified', $facts)) {
            $facts['emailVerified'] = $facts['email_verified'];
        }
        $facts['state'] = $state->state ?? 'active';
        if ($state?->version > 0 || array_key_exists('picture', $facts)) {
            $facts['picture'] = AvatarUrl::safe($profile['picture'] ?? null);
        }
        if (isset($definition->fields['email_verified_at'])) {
            $verified = $definition->fields['email_verified_at']['column'];
            $email = $definition->fields['email']['column'];
            $facts['email_verified_at'] = ($profile['emailVerified'] ?? $profile['email_verified'] ?? false) ? (($user->getAttribute($email) === ($profile['email'] ?? null) && $user->getAttribute($verified) !== null) ? $user->getAttribute($verified) : now()) : null;
        }
        // Tombstones redact protected metadata; ordinary absent JIT facts remain omitted.
        if ($state?->version > 0 && $profile === null) {
            $facts += ['adminNotes' => null, 'tags' => [], 'lastLoginAt' => null];
        }

        return $definition->values($facts, $user, $skipPreflight);
    }
}
