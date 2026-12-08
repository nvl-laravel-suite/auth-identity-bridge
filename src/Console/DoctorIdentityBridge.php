<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Console;

use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Models\IdentityProjectionOwner;
use IdentityPlatform\Laravel\Models\IdentityUserLink;
use IdentityPlatform\Laravel\Support\ConsumerRegistry;
use IdentityPlatform\Laravel\Support\ServiceTargetRegistry;
use Illuminate\Console\Command;
use Illuminate\Database\QueryException;
use Illuminate\Support\Str;

/** Reports configuration readiness without exposing credentials or contacting the provider. */
class DoctorIdentityBridge extends Command
{
    protected $signature = 'nvl:auth-identity-bridge:doctor
        {--strict : Fail for warnings as well as errors}
        {--format=text}';

    protected $description = 'Check the configured Identity Platform bridge';

    public function handle(): int
    {
        $enabled = config('nvl-auth-identity-bridge.enabled', false) === true;
        $code = 'disabled';
        $valid = true;
        $summary = [];
        $warnings = [];
        if ($enabled) {
            try {
                $registry = app(ConsumerRegistry::class);
                $code = 'configured';
                $summary = [
                    'consumers' => count($registry->names()),
                    'passthrough_origins' => $registry->passthroughOriginCount(),
                    'passthrough_paths' => $registry->passthroughPathCount(),
                ];
                $warnings = [
                    ...$this->bindingWarnings($registry),
                    ...$this->applicationIdWarnings($registry),
                ];
            } catch (IdentityException $error) {
                $code = $error->errorCode;
                $valid = false;
            }
        }
        $format = $this->option('format');
        if (! in_array($format, ['text', 'json'], true)) {
            $this->error('Format must be text or json.');

            return self::INVALID;
        }
        $payload = ['enabled' => $enabled, 'valid' => $valid, 'code' => $code, ...$summary];
        if ($warnings !== []) {
            $payload['warnings'] = $warnings;
        }
        if ($format === 'json') {
            $this->line(json_encode($payload, JSON_THROW_ON_ERROR));
        } else {
            $this->line('Identity bridge: '.$code);
            foreach ($warnings as $warning) {
                $this->warn('Warning: '.$warning);
            }
        }

        return $valid && ($warnings === [] || $this->option('strict') !== true) ? self::SUCCESS : self::FAILURE;
    }

    /**
     * Stored ownership pinned to a binding no configured consumer has means the binding inputs
     * (issuer, client ID, application ID, app origin or session cookie) changed after users signed in.
     *
     * @return list<string>
     */
    private function bindingWarnings(ConsumerRegistry $registry): array
    {
        $bindings = [];
        foreach ($registry->names() as $name) {
            $context = $registry->get($name);
            if ($context->hasBrowser()) {
                $bindings[] = $context->bindingHash();
            }
        }
        try {
            $stale = IdentityProjectionOwner::query()->whereNotIn('writer_binding', $bindings)->exists()
                || IdentityUserLink::query()->whereNotIn('binding_hash', $bindings)->exists();
        } catch (QueryException) {
            return ['binding_check_unavailable'];
        }

        return $stale ? ['stale_consumer_binding'] : [];
    }

    /**
     * Warn when any configured consumer or service target uses a non-UUID application_id
     * (commonly caused by passing an application slug instead of the Identity Platform UUID).
     *
     * @return list<string>
     */
    private function applicationIdWarnings(ConsumerRegistry $registry): array
    {
        foreach ($registry->names() as $name) {
            if (! Str::isUuid($registry->get($name)->applicationId())) {
                return ['application_id_not_uuid'];
            }
        }

        if (app()->bound(ServiceTargetRegistry::class)) {
            $targets = app(ServiceTargetRegistry::class);
            foreach ($targets->names() as $name) {
                if (! Str::isUuid($targets->get($name)->applicationId())) {
                    return ['application_id_not_uuid'];
                }
            }
        }

        return [];
    }
}
