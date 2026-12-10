<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Events;

use Illuminate\Foundation\Events\Dispatchable;

/**
 * Dispatched whenever a verified webhook event arrives from Identity Platform.
 *
 * @api
 */
final readonly class IdentityEventReceived
{
    use Dispatchable;

    /**
     * @param  array<string, mixed>  $payload
     */
    public function __construct(
        public string $type,
        public array $payload,
    ) {}
}
