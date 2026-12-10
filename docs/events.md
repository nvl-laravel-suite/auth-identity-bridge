# Auth Identity Bridge events

`nvl/auth-identity-bridge` dispatches one readonly Laravel integration event when a verified, HMAC-SHA256-signed Identity Platform delivery webhook arrives at `POST /identity/events`. The machine-readable contract lives in [event-catalog.json](../resources/event-catalog.json).

## `IdentityPlatform\Laravel\Events\IdentityEventReceived`

- **Producer:** `IdentityPlatform\Laravel\Http\Controllers\IdentityWebhookController::events()`
- **Fields:**
  - `string $type`: Event type reported by Identity Platform (`profile.invalidated`, `invitation.accepted`, `grant.revoked`, `client.grants_revoked`, etc.).
  - `array $payload`: Verified JSON payload decoded directly from the signed raw request body.
- **Built-in listener:** `IdentityPlatform\Laravel\Listeners\HandleIdentityWebhookSync` listens automatically when `config('identity.webhook_auto_sync', true)` is enabled to reconcile linked users and revoke database sessions on grant revocation.
- **Replay & deduplication:** Signatures are verified with `X-Identity-Event-Id`, `X-Identity-Timestamp` (±300s), and `X-Identity-Signature: v1=<hmac-sha256>` (with optional `webhook_previous_secret` rotation), then deduplicated in Laravel Cache for 24 hours.

```php
<?php

declare(strict_types=1);

namespace App\Listeners;

use IdentityPlatform\Laravel\Events\IdentityEventReceived;
use Illuminate\Support\Facades\Log;

final class AuditIdentityWebhook
{
    public function handle(IdentityEventReceived $event): void
    {
        Log::info('Identity Platform webhook received', [
            'type' => $event->type,
            'subject' => $event->payload['subject'] ?? null,
        ]);
    }
}
```
