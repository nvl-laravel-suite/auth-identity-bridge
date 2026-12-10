# 2-Way User Synchronization, CLI Commands & Webhooks

## 1. Configurable Field Mirror on `users`

Rather than maintaining shadow projection tables, `IdentityUserSync` mirrors Identity Platform's `consumerSyncProfileSchema` directly onto your existing `users` table via `config('identity.sync_fields')` (defaults to `['name' => 'name', 'email' => 'email']`; extend with any additional columns your app owns):

| Identity Platform Field | Example Local `users` Column |
| --- | --- |
| `subject` | `identity_subject` (unique) |
| `name` | `name` |
| `email` | `email` (normalized lowercase) |
| `emailVerified` | `email_verified_at` |
| `picture` | `profile_photo_path` |
| `locale` | `locale` |
| `timezone` | `timezone` |
| `accountType` | `type` |
| `phone` | `phone` |
| `organizationName` | `organization` |
| `position` | `position` |
| `bio` | `bio` |
| `dateOfBirth` | `date_of_birth` |
| `gender` | `gender` |
| `country` | `country` |
| `socialLinks` | `social_links` |
| `profileCompleted` | `profile_completed` |
| `adminNotes` | `admin_notes` |
| `tags` | `tags` |
| `lastLoginAt` | `last_login_at` |
| `state` | `active` (`state === 'active'`, only written when the model has an `active` attribute/cast/fillable) |

### Tombstones (`revoked` / `deleted`)

When Identity Platform returns `{ subject, state: 'revoked' | 'deleted', profile: null }`, `IdentityUserSync` sets `active = false` (if supported by the User model) and clears `identity_roles = []` and `identity_permissions = []` without failing on the null profile.

---

## 2. Pull & Push Sync (Programmatic + CLI)

### CLI Commands (Auto-Registered by `AuthIdentityBridgeServiceProvider`)

```bash
# Verify configuration, ext-sodium, schema columns, User model, and mounted routes
php artisan nvl:auth-identity-bridge:doctor
php artisan nvl:auth-identity-bridge:doctor --strict --format=json

# Reconcile all profiles from Identity Platform -> local `users`
php artisan identity:sync
php artisan identity:sync --limit=100

# Pull a single linked user via `profiles.read` (`{ subjects: [...] }`)
php artisan identity:sync --email=alice@example.com
php artisan identity:sync --subject=<identity-subject-id>

# Bulk-import local users -> Identity Platform via `profiles.import`
php artisan identity:import --unlinked --dry-run
php artisan identity:import --unlinked --chunk=100
php artisan identity:import --email=partner@example.com
```

### Programmatic Sync

```php
use IdentityPlatform\Laravel\Facades\Identity;

// Look up a linked user by Identity Platform subject
$user = Identity::sync()->findBySubject($subjectId);

// Pull one linked user (throws RuntimeException if unlinked or missing remotely)
Identity::sync()->pullUser($user);

// Pull or provision a user by subject (used on `invitation.accepted` webhooks)
Identity::sync()->pullOrProvisionBySubject($subjectId, fallbackEmail: 'new@example.com');

// Reconcile all profiles from Identity Platform -> local `users`
Identity::sync()->reconcileAll(pageSize: 100);

// Push local users -> Identity Platform (persists returned `mappings[].subject`)
Identity::sync()->importUsers($users);
```

Schedule `identity:sync` hourly or daily in `routes/console.php` as a reconciliation safety net alongside webhooks.

---

## 3. OIDC Back-Channel Logout 1.0 (`POST /auth/backchannel-logout`)

Mounted by `IdentityRoutes::webhooks()` (exempt from CSRF in `bootstrap/app.php`):

- Verifies Ed25519 JWT signature and `iss`/`aud`/`exp` against cached JWKS.
- Enforces OIDC Back-Channel Logout 1.0 §2.4:
  - **Requires** `events['http://schemas.openid.net/event/backchannel-logout']`.
  - **Rejects** any token containing `nonce` (blocks ordinary ID token replay).
  - **Requires** `sub` or `sid`.
- Deletes matching rows directly from Laravel's `sessions` table (`SESSION_DRIVER=database`) — zero extra session-mapping tables.

---

## 4. Signed Event Webhooks (`POST /identity/events`)

Matches Identity Platform's `delivery-security.ts` exact wire contract:

- **Headers validated**:
  - `X-Identity-Event-Id` (`[A-Za-z0-9_-]{1,128}`)
  - `X-Identity-Timestamp` (unix seconds within **±300s** replay window)
  - `X-Identity-Signature` (`v1=<64-char hex HMAC-SHA256>`)
- **Signed payload**: `"{$eventId}.{$timestamp}.{$rawBody}"`.
- **Zero-downtime secret rotation**: verifies against `IDENTITY_EVENT_SECRET` and optional `IDENTITY_EVENT_PREVIOUS_SECRET`.
- **Idempotent deduplication**: `Cache::add("identity.webhook.event.{$eventId}", 1, now()->addHours(24))` returns `200 { received: true, duplicate: true }` without double-dispatching.
- Dispatches `IdentityPlatform\Laravel\Events\IdentityEventReceived($type, $payload)`.

### Built-In Auto-Sync Listener (`HandleIdentityWebhookSync`)

Automatically registered by `AuthIdentityBridgeServiceProvider` (disable with `IDENTITY_WEBHOOK_AUTO_SYNC=false`):

- `profile.invalidated` → pulls the latest profile via `IdentityUserSync::pullUser()`.
- `invitation.accepted` → pulls the linked user or provisions/links via `IdentityUserSync::pullOrProvisionBySubject()`.
- `grant.revoked` / `client.grants_revoked` → clears `identity_roles` / `identity_permissions` and revokes active database sessions for that user.
- Attach your own listeners to `IdentityEventReceived` for any additional application-specific reactions.
