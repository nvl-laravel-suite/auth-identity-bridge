# Service-to-Service (M2M) Communication

## Why Identity Platform Brokers M2M

Instead of sharing static API keys or database credentials directly between sibling apps (`admin`, `orders`, `notifications`, `portal`):

- Every target app owns a **Resource Verifier Client** (`IDENTITY_RESOURCE_CLIENT_ID` / `SECRET`) in Identity Platform.
- Every calling app gets a dedicated **Service Principal** + **OAuth Service Client** (short-lived scoped JWTs) or **Machine API Key** (`idp_mk_*`) scoped strictly to that target app's audience (`urn:identity-platform:application:<target_app_id>`) and explicit permissions.
- Revoking a service client or rotating credentials happens centrally in Identity Platform with instant enforcement on state-changing writes.

---

## 1. Outbound Calls (Calling a Sibling App)

`IdentityServiceAuth` sends `grant_type=client_credentials`, `resource=urn:identity-platform:application:<target_app_id>`, and `scope=<sorted scopes>` to `/api/service-auth/oauth2/token`, caches the JWT in Laravel `Cache` (`expires_in - 30s`), and returns a standard Laravel `PendingRequest`:

```php
use IdentityPlatform\Laravel\Facades\Identity;
use Illuminate\Support\Facades\Http;

// Option A: Native Laravel Http macro (registered by AuthIdentityBridgeServiceProvider)
$response = Http::identityService('orders', ['tasks.create'])
    ->post('/api/internal/tasks', [
        'order_id' => $order->id,
        'title' => 'Follow up with customer',
    ]);

// Option B: Identity Facade
$response = Identity::service('notifications', ['mail.send'])
    ->post('/api/v1/mail/send', $payload);

// Option C: Fetch raw Bearer token only
$token = app(\IdentityPlatform\Laravel\IdentityServiceAuth::class)->token('orders', ['orders.read']);
```

---

## 2. Inbound Verification (Receiving Calls from a Sibling App)

Protect any internal API route with the `identity.service` middleware:

```php
Route::middleware('identity.service:orders.read')
    ->get('/api/internal/orders/{order}', ShowInternalOrderController::class);

Route::middleware('identity.service:tasks.create')
    ->post('/api/internal/tasks', CreateInternalTaskController::class);
```

### How Verification Works

1. Extracts `Authorization: Bearer <token>` (or `X-API-Key: idp_mk_<key>` for machine keys; returns `401 service_token_required` if missing).
2. Automatically routes:
   - OAuth2 JWTs → `POST /api/service-auth/verify` with `{ token, audience: "urn:identity-platform:application:<our_app_id>" }`.
   - Machine API keys (`idp_mk_*`) → `POST /api/service-auth/verify-key` with `{ key, audience }`.
3. **Caching & Fail-Closed Security**:
   - Safe reads (`GET`/`HEAD`) reuse a short-lived Laravel `Cache` entry (`IDENTITY_SERVICE_VERIFY_CACHE_SECONDS`, default `15s`, capped by remote `expires_at`).
   - State-changing writes (`POST`/`PUT`/`PATCH`/`DELETE`) pass `fresh: true` to verify live every time; failures evict cache and return `401`.
4. Validates `application_id`, `audience`, and every required permission (returning `403 service_permission_denied` if missing).
5. Attaches the verified `platform-service-decision.v1` payload to `$request->attributes->get('identity.service')`.

---

## 3. Multi-App `.env` Blueprint

### On App A (`admin.example.com`)

```env
IDENTITY_APPLICATION_ID=<admin-app-uuid>
IDENTITY_RESOURCE_CLIENT_ID=<admin-resource-verifier-id>
IDENTITY_RESOURCE_CLIENT_SECRET=<admin-resource-verifier-secret>

ORDERS_BASE_URL=https://orders.example.com
IDENTITY_ORDERS_APPLICATION_ID=<orders-app-uuid>
IDENTITY_ORDERS_CLIENT_ID=<admin-to-orders-service-client-id>
IDENTITY_ORDERS_CLIENT_SECRET=<admin-to-orders-service-client-secret>
IDENTITY_ORDERS_SCOPES="tasks.create orders.read"

NOTIFICATIONS_BASE_URL=https://notifications.example.com
IDENTITY_NOTIFICATIONS_APPLICATION_ID=<notifications-app-uuid>
IDENTITY_NOTIFICATIONS_CLIENT_ID=<admin-to-notifications-service-client-id>
IDENTITY_NOTIFICATIONS_CLIENT_SECRET=<admin-to-notifications-service-client-secret>
IDENTITY_NOTIFICATIONS_SCOPES="mail.send mail.history.read"
```

### On App B (`orders.example.com`)

```env
IDENTITY_APPLICATION_ID=<orders-app-uuid>
IDENTITY_RESOURCE_CLIENT_ID=<orders-resource-verifier-id>
IDENTITY_RESOURCE_CLIENT_SECRET=<orders-resource-verifier-secret>

ADMIN_BASE_URL=https://admin.example.com
IDENTITY_ADMIN_APPLICATION_ID=<admin-app-uuid>
IDENTITY_ADMIN_CLIENT_ID=<orders-to-admin-service-client-id>
IDENTITY_ADMIN_CLIENT_SECRET=<orders-to-admin-service-client-secret>
IDENTITY_ADMIN_SCOPES="customers.read"
```

### Production Note

Use a shared cache store (`CACHE_STORE=redis`) in multi-instance production deployments so outbound M2M tokens and inbound read-verification entries are shared across all PHP-FPM and queue workers.

---

## 4. Server-Rendered Frontend / BFF → API (Machine API Keys)

When an SSR frontend or BFF (Astro SSR, Next.js, Cloudflare Worker, or another server-side consumer) needs to fetch protected data from your Laravel API, **never embed a secret key in browser JavaScript** — call the API from the server/BFF layer using an Identity Platform **Machine API Key (`idp_mk_*`)** or **M2M OAuth2 `client_credentials`**.

### Step 1: Create the Service Principal & Machine Key in Identity Platform

1. Under your target application's **Service Auth / Machine Keys**, create a **Service Principal** (e.g. `storefront-ssr`).
2. Issue a **Machine API Key** (`idp_mk_...`) scoped strictly to your app's audience (`urn:identity-platform:application:<app-uuid>`) and only the permissions the consumer needs (e.g. `catalog.read`, `content.read`).
3. Store the key in the consumer server's secret environment (`API_KEY=idp_mk_...`).

### Step 2: Protect the Laravel Endpoint

```php
Route::middleware('identity.service:catalog.read')
    ->get('/api/v1/catalog/items', [CatalogController::class, 'index']);
```

`VerifyIdentityServiceToken` accepts either `Authorization: Bearer idp_mk_...` or `X-API-Key: idp_mk_...`, verifies it against `/api/service-auth/verify-key` with your app's exact audience, caches safe reads for `15s`, and forces live verification on every write.

### Step 3: Call from the SSR/BFF Server

```ts
// Inside server/SSR/BFF code only (NEVER in browser JS!)
const response = await fetch(`${process.env.API_URL}/api/v1/catalog/items`, {
  headers: {
    Accept: 'application/json',
    'X-API-Key': process.env.API_KEY!,
  },
});
```
