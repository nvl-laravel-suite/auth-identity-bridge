# Consumer APIs, Account Lifecycle & Mutations Reference

## Wire Contract

All interactive Consumer v1 endpoints (`POST /api/consumer/v1/<path>`) use confidential HTTP Basic client authentication and the strict `consumerEnvelopeSchema`:

```json
{
  "token": "<user_access_token>",
  "organizationId": "<optional active org>",
  "roleId": "<optional active role>",
  "input": {}
}
```

`IdentityClient::consumerApi()` enforces every wire requirement automatically:

- Resolves the current session's `access_token` via `IdentityAccess::accessToken()` (auto-refreshing via `refresh_token` if near expiry) when `$accessToken` is omitted.
- Attaches the session's active `organizationId` and `roleId` only when using the session token (never leaking ambient session context into explicit-token calls).
- Serializes empty `input` arrays as a JSON object `{}` (never `[]`).
- Auto-generates a UUID `idempotencyKey` on mutation helpers when omitted, while accepting caller-supplied keys for safe retries.
- Supports targeting any named host consumer (`$consumerName: 'partner'`, etc.) so an admin app can manage roles, access grants, invitations, and account recovery for a sibling application without switching hosts.

---

## Reads & Listings

```php
use IdentityPlatform\Laravel\Facades\Identity;

// Authenticated actor's own central profile
$me = Identity::selfRead();

// Application user directory (paginated: q, cursor, limit 1..100)
$page = Identity::queryUsers(['q' => 'alice', 'limit' => 25]);
$user = Identity::readUser($subjectId);

// Managed profile & metadata reads (requires managed field policy)
$profile = Identity::getProfile($subjectId);
$metadata = Identity::getMetadata($subjectId);

// Access grants, roles & permission catalogs (optional $consumerName for secondary apps)
$access = Identity::readAccess($subjectId);
$roles = Identity::listRoles(consumerName: 'partner');
$roleOptions = Identity::roleOptions(['q' => 'owner'], consumerName: 'partner');
$permOptions = Identity::permissionOptions(['q' => 'orders']);

// Invitations (listing + O(1) read with `acceptedSubjectId`)
$invites = Identity::listInvitations(['q' => 'partner@', 'limit' => 25], consumerName: 'partner');
$invite = Identity::readInvitation($invitationId, consumerName: 'partner');

// Async managed operation status & delegation checks
$status = Identity::operationStatus(['idempotencyKey' => $key]);
$targets = Identity::delegationOptions();
$delegation = Identity::checkDelegation();
```

### Cursor Pagination Helper (`paginateConsumer`)

Lazily stream every page of any cursor-paginated Consumer v1 query endpoint (`app/users/query`, `app/invitations/query`, `app/roles/options`, `app/permissions/options`):

```php
foreach (Identity::paginateConsumer('app/users/query', ['limit' => 50]) as $member) {
    // Each yielded item is one user directory record
}

foreach (Identity::paginateConsumer('app/invitations/query', ['q' => 'partner']) as $invitation) {
    // Each yielded item is one invitation record
}
```

---

## Account Recovery, Verification & Verified Email Changes

Delegate credential and email lifecycle flows directly to Identity Platform (`capability: users.recovery.trigger`) instead of mutating local passwords or sending local verification emails:

```php
// 1. Trigger Identity Platform's native password-reset / account-recovery email
Identity::sendUserRecovery(
    userId: $subjectId,
    reason: 'Admin initiated account recovery link',
    returnTo: 'https://portal.example.com/', // optional
    consumerName: 'partner',                 // optional (defaults to active host consumer)
);

// 2. Resend Identity Platform's native email-verification email for an unverified member
Identity::sendUserVerification(
    userId: $subjectId,
    reason: 'Admin resent email verification link', // optional
    returnTo: 'https://app.example.com/',           // optional
);

// 3. Initiate a verified email change (requires optimistic lock version)
Identity::requestUserEmailChange(
    userId: $subjectId,
    newEmail: 'new.address@example.com',
    expectedVersion: $profileVersion,
    reason: 'Updated corporate email per support ticket #412',
);
```

---

## Profile, Access, Role, Invitation & Delegation Mutations

Identity Platform enforces optimistic concurrency (`expectedVersion`) and idempotency (`idempotencyKey`) on mutations:

```php
// 1. Update own profile (`profile.update`)
Identity::selfUpdateProfile([
    'expectedVersion' => $me['data']['version'],
    'name' => 'Alice Example',
    'locale' => 'en',
    'timezone' => 'UTC',
]);

// 2. Managed user profile / metadata updates
Identity::updateProfile(
    userId: $subjectId,
    expectedVersion: $profile['data']['version'],
    changes: ['name' => 'Updated Name', 'phone' => '+15550101234'],
    reason: 'Corrected contact phone per support ticket #412',
);

Identity::updateMetadata(
    userId: $subjectId,
    expectedVersion: $metadata['data']['version'],
    changes: ['adminNotes' => 'Priority account', 'tags' => ['priority']],
    reason: 'Tagged account per account manager request',
);

// 3. Access grant & role mutations
Identity::saveAccess([
    'userId' => $subjectId,
    'expectedVersion' => $grantVersion, // 0 for new grant
    'status' => 'active',               // 'active' | 'revoked' | 'pending_provisioning'
    'roles' => [$roleId],
    'allow' => [],
    'deny' => [],
], consumerName: 'default');

Identity::saveRole([
    'key' => 'ops',
    'name' => 'Operations',
    'permissions' => ['orders.read', 'orders.refund'],
    'expectedVersion' => $roleVersion,
], consumerName: 'default');

// 4. Invitations (create, resend, revoke)
Identity::createInvitation([
    'email' => 'partner@example.com',
    'roles' => [$partnerOwnerRoleId],
    'expiresInHours' => 72,
], consumerName: 'partner');

Identity::resendInvitation($invitationId, $expectedVersion, consumerName: 'partner');
Identity::revokeInvitation($invitationId, $expectedVersion, consumerName: 'partner');

// 5. Step-Up & Delegations
Identity::startStepUp([...]);
Identity::redeemStepUp([...]);
Identity::startDelegation([...]);
Identity::redeemDelegation([...]);
Identity::stopDelegation(['delegationId' => $id]);
Identity::authorizeDelegatedOperation([...]);

// Client-authenticated outcome endpoints (`{ input }` without actor token)
Identity::completeDelegatedOperation(['operationId' => $opId, 'outcome' => 'succeeded']);
Identity::delegatedOperationStatus(['operationId' => $opId]);
```

---

## Background Job / M2M Invitations (No Human Session Needed)

Call `POST /api/consumer/v1/service/invitations/{create,read}` with a configured M2M service target from queued jobs or listeners:

```php
$created = Identity::createServiceInvitation('partner-portal', [
    'email' => 'owner@partner.example.com',
    'roleKeys' => ['partner_owner'],
    'expiresInHours' => 72,
]);

$status = Identity::readServiceInvitation('partner-portal', $created['data']['id']);
```

---

## Open Escape Hatches (Full API Freedom)

Call any Identity Platform endpoint directly without waiting for a dedicated wrapper:

```php
// Actor-authenticated Consumer v1 endpoint (`{ token, organizationId?, roleId?, input }`)
Identity::consumerApi('app/future/endpoint', ['key' => 'value'], consumerName: 'default');

// Client-authenticated outcome endpoint (`{ input }`)
Identity::consumerOutcomeApi('delegations/future-outcome', ['key' => 'value']);

// Client-authenticated Consumer Sync v1 endpoint
Identity::syncApi('profiles.list', ['limit' => 50]);
```
