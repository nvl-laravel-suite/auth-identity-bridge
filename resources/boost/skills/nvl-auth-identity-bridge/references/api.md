# Public API: nvl/auth-identity-bridge

Generated from the package public contract. Use this reference to confirm fully qualified names, parameter order, defaults, native array shapes and return types. Read [usage](usage.md) for policy and operation semantics; declarations alone never grant authority.

Search for the relevant fully qualified service or contract and read only its matching symbol sections; this is a lookup catalog, not an instruction to load every declaration. `resolved` annotations expand imported aliases and domain type shapes. Framework inheritance and host-authored extensions remain outside this package contract.

## Symbols

- `IdentityPlatform\Laravel\Concerns\HasIdentity`
- `IdentityPlatform\Laravel\Events\IdentityEventReceived`
- `IdentityPlatform\Laravel\Facades\Identity`
- `IdentityPlatform\Laravel\IdentityAccess`
- `IdentityPlatform\Laravel\IdentityClient`
- `IdentityPlatform\Laravel\IdentityPermissionCatalog`
- `IdentityPlatform\Laravel\IdentityServiceAuth`
- `IdentityPlatform\Laravel\IdentityUserSync`
- `IdentityPlatform\Laravel\Routes\IdentityRoutes`

## IdentityPlatform\Laravel\Concerns\HasIdentity

```text
trait IdentityPlatform\Laravel\Concerns\HasIdentity
public function hasIdentityPermission(string|array $permissions): bool
@param (string | list<string>) $permissions
public function hasIdentityRole(string|array $roles): bool
@param (string | list<string>) $roles
public function identityPermissions(): array
@return list<string>
public function identityRoles(): array
@return list<string>
public function isIdentityAdmin(): bool
public function isIdentityStaff(): bool
```

## IdentityPlatform\Laravel\Events\IdentityEventReceived

```text
final readonly class IdentityPlatform\Laravel\Events\IdentityEventReceived
public function __construct(string $type, array $payload): mixed
@param array<string, mixed> $payload
public readonly array $payload
@param array<string, mixed> $payload
public readonly string $type
```

## IdentityPlatform\Laravel\Facades\Identity

```text
final class IdentityPlatform\Laravel\Facades\Identity extends Illuminate\Support\Facades\Facade
@method static IdentityAccess access()
resolved @method static IdentityPlatform\Laravel\IdentityAccess access()
@method static (array{applications: string, profile: string, security: string, sessions: string} | null) accountUrls()
@method static (array{people: string, applications: string, audit: string} | null) adminUrls()
@method static array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string} consumer(?\Illuminate\Http\Request $request = null)
resolved @method static array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string} consumer(?Illuminate\Http\Request $request = null)
@method static array<string, mixed> consumerApi(string $endpoint, array<string, mixed> $input = [], ?string $accessToken = null, ?string $organizationId = null, ?string $roleId = null, ?string $consumerName = null)
@method static array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string} consumerByName(string $name = 'default')
@method static array<string, mixed> consumerOutcomeApi(string $endpoint, array<string, mixed> $input)
@method static array<string, mixed> createInvitation(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> createServiceInvitation(string $service, array<string, mixed> $input, list<string> $scopes = [])
@method static array<string, mixed> getMetadata(string $userId, ?string $accessToken = null)
@method static array<string, mixed> getProfile(string $userId, ?string $accessToken = null)
@method static array<string, mixed> importUsers(list<array<string, mixed>> $users)
@method static bool isEnabled()
@method static bool isEnabledForRequest(\Illuminate\Http\Request $request)
resolved @method static bool isEnabledForRequest(Illuminate\Http\Request $request)
@method static array<string, mixed> listInvitations(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> listRoles(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> listSyncProfiles(?string $cursor = null, int $limit = 100)
@method static \Generator<int, array<string, mixed>> paginateConsumer(string $endpoint, array<string, mixed> $input = [], ?string $accessToken = null)
resolved @method static Generator<int, array<string, mixed>> paginateConsumer(string $endpoint, array<string, mixed> $input = [], ?string $accessToken = null)
@method static array<string, mixed> permissionOptions(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> queryUsers(array<string, mixed> $input = [], ?string $accessToken = null)
@method static array<string, mixed> readAccess(string $userId, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> readInvitation(string $invitationId, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> readServiceInvitation(string $service, string $invitationId, list<string> $scopes = [])
@method static array<string, mixed> readSyncProfile(string $subject)
@method static array<string, mixed> readSyncProfiles((string | list<string>) $subjects)
@method static array<string, mixed> readUser(string $userId, ?string $accessToken = null)
@method static array<string, mixed> requestUserEmailChange(string $userId, string $newEmail, int $expectedVersion, string $reason, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> resendInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> revokeInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> roleOptions(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> saveAccess(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> saveRole(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> selfRead(?string $accessToken = null)
@method static array<string, mixed> selfUpdateProfile(array<string, mixed> $input, ?string $accessToken = null)
@method static array<string, mixed> sendUserRecovery(string $userId, string $reason, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
@method static array<string, mixed> sendUserVerification(string $userId, ?string $reason = null, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
@method static PendingRequest service(string $service, list<string> $scopes = [])
resolved @method static Illuminate\Http\Client\PendingRequest service(string $service, list<string> $scopes = [])
@method static IdentityUserSync sync()
resolved @method static IdentityPlatform\Laravel\IdentityUserSync sync()
@method static array<string, mixed> syncApi(string $operation, array<string, mixed> $payload = [])
@method static array<string, mixed> syncPermissions(list<array{key: string, description: string, displayName?: ?string, group?: ?string}> $permissions, bool $prune = false, bool $dryRun = false, ?string $consumerName = null)
@method static array<string, mixed> updateMetadata(string $userId, int $expectedVersion, array<string, mixed> $changes, string $reason, ?string $idempotencyKey = null, ?string $accessToken = null)
@method static array<string, mixed> updateProfile(string $userId, int $expectedVersion, array<string, mixed> $changes, string $reason, ?string $idempotencyKey = null, ?string $accessToken = null)
```

## IdentityPlatform\Laravel\IdentityAccess

```text
final class IdentityPlatform\Laravel\IdentityAccess
public function __construct(IdentityPlatform\Laravel\IdentityClient $client): mixed
public function accessToken(bool $forceRefresh=false): ?string
public function authorize(string|array $permissions, Illuminate\Contracts\Auth\Authenticatable|null|false $user=false, bool $fresh=false): void
@param (string | list<string>) $permissions
@throws AuthorizationException
resolved @throws Illuminate\Auth\Access\AuthorizationException
public function authorizeAdmin(Illuminate\Contracts\Auth\Authenticatable|null|false $user=false, bool $fresh=false): void
@throws AuthorizationException
resolved @throws Illuminate\Auth\Access\AuthorizationException
public function authorizeStaff(Illuminate\Contracts\Auth\Authenticatable|null|false $user=false, bool $fresh=false): void
@throws AuthorizationException
resolved @throws Illuminate\Auth\Access\AuthorizationException
public function expiredSessionResponse(Illuminate\Http\Request $request): ?Symfony\Component\HttpFoundation\Response
public function forgetRequestSnapshot(): void
public function hasPermission(string|array $permissions, bool $fresh=false, Illuminate\Contracts\Auth\Authenticatable|null|false $user=false): bool
@param (string | list<string>) $permissions
public function hasRole(string|array $roles, bool $fresh=false, Illuminate\Contracts\Auth\Authenticatable|null|false $user=false): bool
@param (string | list<string>) $roles
public function invalidateSubject(string $subject): void
public function isAdmin(Illuminate\Contracts\Auth\Authenticatable|null|false $user=false, bool $fresh=false): bool
public function isSessionExpired(): bool
public function isStaff(Illuminate\Contracts\Auth\Authenticatable|null|false $user=false, bool $fresh=false): bool
public function organizationId(Illuminate\Contracts\Auth\Authenticatable|null|false $user=false): ?string
public function permissions(bool $fresh=false, Illuminate\Contracts\Auth\Authenticatable|null|false $user=false): array
@return list<string>
public function roles(bool $fresh=false, Illuminate\Contracts\Auth\Authenticatable|null|false $user=false): array
@return list<string>
public function selectedRoleId(): ?string
public function shouldRefreshForRequest(Illuminate\Http\Request $request): bool
public function snapshot(bool $fresh=false): ?array
@return (array{roles: list<string>, permissions: list<string>, organization_id: ?string, role_id: ?string, selection: array<string, string>, expires_at: int, fetched_at: float} | null)
public function storeSnapshot(array $snapshot, array $selection=[], ?Illuminate\Contracts\Auth\Authenticatable $user=null): array
@param array<string, mixed> $snapshot
@param array{organizationId?: string, roleId?: string} $selection
@return array{roles: list<string>, permissions: list<string>, organization_id: ?string, role_id: ?string, selection: array<string, string>, expires_at: int, fetched_at: float}
public function switchContext(array $selection): array
@param array{organizationId?: string, roleId?: string} $selection
@return array{roles: list<string>, permissions: list<string>, organization_id: ?string, role_id: ?string, selection: array<string, string>, expires_at: int, fetched_at: float}
public function syncUserColumns(Illuminate\Contracts\Auth\Authenticatable $user, array $normalized): void
@param array{roles: list<string>, permissions: list<string>, organization_id: ?string} $normalized
```

## IdentityPlatform\Laravel\IdentityClient

```text
final class IdentityPlatform\Laravel\IdentityClient
public function access(): IdentityPlatform\Laravel\IdentityAccess
public function accountUrls(): ?array
@return (array{applications: string, profile: string, security: string, sessions: string} | null)
public function adminUrls(): ?array
@return (array{people: string, applications: string, audit: string} | null)
public function applicationId(?Illuminate\Http\Request $request=null): string
public function authorizationUrl(string $state, string $nonce, string $codeChallenge, ?Illuminate\Http\Request $request=null): string
public function authorizeDelegatedOperation(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function checkDelegation(array $input=[], #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function completeDelegatedOperation(array $input): array
@param array<string, mixed> $input
@return array<string, mixed>
public function consumer(?Illuminate\Http\Request $request=null): array
@return array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string}
public function consumerApi(string $endpoint, array $input=[], #[SensitiveParameter()] ?string $accessToken=null, ?string $organizationId=null, ?string $roleId=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function consumerByName(string $name="default"): array
@return array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string}
public function consumerOutcomeApi(string $endpoint, array $input): array
@param array<string, mixed> $input
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function contexts(#[SensitiveParameter()] ?string $accessToken=null): array
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function createInvitation(array $input, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function createServiceInvitation(string $service, array $input, array $scopes=[]): array
@param string $service
@param array<string, mixed> $input
@param list<string> $scopes
@return array<string, mixed>
public function delegatedOperationStatus(array $input): array
@param array<string, mixed> $input
@return array<string, mixed>
public function delegationOptions(array $input=[], #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function endSessionUrl(#[SensitiveParameter()] ?string $idTokenHint=null, ?string $state=null, ?Illuminate\Http\Request $request=null): string
public function exchangeCode(#[SensitiveParameter()] string $code, #[SensitiveParameter()] string $codeVerifier, ?Illuminate\Http\Request $request=null): array
@return array{access_token: string, id_token: string, token_type?: string, expires_in?: int, refresh_token?: string}
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function getMetadata(string $userId, #[SensitiveParameter()] ?string $accessToken=null): array
@return array<string, mixed>
public function getProfile(string $userId, #[SensitiveParameter()] ?string $accessToken=null): array
@return array<string, mixed>
public function http(): Illuminate\Http\Client\PendingRequest
public function importUsers(array $users): array
@param list<array<string, mixed>> $users
@return array<string, mixed>
public function isEnabled(): bool
public function isEnabledForRequest(Illuminate\Http\Request $request): bool
public function issuer(): string
public function listInvitations(array $input=[], #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function listRoles(array $input=[], #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function listSyncProfiles(?string $cursor=null, int $limit=100): array
@return array<string, mixed>
public function operationStatus(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function origin(): string
public function paginateConsumer(string $endpoint, array $input=[], #[SensitiveParameter()] ?string $accessToken=null): Generator
@param array<string, mixed> $input
@return \Generator<int, array<string, mixed>>
resolved @return Generator<int, array<string, mixed>>
public function permissionOptions(array $input=[], #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function queryUsers(array $input=[], #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function readAccess(string $userId, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function readInvitation(string $invitationId, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function readServiceInvitation(string $service, string $invitationId, array $scopes=[]): array
@param list<string> $scopes
@return array<string, mixed>
public function readSyncProfile(string $subject): array
@return array<string, mixed>
public function readSyncProfiles(string|array $subjects): array
@param (string | list<string>) $subjects
@return array<string, mixed>
public function readUser(string $userId, #[SensitiveParameter()] ?string $accessToken=null): array
@return array<string, mixed>
public function redeemDelegation(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function redeemStepUp(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function refreshToken(#[SensitiveParameter()] string $refreshToken, ?Illuminate\Http\Request $request=null): array
@return array{access_token: string, token_type?: string, expires_in?: int, refresh_token?: string, id_token?: string}
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function requestUserEmailChange(string $userId, string $newEmail, int $expectedVersion, string $reason, ?string $returnTo=null, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function resendInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function revokeInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function roleOptions(array $input=[], #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function saveAccess(array $input, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function saveRole(array $input, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function selfRead(#[SensitiveParameter()] ?string $accessToken=null): array
@return array<string, mixed>
public function selfUpdateProfile(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function sendUserRecovery(string $userId, string $reason, ?string $returnTo=null, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function sendUserVerification(string $userId, ?string $reason=null, ?string $returnTo=null, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null, ?string $consumerName=null): array
@return array<string, mixed>
public function service(string $service, array $scopes=[]): Illuminate\Http\Client\PendingRequest
@param list<string> $scopes
public function snapshot(#[SensitiveParameter()] ?string $accessToken=null, array $selection=[]): array
@param array{organizationId?: string, roleId?: string} $selection
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function startDelegation(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function startStepUp(array $input, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function stopDelegation(array $input=[], #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $input
@return array<string, mixed>
public function sync(): IdentityPlatform\Laravel\IdentityUserSync
public function syncApi(string $operation, array $payload=[]): array
@param array<string, mixed> $payload
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function syncPermissions(array $permissions, bool $prune=false, bool $dryRun=false, ?string $consumerName=null): array
@param list<array{key: string, description: string, displayName?: ?string, group?: ?string}> $permissions
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function updateMetadata(string $userId, int $expectedVersion, array $changes, string $reason, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $changes
@return array<string, mixed>
public function updateProfile(string $userId, int $expectedVersion, array $changes, string $reason, ?string $idempotencyKey=null, #[SensitiveParameter()] ?string $accessToken=null): array
@param array<string, mixed> $changes
@return array<string, mixed>
public function userinfo(#[SensitiveParameter()] string $accessToken): array
@return array<string, mixed>
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function verifyJwt(#[SensitiveParameter()] string $jwt, ?string $expectedNonce=null, bool $requireApplicationClaim=true, ?Illuminate\Http\Request $request=null): array
@return array<string, mixed>
```

## IdentityPlatform\Laravel\IdentityPermissionCatalog

```text
final class IdentityPlatform\Laravel\IdentityPermissionCatalog
public function collect(string $consumer="default"): array
@return list<array{key: string, description: string, displayName: ?string, group: ?string}>
```

## IdentityPlatform\Laravel\IdentityServiceAuth

```text
final class IdentityPlatform\Laravel\IdentityServiceAuth
public function __construct(IdentityPlatform\Laravel\IdentityClient $client): mixed
public function audience(?string $applicationId=null): string
public function http(string $service, array $scopes=[]): Illuminate\Http\Client\PendingRequest
@param list<string> $scopes
public function token(string $service, array $scopes=[]): string
@param list<string> $scopes
@throws RequestException
resolved @throws Illuminate\Http\Client\RequestException
public function verify(#[SensitiveParameter()] string $bearerToken, array $requiredPermissions=[], bool $fresh=true): array
@param list<string> $requiredPermissions
@return array<string, mixed>
```

## IdentityPlatform\Laravel\IdentityUserSync

```text
final class IdentityPlatform\Laravel\IdentityUserSync
public function __construct(IdentityPlatform\Laravel\IdentityClient $client): mixed
public function applyAuthorizationSnapshot(Illuminate\Database\Eloquent\Model $user, array $snapshot): Illuminate\Database\Eloquent\Model
@param array<string, mixed> $snapshot
public function findBySubject(string $subject): ?Illuminate\Database\Eloquent\Model
public function importUsers(iterable $users): array
@param iterable<int, Model> $users
resolved @param iterable<int, Illuminate\Database\Eloquent\Model> $users
@return array<string, mixed>
public function pullOrProvisionBySubject(string $subject, ?string $fallbackEmail=null, ?string $fallbackName=null): Illuminate\Database\Eloquent\Model
public function pullUser(Illuminate\Database\Eloquent\Model $user): Illuminate\Database\Eloquent\Model
public function reconcileAll(int $pageSize=100): array
@return array{synced: int, linked: int, skipped: int}
public function resolveForLogin(array $claims, ?array $userinfo=null, ?array $snapshot=null): Illuminate\Database\Eloquent\Model&Illuminate\Contracts\Auth\Authenticatable
@param array<string, mixed> $claims
@param (array<string, mixed> | null) $userinfo
@param (array<string, mixed> | null) $snapshot
public function userModelClass(): string
@return class-string<(Model & Authenticatable)>
resolved @return class-string<(Illuminate\Database\Eloquent\Model & Illuminate\Contracts\Auth\Authenticatable)>
```

## IdentityPlatform\Laravel\Routes\IdentityRoutes

```text
final class IdentityPlatform\Laravel\Routes\IdentityRoutes
public static function delegation(string $namePrefix="identity.delegation."): void
public static function oidc(string $namePrefix="identity."): void
public static function session(): void
public static function webhooks(string $namePrefix="identity."): void
```
