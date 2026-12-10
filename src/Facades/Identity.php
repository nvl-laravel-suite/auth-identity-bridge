<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Facades;

use IdentityPlatform\Laravel\IdentityAccess;
use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Support\Facades\Facade;

/**
 * Idiomatic Laravel Facade for Identity Platform.
 *
 * @method static bool isEnabled()
 * @method static bool isEnabledForRequest(\Illuminate\Http\Request $request)
 * @method static array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string} consumer(?\Illuminate\Http\Request $request = null)
 * @method static array{name: string, application_id: string, client_id: string, client_secret: string, redirect_uri: string, logout_redirect_uri: string, post_login_route: string, login_route: string} consumerByName(string $name = 'default')
 * @method static array{applications: string, profile: string, security: string, sessions: string}|null accountUrls()
 * @method static array{people: string, applications: string, audit: string}|null adminUrls()
 * @method static IdentityAccess access()
 * @method static IdentityUserSync sync()
 * @method static PendingRequest service(string $service, list<string> $scopes = [])
 * @method static array<string, mixed> selfRead(?string $accessToken = null)
 * @method static array<string, mixed> selfUpdateProfile(array<string, mixed> $input, ?string $accessToken = null)
 * @method static array<string, mixed> queryUsers(array<string, mixed> $input = [], ?string $accessToken = null)
 * @method static array<string, mixed> readUser(string $userId, ?string $accessToken = null)
 * @method static array<string, mixed> getProfile(string $userId, ?string $accessToken = null)
 * @method static array<string, mixed> updateProfile(string $userId, int $expectedVersion, array<string, mixed> $changes, string $reason, ?string $idempotencyKey = null, ?string $accessToken = null)
 * @method static array<string, mixed> getMetadata(string $userId, ?string $accessToken = null)
 * @method static array<string, mixed> updateMetadata(string $userId, int $expectedVersion, array<string, mixed> $changes, string $reason, ?string $idempotencyKey = null, ?string $accessToken = null)
 * @method static array<string, mixed> sendUserRecovery(string $userId, string $reason, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> sendUserVerification(string $userId, ?string $reason = null, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> requestUserEmailChange(string $userId, string $newEmail, int $expectedVersion, string $reason, ?string $returnTo = null, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> readAccess(string $userId, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> saveAccess(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> listRoles(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> roleOptions(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> permissionOptions(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> saveRole(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> listInvitations(array<string, mixed> $input = [], ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> readInvitation(string $invitationId, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> createInvitation(array<string, mixed> $input, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> resendInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> revokeInvitation(string $invitationId, int $expectedVersion, ?string $idempotencyKey = null, ?string $accessToken = null, ?string $consumerName = null)
 * @method static array<string, mixed> createServiceInvitation(string $service, array<string, mixed> $input, list<string> $scopes = [])
 * @method static array<string, mixed> readServiceInvitation(string $service, string $invitationId, list<string> $scopes = [])
 * @method static \Generator<int, array<string, mixed>> paginateConsumer(string $endpoint, array<string, mixed> $input = [], ?string $accessToken = null)
 * @method static array<string, mixed> consumerApi(string $endpoint, array<string, mixed> $input = [], ?string $accessToken = null, ?string $organizationId = null, ?string $roleId = null, ?string $consumerName = null)
 * @method static array<string, mixed> consumerOutcomeApi(string $endpoint, array<string, mixed> $input)
 * @method static array<string, mixed> syncApi(string $operation, array<string, mixed> $payload = [])
 * @method static array<string, mixed> readSyncProfiles(string|list<string> $subjects)
 * @method static array<string, mixed> readSyncProfile(string $subject)
 * @method static array<string, mixed> listSyncProfiles(?string $cursor = null, int $limit = 100)
 * @method static array<string, mixed> importUsers(list<array<string, mixed>> $users)
 * @method static array<string, mixed> syncPermissions(list<array{key: string, description: string, displayName?: ?string, group?: ?string}> $permissions, bool $prune = false, bool $dryRun = false, ?string $consumerName = null)
 *
 * @api
 *
 * @see IdentityClient
 */
final class Identity extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return IdentityClient::class;
    }
}
