<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Authorization;

use IdentityPlatform\Laravel\Events\AuthenticatedSessionEstablished;
use IdentityPlatform\Laravel\Events\ContextSelected;
use IdentityPlatform\Laravel\Tests\TestCase;
use Illuminate\Support\Facades\Event;

/**
 * Verifies the recommended listener pattern for mapping coarse Identity Platform roles
 * (`admin`, `ops`, `support`, `viewer`) onto a managed subset of local Spatie roles
 * without clobbering app-local roles or direct permissions.
 */
class RoleSyncListenerRecipeTest extends TestCase
{
    public function test_coarse_role_sync_listener_updates_only_managed_roles_without_clobbering_local_roles_or_permissions(): void
    {
        $managedRoleMap = [
            'admin' => 'ip:admin',
            'ops' => 'ip:ops',
            'support' => 'ip:support',
            'viewer' => 'ip:viewer',
        ];

        // Minimal in-memory stand-in mirroring Spatie HasRoles::getRoleNames/assignRole/removeRole + direct permissions
        $localUser = new class
        {
            /** @var list<string> */
            public array $roles = ['ip:viewer', 'warehouse-lead'];

            /** @var list<string> */
            public array $directPermissions = ['orders.export', 'labels.print'];

            public function syncManagedRoles(?string $selectedRoleKey, array $roleMap): void
            {
                if ($selectedRoleKey === null || ! isset($roleMap[$selectedRoleKey])) {
                    return;
                }
                $managedNames = array_values($roleMap);
                $targetRole = $roleMap[$selectedRoleKey];

                // Remove only stale managed IP roles; preserve all app-local roles and direct permissions
                $this->roles = array_values(array_filter(
                    $this->roles,
                    static fn (string $role): bool => ! in_array($role, $managedNames, true) || $role === $targetRole,
                ));
                if (! in_array($targetRole, $this->roles, true)) {
                    $this->roles[] = $targetRole;
                }
            }
        };

        $currentSelectedRole = 'ops';
        $delegated = false;

        $listener = static function (ContextSelected|AuthenticatedSessionEstablished $event) use (&$currentSelectedRole, &$delegated, $localUser, $managedRoleMap): void {
            if ($delegated) {
                return;
            }
            $localUser->syncManagedRoles($currentSelectedRole, $managedRoleMap);
        };

        Event::listen([ContextSelected::class, AuthenticatedSessionEstablished::class], $listener);

        // 1) Switching context to coarse role `ops` replaces `ip:viewer` with `ip:ops`, keeping local role + direct permissions
        Event::dispatch(new ContextSelected('one', 'sub-1', 'org-1', 'role-ops-id', 2));

        self::assertSame(['warehouse-lead', 'ip:ops'], $localUser->roles);
        self::assertSame(['orders.export', 'labels.print'], $localUser->directPermissions);

        // 2) Switching to `admin` replaces `ip:ops` with `ip:admin`, still keeping app-local roles/permissions intact
        $currentSelectedRole = 'admin';
        Event::dispatch(new AuthenticatedSessionEstablished('one', 'sub-1', 3));

        self::assertSame(['warehouse-lead', 'ip:admin'], $localUser->roles);
        self::assertSame(['orders.export', 'labels.print'], $localUser->directPermissions);

        // 3) Delegated session (`selectedRole === null`) must NEVER overwrite the user's roles
        $delegated = true;
        $currentSelectedRole = 'viewer';
        Event::dispatch(new ContextSelected('one', 'sub-1', 'org-1', null, 4));

        self::assertSame(['warehouse-lead', 'ip:admin'], $localUser->roles);
        self::assertSame(['orders.export', 'labels.print'], $localUser->directPermissions);
    }
}
