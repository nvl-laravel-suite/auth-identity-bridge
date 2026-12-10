<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Concerns;

/**
 * Lightweight Identity Platform access helpers directly on an Eloquent User model.
 *
 * Reads cached `identity_roles` and `identity_permissions` JSON columns (synced from
 * Identity Platform on login/refresh) with zero Spatie dependency and zero extra tables.
 *
 * @api
 */
trait HasIdentity
{
    /** @return list<string> */
    public function identityRoles(): array
    {
        $roles = $this->getAttribute('identity_roles');

        return is_array($roles) ? array_values(array_filter($roles, 'is_string')) : [];
    }

    /** @return list<string> */
    public function identityPermissions(): array
    {
        $permissions = $this->getAttribute('identity_permissions');

        return is_array($permissions) ? array_values(array_filter($permissions, 'is_string')) : [];
    }

    /**
     * @param  string|list<string>  $roles
     */
    public function hasIdentityRole(string|array $roles): bool
    {
        $expected = is_array($roles) ? $roles : [$roles];

        return array_intersect($expected, $this->identityRoles()) !== [];
    }

    /**
     * @param  string|list<string>  $permissions
     */
    public function hasIdentityPermission(string|array $permissions): bool
    {
        $expected = is_array($permissions) ? $permissions : [$permissions];

        return array_intersect($expected, $this->identityPermissions()) !== [];
    }

    public function isIdentityStaff(): bool
    {
        $permission = config('identity.permissions.staff_permission', 'staff.access');

        return $this->hasIdentityPermission(is_string($permission) ? $permission : 'staff.access');
    }

    public function isIdentityAdmin(): bool
    {
        $permission = config('identity.permissions.admin_permission', 'admin.access');

        return $this->hasIdentityPermission(is_string($permission) ? $permission : 'admin.access');
    }
}
