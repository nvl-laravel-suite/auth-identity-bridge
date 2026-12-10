<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Fixtures;

use IdentityPlatform\Laravel\Concerns\HasIdentity;
use Illuminate\Foundation\Auth\User as Authenticatable;

final class TestUser extends Authenticatable
{
    use HasIdentity;

    protected $table = 'users';

    protected $guarded = [];

    protected function casts(): array
    {
        return [
            'active' => 'boolean',
            'email_verified_at' => 'datetime',
            'identity_roles' => 'array',
            'identity_permissions' => 'array',
            'identity_synced_at' => 'datetime',
        ];
    }
}
