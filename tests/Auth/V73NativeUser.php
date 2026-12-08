<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Auth;

use Illuminate\Foundation\Auth\User;

final class V73NativeUser extends User
{
    protected $table = 'v73_native_users';

    protected $guarded = [];

    protected $casts = [
        'email_verified_at' => 'datetime',
    ];
}
