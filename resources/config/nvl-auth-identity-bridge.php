<?php

declare(strict_types=1);

return [
    'enabled' => (bool) env('NVL_AUTH_IDENTITY_BRIDGE_ENABLED', false),
    'migrations' => [
        'enabled' => (bool) env('NVL_AUTH_IDENTITY_BRIDGE_MIGRATIONS_ENABLED', true),
    ],
];
