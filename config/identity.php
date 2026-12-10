<?php

declare(strict_types=1);

$appOrigin = rtrim((string) env('APP_URL', 'http://localhost'), '/');
$appHost = parse_url($appOrigin, PHP_URL_HOST) ?: null;

return [
    /*
    |--------------------------------------------------------------------------
    | Identity Platform Master Switch & Provider Coordinates
    |--------------------------------------------------------------------------
    */
    'enabled' => filter_var(env('IDENTITY_ENABLED', false), FILTER_VALIDATE_BOOL),
    'origin' => rtrim((string) env('IDENTITY_ORIGIN', ''), '/'),
    'application_id' => env('IDENTITY_APPLICATION_ID'),

    /*
    |--------------------------------------------------------------------------
    | Default OIDC Browser Client (Confidential Authorization Code + PKCE)
    |--------------------------------------------------------------------------
    */
    'client_id' => env('IDENTITY_CLIENT_ID'),
    'client_secret' => env('IDENTITY_CLIENT_SECRET'),
    'redirect_uri' => env('IDENTITY_REDIRECT_URI', $appOrigin.'/auth/callback'),
    'logout_redirect_uri' => env('IDENTITY_LOGOUT_REDIRECT_URI', $appOrigin.'/signed-out'),
    'post_login_route' => 'dashboard',
    'login_route' => 'login',
    'post_logout_redirect_route' => null,
    'scopes' => ['openid', 'profile', 'email'],
    'guard' => 'web',
    'clock_skew_seconds' => 10,

    // Session keys that terminate only the local host session on logout (skipping central
    // Identity Platform end-session) and redirect to the mapped URL — e.g. staff impersonation.
    'local_logout_overrides' => [],

    /*
    |--------------------------------------------------------------------------
    | Host Scoping & Optional Per-Host OIDC Consumers
    |--------------------------------------------------------------------------
    |
    | Empty `hosts` enables Identity Platform for all hosts when `enabled` is true.
    | List explicit hosts to restrict, and define per-host overrides under `consumers[<host>]`.
    */
    'hosts' => array_values(array_filter([$appHost])),

    'consumers' => [],

    /*
    |--------------------------------------------------------------------------
    | Local User Resolution, 2-Way Field Sync & Identity Authorization
    |--------------------------------------------------------------------------
    */
    'user_model' => null,
    'users_table' => 'users',
    'migrations' => [
        'enabled' => true,
    ],
    'auto_link_verified_email' => filter_var(env('IDENTITY_AUTO_LINK_EMAIL', true), FILTER_VALIDATE_BOOL),
    'provision_missing_users' => filter_var(env('IDENTITY_PROVISION_MISSING', false), FILTER_VALIDATE_BOOL),

    // Map Identity Platform `consumerSyncProfileSchema` camelCase keys -> local `users` columns.
    'sync_fields' => [
        'name' => 'name',
        'email' => 'email',
    ],

    // Supported locales validated during bulk `profiles.import` pushes.
    'import_locales' => ['en', 'bg'],

    // Cache duration (seconds) for live Identity Platform role/permission introspection.
    'authz_cache_seconds' => (int) env('IDENTITY_AUTHZ_CACHE_SECONDS', 60),
    // Whether non-GET/HEAD writes automatically verify authorization live against Identity Platform.
    'authz_fresh_on_write' => filter_var(env('IDENTITY_AUTHZ_FRESH_ON_WRITE', true), FILTER_VALIDATE_BOOL),
    // Optional grace window (seconds) to reuse a just-fetched snapshot across rapid write bursts (0 = always live once per write request).
    'authz_fresh_window_seconds' => (int) env('IDENTITY_AUTHZ_FRESH_WINDOW_SECONDS', 0),

    /*
    |--------------------------------------------------------------------------
    | Code-Owned Permission Manifests & Core Access Slugs
    |--------------------------------------------------------------------------
    |
    | Supports both JSON and PHP files returning permission definitions.
    | Synced via: `php artisan identity:sync-permissions [--consumer=default] [--dry-run] [--prune]`
    */
    'permissions' => [
        'staff_permission' => 'staff.access',
        'admin_permission' => 'admin.access',
        'sources' => [],
        'consumer_sources' => [],
    ],

    /*
    |--------------------------------------------------------------------------
    | Service-to-Service (M2M) Authentication
    |--------------------------------------------------------------------------
    */
    'resource' => [
        'client_id' => env('IDENTITY_RESOURCE_CLIENT_ID'),
        'client_secret' => env('IDENTITY_RESOURCE_CLIENT_SECRET'),
    ],

    'services' => [],

    /*
    |--------------------------------------------------------------------------
    | Webhooks & HTTP Transport
    |--------------------------------------------------------------------------
    */
    'service_verify_cache_seconds' => (int) env('IDENTITY_SERVICE_VERIFY_CACHE_SECONDS', 15),
    'webhook_secret' => env('IDENTITY_EVENT_SECRET') ?: null,
    'webhook_previous_secret' => env('IDENTITY_EVENT_PREVIOUS_SECRET') ?: null,
    'webhook_auto_sync' => filter_var(env('IDENTITY_WEBHOOK_AUTO_SYNC', true), FILTER_VALIDATE_BOOL),
    'http' => [
        'timeout' => 10,
        'connect_timeout' => 3,
        'authz_timeout' => 5,
        'ca_bundle' => env('IDENTITY_CA_BUNDLE') ?: null,
    ],
];
