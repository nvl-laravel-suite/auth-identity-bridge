<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Authorization\IdentityAccess;
use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Facades\Identity as IdentityFacade;
use IdentityPlatform\Laravel\Identity;
use IdentityPlatform\Laravel\Support\ConsumerGraph;
use IdentityPlatform\Laravel\Support\ConsumerRegistry;
use IdentityPlatform\Laravel\Support\ContainerInstances;
use IdentityPlatform\Laravel\Tests\EnabledBridgeTestCase;
use Illuminate\Http\Request;
use Illuminate\Session\SessionManager as LaravelSessionManager;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Facade;
use Illuminate\Support\Facades\Route;

uses(EnabledBridgeTestCase::class);

beforeEach(function (): void {
    $base = config('identity.consumers.one');

    $admin = $base;
    $admin['app_origin'] = 'https://giftcometrue.test';
    $admin['browser']['client_id'] = 'web-admin';
    $admin['browser']['redirect_uri'] = 'https://giftcometrue.test/auth/callback';
    $admin['browser']['post_logout_redirect_uri'] = 'https://giftcometrue.test/signed-out';
    $admin['session']['cookie'] = '__Host-admin';
    $admin['routes']['guard'] = 'identity_admin';
    $admin['routes']['event_uri'] = 'https://giftcometrue.test/identity/events';
    $admin['routes']['backchannel_logout_uri'] = 'https://giftcometrue.test/auth/backchannel-logout';
    $admin['users']['identity_projection_writer'] = 'admin';

    $vendor = $admin;
    $vendor['app_origin'] = 'https://vendors.giftcometrue.test';
    $vendor['browser']['client_id'] = 'web-vendor';
    $vendor['browser']['redirect_uri'] = 'https://vendors.giftcometrue.test/auth/callback';
    $vendor['browser']['post_logout_redirect_uri'] = 'https://vendors.giftcometrue.test/signed-out';
    $vendor['session']['cookie'] = '__Host-vendor';
    $vendor['routes']['guard'] = 'identity_vendor';
    $vendor['routes']['event_uri'] = 'https://vendors.giftcometrue.test/identity/events';
    $vendor['routes']['backchannel_logout_uri'] = 'https://vendors.giftcometrue.test/auth/backchannel-logout';

    config([
        'session.driver' => 'array',
        'session.cookie' => 'host_session',
        'identity' => [
            'default_consumer' => 'admin',
            'connection' => null,
            'consumers' => [
                'admin' => $admin,
                'vendor' => $vendor,
            ],
            'service_targets' => [],
            'passthrough' => [
                'origins' => [],
                'paths' => [],
            ],
        ],
    ]);

    $this->app->forgetInstance(ConsumerGraph::class);
    $this->app->forgetInstance(ConsumerRegistry::class);
    $this->app->forgetInstance(Identity::class);
    $this->app->forgetInstance('session');
    $this->app->forgetInstance('session.store');
    Facade::clearResolvedInstance('session');
    Facade::clearResolvedInstance(IdentityAccess::class);
    $this->app->instance('session', new LaravelSessionManager($this->app));
});

/** @param array{origins: list<string>, paths: list<array{origin: string, prefix: string}>} $passthrough */
function applyPassthrough(array $passthrough): void
{
    config(['identity.passthrough' => $passthrough]);
    app()->forgetInstance(ConsumerRegistry::class);
    app()->forgetInstance(Identity::class);
}

it('rejects unmatched origins with 404 unknown_consumer_route when passthrough is empty', function (): void {
    Route::middleware('web')->get('/scan', fn () => response()->json(['ok' => true]));

    $this->getJson('https://qr.giftcometrue.test/scan')
        ->assertStatus(404)
        ->assertJsonPath('error', 'unknown_consumer_route');
});

it('passes configured passthrough origins through untouched with host session and no Identity authority', function (): void {
    applyPassthrough([
        'origins' => ['https://qr.giftcometrue.test'],
        'paths' => [],
    ]);

    Route::middleware('web')->get('/scan', function (Request $request) {
        $request->session()->put('host_marker', 'preserved');

        return response()->json([
            'consumer' => $request->attributes->get('identity.consumer'),
            'graph_bound' => array_key_exists(ConsumerGraph::class, ContainerInstances::all(app())),
            'session_cookie' => config('session.cookie'),
            'host_marker' => $request->session()->get('host_marker'),
        ]);
    });

    $response = $this->getJson('https://qr.giftcometrue.test/scan');

    $response->assertOk()
        ->assertExactJson([
            'consumer' => null,
            'graph_bound' => false,
            'session_cookie' => 'host_session',
            'host_marker' => 'preserved',
        ]);

    $cookieNames = array_map(static fn ($cookie): string => $cookie->getName(), $response->headers->getCookies());
    expect($cookieNames)->toContain('host_session')
        ->and($cookieNames)->not->toContain('__Host-admin')
        ->and($cookieNames)->not->toContain('__Host-vendor');
});

it('matches passthrough paths on exact and child segments without matching lookalike prefixes', function (): void {
    applyPassthrough([
        'origins' => [],
        'paths' => [
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/up'],
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/shopify/webhook'],
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/api/v1/storefront'],
        ],
    ]);

    $handler = fn (Request $request) => response()->json([
        'consumer' => $request->attributes->get('identity.consumer'),
        'graph_bound' => array_key_exists(ConsumerGraph::class, ContainerInstances::all(app())),
        'session_cookie' => config('session.cookie'),
    ]);

    Route::middleware('web')->get('/up', $handler);
    Route::middleware('web')->get('/up/check', $handler);
    Route::middleware('web')->get('/uploads', $handler);
    Route::middleware('web')->post('/shopify/webhook/orders', $handler);
    Route::middleware('web')->post('/shopify/webhooks-other', $handler);
    Route::middleware('web')->get('/api/v1/storefront/customer', $handler);

    foreach (['https://giftcometrue.test/up', 'https://giftcometrue.test/up/check', 'https://giftcometrue.test/api/v1/storefront/customer'] as $url) {
        $this->getJson($url)->assertOk()->assertExactJson([
            'consumer' => null,
            'graph_bound' => false,
            'session_cookie' => 'host_session',
        ]);
    }

    $this->postJson('https://giftcometrue.test/shopify/webhook/orders')->assertOk()->assertExactJson([
        'consumer' => null,
        'graph_bound' => false,
        'session_cookie' => 'host_session',
    ]);

    $this->getJson('https://giftcometrue.test/uploads')->assertOk()->assertExactJson([
        'consumer' => 'admin',
        'graph_bound' => true,
        'session_cookie' => '__Host-admin',
    ]);

    $this->postJson('https://giftcometrue.test/shopify/webhooks-other')->assertOk()->assertExactJson([
        'consumer' => 'admin',
        'graph_bound' => true,
        'session_cookie' => '__Host-admin',
    ]);

    $this->getJson('http://giftcometrue.test/up')->assertStatus(404)->assertJsonPath('error', 'unknown_consumer_route');
    $this->getJson('https://vendors.giftcometrue.test/up')->assertOk()->assertJsonPath('consumer', 'vendor');
});

it('fails closed with consumer_selection_required when Identity services are called inside a passthrough route', function (): void {
    applyPassthrough([
        'origins' => ['https://qr.giftcometrue.test'],
        'paths' => [
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/up'],
        ],
    ]);

    Route::middleware('web')->get('/probe-browser', function () {
        IdentityFacade::browser();

        return response()->json(['unexpected' => true]);
    });

    Route::middleware('web')->get('/up/probe-access', function () {
        app(IdentityAccess::class)->user();

        return response()->json(['unexpected' => true]);
    });

    $this->getJson('https://qr.giftcometrue.test/probe-browser')
        ->assertStatus(503)
        ->assertJsonPath('error', 'consumer_selection_required');

    $this->getJson('https://giftcometrue.test/up/probe-access')
        ->assertStatus(503)
        ->assertJsonPath('error', 'consumer_selection_required');

    // Framework listeners (e.g. Telescope/Sentry in terminate()) resolve the Auth guard after SelectConsumer exits;
    // the guard must return null instead of throwing consumer_selection_required after headers are sent.
    expect(Auth::guard('web')->user())->toBeNull();
});

it('never allows passthrough to bypass a route with an explicit identity_consumer default', function (): void {
    applyPassthrough([
        'origins' => ['https://qr.giftcometrue.test'],
        'paths' => [
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/api/v1/storefront'],
        ],
    ]);

    Route::get('/api/v1/storefront/bound', function (Request $request) {
        return response()->json(['consumer' => $request->attributes->get('identity.consumer')]);
    })->defaults('identity_consumer', 'admin')->defaults('identity_stateless', true);

    Route::get('/qr-bound', function (Request $request) {
        return response()->json(['consumer' => $request->attributes->get('identity.consumer')]);
    })->defaults('identity_consumer', 'admin')->defaults('identity_stateless', true);

    $this->getJson('https://giftcometrue.test/api/v1/storefront/bound')
        ->assertOk()
        ->assertExactJson(['consumer' => 'admin']);

    $this->getJson('https://qr.giftcometrue.test/qr-bound')
        ->assertStatus(404)
        ->assertJsonPath('error', 'unknown_consumer_route');
});

it('rejects invalid passthrough configuration and overlaps with registered consumers', function (array $passthrough): void {
    $definition = config('identity');
    $definition['passthrough'] = $passthrough;

    expect(fn () => new ConsumerRegistry($definition, 'sqlite', ['sqlite'], ['identity_tests'], ['identity_tests']))
        ->toThrow(IdentityException::class, 'invalid_identity_configuration');
})->with([
    'origin colliding with consumer app_origin' => [[
        'origins' => ['https://giftcometrue.test'],
        'paths' => [],
    ]],
    'origin colliding with consumer app_origin case and explicit port' => [[
        'origins' => ['https://GIFTCOMETRUE.TEST:443'],
        'paths' => [],
    ]],
    'duplicate passthrough origins' => [[
        'origins' => ['https://qr.test', 'https://QR.TEST:443'],
        'paths' => [],
    ]],
    'non-https passthrough origin' => [[
        'origins' => ['http://qr.test'],
        'paths' => [],
    ]],
    'root path prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/']],
    ]],
    'trailing slash path prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/up/']],
    ]],
    'traversal segment in path prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/up/../secret']],
    ]],
    'double slash in path prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/up//health']],
    ]],
    'duplicate passthrough path' => [[
        'origins' => [],
        'paths' => [
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/up'],
            ['origin' => 'https://GIFTCOMETRUE.TEST:443', 'prefix' => '/up'],
        ],
    ]],
    'overlapping /auth namespace' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/auth']],
    ]],
    'overlapping /auth child route' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/auth/custom']],
    ]],
    'overlapping redirect_uri' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/auth/callback']],
    ]],
    'overlapping post_logout_redirect_uri' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/signed-out']],
    ]],
    'overlapping event_uri exact' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/identity/events']],
    ]],
    'overlapping event_uri parent prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/identity']],
    ]],
    'overlapping event_uri child prefix' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/identity/events/v2']],
    ]],
    'overlapping backchannel_logout_uri' => [[
        'origins' => [],
        'paths' => [['origin' => 'https://giftcometrue.test', 'prefix' => '/auth/backchannel-logout']],
    ]],
    'unexpected passthrough keys' => [[
        'origins' => [],
        'paths' => [],
        'extra' => [],
    ]],
]);

it('reports non-sensitive passthrough summary counts in doctor json output', function (): void {
    $uuid = '01955c6e-9f40-7b31-9a10-222222222222';
    config([
        'identity.consumers.admin.application_id' => $uuid,
        'identity.consumers.vendor.application_id' => $uuid,
    ]);
    applyPassthrough([
        'origins' => ['https://qr.giftcometrue.test', 'https://links.giftcometrue.test'],
        'paths' => [
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/up'],
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/shopify/webhook'],
            ['origin' => 'https://giftcometrue.test', 'prefix' => '/api/v1/storefront'],
        ],
    ]);

    $this->artisan('nvl:auth-identity-bridge:doctor', ['--format' => 'json', '--strict' => true])
        ->expectsOutput('{"enabled":true,"valid":true,"code":"configured","consumers":2,"passthrough_origins":2,"passthrough_paths":3}')
        ->assertSuccessful();
});
