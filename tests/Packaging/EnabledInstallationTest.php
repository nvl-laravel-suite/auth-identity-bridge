<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\Identity;
use IdentityPlatform\Laravel\IdentityServiceProvider;
use IdentityPlatform\Laravel\Models\IdentityProjectionOwner;
use IdentityPlatform\Laravel\Support\ConsumerRegistry;
use IdentityPlatform\Laravel\Tests\EnabledBridgeTestCase;
use IdentityPlatform\Laravel\Tests\UsesSelectedDatabase;

uses(EnabledBridgeTestCase::class, UsesSelectedDatabase::class);

it('activates the original bound consumer only after explicit bridge opt-in', function (): void {
    expect($this->app->getLoadedProviders()[IdentityServiceProvider::class] ?? false)->toBeTrue()
        ->and(app(ConsumerRegistry::class)->names())->toContain('one')
        ->and(app(Identity::class)->consumer('one')->context->name())->toBe('one');
});

it('warns about stored ownership pinned to a binding no configured consumer has and fails only under strict', function (): void {
    $current = app(ConsumerRegistry::class)->get('one')->bindingHash();
    IdentityProjectionOwner::query()->create(['id' => hash('sha256', 'current'), 'kind' => 'common', 'writer_binding' => $current, 'epoch' => 1, 'identity_key' => 'current', 'group_name' => null]);

    $this->artisan('nvl:auth-identity-bridge:doctor', ['--format' => 'json', '--strict' => true])
        ->expectsOutput('{"enabled":true,"valid":true,"code":"configured","consumers":1,"passthrough_origins":0,"passthrough_paths":0}')
        ->assertSuccessful();

    IdentityProjectionOwner::query()->create(['id' => hash('sha256', 'renamed'), 'kind' => 'common', 'writer_binding' => str_repeat('0', 64), 'epoch' => 1, 'identity_key' => 'renamed', 'group_name' => null]);
    $stale = '{"enabled":true,"valid":true,"code":"configured","consumers":1,"passthrough_origins":0,"passthrough_paths":0,"warnings":["stale_consumer_binding"]}';

    $this->artisan('nvl:auth-identity-bridge:doctor', ['--format' => 'json'])->expectsOutput($stale)->assertSuccessful();
    $this->artisan('nvl:auth-identity-bridge:doctor', ['--format' => 'json', '--strict' => true])->expectsOutput($stale)->assertFailed();
});

it('names the default-connection requirement when identity.connection differs', function (): void {
    config(['database.connections.identity_other' => config('database.connections.'.config('database.default')), 'identity.connection' => 'identity_other']);
    app()->forgetInstance(ConsumerRegistry::class);

    $this->artisan('nvl:auth-identity-bridge:doctor', ['--format' => 'json'])
        ->expectsOutput('{"enabled":true,"valid":false,"code":"identity_connection_must_be_default"}')
        ->assertFailed();
});
