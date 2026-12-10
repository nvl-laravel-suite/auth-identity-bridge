<?php

declare(strict_types=1);

it('reports healthy bridge readiness in text and json modes via doctor command', function (): void {
    $this->artisan('nvl:auth-identity-bridge:doctor --strict')
        ->expectsOutputToContain('[OK] ext-sodium:')
        ->expectsOutputToContain('[OK] configuration:')
        ->expectsOutputToContain('[OK] users_schema:')
        ->expectsOutputToContain('[OK] user_model:')
        ->expectsOutputToContain('[OK] routes:')
        ->assertSuccessful();

    $this->artisan('nvl:auth-identity-bridge:doctor --strict --format=json')
        ->expectsOutputToContain('"ok":true')
        ->assertSuccessful();
});

it('fails doctor in strict mode when bridge is disabled', function (): void {
    config()->set('identity.enabled', false);

    $this->artisan('nvl:auth-identity-bridge:doctor')
        ->expectsOutputToContain('[WARNING] configuration:')
        ->assertSuccessful();

    $this->artisan('nvl:auth-identity-bridge:doctor --strict')
        ->assertFailed();
});
