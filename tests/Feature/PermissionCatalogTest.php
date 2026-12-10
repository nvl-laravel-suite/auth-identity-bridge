<?php

declare(strict_types=1);

use IdentityPlatform\Laravel\IdentityPermissionCatalog;
use Illuminate\Http\Client\Request as HttpClientRequest;
use Illuminate\Support\Facades\Http;

it('collects PHP and JSON permission manifests and syncs them via identity:sync-permissions', function (): void {
    $tmpDir = sys_get_temp_dir().'/nvl-id-perms-'.bin2hex(random_bytes(4));
    mkdir($tmpDir, 0777, true);

    $phpFile = $tmpDir.'/core.php';
    file_put_contents($phpFile, <<<'PHP'
<?php
return [
    ['key' => 'staff.access', 'displayName' => 'Staff Access', 'description' => 'Enter Control Panel', 'group' => 'core'],
];
PHP);

    $jsonFile = $tmpDir.'/orders.json';
    file_put_contents($jsonFile, json_encode([
        ['name' => 'orders.refund', 'description' => 'Refund orders', 'module' => 'orders'],
    ], JSON_THROW_ON_ERROR));

    try {
        config()->set('identity.permissions.sources', [$phpFile, $jsonFile]);

        $collected = app(IdentityPermissionCatalog::class)->collect('default');
        expect($collected)->toHaveCount(2)
            ->and(array_column($collected, 'key'))->toBe(['orders.refund', 'staff.access']);

        Http::fake([
            'https://accounts.example.test/api/consumer-sync/v1/permissions.sync' => Http::response([
                'applicationId' => 'app-cp-1',
                'dryRun' => false,
                'created' => ['orders.refund', 'staff.access'],
                'updated' => [],
                'unchanged' => 0,
                'pruned' => [],
                'total' => 2,
            ]),
        ]);

        $this->artisan('identity:sync-permissions --consumer=default')
            ->assertSuccessful();

        Http::assertSent(static fn (HttpClientRequest $req): bool => $req->url() === 'https://accounts.example.test/api/consumer-sync/v1/permissions.sync'
            && count($req['permissions']) === 2);
    } finally {
        @unlink($phpFile);
        @unlink($jsonFile);
        @rmdir($tmpDir);
    }
});
