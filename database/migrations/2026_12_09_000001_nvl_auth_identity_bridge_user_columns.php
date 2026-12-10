<?php

declare(strict_types=1);

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        $configured = config('identity.users_table', 'users');
        $tableName = is_string($configured) && $configured !== '' ? $configured : 'users';
        if (! Schema::hasTable($tableName)) {
            return;
        }

        $driver = Schema::getConnection()->getDriverName();

        Schema::table($tableName, function (Blueprint $table) use ($tableName, $driver): void {
            if (! Schema::hasColumn($tableName, 'identity_subject')) {
                $table->string('identity_subject', 128)->nullable()->unique();
            }
            if (! Schema::hasColumn($tableName, 'identity_roles')) {
                $driver === 'pgsql'
                    ? $table->jsonb('identity_roles')->nullable()
                    : $table->json('identity_roles')->nullable();
            }
            if (! Schema::hasColumn($tableName, 'identity_permissions')) {
                $driver === 'pgsql'
                    ? $table->jsonb('identity_permissions')->nullable()
                    : $table->json('identity_permissions')->nullable();
            }
            if (! Schema::hasColumn($tableName, 'identity_organization_id')) {
                $table->string('identity_organization_id', 128)->nullable()->index();
            }
            if (! Schema::hasColumn($tableName, 'identity_synced_at')) {
                $table->timestamp('identity_synced_at')->nullable();
            }
        });
    }

    public function down(): void
    {
        $configured = config('identity.users_table', 'users');
        $tableName = is_string($configured) && $configured !== '' ? $configured : 'users';
        if (! Schema::hasTable($tableName)) {
            return;
        }

        Schema::table($tableName, function (Blueprint $table) use ($tableName): void {
            if (Schema::hasColumn($tableName, 'identity_subject')) {
                $table->dropUnique(['identity_subject']);
            }
            if (Schema::hasColumn($tableName, 'identity_organization_id')) {
                $table->dropIndex(['identity_organization_id']);
            }

            $columns = array_values(array_filter(
                ['identity_subject', 'identity_roles', 'identity_permissions', 'identity_organization_id', 'identity_synced_at'],
                static fn (string $column): bool => Schema::hasColumn($tableName, $column),
            ));

            if ($columns !== []) {
                $table->dropColumn($columns);
            }
        });
    }
};
