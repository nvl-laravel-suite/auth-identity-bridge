<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Tests\Auth;

use Carbon\Carbon;
use DateTime;
use DateTimeImmutable;
use IdentityPlatform\Laravel\Auth\ContextsViewRenderer;
use IdentityPlatform\Laravel\Auth\SessionManager;
use IdentityPlatform\Laravel\Consumer\ConsumerClient;
use IdentityPlatform\Laravel\Consumer\InvitationRecord;
use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Facades\Identity;
use IdentityPlatform\Laravel\Models\IdentitySession;
use IdentityPlatform\Laravel\Models\IdentityUser;
use IdentityPlatform\Laravel\Models\IdentityUserLink;
use IdentityPlatform\Laravel\Oidc\OidcClient;
use IdentityPlatform\Laravel\Repositories\SessionRepository;
use IdentityPlatform\Laravel\Support\ContextDefinition;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use IdentityPlatform\Laravel\Support\IdentityVault;
use IdentityPlatform\Laravel\Sync\UserImportBootstrap;
use IdentityPlatform\Laravel\Sync\UserImportResult;
use IdentityPlatform\Laravel\Tests\Oidc\ProviderFixture;
use IdentityPlatform\Laravel\Tests\Sync\ProfileFixture;
use IdentityPlatform\Laravel\Tests\TestCase;
use IdentityPlatform\Laravel\Users\Transforms\NullableTimestamp;
use Illuminate\Database\Events\TransactionBeginning;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Facades\Schema;
use Symfony\Component\HttpFoundation\Response;

class BridgeV73EnhancementsTest extends TestCase
{
    public function test_ca_bundle_and_session_files_accept_spaces_while_rejecting_traversal_and_schemes(): void
    {
        $herdCa = '/Users/dev/Library/Application Support/Herd/config/valet/CA/LaravelValetCASelfSigned.pem';
        ContextDefinition::http(['ca_bundle' => $herdCa, 'max_response_bytes' => 131072]);
        ContextDefinition::filePath('/Users/dev/My Projects/storage/framework/sessions');

        $this->configure(['identity.consumers.one.http.ca_bundle' => $herdCa]);
        self::assertSame($herdCa, app(IdentityConfig::class)->value('http.ca_bundle'));

        foreach (['relative/ca.pem', 'file:///etc/ssl/cert.pem', '/etc/../secret.pem', "/etc/ca.pem\n", ' /etc/ca.pem'] as $bad) {
            try {
                ContextDefinition::http(['ca_bundle' => $bad, 'max_response_bytes' => 131072]);
                self::fail("Invalid ca_bundle [{$bad}] was accepted.");
            } catch (IdentityException $error) {
                self::assertSame('invalid_identity_configuration', $error->errorCode);
            }
        }
    }

    public function test_nullable_timestamp_accepts_datetime_interface_and_iso_strings(): void
    {
        $transform = new NullableTimestamp;

        self::assertNull($transform->transform(null, []));

        $carbon = Carbon::parse('2026-12-08T10:00:00Z');
        $fromCarbon = $transform->transform($carbon, []);
        self::assertInstanceOf(DateTimeImmutable::class, $fromCarbon);
        self::assertSame('2026-12-08T10:00:00+00:00', $fromCarbon->format(DATE_ATOM));

        $mutable = new DateTime('2026-12-08T11:30:00+00:00');
        $fromMutable = $transform->transform($mutable, []);
        self::assertInstanceOf(DateTimeImmutable::class, $fromMutable);
        self::assertSame('2026-12-08T11:30:00+00:00', $fromMutable->format(DATE_ATOM));

        $fromIso = $transform->transform('2026-12-08T12:00:00Z', []);
        self::assertInstanceOf(DateTimeImmutable::class, $fromIso);
    }

    public function test_published_bridge_config_reads_environment_flags_with_safe_defaults(): void
    {
        $packageConfig = require dirname(__DIR__, 2).'/config/nvl-auth-identity-bridge.php';
        $publishedConfig = require dirname(__DIR__, 2).'/resources/config/nvl-auth-identity-bridge.php';

        self::assertSame(['enabled' => false, 'migrations' => ['enabled' => true]], $packageConfig);
        self::assertSame($packageConfig, $publishedConfig);
        self::assertStringContainsString('NVL_AUTH_IDENTITY_BRIDGE_ENABLED', (string) file_get_contents(dirname(__DIR__, 2).'/resources/config/nvl-auth-identity-bridge.php'));
        self::assertStringContainsString('NVL_AUTH_IDENTITY_BRIDGE_MIGRATIONS_ENABLED', (string) file_get_contents(dirname(__DIR__, 2).'/resources/config/nvl-auth-identity-bridge.php'));
    }

    public function test_oidc_client_logs_structured_non_secret_warning_on_token_invalid(): void
    {
        $this->configure([
            'identity.consumers.one.origin' => ProviderFixture::ORIGIN,
            'identity.consumers.one.application_id' => 'app-demo',
            'identity.consumers.one.browser.client_id' => 'web-demo',
        ]);
        $fixture = new ProviderFixture;
        $fixture->claims['urn:identity-platform:application'] = 'wrong-application-uuid';
        $fixture->fake();

        $logged = [];
        Log::listen(static function ($message) use (&$logged): void {
            $logged[] = ['level' => $message->level, 'message' => $message->message, 'context' => $message->context];
        });

        try {
            app(OidcClient::class)->exchange(
                ['state' => 'state-1', 'code' => 'auth-code-secret'],
                ['state' => 'state-1', 'nonce' => 'synthetic-nonce', 'verifier' => str_repeat('v', 64), 'resource' => false],
            );
            self::fail('Mismatched application claim was accepted.');
        } catch (IdentityException $error) {
            self::assertSame('oidc_token_invalid', $error->errorCode);
        }

        self::assertNotEmpty($logged);
        $entry = $logged[0];
        self::assertSame('warning', $entry['level']);
        self::assertSame('oidc_token_invalid', $entry['message']);
        self::assertSame('one', $entry['context']['consumer']);
        self::assertSame('exchange', $entry['context']['operation']);
        self::assertSame('application_id_mismatch', $entry['context']['reason']);
        $encoded = json_encode($entry, JSON_THROW_ON_ERROR);
        self::assertStringNotContainsString('synthetic-access-token', $encoded);
        self::assertStringNotContainsString('auth-code-secret', $encoded);
        self::assertStringNotContainsString('wrong-application-uuid', $encoded);
    }

    public function test_single_choice_contexts_auto_continues_when_opted_in_and_honors_custom_renderer(): void
    {
        $this->configure(['identity.consumers.one.routes.auto_select_single_context' => true]);
        $user = IdentityUser::query()->create(['identity_key' => hash('sha256', 'https://identity.test/api/auth'."\0".'person-1'), 'issuer' => 'https://identity.test/api/auth', 'subject' => 'person-1', 'name' => 'Test', 'email' => 'test@example.test']);
        IdentitySession::query()->create([
            'id' => 'sess-auto-1',
            'user_id' => $user->id,
            'binding_hash' => app(IdentityConfig::class)->bindingHash(),
            'subject' => 'person-1',
            'sid' => 'sid-1',
            'token_vault' => app(IdentityVault::class)->seal([
                'access_token' => 'tok-1',
                'id_token' => 'id-1',
                'expires_at' => time() + 120,
                'subject' => 'person-1',
                'sid' => 'sid-1',
                'claims' => ['sub' => 'person-1', 'sid' => 'sid-1', 'exp' => time() + 120],
                'userinfo' => ['sub' => 'person-1'],
                'resource' => false,
            ], 'session:sess-auto-1'),
            'selection' => [],
            'context_version' => 1,
            'token_generation' => 1,
            'started_at' => now(),
            'last_activity_at' => now(),
            'expires_at' => now()->addHour(),
        ]);

        $issuedAt = gmdate('Y-m-d\TH:i:s\Z', time() - 1);
        $expiresAt = gmdate('Y-m-d\TH:i:s\Z', time() + 30);
        $singleChoice = [
            'contract' => 'platform-authorization-contexts.v1',
            'issuer' => 'https://identity.test/api/auth',
            'subject' => 'person-1',
            'central_session_id' => 'sid-1',
            'application_id' => 'app-1',
            'client_id' => 'web-1',
            'contexts' => [[
                'selection' => ['organizationId' => 'org-1', 'roleId' => 'role-admin'],
                'applicationName' => 'Control Panel',
                'organizationName' => 'Acme',
                'roleName' => 'Admin',
            ]],
            'issued_at' => $issuedAt,
            'expires_at' => $expiresAt,
        ];
        $snapshotReply = [
            'contract' => 'platform-authorization-snapshot.v1',
            'issuer' => 'https://identity.test/api/auth',
            'subject' => 'person-1',
            'principal_kind' => 'user',
            'central_session_id' => 'sid-1',
            'session_status' => 'active',
            'security_version' => 1,
            'application_id' => 'app-1',
            'identity_status' => 'active',
            'application_status' => 'active',
            'grant_status' => 'active',
            'organization_id' => 'org-1',
            'selected_role_id' => 'role-admin',
            'client_id' => 'web-1',
            'client_policy_version' => 1,
            'role_ids' => ['role-admin'],
            'roles' => ['admin'],
            'permissions' => ['orders.read'],
            'authz_version' => 1,
            'application_policy_version' => 1,
            'issued_at' => $issuedAt,
            'expires_at' => $expiresAt,
            'assurance' => null,
            'delegation' => null,
        ];

        $twoChoices = $singleChoice;
        $twoChoices['contexts'][] = [
            'selection' => ['organizationId' => 'org-2', 'roleId' => 'role-ops'],
            'applicationName' => 'Control Panel',
            'organizationName' => 'Beta',
            'roleName' => 'Ops',
        ];

        Http::fake([
            'https://identity.test/api/authorization/contexts' => Http::sequence()
                ->push($singleChoice)
                ->push($singleChoice)
                ->push($twoChoices),
            'https://identity.test/api/authorization/snapshot' => Http::response($snapshotReply),
        ]);

        // Opt-in auto-select with Inertia header returns 409 X-Inertia-Location
        $inertiaResponse = $this->withSession(['identity.session' => 'sess-auto-1', 'identity.return_path' => '/dashboard'])
            ->withHeader('X-Inertia', 'true')
            ->get('https://consumer.test/auth/contexts');

        $inertiaResponse->assertStatus(409);
        self::assertSame('/dashboard', $inertiaResponse->headers->get('X-Inertia-Location'));

        // Custom ContextsViewRenderer hook renders multi-choice screens
        $this->flushHeaders();

        $this->app->bind(ContextsViewRenderer::class, static fn (): ContextsViewRenderer => new class implements ContextsViewRenderer
        {
            public function render(Request $request, array $contexts): Response
            {
                return response()->json(['renderer' => 'inertia-custom', 'count' => count($contexts['contexts'])]);
            }
        });

        $rendered = $this->withSession(['identity.session' => 'sess-auto-1'])
            ->get('https://consumer.test/auth/contexts');

        $rendered->assertOk()->assertJson(['renderer' => 'inertia-custom', 'count' => 2]);
    }

    public function test_user_import_bootstrap_caches_preflight_once_per_batch_and_chunks_atomically(): void
    {
        Schema::create('v73_native_users', function (Blueprint $table): void {
            $table->id();
            $table->string('name');
            $table->string('email');
            $table->timestamp('email_verified_at')->nullable();
            $table->timestamps();
        });

        $this->configure([
            'identity.consumers.one.sync.enabled' => true,
            'identity.consumers.one.sync.import_enabled' => true,
            'identity.consumers.one.users.model' => V73NativeUser::class,
            'identity.consumers.one.users.fields' => [
                'name' => 'name',
                'email' => 'email',
                'email_verified_at' => ['column' => 'email_verified_at', 'transform' => NullableTimestamp::class],
            ],
        ]);

        $mappings = [];
        $associations = [];
        for ($i = 1; $i <= 5; $i++) {
            $native = V73NativeUser::query()->create(['name' => "User {$i}", 'email' => "u{$i}@example.test"]);
            $mappings[] = [
                'sourceUserId' => "src-{$i}",
                'subject' => "sub-{$i}",
                'version' => 1,
                'state' => 'active',
                'profile' => ProfileFixture::profile(['name' => "Synced {$i}", 'email' => "u{$i}@example.test", 'emailVerified' => true]),
            ];
            $associations[] = ['sourceUserId' => "src-{$i}", 'nativeUserId' => $native->id];
        }

        $result = UserImportResult::validate([
            'contract' => 'platform-consumer-sync-import.v1',
            'issuer' => 'https://identity.test/api/auth',
            'applicationId' => 'app-1',
            'clientId' => 'web-1',
            'policyVersion' => 1,
            'mappings' => $mappings,
        ], app(IdentityConfig::class), array_column($mappings, 'sourceUserId'));

        $schemaQueries = 0;
        $transactions = 0;
        DB::listen(static function ($query) use (&$schemaQueries): void {
            $sql = strtolower($query->sql);
            if (str_contains($sql, 'pragma table_xinfo') || str_contains($sql, 'pragma foreign_key_list')) {
                $schemaQueries++;
            }
        });
        Event::listen(TransactionBeginning::class, static function () use (&$transactions): void {
            $transactions++;
        });

        $outcomes = app(UserImportBootstrap::class)->associate($result, $associations, chunkSize: 2);

        self::assertSame(['applied', 'applied', 'applied', 'applied', 'applied'], $outcomes);
        self::assertSame(5, IdentityUserLink::count());
        // Preflight runs exactly once (1 table_xinfo + 1 foreign_key_list = 2) instead of 2*5=10+
        self::assertLessThanOrEqual(2, $schemaQueries);
        // 1 outer transaction + 3 bounded chunks (ceil(5/2)) = 4 total, NOT per-row nested savepoints
        self::assertSame(4, $transactions);
        self::assertNotNull(V73NativeUser::query()->firstOrFail()->email_verified_at);
    }

    public function test_read_invitation_consumes_o1_endpoint_and_hydrates_accepted_subject_id(): void
    {
        $row = new IdentitySession([
            'id' => 'ledger-inv',
            'subject' => 'person-1',
            'sid' => 'sid-1',
            'selection' => ['selected' => true, 'organizationId' => 'org-1'],
            'context_version' => 2,
            'token_generation' => 1,
            'started_at' => now(),
            'last_activity_at' => now(),
            'expires_at' => now()->addHour(),
        ]);
        $row->token_vault = app(IdentityVault::class)->seal(['access_token' => 'synthetic-actor-token'], 'session:ledger-inv');
        $liveness = app(SessionManager::class);
        $sessions = $this->createStub(SessionManager::class);
        $sessions->method('current')->willReturn($row);
        $sessions->method('live')->willReturnCallback($liveness->live(...));
        $this->graph()->instance(SessionManager::class, $sessions);
        $repository = $this->createStub(SessionRepository::class);
        $repository->method('find')->willReturn($row);
        $this->graph()->instance(SessionRepository::class, $repository);

        $createdAt = gmdate('Y-m-d\TH:i:s\Z', time() - 3600);
        $expiresAt = gmdate('Y-m-d\TH:i:s\Z', time() + 3600);

        Http::fake([
            'https://identity.test/api/consumer/v1/app/invitations/read' => Http::response([
                'contract' => 'platform-consumer-result.v1',
                'issuer' => 'https://identity.test/api/auth',
                'applicationId' => 'app-1',
                'clientId' => 'web-1',
                'subject' => 'person-1',
                'centralSessionId' => 'sid-1',
                'data' => [
                    'id' => 'inv-123',
                    'email' => 'newuser@example.test',
                    'applicationId' => 'app-1',
                    'applicationName' => 'Control Panel',
                    'organizationId' => 'org-1',
                    'organizationName' => 'Acme',
                    'membershipRole' => 'member',
                    'roles' => [['id' => 'role-ops', 'name' => 'Operations']],
                    'metadata' => ['department' => 'ops'],
                    'version' => 2,
                    'status' => 'accepted',
                    'createdAt' => $createdAt,
                    'expiresAt' => $expiresAt,
                    'acceptedSubjectId' => 'sub-accepted-99',
                ],
            ]),
        ]);

        $request = Request::create('/invitations/inv-123');
        $record = app(ConsumerClient::class)->readInvitation('inv-123', $request);

        self::assertInstanceOf(InvitationRecord::class, $record);
        self::assertSame('inv-123', $record->id);
        self::assertSame('accepted', $record->status);
        self::assertSame('sub-accepted-99', $record->acceptedSubjectId);
        self::assertSame('sub-accepted-99', $record->toArray()['acceptedSubjectId']);
        Http::assertSent(static fn ($sent) => $sent->url() === 'https://identity.test/api/consumer/v1/app/invitations/read'
            && $sent['input'] === ['invitationId' => 'inv-123']);

        // Non-accepted invitation carrying acceptedSubjectId must be rejected by contract validation
        Http::fake([
            'https://identity.test/api/consumer/v1/app/invitations/read' => Http::response([
                'contract' => 'platform-consumer-result.v1',
                'issuer' => 'https://identity.test/api/auth',
                'applicationId' => 'app-1',
                'clientId' => 'web-1',
                'subject' => 'person-1',
                'centralSessionId' => 'sid-1',
                'data' => [
                    'id' => 'inv-124',
                    'email' => 'pending@example.test',
                    'applicationId' => 'app-1',
                    'applicationName' => 'Control Panel',
                    'organizationId' => 'org-1',
                    'organizationName' => 'Acme',
                    'membershipRole' => 'member',
                    'roles' => [],
                    'metadata' => [],
                    'version' => 1,
                    'status' => 'pending',
                    'createdAt' => $createdAt,
                    'expiresAt' => $expiresAt,
                    'acceptedSubjectId' => 'should-not-be-set',
                ],
            ]),
        ]);

        try {
            app(ConsumerClient::class)->readInvitation('inv-124', $request);
            self::fail('Pending invitation with acceptedSubjectId was accepted.');
        } catch (IdentityException $error) {
            self::assertSame('invalid_consumer_response', $error->errorCode);
        }
    }

    public function test_logout_response_helper_returns_inertia_location_or_standard_redirect(): void
    {
        $csrf = 'csrf-logout-token';

        // 1) Inertia POST request -> 409 X-Inertia-Location
        $inertiaResponse = $this->withSession(['_token' => $csrf])
            ->withHeaders([
                'Origin' => 'https://consumer.test',
                'X-CSRF-TOKEN' => $csrf,
                'X-Inertia' => 'true',
            ])
            ->post('https://consumer.test/auth/sign-out');

        $inertiaResponse->assertStatus(409);
        self::assertSame('/', $inertiaResponse->headers->get('X-Inertia-Location'));

        // 2) Normal browser POST -> 303 RedirectResponse
        $this->flushHeaders();
        $browserResponse = $this->withSession(['_token' => $csrf])
            ->withHeaders([
                'Origin' => 'https://consumer.test',
                'X-CSRF-TOKEN' => $csrf,
            ])
            ->post('https://consumer.test/auth/sign-out');

        $browserResponse->assertRedirect('/');
        self::assertSame(303, $browserResponse->getStatusCode());

        // 3) Direct helper call with custom redirect path via Identity::browser()->logoutResponse()
        $request = Request::create('https://consumer.test/logout', 'POST', ['_token' => $csrf]);
        $request->headers->set('Origin', 'https://consumer.test');
        $request->headers->set('X-Inertia', 'true');
        $session = $this->app['session']->driver();
        $session->put('_token', $csrf);
        $request->setLaravelSession($session);
        $this->bindRequest($request);

        $direct = Identity::browser()->logoutResponse($request, redirectTo: '/goodbye');
        self::assertSame(409, $direct->getStatusCode());
        self::assertSame('/goodbye', $direct->headers->get('X-Inertia-Location'));

        // 4) Non-Inertia direct helper returns standard 303 RedirectResponse
        $request->headers->remove('X-Inertia');
        $session->put('_token', $csrf);
        $plain = Identity::browser()->logoutResponse($request, redirectTo: '/goodbye');
        self::assertSame(303, $plain->getStatusCode());
        self::assertSame('/goodbye', $plain->headers->get('Location'));
    }
}
