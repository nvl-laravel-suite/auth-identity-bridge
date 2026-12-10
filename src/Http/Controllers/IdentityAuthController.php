<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Controllers;

use IdentityPlatform\Laravel\IdentityAccess;
use IdentityPlatform\Laravel\IdentityClient;
use IdentityPlatform\Laravel\IdentityUserSync;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Standard Laravel OIDC authentication controller (zero extra DB tables).
 *
 * Handles interactive sign-in, callback, sign-out, and central security redirects
 * for every host configured in `config('identity.hosts')` (e.g. `app.*` and `partners.*`).
 */
final class IdentityAuthController
{
    public function __construct(
        private readonly IdentityClient $client,
        private readonly IdentityUserSync $userSync,
        private readonly IdentityAccess $access,
    ) {}

    /**
     * Start OIDC Authorization Code + PKCE sign-in and redirect to Identity Platform.
     */
    public function redirect(Request $request): Response
    {
        if (! $this->client->isEnabledForRequest($request)) {
            abort(404);
        }

        $consumer = $this->client->consumer($request);
        $state = bin2hex(random_bytes(32));
        $nonce = bin2hex(random_bytes(32));
        $verifier = rtrim(strtr(base64_encode(random_bytes(48)), '+/', '-_'), '=');
        $challenge = rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');

        $returnTo = $request->query('return_to');
        $safeReturn = is_string($returnTo) && str_starts_with($returnTo, '/') && ! str_starts_with($returnTo, '//')
            ? $returnTo
            : route($consumer['post_login_route'], absolute: false);

        $request->session()->put('identity.oidc', [
            'state' => $state,
            'nonce' => $nonce,
            'verifier' => $verifier,
            'return_to' => $safeReturn,
        ]);

        $authorizeUrl = $this->client->authorizationUrl($state, $nonce, $challenge, $request);

        return $this->externalRedirect($request, $authorizeUrl);
    }

    /**
     * Handle OIDC callback, verify JWT, sync local User, and establish a normal Laravel session.
     */
    public function callback(Request $request): RedirectResponse
    {
        if (! $this->client->isEnabledForRequest($request)) {
            abort(404);
        }

        $consumer = $this->client->consumer($request);

        // RFC 9207: verify authorization server issuer identifier when returned on callback.
        if ($request->filled('iss') && $request->query('iss') !== $this->client->issuer()) {
            abort(401, 'Identity Platform issuer mismatch.');
        }

        if ($request->filled('error')) {
            return redirect()->to('/?type=error')->withErrors([
                'email' => (string) ($request->query('error_description') ?: 'Sign-in was cancelled or denied.'),
            ]);
        }

        /** @var array{state?: string, nonce?: string, verifier?: string, return_to?: string}|null $pending */
        $pending = $request->session()->pull('identity.oidc');
        $code = $request->query('code');
        $state = $request->query('state');

        $guard = $this->guardName();
        $expectedState = $pending['state'] ?? '';
        $verifier = $pending['verifier'] ?? '';
        $nonce = $pending['nonce'] ?? '';

        if (
            ! is_array($pending)
            || ! is_string($code) || $code === ''
            || ! is_string($state) || $expectedState === '' || ! hash_equals($expectedState, $state)
            || $verifier === ''
            || $nonce === ''
        ) {
            if (Auth::guard($guard)->check()) {
                return redirect()->route($consumer['post_login_route']);
            }

            abort(401, 'Invalid or expired sign-in state. Please try signing in again.');
        }

        try {
            $tokens = $this->client->exchangeCode($code, $verifier, $request);
            $claims = $this->client->verifyJwt($tokens['id_token'], $nonce, request: $request);

            $userinfo = null;
            try {
                $fetchedUserinfo = $this->client->userinfo($tokens['access_token']);
                if (($fetchedUserinfo['sub'] ?? null) === ($claims['sub'] ?? null)) {
                    $userinfo = $fetchedUserinfo;
                }
            } catch (Throwable) {
                // ID token claims are already verified; userinfo is a best-effort enrichment.
            }

            $snapshot = null;
            /** @var array{organizationId?: string, roleId?: string} $selection */
            $selection = [];
            try {
                $contexts = $this->client->contexts($tokens['access_token']);
                $options = is_array($contexts['contexts'] ?? null) ? $contexts['contexts'] : [];
                $firstOption = is_array($options[0] ?? null) ? $options[0] : [];
                $rawSelection = is_array($firstOption['selection'] ?? null) ? $firstOption['selection'] : [];
                if (is_string($rawSelection['organizationId'] ?? null) && $rawSelection['organizationId'] !== '') {
                    $selection['organizationId'] = $rawSelection['organizationId'];
                }
                if (is_string($rawSelection['roleId'] ?? null) && $rawSelection['roleId'] !== '') {
                    $selection['roleId'] = $rawSelection['roleId'];
                }
                $snapshot = $this->client->snapshot($tokens['access_token'], $selection);
            } catch (Throwable $e) {
                Log::warning('identity.snapshot_unavailable_on_login', ['message' => $e->getMessage()]);
            }

            $user = $this->userSync->resolveForLogin($claims, $userinfo, $snapshot);
        } catch (Throwable $e) {
            Log::warning('identity.callback_failed', ['message' => $e->getMessage()]);

            abort(401, 'Identity Platform authentication failed: '.$e->getMessage());
        }

        Auth::guard($guard)->login($user, remember: false);
        $request->session()->regenerate();

        // Store short-lived OIDC tokens in Laravel's encrypted/server-side session for API calls & logout hint.
        $request->session()->put('identity.session', [
            'access_token' => $tokens['access_token'],
            'refresh_token' => is_string($tokens['refresh_token'] ?? null) ? $tokens['refresh_token'] : null,
            'id_token' => $tokens['id_token'],
            'sid' => is_string($claims['sid'] ?? null) ? $claims['sid'] : null,
            'expires_at' => now()->addSeconds((int) ($tokens['expires_in'] ?? 300))->getTimestamp(),
        ]);

        if ($snapshot !== null) {
            $this->access->storeSnapshot($snapshot, $selection, $user);
        }

        return redirect()->intended((string) ($pending['return_to'] ?? route($consumer['post_login_route'], absolute: false)));
    }

    /**
     * End the local Laravel session and redirect to Identity Platform's central sign-out.
     *
     * When a configured local-only logout session key is active (e.g. `vendor_impersonation`),
     * end only this host's local session and redirect to its configured return URL without
     * signing the user out centrally.
     */
    public function logout(Request $request): Response
    {
        $consumer = $this->client->consumer($request);
        $localLogoutRedirect = $this->resolveLocalLogoutOverride($request);
        $idTokenHint = $request->session()->get('identity.session.id_token');
        $guard = $this->guardName();

        Auth::guard($guard)->logout();
        $request->session()->invalidate();
        $request->session()->regenerateToken();

        if ($localLogoutRedirect !== null) {
            return $this->externalRedirect($request, $localLogoutRedirect);
        }

        if (! $this->client->isEnabledForRequest($request)) {
            return redirect()->route($consumer['login_route']);
        }

        // Only redirect to Identity Platform end-session when we hold a signed `id_token_hint`,
        // which terminates the central session immediately without any confirmation screen.
        if (! is_string($idTokenHint) || $idTokenHint === '') {
            return redirect()->to('/?type=logout');
        }

        $endSessionUrl = $this->client->endSessionUrl(
            idTokenHint: $idTokenHint,
            request: $request,
        );

        return $this->externalRedirect($request, $endSessionUrl);
    }

    /**
     * Post-logout landing URL registered with Identity Platform.
     *
     * Strips any protocol query parameters (`?state=...`) and lands cleanly on `/?type=logout`
     * (or an optional configured route) on the app's own domain.
     */
    public function signedOut(Request $request): RedirectResponse
    {
        $consumer = $this->client->consumer($request);
        $guard = $this->guardName();

        if (Auth::guard($guard)->check()) {
            return redirect()->route($consumer['post_login_route']);
        }

        $redirectRoute = config('identity.post_logout_redirect_route');
        if (is_string($redirectRoute) && $redirectRoute !== '') {
            return redirect()->route($redirectRoute);
        }

        return redirect()->to('/?type=logout');
    }

    /**
     * Redirect password/security settings straight to Identity Platform account security.
     */
    public function security(Request $request): Response
    {
        $securityUrl = $this->client->accountUrls()['security'] ?? $this->client->origin().'/account/security';

        return $this->externalRedirect($request, $securityUrl);
    }

    private function resolveLocalLogoutOverride(Request $request): ?string
    {
        /** @var array<string, mixed> $overrides */
        $overrides = config('identity.local_logout_overrides', []);
        foreach ($overrides as $sessionKey => $redirectUrl) {
            if ($sessionKey !== '' && is_string($redirectUrl) && $redirectUrl !== '' && $request->session()->has($sessionKey)) {
                return $redirectUrl;
            }
        }

        return null;
    }

    private function guardName(): string
    {
        $guard = config('identity.guard', 'web');

        return is_string($guard) && $guard !== '' ? $guard : 'web';
    }

    private function externalRedirect(Request $request, string $url): Response
    {
        if ($request->header('X-Inertia') === 'true') {
            return response('', 409, ['X-Inertia-Location' => $url]);
        }

        return redirect()->away($url);
    }
}
