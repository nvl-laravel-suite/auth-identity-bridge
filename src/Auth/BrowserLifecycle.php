<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Auth;

use IdentityPlatform\Laravel\Support\ContextDefinition;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use IdentityPlatform\Laravel\Support\SafeReturn;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Public adapter boundary; protocol, state and fences remain with their established owners.
 * @api
 *
 * @phpstan-import-type ContextOption from \IdentityPlatform\Laravel\Authorization\AuthorizationClient
 */
final class BrowserLifecycle
{
    public function __construct(private SessionManager $sessions, private IdentityConfig $config, private PostContextDestinationResolver $destinations, private AuthStatePresenter $presenter, private BrowserCommand $commands) {}

    public function startSignIn(Request $request, mixed $returnPath = '/', bool $resource = false): string
    {
        $this->command($request);

        return $this->sessions->start($request, $returnPath, $resource);
    }

    public function completeSignIn(Request $request): string
    {
        return $this->sessions->complete($request, $request->query());
    }

    /** @return array{contexts: list<ContextOption>, contextVersion: int} */
    public function discoverContexts(Request $request): array
    {
        $result = $this->sessions->contexts($request);

        return ['contexts' => $result['contexts'], 'contextVersion' => $result['local_context_version']];
    }

    public function selectContext(Request $request): BrowserDestination
    {
        $this->command($request);
        $request->validate(['organizationId' => 'nullable|string|max:255', 'roleId' => 'nullable|string|max:255', 'context_version' => 'required|integer|min:1']);
        $selection = [];
        $organizationId = $request->input('organizationId');
        $roleId = $request->input('roleId');
        if (is_string($organizationId) && $organizationId !== '') {
            $selection['organizationId'] = $organizationId;
        }
        if (is_string($roleId) && $roleId !== '') {
            $selection['roleId'] = $roleId;
        }
        // Resolve before committing so a host resolver failure cannot turn a successful selection into a retry.
        $destination = $this->destinations->resolve($this->config->context(), SafeReturn::path($request->session()->get('identity.return_path', '/')));
        $this->sessions->select($request, $selection, $request->integer('context_version'));
        $request->session()->forget('identity.return_path');

        return $destination;
    }

    /**
     * Commit the sole provider context option without prompting when exactly one choice exists.
     *
     * Returns null when zero or multiple contexts are available so the caller renders the picker.
     *
     * @param  array{contexts: list<ContextOption>, contextVersion: int}|null  $discovered
     */
    public function selectSingleContext(Request $request, ?array $discovered = null): ?BrowserDestination
    {
        $result = $discovered ?? $this->discoverContexts($request);
        if (count($result['contexts']) !== 1) {
            return null;
        }
        $only = $result['contexts'][0]['selection'];
        $selection = [];
        if (isset($only['organizationId']) && $only['organizationId'] !== '') {
            $selection['organizationId'] = $only['organizationId'];
        }
        if (isset($only['roleId']) && $only['roleId'] !== '') {
            $selection['roleId'] = $only['roleId'];
        }
        $destination = $this->destinations->resolve($this->config->context(), SafeReturn::path($request->session()->get('identity.return_path', '/')));
        $this->sessions->select($request, $selection, $result['contextVersion']);
        $request->session()->forget('identity.return_path');

        return $destination;
    }

    public function state(): AuthStateView
    {
        return $this->presenter->current();
    }

    public function signOut(Request $request): void
    {
        $this->command($request);
        $this->sessions->logout($request);
    }

    public function centralSignOut(Request $request): string
    {
        $this->command($request);

        return $this->sessions->logout($request, true);
    }

    /**
     * Sign out locally (or centrally) and return an Inertia-aware redirect response.
     *
     * Returns an HTTP 409 `X-Inertia-Location` response (matching `Inertia::location()`) when
     * the request carries `X-Inertia`, JSON `{redirect}` for non-Inertia JSON callers, and a
     * standard 303 RedirectResponse for normal browser POSTs.
     */
    public function logoutResponse(Request $request, bool $central = false, ?string $redirectTo = null): Response
    {
        if ($central) {
            $url = $this->centralSignOut($request);
        } else {
            $this->signOut($request);
            $url = $redirectTo !== null
                ? SafeReturn::path($redirectTo)
                : $this->defaultHomePath();
        }

        return $this->navigationResponse($request, $url, 303);
    }

    /**
     * Build a full-browser navigation response compatible with Inertia, JSON SPAs, and Blade.
     */
    public function navigationResponse(Request $request, string $url, int $status = 303): Response
    {
        if ($request->header('X-Inertia') !== null) {
            return new Response('', 409, ['X-Inertia-Location' => $url]);
        }

        return $request->expectsJson()
            ? response()->json(['redirect' => $url])
            : redirect()->away($url, $status);
    }

    public function finishLogout(Request $request): void
    {
        $query = CallbackInput::validate($request, $request->query());
        $this->sessions->finishLogout($request, $query['state'] ?? '');
    }

    private function defaultHomePath(): string
    {
        $prefix = $this->config->value('routes.path_prefix');
        ContextDefinition::require(is_string($prefix), 'browser_context_unavailable');

        return rtrim($prefix, '/').'/';
    }

    private function command(Request $request): void
    {
        $this->commands->assert($request);
    }
}
