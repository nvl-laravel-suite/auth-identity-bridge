<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Controllers;

use IdentityPlatform\Laravel\Auth\BrowserLifecycle;
use IdentityPlatform\Laravel\Auth\ContextsViewRenderer;
use IdentityPlatform\Laravel\Support\ContextDefinition;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use Illuminate\Contracts\View\View;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Default Blade/JSON/Inertia adapter; custom framework adapters use the same public lifecycle. */
class BrowserController
{
    public function __construct(private BrowserLifecycle $browser, private IdentityConfig $config) {}

    public function entry(Request $request): View
    {
        return app('view')->make('identity::entry', ['identity' => $this->config]);
    }

    public function login(Request $request): Response
    {
        return $this->destination($request, $this->browser->startSignIn($request, $request->input('return_to', '/'), $request->boolean('resource')));
    }

    public function callback(Request $request): Response
    {
        return $this->destination($request, $this->browser->completeSignIn($request));
    }

    public function contexts(Request $request): Response|View
    {
        $contexts = $this->browser->discoverContexts($request);

        if ($this->config->value('routes.auto_select_single_context', false) === true && count($contexts['contexts']) === 1) {
            $destination = $this->browser->selectSingleContext($request, $contexts);
            if ($destination !== null) {
                if ($request->header('X-Inertia') !== null) {
                    return $this->browser->navigationResponse($request, $destination->url, 302);
                }

                return $request->expectsJson()
                    ? response()->json(['destination' => $destination])
                    : redirect()->away($destination->url, 302);
            }
        }

        if (app()->bound(ContextsViewRenderer::class)) {
            return app(ContextsViewRenderer::class)->render($request, $contexts);
        }

        return $request->expectsJson()
            ? response()->json($contexts)
            : app('view')->make('identity::contexts', ['contexts' => ['contexts' => $contexts['contexts'], 'local_context_version' => $contexts['contextVersion']], 'identity' => $this->config]);
    }

    public function select(Request $request): Response
    {
        $destination = $this->browser->selectContext($request);
        if ($request->header('X-Inertia') !== null) {
            return $this->browser->navigationResponse($request, $destination->url, 303);
        }

        return $request->expectsJson() ? response()->json(['destination' => $destination]) : redirect()->away($destination->url, 303);
    }

    public function logout(Request $request): Response
    {
        return $this->browser->logoutResponse($request);
    }

    public function centralLogout(Request $request): Response
    {
        return $this->browser->logoutResponse($request, central: true);
    }

    public function signedOut(Request $request): Response
    {
        $this->browser->finishLogout($request);

        $prefix = $this->config->value('routes.path_prefix');
        ContextDefinition::require(is_string($prefix), 'browser_context_unavailable');

        return $this->destination($request, rtrim($prefix, '/').'/');
    }

    private function destination(Request $request, string $url): Response
    {
        return $this->browser->navigationResponse($request, $url, $request->isMethod('POST') ? 303 : 302);
    }
}
