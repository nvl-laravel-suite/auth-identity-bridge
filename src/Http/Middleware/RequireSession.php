<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Middleware;

use Closure;
use IdentityPlatform\Laravel\Auth\SessionManager;
use IdentityPlatform\Laravel\Support\ConsumerGraph;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class RequireSession
{
    public function __construct(private Container $app) {}

    /** @param Closure(Request): Response $next */
    public function handle(Request $request, Closure $next): Response
    {
        $sessions = ($this->app instanceof ConsumerGraph ? $this->app : $this->app->make(ConsumerGraph::class))->make(SessionManager::class);
        if (! $sessions->current($request)) {
            return $request->expectsJson() ? response()->json(['error' => 'sign_in_required'], 401) : redirect('/');
        }

        return $next($request);
    }
}
