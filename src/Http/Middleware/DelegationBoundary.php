<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Middleware;

use Closure;
use IdentityPlatform\Laravel\Delegation\DelegationManager;
use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Support\ConsumerGraph;
use IdentityPlatform\Laravel\Support\ContainerInstances;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use Illuminate\Container\Container;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/** Installed on web before host authentication/policies; every unregistered route fails closed. */
class DelegationBoundary
{
    private const EXIT_ROUTES = ['delegation.stop', 'delegation.callback', 'logout', 'central-logout'];

    public function __construct(private Container $app) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): mixed
    {
        $consumer = $request->attributes->get('identity.consumer');
        $boundGraph = ContainerInstances::all($this->app)[ConsumerGraph::class] ?? null;
        if (! is_string($consumer) && ! $boundGraph instanceof ConsumerGraph) {
            return $next($request);
        }
        $graph = $this->app->make(ConsumerGraph::class);
        $delegations = $graph->make(DelegationManager::class);
        $config = $graph->make(IdentityConfig::class);
        $overlay = $delegations->current($request);
        if (! $overlay) {
            return $next($request);
        }
        $route = $request->route()?->getName();
        if (in_array($route, array_map(fn ($action) => $config->routeName($action), self::EXIT_ROUTES), true)) {
            return $next($request);
        }
        $operation = $config->value('delegation.routes', [])[$route ?? ''] ?? null;
        if (! is_string($operation) || $overlay->status !== 'active') {
            throw new IdentityException('delegation_route_forbidden', 403);
        }
        $registration = $delegations->registration($operation);
        if (! in_array($request->method(), ['GET', 'HEAD'], true) && ! $registration['write']) {
            throw new IdentityException('delegation_operation_forbidden', 403);
        }
        $delegations->check($request, $operation);

        return $next($request);
    }
}
