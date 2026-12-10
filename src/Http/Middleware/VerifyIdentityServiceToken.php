<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Middleware;

use Closure;
use IdentityPlatform\Laravel\IdentityServiceAuth;
use Illuminate\Http\Request;
use RuntimeException;
use Symfony\Component\HttpFoundation\Response;

/**
 * Protect internal M2M API routes with Identity Platform service tokens.
 *
 * Usage: `->middleware('identity.service:mail.send')`
 *        `->middleware('identity.service:orders.read,customers.read')`
 */
final class VerifyIdentityServiceToken
{
    public function __construct(
        private readonly IdentityServiceAuth $serviceAuth,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$permissions): Response
    {
        $token = $request->bearerToken();
        if (! is_string($token) || $token === '') {
            $apiKey = $request->header('X-API-Key');
            $trimmed = is_string($apiKey) ? trim($apiKey) : '';
            $token = str_starts_with($trimmed, 'idp_mk_') ? $trimmed : null;
        }

        if ($token === null) {
            return response()->json(['error' => 'service_token_required'], 401);
        }

        try {
            $decision = $this->serviceAuth->verify($token, array_values($permissions), fresh: ! $request->isMethodSafe());
        } catch (RuntimeException $e) {
            $status = $e->getCode() === 403 ? 403 : 401;

            return response()->json([
                'error' => $status === 403 ? 'service_permission_denied' : 'service_token_invalid',
            ], $status);
        }

        $request->attributes->set('identity.service', $decision);

        return $next($request);
    }
}
