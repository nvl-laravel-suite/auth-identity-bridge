<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Middleware;

use Closure;
use IdentityPlatform\Laravel\IdentityAccess;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Require at least one Identity Platform permission on the authenticated user.
 *
 * Usage: `->middleware('identity.permission:orders.refund')` or
 * `->middleware('identity.permission:orders.refund|orders.cancel')`.
 * Performs a live snapshot refresh automatically on non-GET/HEAD writes.
 */
final class RequireIdentityPermission
{
    public function __construct(
        private readonly IdentityAccess $access,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next, string ...$permissions): Response
    {
        $user = $request->user($this->guardName());
        if ($user === null) {
            abort(401, 'Unauthenticated.');
        }

        $expected = $this->parseList($permissions);
        $fresh = $this->access->shouldRefreshForRequest($request);

        if ($expected === [] || ! $this->access->hasPermission($expected, fresh: $fresh, user: $user)) {
            if (($expired = $this->access->expiredSessionResponse($request)) instanceof Response) {
                return $expired;
            }

            abort(403, 'Missing required Identity Platform permission.');
        }

        return $next($request);
    }

    private function guardName(): string
    {
        $guard = config('identity.guard', 'web');

        return is_string($guard) && $guard !== '' ? $guard : 'web';
    }

    /**
     * @param  array<int|string, string>  $items
     * @return list<string>
     */
    private function parseList(array $items): array
    {
        $parsed = [];
        foreach ($items as $item) {
            foreach (preg_split('/[|,]/', $item) ?: [] as $part) {
                $trimmed = trim($part);
                if ($trimmed !== '') {
                    $parsed[] = $trimmed;
                }
            }
        }

        return array_values(array_unique($parsed));
    }
}
