<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Middleware;

use Closure;
use IdentityPlatform\Laravel\IdentityAccess;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Require the Identity Platform `admin.access` permission on the authenticated user.
 *
 * Replaces legacy `can:administrator` with an explicit Identity Platform guard.
 * Performs a live snapshot refresh automatically on non-GET/HEAD writes.
 */
final class RequireIdentityAdmin
{
    public function __construct(
        private readonly IdentityAccess $access,
    ) {}

    /**
     * @param  Closure(Request): Response  $next
     */
    public function handle(Request $request, Closure $next): Response
    {
        $user = $request->user($this->guardName());
        if ($user === null) {
            abort(401, 'Unauthenticated.');
        }

        $configured = config('identity.permissions.admin_permission', 'admin.access');
        $permission = is_string($configured) && $configured !== '' ? $configured : 'admin.access';
        $fresh = $this->access->shouldRefreshForRequest($request);

        if (! $this->access->hasPermission($permission, fresh: $fresh, user: $user)) {
            if (($expired = $this->access->expiredSessionResponse($request)) instanceof Response) {
                return $expired;
            }

            abort(403, 'Missing required Identity Platform administrator access.');
        }

        return $next($request);
    }

    private function guardName(): string
    {
        $guard = config('identity.guard', 'web');

        return is_string($guard) && $guard !== '' ? $guard : 'web';
    }
}
