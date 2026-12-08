<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Auth;

use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Optional host renderer for the `/auth/contexts` choice screen (for example Inertia or custom JSON).
 *
 * @api
 *
 * @phpstan-import-type ContextOption from \IdentityPlatform\Laravel\Authorization\AuthorizationClient
 */
interface ContextsViewRenderer
{
    /**
     * Render the context selection response for an authenticated browser session.
     *
     * @param  array{contexts: list<ContextOption>, contextVersion: int}  $contexts
     */
    public function render(Request $request, array $contexts): Response;
}
