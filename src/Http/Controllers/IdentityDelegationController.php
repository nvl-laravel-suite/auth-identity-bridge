<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Http\Controllers;

use Closure;
use IdentityPlatform\Laravel\IdentityClient;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Thin controller for Identity Platform user-to-user Delegations (impersonation).
 *
 * Uses Identity Platform's `delegations/start`, `delegations/redeem`, and `delegations/stop`
 * endpoints and stores the active delegation summary in Laravel's server-side session
 * (`identity.delegation`) for the shell banner — zero extra DB tables.
 */
final class IdentityDelegationController
{
    public function __construct(
        private readonly IdentityClient $client,
    ) {}

    /**
     * Start a support delegation in Identity Platform and redirect to its approval/redeem URL if returned.
     */
    public function start(Request $request): Response
    {
        /** @var array{subjectId: string, reason: string, returnUrl?: ?string, durationMinutes?: ?int} $validated */
        $validated = $request->validate([
            'subjectId' => ['required', 'string'],
            'reason' => ['required', 'string', 'max:500'],
            'returnUrl' => [
                'nullable',
                'string',
                'max:2048',
                function (string $attribute, mixed $value, Closure $fail) use ($request): void {
                    if (! is_string($value) || $value === '') {
                        return;
                    }

                    if (! $this->isAllowedReturnUrl($value, $request)) {
                        $fail('The return URL must be a relative path or match the current host.');
                    }
                },
            ],
            'durationMinutes' => ['nullable', 'integer', 'min:5', 'max:120'],
        ]);

        $response = $this->client->startDelegation(array_filter([
            'subjectId' => $validated['subjectId'],
            'reason' => $validated['reason'],
            'returnUrl' => $validated['returnUrl'] ?? route('identity.delegation.redeem'),
            'durationMinutes' => $validated['durationMinutes'] ?? null,
        ], static fn (mixed $v): bool => $v !== null));

        $data = $this->extractData($response);
        $redirectCandidate = $data['approvalUrl'] ?? $data['redirectUrl'] ?? null;
        $redirectUrl = is_string($redirectCandidate) && $redirectCandidate !== '' ? $redirectCandidate : null;

        if ($redirectUrl !== null) {
            return $request->header('X-Inertia') === 'true'
                ? response('', 409, ['X-Inertia-Location' => $redirectUrl])
                : redirect()->away($redirectUrl);
        }

        $this->storeDelegation($request, $data);

        return back();
    }

    /**
     * Redeem a delegation approval token returned from Identity Platform.
     */
    public function redeem(Request $request): RedirectResponse
    {
        $token = $request->query('token') ?? $request->input('token');
        if (! is_string($token) || $token === '') {
            abort(400, 'Missing delegation token.');
        }

        $response = $this->client->redeemDelegation(['token' => $token]);
        $data = $this->extractData($response);

        $this->storeDelegation($request, $data);

        $consumer = $this->client->consumer($request);

        return redirect()->route($consumer['post_login_route']);
    }

    /**
     * Stop the active Identity Platform delegation and clear session state.
     */
    public function stop(Request $request): RedirectResponse
    {
        $active = $request->session()->get('identity.delegation');
        $delegationId = is_array($active) && is_string($active['id'] ?? null) ? $active['id'] : null;

        if ($delegationId !== null) {
            $this->client->stopDelegation(['delegationId' => $delegationId]);
        } else {
            $this->client->stopDelegation();
        }

        $request->session()->forget('identity.delegation');

        return back();
    }

    private function isAllowedReturnUrl(string $value, Request $request): bool
    {
        if (str_contains($value, '\\')) {
            return false;
        }

        if (str_starts_with($value, '/') && ! str_starts_with($value, '//')) {
            return true;
        }

        if (filter_var($value, FILTER_VALIDATE_URL) === false) {
            return false;
        }

        $scheme = parse_url($value, PHP_URL_SCHEME);
        $host = parse_url($value, PHP_URL_HOST);
        $port = parse_url($value, PHP_URL_PORT);
        $user = parse_url($value, PHP_URL_USER);
        $pass = parse_url($value, PHP_URL_PASS);

        if (
            ! is_string($scheme)
            || ! in_array(strtolower($scheme), ['http', 'https'], true)
            || ! is_string($host)
            || $user !== null
            || $pass !== null
        ) {
            return false;
        }

        if (strcasecmp($host, $request->getHost()) !== 0) {
            return false;
        }

        if (strtolower($scheme) !== strtolower($request->getScheme())) {
            return false;
        }

        $requestPort = $request->getPort();
        $defaultPort = strtolower($scheme) === 'https' ? 443 : 80;
        $effectiveTargetPort = is_int($port) ? $port : $defaultPort;
        $effectiveRequestPort = is_int($requestPort) ? $requestPort : $defaultPort;

        return $effectiveTargetPort === $effectiveRequestPort;
    }

    /**
     * @param  array<string, mixed>  $response
     * @return array<string, mixed>
     */
    private function extractData(array $response): array
    {
        if (! is_array($response['data'] ?? null)) {
            return $response;
        }

        /** @var array<string, mixed> $nested */
        $nested = $response['data'];

        return $nested;
    }

    /**
     * @param  array<string, mixed>  $data
     */
    private function storeDelegation(Request $request, array $data): void
    {
        $id = $data['id'] ?? $data['delegationId'] ?? null;
        $status = $data['status'] ?? null;
        $expiresAt = $data['expiresAt'] ?? $data['expires_at'] ?? null;
        $actor = is_array($data['actor'] ?? null) ? $data['actor'] : [];
        $subject = is_array($data['subject'] ?? null) ? $data['subject'] : [];
        $actorName = $data['actorName'] ?? $actor['name'] ?? null;
        $subjectName = $data['subjectName'] ?? $subject['name'] ?? null;

        $fallbackActorName = null;
        $user = $request->user();
        if ($user !== null && is_string($user->getAttribute('name'))) {
            $fallbackActorName = $user->getAttribute('name');
        }

        $request->session()->put('identity.delegation', [
            'id' => is_string($id) && $id !== '' ? $id : null,
            'status' => is_string($status) && $status !== '' ? $status : 'active',
            'expiresAt' => is_string($expiresAt) && $expiresAt !== '' ? $expiresAt : null,
            'actorName' => is_string($actorName) && $actorName !== '' ? $actorName : $fallbackActorName,
            'subjectName' => is_string($subjectName) && $subjectName !== '' ? $subjectName : null,
            'stopRoute' => route('identity.delegation.stop'),
        ]);
    }
}
