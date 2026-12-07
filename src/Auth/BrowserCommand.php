<?php

declare(strict_types=1);

namespace IdentityPlatform\Laravel\Auth;

use IdentityPlatform\Laravel\Exceptions\IdentityException;
use IdentityPlatform\Laravel\Support\IdentityConfig;
use Illuminate\Contracts\Encryption\DecryptException;
use Illuminate\Contracts\Encryption\Encrypter;
use Illuminate\Cookie\CookieValuePrefix;
use Illuminate\Cookie\Middleware\EncryptCookies;
use Illuminate\Http\Request;

/** Shared POST + exact Origin + native CSRF admission for public browser commands. */
final class BrowserCommand
{
    public function __construct(private IdentityConfig $config, private Encrypter $encrypter) {}

    public function assert(Request $request): void
    {
        if ($request->method() !== 'POST' || $request->header('Origin') !== $this->config->appOrigin()) {
            throw new IdentityException('origin_refused', 403);
        }
        $token = $request->input('_token', $request->header('X-CSRF-TOKEN'));
        if ($token === null) {
            $token = $this->xsrfToken($request->header('X-XSRF-TOKEN'));
        }
        if (! $request->hasSession() || ! is_string($token) || ! hash_equals($request->session()->token(), $token)) {
            throw new IdentityException('csrf_refused', 419);
        }
    }

    /** Read the encrypted XSRF-TOKEN cookie echo the way Laravel's CSRF middleware does (axios/Inertia). */
    private function xsrfToken(mixed $header): ?string
    {
        if (! is_string($header) || $header === '') {
            return null;
        }
        try {
            $value = $this->encrypter->decrypt($header, EncryptCookies::serialized('XSRF-TOKEN'));
        } catch (DecryptException) {
            return null;
        }

        return is_string($value) ? CookieValuePrefix::remove($value) : null;
    }
}
