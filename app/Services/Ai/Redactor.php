<?php

namespace App\Services\Ai;

use App\Models\Target;

/**
 * Removes secrets from text before it is sent to an external AI provider.
 *
 * Redacted: test-account usernames and passwords, cookie and session values,
 * CSRF tokens, Authorization / bearer tokens, key=value secrets (APP_KEY,
 * DB_PASSWORD, ...), JWTs, long random tokens and email addresses.
 * Kept: hostnames, ports, paths, status codes and header names, which the
 * analysis needs.
 */
class Redactor
{
    private array $literals = [];

    public function __construct(?Target $target = null)
    {
        if ($target) {
            foreach ($target->credentials as $cred) {
                if (strlen((string) $cred->password) >= 3) {
                    $this->literals[(string) $cred->password] = '[REDACTED_PASSWORD]';
                }
                if ($cred->username) {
                    $this->literals[$cred->username] = '[TEST_ACCOUNT_'.strtoupper($cred->role).']';
                }
            }
        }
    }

    public function redact(string $text): string
    {
        // 1) Exact credential values known to the platform.
        if ($this->literals) {
            $text = strtr($text, $this->literals);
        }

        $patterns = [
            // Cookie / Set-Cookie values: keep the name, drop the value.
            '/((?:Set-)?Cookie:\s*)([^\r\n]+)/i' => fn ($m) => $m[1].preg_replace('/=([^;,\s]+)/', '=[REDACTED]', $m[2]),
            // Authorization headers.
            '/(Authorization:\s*)(\S+\s+)?\S+/i' => fn ($m) => $m[1].'[REDACTED]',
            // CSRF / XSRF tokens.
            '/((?:_token|csrf-token|X-XSRF-TOKEN|XSRF-TOKEN)["\'=:\s]+(?:content=")?)[A-Za-z0-9+\/=%._-]{16,}/i' => fn ($m) => $m[1].'[REDACTED_TOKEN]',
            // key=value secrets (APP_KEY=..., DB_PASSWORD=..., "password": "...").
            '/\b([A-Z0-9_]*(?:KEY|SECRET|PASSWORD|PASS|TOKEN)[A-Z0-9_]*\s*[=:]\s*)("?)[^\s"\r\n]+\2/i' => fn ($m) => $m[1].'[REDACTED]',
            '/("(?:password|secret|token|api_key|apikey)"\s*:\s*")[^"]*"/i' => fn ($m) => $m[1].'[REDACTED]"',
            // JWTs.
            '/\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b/' => fn () => '[REDACTED_JWT]',
            // Email addresses.
            '/\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/i' => fn () => '[REDACTED_EMAIL]',
            // Long random-looking tokens (session ids, hashes, base64 blobs).
            '/\b(?=[A-Za-z0-9+\/]*\d)(?=[A-Za-z0-9+\/]*[A-Za-z])[A-Za-z0-9+\/]{40,}={0,2}/' => fn () => '[REDACTED_TOKEN]',
        ];

        foreach ($patterns as $regex => $replace) {
            $text = preg_replace_callback($regex, $replace, $text) ?? $text;
        }

        return $text;
    }
}
