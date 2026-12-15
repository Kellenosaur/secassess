<?php

namespace App\Services\Checks;

use App\Exceptions\ScopeViolation;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;

/**
 * Session management (OWASP A07:2021).
 *
 * Logs in with a test account and inspects the session cookie:
 *  - Secure / HttpOnly / SameSite attributes
 *  - session fixation: does the session identifier change on login?
 *  - logout: is the session actually invalidated afterwards?
 *
 * Requires a non-MFA test credential (a staff/user account).
 */
class SessionCheck
{
    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        if (! $this->guard->checkUrl($target, rtrim($target->base_url, '/').'/login')['allowed']) {
            throw new ScopeViolation('The login path is not in scope.');
        }

        $cred = $target->credentials()
            ->where('requires_mfa', false)
            ->whereIn('role', ['staff', 'user'])
            ->first()
            ?? $target->credentials()->where('requires_mfa', false)->first();

        if (! $cred) {
            throw new ScopeViolation('No non-MFA test account is configured for this target. Add a staff/user credential to run session checks.');
        }

        $recorder = new FindingRecorder($target, $scan);
        $session = new TargetSession($target->base_url);

        $result = $session->login($cred);
        if (! $result['ok']) {
            throw new ScopeViolation('Could not log in with the test account: '.$result['reason']);
        }

        $sessionCookieName = $options['session_cookie'] ?? $session->sessionCookieName() ?? 'laravel_session';
        $cookie = $session->cookieAttributes($sessionCookieName);
        $preLoginSession = $session->preLoginSessionId();
        $postLoginSession = $session->postLoginSessionId();

        $isHttps = str_starts_with(strtolower($target->base_url), 'https://');
        $flags = [
            'secure' => $cookie['Secure'] ?? false,
            'httponly' => $cookie['HttpOnly'] ?? false,
            'samesite' => $this->sameSite($cookie),
        ];

        // HttpOnly
        if (! $flags['httponly']) {
            $recorder->add([
                'title' => 'Session cookie is missing the HttpOnly flag',
                'category' => 'session', 'severity' => 'medium', 'key' => 'cookie-no-httponly',
                'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-1004',
                'affected_url' => $target->base_url,
                'description' => "The {$sessionCookieName} cookie is not marked HttpOnly, so client-side JavaScript can read it. If an XSS flaw exists, the session can be stolen.",
                'evidence' => $this->cookieEvidence($cookie),
                'recommendation' => 'Set the session cookie HttpOnly (Laravel: SESSION_HTTP_ONLY=true).',
            ]);
        }

        // Secure (only meaningful / enforceable on HTTPS)
        if ($isHttps && ! $flags['secure']) {
            $recorder->add([
                'title' => 'Session cookie is missing the Secure flag',
                'category' => 'session', 'severity' => 'high', 'key' => 'cookie-no-secure',
                'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-614',
                'affected_url' => $target->base_url,
                'description' => "The {$sessionCookieName} cookie is not marked Secure, so it can be transmitted over unencrypted HTTP and intercepted.",
                'evidence' => $this->cookieEvidence($cookie),
                'recommendation' => 'Set the session cookie Secure (Laravel: SESSION_SECURE_COOKIE=true) once the app is served over HTTPS.',
            ]);
        }

        // SameSite
        if (in_array(strtolower((string) $flags['samesite']), ['', 'none'], true)) {
            $recorder->add([
                'title' => 'Session cookie has a weak or missing SameSite attribute',
                'category' => 'session', 'severity' => 'low', 'key' => 'cookie-samesite',
                'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-1275',
                'affected_url' => $target->base_url,
                'description' => 'Without SameSite=Lax or Strict the session cookie may be sent on cross-site requests, which weakens CSRF defences.',
                'evidence' => $this->cookieEvidence($cookie),
                'recommendation' => 'Set SameSite to Lax or Strict (Laravel: SESSION_SAME_SITE=lax).',
            ]);
        }

        // Session fixation: the identifier must change after login.
        $rotated = $preLoginSession && $postLoginSession && $preLoginSession !== $postLoginSession;
        if (! $rotated && $preLoginSession) {
            $recorder->add([
                'title' => 'Session identifier is not rotated on login (possible session fixation)',
                'category' => 'session', 'severity' => 'high', 'key' => 'session-fixation',
                'owasp_ref' => 'A07:2021', 'cwe' => 'CWE-384',
                'affected_url' => $target->base_url,
                'description' => 'The session identifier was the same before and after authentication. An attacker who fixes a victim\'s session id before login could hijack the authenticated session.',
                'evidence' => "Pre-login session id:  {$this->short($preLoginSession)}\nPost-login session id: {$this->short($postLoginSession)}\n(identical)",
                'recommendation' => 'Regenerate the session on login (Laravel calls $request->session()->regenerate() in the default Authenticated event).',
            ]);
        }

        // Logout invalidation.
        $logoutAssessed = false;
        $logoutOk = null;
        if (! empty($options['test_logout'])) {
            $logoutOk = $this->checkLogout($session, $target, $recorder, $options);
            $logoutAssessed = $logoutOk !== null;
        }

        $counts = $recorder->persist();
        $scan->command = "Authenticated session analysis as {$cred->label} ({$cred->role})"
            .(! empty($options['test_logout']) && ! $logoutAssessed ? '; logout test skipped (logout path out of scope)' : '');
        $scan->raw_output = implode("\n", $session->log())."\n\nSession cookie attributes:\n".$this->cookieEvidence($cookie);
        $scan->summary = [
            'account' => $cred->label,
            'cookie' => $sessionCookieName,
            'flags' => $flags,
            'session_rotated_on_login' => $rotated,
            'logout_assessed' => $logoutAssessed,
            'logout_invalidates_session' => $logoutOk,
            'findings' => $recorder->count(),
            'by_severity' => $counts,
        ];
    }

    private function checkLogout(TargetSession $session, Target $target, FindingRecorder $recorder, array $options): ?bool
    {
        $protected = $options['authenticated_path'] ?? '/staff/attendance';
        $logoutPath = $options['logout_path'] ?? '/logout';
        $base = rtrim($target->base_url, '/');
        if (! $this->guard->checkUrl($target, $base.$protected)['allowed']
            || ! $this->guard->checkUrl($target, $base.$logoutPath)['allowed']) {
            return null; // out of scope: not assessed, no request sent, no finding
        }

        // Confirm we can reach a protected page while logged in.
        $before = $session->get($protected);

        // The app likely requires POST /logout with CSRF. TargetSession keeps cookies.
        $session->postLogout($logoutPath);

        $after = $session->get($protected);
        // After logout the protected page should redirect to login (302/401/403), not return 200.
        $stillIn = $after->status() === 200;

        if ($stillIn && $before->status() === 200) {
            $recorder->add([
                'title' => 'Session remains valid after logout',
                'category' => 'session', 'severity' => 'high', 'key' => 'logout-no-invalidate',
                'owasp_ref' => 'A07:2021', 'cwe' => 'CWE-613',
                'affected_url' => rtrim($target->base_url, '/').$protected,
                'description' => 'After calling logout, the same session cookie could still access a protected page, so the session was not invalidated server-side.',
                'evidence' => "Before logout: GET {$protected} -> {$before->status()}\nAfter logout:  GET {$protected} -> {$after->status()} (expected a redirect to login)",
                'recommendation' => 'Invalidate the session on logout (Laravel: Auth::logout(); $request->session()->invalidate(); regenerateToken()).',
            ]);
        }

        return ! $stillIn;
    }

    /** Cookie attribute names are case-insensitive ("SameSite", "samesite", ...). */
    private function sameSite(?array $cookie): ?string
    {
        foreach ($cookie ?? [] as $key => $value) {
            if (strcasecmp((string) $key, 'SameSite') === 0) {
                return is_string($value) ? $value : null;
            }
        }

        return null;
    }

    private function cookieEvidence(?array $cookie): string
    {
        if (! $cookie) {
            return '(session cookie not found)';
        }

        return sprintf(
            "Cookie: %s\nSecure: %s\nHttpOnly: %s\nSameSite: %s\nExpires: %s",
            $cookie['Name'],
            ($cookie['Secure'] ?? false) ? 'yes' : 'no',
            ($cookie['HttpOnly'] ?? false) ? 'yes' : 'no',
            $this->sameSite($cookie) ?: '(not set)',
            $cookie['Expires'] ?? 'session',
        );
    }

    private function short(string $value): string
    {
        return mb_substr($value, 0, 12).'…';
    }
}
