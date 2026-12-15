<?php

namespace App\Services\Checks;

use App\Models\TargetCredential;
use GuzzleHttp\Cookie\CookieJar;
use Illuminate\Http\Client\PendingRequest;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * A browser-like HTTP session against the target that keeps cookies across requests.
 *
 * Used by the authenticated checks (session management, access control). It performs
 * a real form login: fetch the login page for the CSRF token, POST the credentials,
 * and, when required, submit an MFA/TOTP code. Credential values stay on the server.
 */
class TargetSession
{
    private CookieJar $jar;
    private array $log = [];
    private bool $authenticated = false;
    private ?string $sessionCookieName = null;
    private ?string $preLoginSessionId = null;
    private ?string $postLoginSessionId = null;

    public function __construct(private string $baseUrl)
    {
        $this->jar = new CookieJar;
    }

    private function client(): PendingRequest
    {
        return Http::withOptions(['cookies' => $this->jar, 'allow_redirects' => false])
            ->withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->timeout(config('secassess.http.timeout'));
    }

    public function get(string $path): Response
    {
        $url = $this->url($path);
        $resp = $this->client()->get($url);
        $this->log[] = "GET {$url} -> {$resp->status()}";

        return $resp;
    }

    /** POST to a logout endpoint, sending the current CSRF token. */
    public function postLogout(string $path): Response
    {
        $url = $this->url($path);
        $resp = $this->client()->withHeaders($this->xsrfHeader())->asForm()->post($url, []);
        $this->log[] = "POST {$path} (logout) -> {$resp->status()}";

        return $resp;
    }

    /** Name of the framework session cookie (anything that isn't the CSRF/XSRF cookie). */
    public function detectSessionCookie(): ?string
    {
        foreach ($this->jar->toArray() as $c) {
            if (! preg_match('/^(XSRF-TOKEN|csrf)/i', $c['Name'])) {
                return $c['Name'];
            }
        }

        return null;
    }

    /** The value of a cookie currently held in the jar, or null. */
    public function cookie(string $name): ?string
    {
        foreach ($this->jar->toArray() as $c) {
            if (strcasecmp($c['Name'], $name) === 0) {
                return $c['Value'];
            }
        }

        return null;
    }

    /** @return array{Name:string,Value:string,Secure:bool,HttpOnly:bool,...}|null raw cookie attributes */
    public function cookieAttributes(string $name): ?array
    {
        foreach ($this->jar->toArray() as $c) {
            if (strcasecmp($c['Name'], $name) === 0) {
                return $c;
            }
        }

        return null;
    }

    public function isAuthenticated(): bool
    {
        return $this->authenticated;
    }

    public function log(): array
    {
        return $this->log;
    }

    /**
     * Perform a form login. Returns an outcome array; $this->authenticated reflects success.
     *
     * @param  string|null  $mfaCode  TOTP code, required when the credential needs MFA
     * @return array{ok:bool,reason:string,landing:int}
     */
    public function login(TargetCredential $cred, ?string $mfaCode = null): array
    {
        // 1) Load the login page to obtain the CSRF token (meta tag or XSRF cookie).
        $page = $this->client()->get($this->url($cred->login_path));
        $this->log[] = "GET {$cred->login_path} -> {$page->status()} (fetch CSRF token)";
        $token = $this->extractToken($page->body());

        // Capture the pre-authentication session id (for session-fixation analysis).
        $this->sessionCookieName = $this->detectSessionCookie();
        $this->preLoginSessionId = $this->sessionCookieName ? $this->cookie($this->sessionCookieName) : null;

        // 2) Submit credentials.
        $payload = [
            $cred->username_field => $cred->username,
            $cred->password_field => $cred->password, // decrypted by the model cast
        ];
        if ($token) {
            $payload['_token'] = $token;
        }

        $resp = $this->client()
            ->withHeaders($this->xsrfHeader())
            ->asForm()->post($this->url($cred->login_path), $payload);
        $this->log[] = "POST {$cred->login_path} (credentials) -> {$resp->status()}";

        if ($resp->status() === 422 || $resp->status() === 200) {
            return $this->fail('Login was rejected (invalid credentials or validation error).', $resp->status());
        }

        // 3) Handle MFA if the target redirects to a verification step.
        if ($cred->requires_mfa && $cred->mfa_path) {
            if (! $mfaCode) {
                return $this->fail('This account requires an MFA code, but none was provided.', $resp->status());
            }
            $mfaPage = $this->client()->get($this->url($cred->mfa_path));
            $mfaToken = $this->extractToken($mfaPage->body());
            $mfaResp = $this->client()
                ->withHeaders($this->xsrfHeader())
                ->asForm()->post($this->url($cred->mfa_path), array_filter([
                    $cred->mfa_field => $mfaCode,
                    '_token' => $mfaToken,
                ]));
            $this->log[] = "POST {$cred->mfa_path} (MFA code) -> {$mfaResp->status()}";

            if ($mfaResp->status() === 422 || $mfaResp->status() === 200) {
                return $this->fail('MFA verification failed (wrong or expired code).', $mfaResp->status());
            }
        }

        $this->authenticated = true;
        $this->postLoginSessionId = $this->sessionCookieName ? $this->cookie($this->sessionCookieName) : null;

        return ['ok' => true, 'reason' => 'Authenticated successfully.', 'landing' => $resp->status()];
    }

    public function sessionCookieName(): ?string
    {
        return $this->sessionCookieName;
    }

    public function preLoginSessionId(): ?string
    {
        return $this->preLoginSessionId;
    }

    public function postLoginSessionId(): ?string
    {
        return $this->postLoginSessionId;
    }

    private function xsrfHeader(): array
    {
        $xsrf = $this->cookie('XSRF-TOKEN');

        return $xsrf ? ['X-XSRF-TOKEN' => urldecode($xsrf)] : [];
    }

    private function extractToken(string $html): ?string
    {
        if (preg_match('/name="csrf-token"\s+content="([^"]+)"/', $html, $m)) {
            return $m[1];
        }
        if (preg_match('/name="_token"[^>]*value="([^"]+)"/', $html, $m)) {
            return $m[1];
        }

        return null;
    }

    private function fail(string $reason, int $status): array
    {
        $this->authenticated = false;

        return ['ok' => false, 'reason' => $reason, 'landing' => $status];
    }

    private function url(string $path): string
    {
        return rtrim($this->baseUrl, '/').'/'.ltrim($path, '/');
    }
}
