<?php

namespace App\Services\Checks;

use App\Exceptions\ScopeViolation;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * Security configuration & HTTPS (OWASP A05:2021 – Security Misconfiguration).
 *
 * Checks the response of the target's base URL for:
 *  - HTTPS availability and HSTS
 *  - presence of standard security headers
 *  - information-leaking headers (Server / X-Powered-By versions)
 *  - Laravel debug mode (detailed error pages)
 */
class SecurityConfigCheck
{
    /** header => [severity, title, recommendation, cwe] */
    private const SECURITY_HEADERS = [
        'content-security-policy' => ['medium', 'Content-Security-Policy header is missing',
            'Add a Content-Security-Policy header to restrict which sources of scripts, styles and frames the browser will load. This is a primary defence against cross-site scripting (XSS).', 'CWE-693'],
        'x-frame-options' => ['medium', 'Clickjacking protection (X-Frame-Options) is missing',
            'Send X-Frame-Options: DENY (or a frame-ancestors directive in the CSP) so the pages cannot be embedded in a malicious iframe.', 'CWE-1021'],
        'x-content-type-options' => ['low', 'X-Content-Type-Options header is missing',
            'Send X-Content-Type-Options: nosniff to stop browsers from MIME-sniffing responses into an unexpected content type.', 'CWE-693'],
        'referrer-policy' => ['low', 'Referrer-Policy header is missing',
            'Send a Referrer-Policy such as strict-origin-when-cross-origin to avoid leaking full URLs to other sites.', 'CWE-200'],
    ];

    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $base = rtrim($target->base_url, '/').'/';
        $decision = $this->guard->checkUrl($target, $base);
        if (! $decision['allowed']) {
            throw new ScopeViolation($decision['reason']);
        }

        $recorder = new FindingRecorder($target, $scan);
        $response = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get($base);

        $headers = array_change_key_case($this->flatHeaders($response), CASE_LOWER);
        $isHttps = str_starts_with(strtolower($base), 'https://');

        $this->checkHttps($recorder, $target, $base, $isHttps, $headers);
        $this->checkSecurityHeaders($recorder, $base, $headers);
        $this->checkVersionLeak($recorder, $base, $headers);
        $this->checkDebugMode($recorder, $target, $scan);

        $counts = $recorder->persist();
        $scan->command = "GET {$base} (header & configuration analysis)";
        $scan->raw_output = $this->transcript($base, $response, $headers);
        $scan->summary = [
            'https' => $isHttps,
            'headers_present' => array_values(array_filter(array_keys(self::SECURITY_HEADERS), fn ($h) => isset($headers[$h]))),
            'findings' => $recorder->count(),
            'by_severity' => $counts,
        ];
    }

    private function checkHttps(FindingRecorder $r, Target $target, string $url, bool $isHttps, array $headers): void
    {
        if (! $isHttps) {
            $local = in_array(strtolower((string) $target->host()), ['127.0.0.1', 'localhost', '::1'], true);
            $r->add([
                'title' => 'Application served over plain HTTP (no TLS)',
                'category' => 'security_config',
                'severity' => $local ? 'low' : 'high',
                'key' => 'no-https',
                'owasp_ref' => 'A02:2021',
                'cwe' => 'CWE-319',
                'affected_url' => $url,
                'description' => 'The application is served over HTTP, so traffic (including the session cookie and login credentials) is not encrypted and can be read or modified on the network.'
                    .($local ? ' The target is running on localhost, which lowers the immediate risk, but production deployments must use HTTPS.' : ''),
                'evidence' => "Request URL uses the http:// scheme: {$url}",
                'recommendation' => 'Serve the application exclusively over HTTPS, redirect HTTP to HTTPS, and add a Strict-Transport-Security (HSTS) header.',
            ]);

            return;
        }

        if (! isset($headers['strict-transport-security'])) {
            $r->add([
                'title' => 'HSTS header (Strict-Transport-Security) is missing',
                'category' => 'security_config',
                'severity' => 'low',
                'key' => 'no-hsts',
                'owasp_ref' => 'A05:2021',
                'cwe' => 'CWE-319',
                'affected_url' => $url,
                'description' => 'Without HSTS a browser can still be downgraded to HTTP by an attacker on the network.',
                'recommendation' => 'Add Strict-Transport-Security: max-age=31536000; includeSubDomains.',
            ]);
        }
    }

    private function checkSecurityHeaders(FindingRecorder $r, string $url, array $headers): void
    {
        foreach (self::SECURITY_HEADERS as $header => [$severity, $title, $recommendation, $cwe]) {
            if (! isset($headers[$header])) {
                $r->add([
                    'title' => $title,
                    'category' => 'security_config',
                    'severity' => $severity,
                    'key' => "missing-header:{$header}",
                    'owasp_ref' => 'A05:2021',
                    'cwe' => $cwe,
                    'affected_url' => $url,
                    'description' => "The response from {$url} does not include the {$header} header.",
                    'evidence' => 'Response headers: '.implode(', ', array_keys($headers)),
                    'recommendation' => $recommendation,
                ]);
            }
        }
    }

    private function checkVersionLeak(FindingRecorder $r, string $url, array $headers): void
    {
        foreach (['server' => 'Server', 'x-powered-by' => 'X-Powered-By'] as $key => $name) {
            if (isset($headers[$key]) && preg_match('/\d/', $headers[$key])) {
                $r->add([
                    'title' => "{$name} header discloses software version",
                    'category' => 'info_disclosure',
                    'severity' => 'low',
                    'key' => "version-header:{$key}",
                    'owasp_ref' => 'A05:2021',
                    'cwe' => 'CWE-200',
                    'affected_url' => $url,
                    'description' => "The {$name} header reveals exact software and version information, which helps an attacker look up known vulnerabilities for that version.",
                    'evidence' => "{$name}: {$headers[$key]}",
                    'recommendation' => "Remove or obscure the {$name} header (e.g. expose_php=Off in PHP, unset the header at the web-server level).",
                ]);
            }
        }
    }

    /**
     * Laravel shows a detailed Whoops/Ignition error page when APP_DEBUG=true.
     * A deliberately malformed request should not reveal stack traces, paths, or env values.
     */
    private function checkDebugMode(FindingRecorder $r, Target $target, Scan $scan): void
    {
        $probe = rtrim($target->base_url, '/').'/'.'secassess-nonexistent-'.substr(md5((string) $scan->id), 0, 8);
        if (! $this->guard->checkUrl($target, $probe)['allowed']) {
            return;
        }

        $resp = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get($probe);
        $body = $resp->body();

        $markers = ['Whoops', 'Ignition', 'APP_KEY', 'vendor\\laravel', 'vendor/laravel', 'Stack trace', 'Illuminate\\'];
        $hit = collect($markers)->first(fn ($m) => str_contains($body, $m));

        if ($resp->status() === 500 || $hit) {
            $r->add([
                'title' => 'Debug mode appears to be enabled (detailed error pages exposed)',
                'category' => 'info_disclosure',
                'severity' => 'high',
                'key' => 'debug-mode',
                'owasp_ref' => 'A05:2021',
                'cwe' => 'CWE-489',
                'affected_url' => $probe,
                'description' => 'The application returned a detailed framework error page. With APP_DEBUG=true, Laravel exposes stack traces, file paths, SQL queries and environment values that help an attacker understand and exploit the system.',
                'evidence' => "Requested a non-existent path.\nHTTP {$resp->status()}".($hit ? "\nResponse body contains the marker: \"{$hit}\"" : ''),
                'recommendation' => 'Set APP_DEBUG=false in the production environment and show a generic error page.',
            ]);
        }
    }

    private function flatHeaders(Response $response): array
    {
        return collect($response->headers())->map(fn ($values) => implode(', ', $values))->all();
    }

    private function transcript(string $url, Response $response, array $headers): string
    {
        $lines = ["GET {$url}", "HTTP {$response->status()} {$response->reason()}", ''];
        foreach ($headers as $name => $value) {
            if (strcasecmp($name, 'set-cookie') === 0) {
                $value = preg_replace('/=([^;]{10})[^;]*/', '=$1…', $value);
            }
            $lines[] = ucwords($name, '-').": {$value}";
        }

        return implode("\n", $lines);
    }
}
