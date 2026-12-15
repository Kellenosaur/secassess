<?php

namespace App\Services\Checks;

use App\Exceptions\ScopeViolation;
use App\Models\Asset;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * Access control & authorization (OWASP A01:2021 – Broken Access Control).
 *
 * For each protected path the check compares what three principals can reach:
 *   - anonymous (no session)
 *   - a lower-privileged account (staff/user)
 *   - optionally a high-privileged account (admin) as a control/baseline
 *
 * A finding is raised when a principal that should NOT reach a path gets 200
 * while the baseline shows the path really is protected content.
 */
class AccessControlCheck
{
    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $recorder = new FindingRecorder($target, $scan);

        $paths = $this->resolvePaths($target, $options);
        if (empty($paths)) {
            throw new ScopeViolation('No in-scope protected paths to test. Run HTTP recon first or add admin paths.');
        }

        // Anonymous principal.
        $anon = fn (string $path) => Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get(rtrim($target->base_url, '/').$path);

        // Lower-privileged session (required).
        $staffCred = $target->credentials()->where('requires_mfa', false)->whereIn('role', ['staff', 'user'])->first();
        $staff = null;
        if ($staffCred) {
            $staff = new TargetSession($target->base_url);
            $r = $staff->login($staffCred);
            if (! $r['ok']) {
                $staff = null;
                $recorder->add([
                    'title' => 'Access-control test could not establish a staff session',
                    'category' => 'access_control', 'severity' => 'info', 'key' => 'staff-login-failed',
                    'description' => 'The staff test account did not log in, so horizontal/vertical access checks as staff were skipped: '.$r['reason'],
                    'recommendation' => 'Verify the staff test credentials.',
                ]);
            }
        }

        // High-privileged session (optional control to confirm paths are genuinely admin-only).
        $admin = null;
        $adminCred = $target->credentials()->where('role', 'admin')->first();
        if ($adminCred && ! empty($options['mfa_code'])) {
            $admin = new TargetSession($target->base_url);
            $r = $admin->login($adminCred, $options['mfa_code']);
            if (! $r['ok']) {
                $admin = null;
            }
        }

        $rows = [];
        foreach ($paths as $path) {
            $url = rtrim($target->base_url, '/').$path;
            if (! $this->guard->checkUrl($target, $url)['allowed']) {
                $rows[] = ['path' => $path, 'skipped' => 'out of scope'];

                continue;
            }

            $anonResp = $anon($path);
            $staffResp = $staff?->get($path);
            $adminResp = $admin?->get($path);

            $row = [
                'path' => $path,
                'anon' => $anonResp->status(),
                'staff' => $staffResp?->status(),
                'admin' => $adminResp?->status(),
            ];
            $rows[] = $row;

            // Determine whether the path is genuinely protected admin content.
            // Baseline: admin (if available) reaches it (200); otherwise assume /admin paths are admin-only.
            $isAdminPath = str_starts_with($path, '/admin');
            $baselineProtected = $admin ? $this->reachable($adminResp) : $isAdminPath;

            if (! $baselineProtected) {
                continue;
            }

            // Vertical escalation: anonymous reaches an admin-only page.
            if ($this->reachable($anonResp)) {
                $recorder->add([
                    'title' => "Unauthenticated access to protected page {$path}",
                    'category' => 'access_control', 'severity' => 'critical', 'key' => "anon-access:{$path}",
                    'owasp_ref' => 'A01:2021', 'cwe' => 'CWE-862',
                    'affected_url' => $url,
                    'description' => "A request with no session reached {$path} and returned HTTP 200. Administrative functionality must require authentication.",
                    'evidence' => $this->evidence($path, $anonResp, 'anonymous (no login)'),
                    'recommendation' => 'Protect this route with authentication (and authorization) middleware; verify it server-side, not only by hiding links.',
                ]);

                continue;
            }

            // Horizontal/vertical escalation: staff reaches an admin-only page.
            if ($staff && $this->reachable($staffResp) && $isAdminPath) {
                $recorder->add([
                    'title' => "Staff account can access admin-only page {$path}",
                    'category' => 'access_control', 'severity' => 'high', 'key' => "staff-access:{$path}",
                    'owasp_ref' => 'A01:2021', 'cwe' => 'CWE-863',
                    'affected_url' => $url,
                    'description' => "A logged-in staff account reached {$path}, an administrative page it should not be authorized to view. This is a broken-access-control / privilege-escalation issue.",
                    'evidence' => $this->evidence($path, $staffResp, 'staff account'),
                    'recommendation' => 'Enforce role/authorization checks on admin routes (e.g. an admin middleware or policy), not just authentication.',
                ]);
            }
        }

        $counts = $recorder->persist();
        $log = array_merge($staff?->log() ?? [], $admin?->log() ?? []);
        $scan->command = 'Access-control comparison across '.count($paths).' paths (anonymous'
            .($staff ? ', staff' : '').($admin ? ', admin' : '').')';
        $scan->raw_output = implode("\n", $log)."\n\nResults:\n".collect($rows)->map(
            fn ($r) => isset($r['skipped'])
                ? "{$r['path']}: skipped ({$r['skipped']})"
                : sprintf('%-32s anon=%s staff=%s admin=%s', $r['path'], $r['anon'] ?? '-', $r['staff'] ?? '-', $r['admin'] ?? '-')
        )->implode("\n");
        $scan->summary = [
            'paths_tested' => count($paths),
            'principals' => array_values(array_filter(['anonymous', $staff ? 'staff' : null, $admin ? 'admin' : null])),
            'matrix' => $rows,
            'findings' => $recorder->count(),
            'by_severity' => $counts,
        ];
    }

    /** A page counts as reachable/authorized when it returns a 2xx response. */
    private function reachable(?Response $resp): bool
    {
        return $resp !== null && $resp->status() >= 200 && $resp->status() < 300;
    }

    /**
     * Build the list of protected paths to test: admin endpoints discovered by
     * recon (preferred) plus a small built-in fallback list.
     */
    private function resolvePaths(Target $target, array $options): array
    {
        $paths = collect();

        // From recon: GET endpoints under /admin or /staff.
        $endpoints = Asset::where('target_id', $target->id)
            ->where('type', 'endpoint')
            ->get(['url', 'service', 'data']);

        foreach ($endpoints as $e) {
            $path = $e->url;
            if (! $path || ! str_starts_with($path, '/')) {
                continue;
            }
            if (preg_match('#^/(admin|staff)(/|$)#', $path) && str_contains((string) $e->service, 'GET')
                && ! preg_match('#\{#', $path)) { // skip parameterised routes like /admin/payroll/{id}
                $paths->push($path);
            }
        }

        // Fallback defaults if recon has not run yet.
        if ($paths->isEmpty()) {
            $paths = collect(['/admin/dashboard', '/admin/employees', '/admin/inventory', '/admin/settings', '/staff/pos']);
        }

        // Honour an explicit override.
        if (! empty($options['paths']) && is_array($options['paths'])) {
            $paths = collect($options['paths']);
        }

        return $paths->unique()->sort()->values()->all();
    }

    private function evidence(string $path, ?Response $resp, string $principal): string
    {
        $len = $resp ? strlen($resp->body()) : 0;

        return "Principal: {$principal}\nGET {$path}\nHTTP ".($resp?->status() ?? 'n/a')."\nResponse size: {$len} bytes"
            ."\n(A 200 here means the page was served; a protected page should redirect to login or return 403.)";
    }
}
