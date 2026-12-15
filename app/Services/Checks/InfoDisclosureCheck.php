<?php

namespace App\Services\Checks;

use App\Exceptions\ScopeViolation;
use App\Models\Asset;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Support\Facades\Http;

/**
 * Information disclosure (OWASP A01/A05).
 *
 * Turns facts gathered during reconnaissance into findings, and adds a couple of
 * active probes:
 *  - client-side route list (Ziggy) exposing the full route map to anonymous users
 *  - version-leaking headers
 *  - directory listing on common directories
 */
class InfoDisclosureCheck
{
    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $base = rtrim($target->base_url, '/');
        if (! $this->guard->checkUrl($target, $base.'/')['allowed']) {
            throw new ScopeViolation('Base URL is not in scope.');
        }

        $recorder = new FindingRecorder($target, $scan);
        $notes = [];

        // 1) Exposed client-side route map (Ziggy) seen during recon.
        $reconObs = Asset::where('target_id', $target->id)->where('type', 'endpoint')
            ->whereIn('service', ['GET', 'GET,HEAD'])
            ->get()
            ->filter(fn ($a) => in_array('ziggy', $a->data['sources'] ?? [], true));

        if ($reconObs->isNotEmpty()) {
            $adminRoutes = $reconObs->filter(fn ($a) => str_starts_with($a->url, '/admin'))->count();
            $recorder->add([
                'title' => 'Full application route map is exposed to unauthenticated users',
                'category' => 'info_disclosure', 'severity' => 'medium', 'key' => 'ziggy-route-exposure',
                'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-200',
                'affected_url' => $base.'/login',
                'description' => "The client-side route configuration (Ziggy) embeds the application's entire route list, including {$adminRoutes} admin routes, in pages served to anonymous visitors. This hands an attacker a map of the admin attack surface.",
                'evidence' => 'Routes discovered via the embedded Ziggy object include: '
                    .$reconObs->take(15)->pluck('url')->implode(', ').($reconObs->count() > 15 ? ' …' : ''),
                'recommendation' => 'Limit which routes Ziggy exposes (use only()/except() or group filtering) so that admin routes are not published to unauthenticated clients.',
            ]);
            $notes[] = "Ziggy route exposure: {$reconObs->count()} routes ({$adminRoutes} admin).";
        }

        // 2) Version-leaking headers (active, in case recon not run).
        $resp = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get($base.'/');
        foreach (['Server', 'X-Powered-By'] as $h) {
            $val = $resp->header($h);
            if ($val && preg_match('/\d/', $val)) {
                $recorder->add([
                    'title' => "{$h} header discloses software version",
                    'category' => 'info_disclosure', 'severity' => 'low', 'key' => "version-header:".strtolower($h),
                    'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-200',
                    'affected_url' => $base.'/',
                    'description' => "The {$h} header reveals specific software/version information useful for targeting known vulnerabilities.",
                    'evidence' => "{$h}: {$val}",
                    'recommendation' => "Suppress the {$h} header in production.",
                ]);
                $notes[] = "{$h}: {$val}";
            }
        }

        // 3) Directory listing on common directories.
        foreach (['/storage', '/vendor', '/node_modules', '/build'] as $dir) {
            $url = $base.$dir.'/';
            if (! $this->guard->checkUrl($target, $url)['allowed']) {
                continue;
            }
            $d = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
                ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get($url);
            if ($d->status() === 200 && preg_match('/Index of|Directory listing for/i', $d->body())) {
                $recorder->add([
                    'title' => "Directory listing is enabled on {$dir}",
                    'category' => 'info_disclosure', 'severity' => 'medium', 'key' => "dir-listing:{$dir}",
                    'owasp_ref' => 'A05:2021', 'cwe' => 'CWE-548',
                    'affected_url' => $url,
                    'description' => "The directory {$dir} returns an auto-generated file listing, exposing file names and structure.",
                    'evidence' => "GET {$url}\nHTTP 200, body contains an index listing.",
                    'recommendation' => 'Disable automatic directory indexing (Options -Indexes / autoindex off) and serve only the public web root.',
                ]);
                $notes[] = "Directory listing on {$dir}.";
            }
        }

        $counts = $recorder->persist();
        $scan->command = "Information-disclosure analysis of {$base} (recon review + active probes)";
        $scan->raw_output = $notes ? implode("\n", $notes) : 'No information-disclosure issues detected.';
        $scan->summary = ['findings' => $recorder->count(), 'by_severity' => $counts, 'notes' => $notes];
    }
}
