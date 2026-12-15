<?php

namespace App\Http\Controllers;

use App\Models\Scan;
use App\Models\Target;
use App\Services\Recon\NmapScanner;
use App\Services\ScanService;
use App\Services\ScopeGuard;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;

class ScanController extends Controller
{
    public const STATUSES = ['completed', 'failed', 'blocked', 'running'];

    public function index(Request $request)
    {
        $tools = array_intersect_key(Scan::TOOLS, ScanService::RUNNERS);

        // Only accept known values; anything else is ignored.
        $filters = array_filter([
            'target' => $request->integer('target') ?: null,
            'type' => in_array($request->input('type'), ['recon', 'checks'], true) ? $request->input('type') : null,
            'tool' => array_key_exists((string) $request->input('tool'), $tools) ? $request->input('tool') : null,
            'status' => in_array($request->input('status'), self::STATUSES, true) ? $request->input('status') : null,
            'q' => trim((string) $request->input('q')) !== '' ? mb_substr(trim((string) $request->input('q')), 0, 100) : null,
        ]);

        // Applies every active filter except the ones named, so each chip group
        // can show how many results it would give (faceted counts).
        $apply = function ($query, array $except = []) use ($filters, $tools) {
            $f = array_diff_key($filters, array_flip($except));

            return $query
                ->when($f['target'] ?? null, fn ($q, $id) => $q->where('target_id', $id))
                ->when($f['type'] ?? null, fn ($q, $type) => $type === 'checks'
                    ? $q->whereIn('tool', Scan::CHECKS)
                    : $q->whereNotIn('tool', Scan::CHECKS))
                ->when($f['tool'] ?? null, fn ($q, $tool) => $q->where('tool', $tool))
                ->when($f['status'] ?? null, fn ($q, $status) => $q->where('status', $status))
                ->when($f['q'] ?? null, function ($q, $term) use ($tools) {
                    $matchingTools = array_keys(array_filter($tools, fn ($label, $key) => stripos($label, $term) !== false || stripos($key, $term) !== false, ARRAY_FILTER_USE_BOTH));
                    $q->where(function ($w) use ($term, $matchingTools) {
                        $w->where('command', 'like', '%'.$term.'%')
                            ->orWhereIn('tool', $matchingTools ?: ['__none__']);
                        if (ctype_digit(ltrim($term, '#'))) {
                            $w->orWhere('id', (int) ltrim($term, '#'));
                        }
                    });
                });
        };

        $scans = $apply(Scan::query())
            ->with(['target:id,name', 'triggeredBy:id,name'])
            ->withCount('assets')
            ->latest()
            ->paginate(20)
            ->withQueryString();

        $counts = [
            'all' => $apply(Scan::query(), ['type', 'tool', 'status'])->count(),
            'type' => [
                'all' => $apply(Scan::query(), ['type', 'tool'])->count(),
                'recon' => $apply(Scan::query()->whereNotIn('tool', Scan::CHECKS), ['type', 'tool'])->count(),
                'checks' => $apply(Scan::query()->whereIn('tool', Scan::CHECKS), ['type', 'tool'])->count(),
            ],
            'tool' => $apply(Scan::query(), ['tool'])->selectRaw('tool, count(*) as total')->groupBy('tool')->pluck('total', 'tool'),
            'status' => $apply(Scan::query(), ['status'])->selectRaw('status, count(*) as total')->groupBy('status')->pluck('total', 'status'),
        ];

        $targets = Target::where('status', 'active')->orderBy('name')
            ->withCount(['credentials', 'credentials as mfa_credentials_count' => fn ($q) => $q->where('role', 'admin')])
            ->get(['id', 'name', 'base_url']);

        return Inertia::render('Scans/Index', [
            'scans' => $scans,
            'targets' => $targets,
            'tools' => $tools,
            'checkTools' => Scan::CHECKS,
            'statuses' => self::STATUSES,
            'nmapProfiles' => NmapScanner::PROFILES,
            'filters' => (object) $filters,
            'counts' => $counts,
        ]);
    }

    public function store(Request $request, Target $target, ScanService $service)
    {
        $data = $request->validate([
            'tool' => ['required', Rule::in(array_keys(ScanService::RUNNERS))],
            'profile' => ['nullable', Rule::in(array_keys(NmapScanner::PROFILES))],
            'ports' => ['nullable', 'required_if:profile,custom', 'string', 'max:200', 'regex:/^[0-9,\-\s]+$/'],
            'service_detection' => ['nullable', 'boolean'],
            'test_logout' => ['nullable', 'boolean'],
            'mfa_code' => ['nullable', 'string', 'max:10', 'regex:/^[0-9]*$/'],
        ]);

        if (($data['profile'] ?? null) === 'custom') {
            try {
                ScopeGuard::parsePortSpec($data['ports']);
            } catch (\InvalidArgumentException $e) {
                return back()->withErrors(['ports' => $e->getMessage()]);
            }
        }

        $options = match ($data['tool']) {
            'nmap' => [
                'profile' => $data['profile'] ?? 'scope',
                'ports' => $data['ports'] ?? null,
                'service_detection' => $data['service_detection'] ?? true,
            ],
            'session' => [
                'test_logout' => $data['test_logout'] ?? true,
            ],
            'access_control' => array_filter([
                'mfa_code' => $data['mfa_code'] ?? null,
            ]),
            default => [],
        };

        // Scans run synchronously so results are visible immediately in the demo.
        set_time_limit(600);
        $scan = $service->run($target, $data['tool'], $options, $request->user());

        $flash = match ($scan->status) {
            'completed' => ['success', 'Scan completed.'],
            'blocked' => ['error', 'Blocked by scope guard: '.$scan->error],
            default => ['error', 'Scan failed: '.$scan->error],
        };

        return redirect()->route('scans.show', $scan)->with(...$flash);
    }

    public function show(Scan $scan)
    {
        $scan->load(['target:id,name,base_url', 'triggeredBy:id,name']);

        return Inertia::render('Scans/Show', [
            'scan' => $scan->makeHidden('raw_output'),
            'toolLabel' => Scan::TOOLS[$scan->tool] ?? $scan->tool,
            'isCheck' => in_array($scan->tool, Scan::CHECKS, true),
            'rawOutput' => mb_substr((string) $scan->raw_output, 0, 60000),
            'rawTruncated' => mb_strlen((string) $scan->raw_output) > 60000,
            'assets' => $scan->assets()->orderBy('type')->orderBy('port')->orderBy('url')->get(),
            'aiAnalysis' => ($a = \App\Models\AiAnalysis::where('scan_id', $scan->id)->where('type', 'interpret_scan')->where('status', 'completed')->latest('id')->first())
                ? ['id' => $a->id, 'created_at' => $a->created_at, 'model' => $a->provider.' / '.$a->model, 'data' => json_decode($a->response, true)]
                : null,
            'findings' => $scan->findings()->orderByRaw("case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 when 'low' then 3 else 4 end")->get(['id', 'title', 'severity', 'status', 'category', 'affected_url', 'source']),
        ]);
    }

    /** Download the unmodified tool output as evidence. */
    public function raw(Scan $scan)
    {
        $ext = $scan->tool === 'nmap' ? 'xml' : 'txt';

        return response((string) $scan->raw_output, 200, [
            'Content-Type' => $ext === 'xml' ? 'application/xml' : 'text/plain',
            'Content-Disposition' => "attachment; filename=\"scan-{$scan->id}-{$scan->tool}.{$ext}\"",
        ]);
    }
}
