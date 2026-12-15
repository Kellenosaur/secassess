<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\Asset;
use App\Models\Finding;
use App\Models\Scan;
use App\Models\ScopeRule;
use App\Models\Target;
use App\Services\Recon\NmapScanner;
use App\Services\ScanService;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;

class TargetController extends Controller
{
    public function index()
    {
        $targets = Target::query()
            ->withCount([
                'scopeRules',
                'scans',
                'findings',
                'findings as pending_findings_count' => fn ($q) => $q->where('status', 'pending'),
                'findings as confirmed_findings_count' => fn ($q) => $q->where('status', 'confirmed'),
            ])
            ->orderByRaw("status = 'archived'")
            ->latest()
            ->get();

        return Inertia::render('Targets/Index', ['targets' => $targets]);
    }

    public function create()
    {
        return Inertia::render('Targets/Form', [
            'target' => null,
            'environments' => Target::ENVIRONMENTS,
        ]);
    }

    public function store(Request $request)
    {
        $data = $this->validated($request);
        $data['created_by'] = $request->user()->id;

        $target = Target::create($data);

        // Sensible default boundary: the target's own host and port are in scope.
        if ($host = $target->host()) {
            $target->scopeRules()->create(['type' => 'host', 'value' => $host, 'in_scope' => true, 'notes' => 'Target host (auto-added)']);
            $target->scopeRules()->create(['type' => 'port', 'value' => (string) $target->port(), 'in_scope' => true, 'notes' => 'Target port (auto-added)']);
        }

        ActivityLog::record('target.created', "Registered target {$target->name} ({$target->base_url})", $target);

        return redirect()->route('targets.show', $target)->with('success', 'Target registered. Review its scope rules below.');
    }

    public function show(Target $target)
    {
        $target->load([
            'scopeRules' => fn ($q) => $q->orderByDesc('in_scope')->orderBy('type'),
            'credentials' => fn ($q) => $q->orderBy('role'),
            'creator:id,name',
        ]);

        $severityCounts = $target->findings()
            ->where('status', 'confirmed')
            ->selectRaw('severity, count(*) as total')
            ->groupBy('severity')
            ->pluck('total', 'severity');

        // Attack surface = assets from the most recent completed run of each tool.
        $latestScanIds = $target->scans()->where('status', 'completed')
            ->selectRaw('max(id) as id')->groupBy('tool')->pluck('id');
        $assets = Asset::whereIn('scan_id', $latestScanIds)->orderBy('port')->orderBy('url')->get();

        return Inertia::render('Targets/Show', [
            'target' => $target,
            'withinWindow' => $target->isWithinAuthorizationWindow(),
            'scopeTypes' => ScopeRule::TYPES,
            'tools' => array_intersect_key(Scan::TOOLS, ScanService::RUNNERS),
            'checkTools' => Scan::CHECKS,
            'nmapProfiles' => NmapScanner::PROFILES,
            'credentialRoles' => \App\Models\TargetCredential::ROLES,
            'surface' => [
                'ports' => $assets->where('type', 'port')->values(),
                'technologies' => $assets->where('type', 'technology')->values(),
                'endpoints' => $assets->where('type', 'endpoint')->values(),
                'dns' => $assets->where('type', 'dns_record')->values(),
            ],
            'stats' => [
                'scans' => $target->scans()->count(),
                'assets' => $assets->count(),
                'pending' => $target->findings()->where('status', 'pending')->count(),
                'confirmed' => $target->findings()->where('status', 'confirmed')->count(),
                'bySeverity' => collect(Finding::SEVERITIES)->mapWithKeys(fn ($s) => [$s => (int) ($severityCounts[$s] ?? 0)]),
            ],
            'recentScans' => $target->scans()->latest()->take(5)->get(['id', 'tool', 'status', 'created_at', 'finished_at']),
            'activity' => $target->hasMany(ActivityLog::class)->with('user:id,name')->latest()->take(8)->get(),
        ]);
    }

    public function edit(Target $target)
    {
        return Inertia::render('Targets/Form', [
            'target' => $target,
            'environments' => Target::ENVIRONMENTS,
        ]);
    }

    public function update(Request $request, Target $target)
    {
        $target->update($this->validated($request));
        ActivityLog::record('target.updated', "Updated target {$target->name}", $target);

        return redirect()->route('targets.show', $target)->with('success', 'Target updated.');
    }

    /** Archive / re-activate. Archived targets can no longer be scanned. */
    public function toggleStatus(Target $target)
    {
        $target->update(['status' => $target->status === 'active' ? 'archived' : 'active']);
        ActivityLog::record("target.{$target->status}", "Target {$target->name} is now {$target->status}", $target);

        return back()->with('success', "Target {$target->status}.");
    }

    private function validated(Request $request): array
    {
        return $request->validate([
            'name' => ['required', 'string', 'max:120'],
            'base_url' => ['required', 'url:http,https', 'max:255'],
            'description' => ['nullable', 'string', 'max:2000'],
            'environment' => ['required', Rule::in(Target::ENVIRONMENTS)],
            'owner_name' => ['nullable', 'string', 'max:120'],
            'authorized_by' => ['required', 'string', 'max:120'],
            'authorization_notes' => ['nullable', 'string', 'max:4000'],
            'authorized_from' => ['nullable', 'date'],
            'authorized_until' => ['nullable', 'date', 'after_or_equal:authorized_from'],
        ]);
    }
}
