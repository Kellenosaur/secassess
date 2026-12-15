<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\AiAnalysis;
use App\Models\Finding;
use App\Models\Report;
use App\Models\Scan;
use App\Models\Target;
use Inertia\Inertia;

class DashboardController extends Controller
{
    public function index()
    {
        $confirmedBySeverity = Finding::where('status', 'confirmed')
            ->selectRaw('severity, count(*) as total')
            ->groupBy('severity')
            ->pluck('total', 'severity');

        $byStatus = Finding::selectRaw('status, count(*) as total')
            ->groupBy('status')
            ->pluck('total', 'status');

        $byCategory = Finding::where('status', 'confirmed')
            ->selectRaw('category, count(*) as total')
            ->groupBy('category')
            ->pluck('total', 'category');

        return Inertia::render('Dashboard', [
            'stats' => [
                'targets' => Target::where('status', 'active')->count(),
                'scans' => Scan::count(),
                'pending' => (int) ($byStatus['pending'] ?? 0),
                'confirmed' => (int) ($byStatus['confirmed'] ?? 0),
                'falsePositive' => (int) ($byStatus['false_positive'] ?? 0),
            ],
            'bySeverity' => collect(Finding::SEVERITIES)->mapWithKeys(fn ($s) => [$s => (int) ($confirmedBySeverity[$s] ?? 0)]),
            'byCategory' => collect(Finding::CATEGORIES)->map(fn ($label, $key) => [
                'key' => $key, 'label' => $label, 'total' => (int) ($byCategory[$key] ?? 0),
            ])->values(),
            'pipeline' => $this->pipeline(),
            'recentActivity' => ActivityLog::with(['user:id,name', 'target:id,name'])->latest()->take(8)->get(),
        ]);
    }

    /**
     * Assessment workflow progress. A step is done once real data exists for it.
     */
    private function pipeline(): array
    {
        $scanDone = fn (array $tools) => Scan::whereIn('tool', $tools)->where('status', 'completed')->exists();

        return [
            ['key' => 'scope', 'label' => 'Scope defined', 'done' => Target::has('scopeRules')->exists()],
            ['key' => 'recon', 'label' => 'Reconnaissance', 'done' => $scanDone(['dns', 'http_recon'])],
            ['key' => 'scanning', 'label' => 'Port scan', 'done' => $scanDone(['nmap'])],
            ['key' => 'assessment', 'label' => 'Security checks', 'done' => $scanDone(['security_config', 'exposed_files', 'session', 'access_control', 'info_disclosure', 'zap_baseline'])],
            ['key' => 'ai', 'label' => 'AI analysis', 'done' => AiAnalysis::where('status', 'completed')->exists()],
            ['key' => 'verify', 'label' => 'Verification', 'done' => Finding::whereNotNull('verified_at')->exists()],
            ['key' => 'risk', 'label' => 'Risk rating', 'done' => Finding::where('status', 'confirmed')->whereNotNull('severity')->exists()],
            ['key' => 'report', 'label' => 'Report', 'done' => Report::exists()],
        ];
    }
}
