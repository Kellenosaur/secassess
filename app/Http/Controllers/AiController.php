<?php

namespace App\Http\Controllers;

use App\Models\AiAnalysis;
use App\Models\Finding;
use App\Models\Scan;
use App\Models\Target;
use App\Services\Ai\AiAnalyst;
use Illuminate\Http\RedirectResponse;
use Inertia\Inertia;

class AiController extends Controller
{
    public const TYPES = [
        'interpret_scan' => 'Scan interpretation & test recommendations',
        'remediation' => 'Vulnerability explanation & remediation',
        'prioritize' => 'Risk prioritization',
        'summary' => 'Executive summary',
    ];

    public function __construct(private AiAnalyst $ai)
    {
        set_time_limit(180);
    }

    public function index()
    {
        return Inertia::render('Ai/Index', [
            'analyses' => AiAnalysis::with(['target:id,name', 'scan:id,tool', 'finding:id,title'])
                ->latest()->paginate(25, ['id', 'target_id', 'scan_id', 'finding_id', 'type', 'provider', 'model', 'status', 'error', 'created_at']),
            'types' => self::TYPES,
        ]);
    }

    public function show(AiAnalysis $analysis)
    {
        $analysis->load(['target:id,name', 'scan:id,tool', 'finding:id,title']);

        return Inertia::render('Ai/Show', [
            'analysis' => $analysis,
            'typeLabel' => self::TYPES[$analysis->type] ?? $analysis->type,
        ]);
    }

    public function interpretScan(Scan $scan): RedirectResponse
    {
        abort_unless($scan->status === 'completed', 422, 'Only completed scans can be analyzed.');

        return $this->respond($this->ai->interpretScan($scan), 'AI interpretation ready. Any suggested findings were added as pending.');
    }

    public function explainFinding(Finding $finding): RedirectResponse
    {
        return $this->respond($this->ai->explainFinding($finding), 'AI explanation ready.');
    }

    public function prioritize(Target $target): RedirectResponse
    {
        try {
            $analysis = $this->ai->prioritize($target);
        } catch (\RuntimeException $e) {
            return back()->with('error', $e->getMessage());
        }

        return $this->respond($analysis, 'Findings prioritized by AI.');
    }

    private function respond(AiAnalysis $analysis, string $ok): RedirectResponse
    {
        return $analysis->status === 'completed'
            ? back()->with('success', $ok)
            : back()->with('error', 'AI request failed: '.$analysis->error);
    }
}
