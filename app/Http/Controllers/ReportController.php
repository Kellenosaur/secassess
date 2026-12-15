<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\Finding;
use App\Models\Report;
use App\Models\Scan;
use App\Models\Target;
use App\Services\Ai\AiAnalyst;
use Barryvdh\DomPDF\Facade\Pdf;
use Illuminate\Http\Request;
use Inertia\Inertia;

class ReportController extends Controller
{
    public function index()
    {
        return Inertia::render('Reports/Index', [
            'reports' => Report::with(['target:id,name', 'generator:id,name'])->latest()->get(['id', 'target_id', 'title', 'snapshot', 'generated_by', 'created_at'])
                ->map(fn ($r) => [
                    'id' => $r->id, 'title' => $r->title, 'target' => $r->target, 'generator' => $r->generator,
                    'created_at' => $r->created_at, 'counts' => $r->snapshot['counts'] ?? [],
                    'overall_risk' => $r->snapshot['summary']['overall_risk'] ?? null,
                    'ai_summary' => $r->snapshot['summary']['source'] === 'ai',
                ]),
            'targets' => Target::orderBy('name')->withCount(['findings as confirmed_count' => fn ($q) => $q->where('status', 'confirmed'),
                'findings as pending_count' => fn ($q) => $q->where('status', 'pending')])->get(['id', 'name']),
        ]);
    }

    public function store(Request $request, Target $target, AiAnalyst $ai)
    {
        $data = $request->validate(['ai_summary' => ['boolean']]);
        set_time_limit(180);

        $target->load(['scopeRules', 'credentials']);
        $confirmed = $target->findings()->with('verifier:id,name')->where('status', 'confirmed')->get()
            ->sortBy(fn ($f) => [$f->ai_priority ?? 999, array_search($f->severity, Finding::SEVERITIES, true)])
            ->values();

        $counts = collect(Finding::SEVERITIES)->mapWithKeys(fn ($s) => [$s => $confirmed->where('severity', $s)->count()]);

        $summary = null;
        $aiNote = null;
        if (($data['ai_summary'] ?? true) && $ai->isConfigured()) {
            $analysis = $ai->executiveSummary($target);
            if ($analysis->status === 'completed') {
                $d = json_decode($analysis->response, true);
                $summary = [
                    'source' => 'ai', 'analysis_id' => $analysis->id,
                    'model' => $analysis->provider.' / '.$analysis->model,
                    'overall_risk' => $d['overall_risk'] ?? $this->riskFromCounts($counts->all()),
                    'text' => $d['executive_summary'] ?? '',
                    'key_risks' => $d['key_risks'] ?? [],
                    'top_recommendations' => $d['top_recommendations'] ?? [],
                ];
            } else {
                $aiNote = 'AI summary failed ('.$analysis->error.'); a standard summary was used.';
            }
        }
        $summary ??= $this->templateSummary($target, $confirmed, $counts->all());

        $scans = $target->scans()->where('status', 'completed')->orderBy('id')->get();
        $nmap = $scans->where('tool', 'nmap')->last();

        $snapshot = [
            'generated_at' => now()->toIso8601String(),
            'target' => $target->only(['name', 'base_url', 'description', 'environment', 'owner_name', 'authorized_by', 'authorization_notes'])
                + ['authorized_from' => optional($target->authorized_from)->toDateString(), 'authorized_until' => optional($target->authorized_until)->toDateString()],
            'scope' => $target->scopeRules->map->only(['type', 'value', 'in_scope', 'notes'])->values(),
            'accounts' => $target->credentials->map(fn ($c) => ['label' => $c->label, 'role' => $c->role, 'mfa' => $c->requires_mfa])->values(),
            'counts' => $counts,
            'totals' => [
                'confirmed' => $confirmed->count(),
                'pending' => $target->findings()->where('status', 'pending')->count(),
                'false_positive' => $target->findings()->where('status', 'false_positive')->count(),
                'resolved' => $target->findings()->where('status', 'resolved')->count(),
            ],
            'summary' => $summary,
            'findings' => $confirmed->map(fn ($f) => [
                'id' => $f->id, 'title' => $f->title, 'severity' => $f->severity,
                'category' => Finding::CATEGORIES[$f->category] ?? $f->category,
                'owasp' => $f->owasp_ref, 'cwe' => $f->cwe, 'url' => $f->affected_url, 'source' => $f->source,
                'description' => $f->description, 'evidence' => $f->evidence, 'recommendation' => $f->recommendation,
                'ai' => $f->ai_explanation ? json_decode($f->ai_explanation, true) : null,
                'ai_priority' => $f->ai_priority,
                'verified_by' => $f->verifier?->name, 'verified_at' => optional($f->verified_at)->toDateTimeString(),
                'notes' => $f->verification_notes,
            ])->values(),
            'scans' => $scans->map(fn ($s) => [
                'id' => $s->id, 'tool' => Scan::TOOLS[$s->tool] ?? $s->tool, 'command' => $s->command,
                'date' => optional($s->started_at)->toDateTimeString(),
            ])->values(),
            'tools' => array_values(array_filter([
                $nmap ? 'Nmap '.($nmap->summary['nmap_version'] ?? '').' (Docker image '.config('secassess.nmap.docker_image').')' : null,
                $scans->contains('tool', 'dns') ? 'nslookup (Windows) and system DNS resolver' : null,
                'SecAssess HTTP analysis modules (Laravel HTTP client / Guzzle)',
                $summary['source'] === 'ai' || $target->findings()->whereNotNull('ai_explanation')->exists()
                    ? 'AI analysis: '.config('secassess.ai.provider').' / '.config('secassess.ai.'.config('secassess.ai.provider').'.model') : null,
            ])),
            'ai_used' => \App\Models\AiAnalysis::where('target_id', $target->id)->where('status', 'completed')->count(),
            'note' => $aiNote,
        ];

        $report = $target->reports()->create([
            'title' => "Security Assessment Report - {$target->name} - ".now()->format('M j, Y'),
            'executive_summary' => $summary['text'],
            'snapshot' => $snapshot,
            'generated_by' => $request->user()->id,
        ]);

        ActivityLog::record('report.generated', "Generated report #{$report->id} ({$confirmed->count()} confirmed findings)", $target);

        return redirect()->route('reports.show', $report)->with('success', 'Report generated.');
    }

    public function show(Report $report)
    {
        $report->load(['target:id,name', 'generator:id,name']);

        return Inertia::render('Reports/Show', ['report' => $report]);
    }

    public function pdf(Request $request, Report $report)
    {
        $report->load('generator:id,name');
        $pdf = Pdf::loadView('reports.pdf', ['report' => $report, 's' => $report->snapshot])->setPaper('a4');
        $name = 'secassess-report-'.$report->id.'.pdf';

        return $request->boolean('inline') ? $pdf->stream($name) : $pdf->download($name);
    }

    private function riskFromCounts(array $c): string
    {
        return match (true) {
            ($c['critical'] ?? 0) > 0 => 'critical',
            ($c['high'] ?? 0) > 0 => 'high',
            ($c['medium'] ?? 0) > 0 => 'medium',
            default => 'low',
        };
    }

    private function templateSummary(Target $target, $confirmed, array $counts): array
    {
        $risk = $this->riskFromCounts($counts);
        $parts = collect($counts)->filter()->map(fn ($n, $s) => "{$n} {$s}")->implode(', ');

        return [
            'source' => 'template',
            'overall_risk' => $risk,
            'text' => "A security assessment of {$target->name} ({$target->base_url}) was performed within the authorized scope. "
                .($confirmed->isEmpty()
                    ? 'No vulnerabilities were confirmed by the assessor.'
                    : "The assessor confirmed {$confirmed->count()} finding(s) ({$parts}). The overall risk rating is {$risk}.")
                .' Every finding in this report was verified by a human assessor; unverified tool or AI output is excluded.',
            'key_risks' => $confirmed->take(5)->pluck('title')->all(),
            'top_recommendations' => $confirmed->take(5)->pluck('recommendation')->filter()->all(),
        ];
    }
}
