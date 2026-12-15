<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\Finding;
use App\Models\Target;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;
use Inertia\Inertia;

class FindingController extends Controller
{
    public function index(Request $request)
    {
        // Only known values are accepted; anything else is ignored.
        $filters = array_filter([
            'target' => $request->integer('target') ?: null,
            'status' => array_key_exists((string) $request->input('status'), Finding::STATUSES) ? $request->input('status') : null,
            'severity' => in_array($request->input('severity'), Finding::SEVERITIES, true) ? $request->input('severity') : null,
            'category' => array_key_exists((string) $request->input('category'), Finding::CATEGORIES) ? $request->input('category') : null,
            'source' => in_array($request->input('source'), Finding::SOURCES, true) ? $request->input('source') : null,
            'q' => trim((string) $request->input('q')) !== '' ? mb_substr(trim((string) $request->input('q')), 0, 100) : null,
            'sort' => in_array($request->input('sort'), ['priority', 'newest'], true) ? $request->input('sort') : null,
        ]);

        // Applies every active filter except the named ones (faceted counts per chip group).
        $apply = function ($query, array $except = []) use ($filters) {
            $f = array_diff_key($filters, array_flip($except));

            return $query
                ->when($f['target'] ?? null, fn ($q, $id) => $q->where('target_id', $id))
                ->when($f['status'] ?? null, fn ($q, $v) => $q->where('status', $v))
                ->when($f['severity'] ?? null, fn ($q, $v) => $q->where('severity', $v))
                ->when($f['category'] ?? null, fn ($q, $v) => $q->where('category', $v))
                ->when($f['source'] ?? null, fn ($q, $v) => $q->where('source', $v))
                ->when($f['q'] ?? null, fn ($q, $term) => $q->where(function ($w) use ($term) {
                    $like = '%'.$term.'%';
                    $w->where('title', 'like', $like)
                        ->orWhere('affected_url', 'like', $like)
                        ->orWhere('description', 'like', $like);
                    if (ctype_digit(ltrim($term, '#'))) {
                        $w->orWhere('id', (int) ltrim($term, '#'));
                    }
                }));
        };

        $findings = $apply(Finding::query())
            ->with('target:id,name')
            ->when(($filters['sort'] ?? null) === 'priority', fn ($q) => $q->orderByRaw('ai_priority is null')->orderBy('ai_priority'))
            ->when(($filters['sort'] ?? null) === 'newest', fn ($q) => $q->orderByDesc('id'))
            ->orderByRaw($this->severityOrder())
            ->latest()
            ->paginate(25)
            ->withQueryString();

        $group = fn (string $column) => $apply(Finding::query(), [$column])
            ->selectRaw("{$column}, count(*) as total")->groupBy($column)->pluck('total', $column);

        return Inertia::render('Findings/Index', [
            'findings' => $findings,
            'targets' => Target::orderBy('name')->get(['id', 'name']),
            'categories' => Finding::CATEGORIES,
            'severities' => Finding::SEVERITIES,
            'statuses' => Finding::STATUSES,
            'counts' => [
                'all' => $apply(Finding::query(), ['status', 'severity', 'category', 'source', 'q'])->count(),
                'status_all' => $apply(Finding::query(), ['status'])->count(),
                'status' => $group('status'),
                'severity' => $group('severity'),
                'category' => $group('category'),
                'source' => $group('source'),
            ],
            // Cast to object so an empty filter set is sent as {} (not []) to the frontend.
            'filters' => (object) $filters,
            'latestPrioritization' => ($p = \App\Models\AiAnalysis::where('type', 'prioritize')->where('status', 'completed')->latest('id')->first())
                ? ['id' => $p->id, 'created_at' => $p->created_at, 'data' => json_decode($p->response, true), 'target_id' => $p->target_id]
                : null,
        ]);
    }

    public function show(Finding $finding)
    {
        $finding->load(['target:id,name,base_url', 'verifier:id,name', 'scan:id,tool']);

        return Inertia::render('Findings/Show', [
            'finding' => $finding,
            'categoryLabel' => Finding::CATEGORIES[$finding->category] ?? $finding->category,
            'severities' => Finding::SEVERITIES,
        ]);
    }

    /**
     * Human verification: an assessor confirms a finding, rejects it as a false
     * positive, marks it resolved, or returns it to pending. Only confirmed
     * findings count as real vulnerabilities.
     */
    public function verify(Request $request, Finding $finding)
    {
        $data = $request->validate([
            'status' => ['required', Rule::in(array_keys(Finding::STATUSES))],
            'severity' => ['required', Rule::in(Finding::SEVERITIES)],
            'verification_notes' => ['nullable', 'string', 'max:2000'],
        ]);

        $finding->update([
            'status' => $data['status'],
            'severity' => $data['severity'],
            'verification_notes' => $data['verification_notes'] ?? null,
            'verified_by' => $request->user()->id,
            'verified_at' => now(),
        ]);

        ActivityLog::record(
            'finding.'.$data['status'],
            ucfirst(str_replace('_', ' ', $data['status']))." finding \"{$finding->title}\"",
            $finding->target,
            ['finding_id' => $finding->id],
        );

        return back()->with('success', 'Finding updated.');
    }

    private function severityOrder(): string
    {
        return "case severity when 'critical' then 0 when 'high' then 1 when 'medium' then 2 when 'low' then 3 else 4 end";
    }
}
