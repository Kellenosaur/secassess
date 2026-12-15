<?php

namespace App\Services\Ai;

use App\Models\ActivityLog;
use App\Models\AiAnalysis;
use App\Models\Asset;
use App\Models\Finding;
use App\Models\Scan;
use App\Models\Target;
use Illuminate\Support\Str;
use Throwable;

/**
 * The AI functions of the platform. Every call:
 *   1. builds a prompt from stored evidence only,
 *   2. redacts secrets (Redactor),
 *   3. asks the model for structured JSON,
 *   4. logs the redacted prompt and the raw response (ai_analyses) as evidence.
 *
 * AI output is advisory: suggested findings are created as "pending" with
 * source "ai" and must be verified by an assessor before they count.
 */
class AiAnalyst
{
    private const SYSTEM = <<<'TXT'
You are a senior web application security analyst assisting a human assessor during an
authorized security assessment of a web application owned by the assessment team. The
target runs locally with synthetic test data.

Rules:
- Base every statement only on the evidence provided. If the evidence is insufficient, say so.
- Do not invent vulnerabilities, versions, CVEs or endpoints that are not supported by the evidence.
- Values shown as [REDACTED...] were removed on purpose; never ask for them.
- Your output is advisory. A human assessor verifies every finding.
- Be concise and specific to this application (Laravel / PHP / Inertia.js if the evidence shows it).
- Respond with a single JSON object that matches the requested schema exactly. No markdown.
TXT;

    public function __construct(private AiClient $client)
    {
    }

    public function isConfigured(): bool
    {
        return $this->client->isConfigured();
    }

    /** AI function 1: interpret scan results, suggest findings and recommend further tests. */
    public function interpretScan(Scan $scan): AiAnalysis
    {
        $scan->loadMissing('target.credentials');
        $target = $scan->target;

        // All findings already known for the target, so the AI does not re-suggest them.
        $existing = $target->findings()->pluck('title')->unique()->values()->all();
        $target->loadMissing('scopeRules');
        $scope = $target->scopeRules->map(fn ($r) => ($r->in_scope ? 'IN SCOPE' : 'OUT OF SCOPE')." {$r->type} {$r->value}".($r->notes ? " ({$r->notes})" : ''))->implode("\n");

        $prompt = "TASK: Interpret the output of a security tool run against the target.\n\n"
            ."TARGET: {$target->name} ({$target->base_url})\n"
            ."AUTHORIZED SCOPE (rules of engagement):\n".($scope ?: '(only the target host)')."\n"
            ."Recommended tests MUST stay inside this scope and be non-destructive (no denial of service, no data changes, no brute force against real accounts). "
            ."If a useful test would need out-of-scope access, say in its reason that it requires additional authorization.\n\n"
            .'TOOL: '.(Scan::TOOLS[$scan->tool] ?? $scan->tool)."\n"
            ."COMMAND: {$scan->command}\n\n"
            ."PARSED RESULT (JSON):\n".Str::limit(json_encode($scan->summary, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), 6000)."\n\n"
            ."RAW OUTPUT (excerpt):\n".Str::limit((string) $scan->raw_output, 5000)."\n\n"
            ."FINDINGS ALREADY RECORDED FOR THIS TARGET (do not repeat them, even reworded):\n".($existing ? '- '.implode("\n- ", $existing) : '(none)')."\n\n"
            ."Respond with JSON:\n"
            .'{"summary": "2-4 sentence plain-language interpretation of what this scan shows",'
            .' "key_observations": ["short bullet", ...],'
            .' "suggested_findings": [{"title": "...", "category": "one of: '.implode(', ', array_keys(Finding::CATEGORIES)).'",'
            .' "severity": "critical|high|medium|low|info", "description": "...", "evidence": "the exact part of the output that supports it", "recommendation": "..."}],'
            .' "recommended_tests": [{"test": "...", "reason": "...", "how": "concrete manual or tool-based step"}]}'
            ."\nSuggest at most 4 findings, only if clearly supported by the evidence and not already recorded. An empty list is acceptable. Suggest 2-4 recommended tests.";

        return $this->call('interpret_scan', $target, $prompt, function (array $data, AiAnalysis $analysis) use ($scan, $target) {
            foreach (array_slice($data['suggested_findings'] ?? [], 0, 4) as $f) {
                if (empty($f['title'])) {
                    continue;
                }
                $category = array_key_exists($f['category'] ?? '', Finding::CATEGORIES) ? $f['category'] : 'info_disclosure';
                $severity = in_array($f['severity'] ?? '', Finding::SEVERITIES, true) ? $f['severity'] : 'info';
                $fingerprint = hash('sha256', $target->id.'|'.$category.'|ai:'.Str::slug($f['title']));

                Finding::firstOrCreate(
                    ['target_id' => $target->id, 'fingerprint' => $fingerprint],
                    [
                        'scan_id' => $scan->id,
                        'title' => Str::limit($f['title'], 250),
                        'category' => $category,
                        'severity' => $severity,
                        'source' => 'ai',
                        'status' => 'pending',
                        'description' => $f['description'] ?? null,
                        'evidence' => $f['evidence'] ?? null,
                        'recommendation' => $f['recommendation'] ?? null,
                        'ai_explanation' => null,
                    ],
                );
            }
        }, scan: $scan);
    }

    /** AI function 2: explain a finding and suggest concrete remediation. */
    public function explainFinding(Finding $finding): AiAnalysis
    {
        $finding->loadMissing('target.credentials');
        $target = $finding->target;
        $tech = Asset::where('target_id', $target->id)->where('type', 'technology')
            ->pluck('service')->unique()->implode(', ');

        $prompt = "TASK: Explain this security finding to a developer and recommend how to fix it.\n\n"
            ."TARGET: {$target->name} ({$target->base_url})\n"
            .'KNOWN TECHNOLOGY: '.($tech ?: 'unknown')."\n\n"
            ."FINDING: {$finding->title}\n"
            .'CATEGORY: '.(Finding::CATEGORIES[$finding->category] ?? $finding->category)."\n"
            ."CURRENT SEVERITY: {$finding->severity}\n"
            .'OWASP / CWE: '.($finding->owasp_ref ?? '-').' / '.($finding->cwe ?? '-')."\n"
            .'AFFECTED URL: '.($finding->affected_url ?? '-')."\n"
            ."DESCRIPTION:\n{$finding->description}\n\n"
            ."EVIDENCE:\n".Str::limit((string) $finding->evidence, 4000)."\n\n"
            ."Respond with JSON:\n"
            .'{"explanation": "what the issue is, in plain language",'
            .' "attack_scenario": "how an attacker could realistically abuse it in this application",'
            .' "impact": "what could happen",'
            .' "suggested_severity": "critical|high|medium|low|info",'
            .' "severity_rationale": "why, considering this is a locally hosted app",'
            .' "remediation_steps": ["step 1", "step 2", ...],'
            .' "code_example": "short config or code snippet that fixes it, or empty string",'
            .' "verification": "how the assessor can confirm the fix worked",'
            .' "references": ["OWASP / CWE / documentation names"]}';

        return $this->call('remediation', $target, $prompt, function (array $data) use ($finding) {
            $finding->update(['ai_explanation' => json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE)]);
        }, finding: $finding);
    }

    /** AI function 3: prioritize the open findings of a target. */
    public function prioritize(Target $target): AiAnalysis
    {
        $target->loadMissing('credentials');
        $findings = $target->findings()->whereIn('status', ['pending', 'confirmed'])->get();
        if ($findings->isEmpty()) {
            throw new \RuntimeException('There are no pending or confirmed findings to prioritize.');
        }

        $list = $findings->map(fn ($f) => sprintf(
            '- id=%d | %s | severity=%s | category=%s | status=%s | url=%s | %s',
            $f->id, $f->title, $f->severity, $f->category, $f->status, $f->affected_url ?? '-', Str::limit((string) $f->description, 220),
        ))->implode("\n");

        $prompt = "TASK: Prioritize these findings so the team knows what to fix first.\n"
            ."Consider exploitability, impact on a business app handling payroll and employee data, ease of fixing, and how findings combine.\n\n"
            ."TARGET: {$target->name} ({$target->base_url}), environment: {$target->environment}\n\n"
            ."FINDINGS:\n{$list}\n\n"
            ."Respond with JSON:\n"
            .'{"overall_risk": "critical|high|medium|low",'
            .' "summary": "2-3 sentences on the overall security posture",'
            .' "ranking": [{"id": <finding id>, "priority": 1, "rationale": "one sentence"}, ...]}'
            ."\nRank every finding exactly once. priority 1 = fix first.";

        return $this->call('prioritize', $target, $prompt, function (array $data) use ($findings) {
            $ids = $findings->pluck('id')->all();
            foreach ($data['ranking'] ?? [] as $row) {
                $id = (int) ($row['id'] ?? 0);
                if (in_array($id, $ids, true)) {
                    Finding::where('id', $id)->update(['ai_priority' => max(1, min(255, (int) ($row['priority'] ?? 99)))]);
                }
            }
        });
    }

    /** AI function 4: executive summary for the assessment report. */
    public function executiveSummary(Target $target): AiAnalysis
    {
        $target->loadMissing('credentials');
        $confirmed = $target->findings()->where('status', 'confirmed')->get();
        $counts = $confirmed->countBy('severity');

        $list = $confirmed->map(fn ($f) => "- [{$f->severity}] {$f->title} ({$f->category})")->implode("\n");

        $prompt = "TASK: Write the executive summary of a security assessment report for management.\n\n"
            ."TARGET: {$target->name} ({$target->base_url}) - {$target->description}\n"
            .'CONFIRMED FINDINGS BY SEVERITY: '.json_encode($counts)."\n"
            ."CONFIRMED FINDINGS:\n".($list ?: '(none confirmed)')."\n"
            .'FALSE POSITIVES REJECTED BY ASSESSOR: '.$target->findings()->where('status', 'false_positive')->count()."\n\n"
            ."Only confirmed findings count. Do not mention unconfirmed issues as vulnerabilities.\n"
            ."Respond with JSON:\n"
            .'{"overall_risk": "critical|high|medium|low",'
            .' "executive_summary": "2 short paragraphs for a non-technical reader",'
            .' "key_risks": ["...", ...],'
            .' "top_recommendations": ["most important action first", ...]}';

        return $this->call('summary', $target, $prompt, fn () => null);
    }

    private function call(string $type, Target $target, string $prompt, callable $apply, ?Scan $scan = null, ?Finding $finding = null): AiAnalysis
    {
        $redactor = new Redactor($target);
        $safePrompt = $redactor->redact($prompt);

        $analysis = AiAnalysis::create([
            'target_id' => $target->id,
            'scan_id' => $scan?->id,
            'finding_id' => $finding?->id,
            'type' => $type,
            'provider' => $this->client->provider(),
            'model' => $this->client->model(),
            'prompt' => "SYSTEM:\n".self::SYSTEM."\n\nUSER:\n".$safePrompt,
            'status' => 'running',
            'created_by' => auth()->id(),
        ]);

        try {
            $result = $this->client->json(self::SYSTEM, $safePrompt);
            $analysis->update([
                'response' => json_encode($result['data'], JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE),
                'status' => 'completed',
                'model' => $result['model'],
                'error' => count($result['attempts']) > 1 ? 'Fallback used: '.implode('; ', $result['attempts']) : null,
            ]);
            $apply($result['data'], $analysis);
            ActivityLog::record("ai.{$type}", 'AI analysis: '.str_replace('_', ' ', $type).' ('.$analysis->provider.')', $target, ['ai_analysis_id' => $analysis->id]);
        } catch (Throwable $e) {
            $analysis->update(['status' => 'failed', 'error' => mb_substr($e->getMessage(), 0, 1000)]);
        }

        return $analysis->fresh();
    }
}
