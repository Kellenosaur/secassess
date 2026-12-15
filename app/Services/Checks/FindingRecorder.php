<?php

namespace App\Services\Checks;

use App\Models\Finding;
use App\Models\Scan;
use App\Models\Target;

/**
 * Collects findings produced by a security check and writes them to the database.
 *
 * Findings are identified by a fingerprint (category + a stable key). Re-running a
 * check updates the existing finding in place rather than creating duplicates, and
 * never overwrites an assessor's verification decision.
 */
class FindingRecorder
{
    private array $findings = [];

    public function __construct(private Target $target, private Scan $scan)
    {
    }

    /**
     * @param  array{title:string,category:string,severity:string,key:string,
     *               description?:string,evidence?:string,recommendation?:string,
     *               affected_url?:string,cvss_score?:float,owasp_ref?:string,cwe?:string}  $data
     */
    public function add(array $data): void
    {
        $this->findings[] = $data;
    }

    /** True if any finding of at least the given severity was recorded. */
    public function hasAtLeast(string $severity): bool
    {
        $rank = array_flip(Finding::SEVERITIES); // critical=0 … info=4
        $threshold = $rank[$severity] ?? 4;

        return collect($this->findings)->contains(fn ($f) => ($rank[$f['severity']] ?? 4) <= $threshold);
    }

    public function count(): int
    {
        return count($this->findings);
    }

    /** @return array summary counts by severity */
    public function persist(): array
    {
        $counts = array_fill_keys(Finding::SEVERITIES, 0);

        foreach ($this->findings as $data) {
            $fingerprint = hash('sha256', $this->target->id.'|'.$data['category'].'|'.$data['key']);

            $existing = Finding::where('target_id', $this->target->id)
                ->where('fingerprint', $fingerprint)
                ->first();

            $attributes = [
                'target_id' => $this->target->id,
                'scan_id' => $this->scan->id,
                'fingerprint' => $fingerprint,
                'title' => $data['title'],
                'category' => $data['category'],
                'severity' => $data['severity'],
                'source' => 'tool',
                'affected_url' => $data['affected_url'] ?? null,
                'description' => $data['description'] ?? null,
                'evidence' => $data['evidence'] ?? null,
                'recommendation' => $data['recommendation'] ?? null,
                'cvss_score' => $data['cvss_score'] ?? null,
                'owasp_ref' => $data['owasp_ref'] ?? null,
                'cwe' => $data['cwe'] ?? null,
            ];

            if ($existing) {
                // Refresh the technical detail, but keep the human verification decision.
                $existing->fill($attributes);
                if ($existing->status !== 'pending') {
                    $existing->scan_id = $this->scan->id;
                }
                $existing->save();
            } else {
                Finding::create($attributes + ['status' => 'pending']);
            }

            $counts[$data['severity']]++;
        }

        return $counts;
    }
}
