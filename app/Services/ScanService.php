<?php

namespace App\Services;

use App\Exceptions\ScopeViolation;
use App\Models\ActivityLog;
use App\Models\Scan;
use App\Models\Target;
use App\Models\User;
use App\Services\Checks\AccessControlCheck;
use App\Services\Checks\ExposedFilesCheck;
use App\Services\Checks\InfoDisclosureCheck;
use App\Services\Checks\SecurityConfigCheck;
use App\Services\Checks\SessionCheck;
use App\Services\Recon\DnsLookup;
use App\Services\Recon\HttpRecon;
use App\Services\Recon\NmapScanner;
use Throwable;

/**
 * Runs a tool against a target and records everything as evidence:
 * who ran it, the exact command, raw output, parsed results and the outcome.
 */
class ScanService
{
    public const RUNNERS = [
        'nmap' => NmapScanner::class,
        'dns' => DnsLookup::class,
        'http_recon' => HttpRecon::class,
        'security_config' => SecurityConfigCheck::class,
        'exposed_files' => ExposedFilesCheck::class,
        'session' => SessionCheck::class,
        'access_control' => AccessControlCheck::class,
        'info_disclosure' => InfoDisclosureCheck::class,
    ];

    public function run(Target $target, string $tool, array $options, ?User $user = null): Scan
    {
        $target->load('scopeRules');

        $scan = $target->scans()->create([
            'tool' => $tool,
            'status' => 'running',
            'parameters' => $options,
            'triggered_by' => $user?->id,
            'started_at' => now(),
        ]);

        $label = Scan::TOOLS[$tool] ?? $tool;
        ActivityLog::record('scan.started', "Started {$label} (scan #{$scan->id})", $target, ['scan_id' => $scan->id]);

        try {
            app(self::RUNNERS[$tool])->run($scan, $target, $options);
            $scan->status = 'completed';
        } catch (ScopeViolation $e) {
            $scan->status = 'blocked';
            $scan->error = $e->getMessage();
        } catch (Throwable $e) {
            report($e);
            $scan->status = 'failed';
            $scan->error = mb_substr($e->getMessage(), 0, 2000);
        }

        $scan->finished_at = now();
        $scan->save();

        $desc = match ($scan->status) {
            'completed' => "Completed {$label} (scan #{$scan->id})",
            'blocked' => "Scope guard blocked {$label}: {$scan->error}",
            default => "{$label} failed: ".mb_substr($scan->error, 0, 200),
        };
        ActivityLog::record("scan.{$scan->status}", $desc, $target, ['scan_id' => $scan->id]);

        return $scan;
    }
}
