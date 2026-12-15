<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Scan extends Model
{
    public const TOOLS = [
        'nmap' => 'Nmap port & service scan',
        'dns' => 'DNS lookup',
        'http_recon' => 'HTTP fingerprinting & endpoint discovery',
        'security_config' => 'Security configuration & HTTPS',
        'exposed_files' => 'Exposed files & directories',
        'session' => 'Session management',
        'access_control' => 'Access control',
        'info_disclosure' => 'Information disclosure',
        'authentication' => 'Authentication & login security',
        'zap_baseline' => 'OWASP ZAP baseline scan',
    ];

    /** Tools that produce findings (security checks) vs. pure reconnaissance. */
    public const CHECKS = ['security_config', 'exposed_files', 'session', 'access_control', 'info_disclosure', 'authentication'];

    protected $fillable = [
        'target_id', 'tool', 'status', 'parameters', 'command', 'raw_output',
        'summary', 'error', 'triggered_by', 'started_at', 'finished_at',
    ];

    protected function casts(): array
    {
        return [
            'parameters' => 'array',
            'summary' => 'array',
            'started_at' => 'datetime',
            'finished_at' => 'datetime',
        ];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }

    public function assets(): HasMany
    {
        return $this->hasMany(Asset::class);
    }

    public function findings(): HasMany
    {
        return $this->hasMany(Finding::class);
    }

    public function triggeredBy(): BelongsTo
    {
        return $this->belongsTo(User::class, 'triggered_by');
    }
}
