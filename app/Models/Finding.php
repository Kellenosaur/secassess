<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Finding extends Model
{
    /** Assessment categories from the project brief. */
    public const CATEGORIES = [
        'authentication' => 'Authentication and login security',
        'access_control' => 'Access control and authorization',
        'injection' => 'Input validation and injection',
        'session' => 'Session management',
        'exposed_files' => 'Exposed files and directories',
        'info_disclosure' => 'Information disclosure',
        'security_config' => 'Security configuration and HTTPS',
        'business_logic' => 'Business logic vulnerabilities',
    ];

    /** Ordered from most to least severe. */
    public const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];

    public const STATUSES = [
        'pending' => 'Pending verification',
        'confirmed' => 'Confirmed',
        'false_positive' => 'False positive',
        'resolved' => 'Resolved',
    ];

    public const SOURCES = ['tool', 'ai', 'manual'];

    protected $fillable = [
        'target_id', 'scan_id', 'fingerprint', 'title', 'category', 'severity', 'cvss_score',
        'owasp_ref', 'cwe', 'source', 'status', 'affected_url', 'description',
        'evidence', 'recommendation', 'ai_explanation', 'ai_priority',
        'verified_by', 'verified_at', 'verification_notes',
    ];

    protected function casts(): array
    {
        return [
            'cvss_score' => 'decimal:1',
            'verified_at' => 'datetime',
        ];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }

    public function scan(): BelongsTo
    {
        return $this->belongsTo(Scan::class);
    }

    public function verifier(): BelongsTo
    {
        return $this->belongsTo(User::class, 'verified_by');
    }

    /** Only human-verified findings count as real vulnerabilities. */
    public function isConfirmed(): bool
    {
        return $this->status === 'confirmed';
    }
}
