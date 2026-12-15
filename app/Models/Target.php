<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Target extends Model
{
    public const ENVIRONMENTS = ['local', 'staging', 'production'];

    protected $fillable = [
        'name', 'base_url', 'description', 'environment', 'owner_name',
        'authorized_by', 'authorization_notes', 'authorized_from', 'authorized_until',
        'status', 'created_by',
    ];

    protected function casts(): array
    {
        return [
            'authorized_from' => 'date',
            'authorized_until' => 'date',
        ];
    }

    public function scopeRules(): HasMany
    {
        return $this->hasMany(ScopeRule::class);
    }

    public function scans(): HasMany
    {
        return $this->hasMany(Scan::class);
    }

    public function assets(): HasMany
    {
        return $this->hasMany(Asset::class);
    }

    public function findings(): HasMany
    {
        return $this->hasMany(Finding::class);
    }

    public function credentials(): HasMany
    {
        return $this->hasMany(TargetCredential::class);
    }

    public function activityLogs(): HasMany
    {
        return $this->hasMany(ActivityLog::class);
    }

    public function reports(): HasMany
    {
        return $this->hasMany(Report::class);
    }

    public function creator(): BelongsTo
    {
        return $this->belongsTo(User::class, 'created_by');
    }

    /** Host part of the base URL, e.g. "127.0.0.1". */
    public function host(): ?string
    {
        return parse_url($this->base_url, PHP_URL_HOST) ?: null;
    }

    /** Port of the base URL, falling back to the scheme default. */
    public function port(): int
    {
        $port = parse_url($this->base_url, PHP_URL_PORT);
        if ($port) {
            return (int) $port;
        }

        return parse_url($this->base_url, PHP_URL_SCHEME) === 'https' ? 443 : 80;
    }

    /** True when today is inside the authorized testing window (open-ended if dates are empty). */
    public function isWithinAuthorizationWindow(): bool
    {
        $today = now()->startOfDay();

        if ($this->authorized_from && $today->lt($this->authorized_from)) {
            return false;
        }
        if ($this->authorized_until && $today->gt($this->authorized_until)) {
            return false;
        }

        return true;
    }
}
