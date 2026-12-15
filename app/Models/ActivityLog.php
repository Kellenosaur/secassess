<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ActivityLog extends Model
{
    protected $fillable = ['user_id', 'target_id', 'action', 'description', 'meta', 'ip_address'];

    protected function casts(): array
    {
        return ['meta' => 'array'];
    }

    public function user(): BelongsTo
    {
        return $this->belongsTo(User::class);
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }

    /** Record a testing activity for the audit trail. */
    public static function record(string $action, ?string $description = null, ?Target $target = null, array $meta = []): self
    {
        return static::create([
            'user_id' => auth()->id(),
            'target_id' => $target?->id,
            'action' => $action,
            'description' => $description,
            'meta' => $meta ?: null,
            'ip_address' => request()?->ip(),
        ]);
    }
}
