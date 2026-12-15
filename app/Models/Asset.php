<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Asset extends Model
{
    protected $fillable = [
        'target_id', 'scan_id', 'type', 'host', 'port', 'protocol',
        'state', 'service', 'version', 'url', 'data',
    ];

    protected function casts(): array
    {
        return ['data' => 'array'];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }

    public function scan(): BelongsTo
    {
        return $this->belongsTo(Scan::class);
    }
}
