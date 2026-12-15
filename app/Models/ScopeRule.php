<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ScopeRule extends Model
{
    public const TYPES = ['host', 'url_prefix', 'port'];

    protected $fillable = ['target_id', 'type', 'value', 'in_scope', 'notes'];

    protected function casts(): array
    {
        return ['in_scope' => 'boolean'];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }
}
