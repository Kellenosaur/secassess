<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Report extends Model
{
    protected $fillable = [
        'target_id', 'title', 'executive_summary', 'snapshot', 'file_path', 'generated_by',
    ];

    protected function casts(): array
    {
        return ['snapshot' => 'array'];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }

    public function generator(): BelongsTo
    {
        return $this->belongsTo(User::class, 'generated_by');
    }
}
