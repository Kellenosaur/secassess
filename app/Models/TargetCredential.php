<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class TargetCredential extends Model
{
    public const ROLES = ['admin', 'staff', 'user'];

    protected $fillable = [
        'target_id', 'label', 'role', 'username', 'password', 'requires_mfa',
        'login_path', 'username_field', 'password_field', 'mfa_path', 'mfa_field',
    ];

    /** The password never leaves the server. */
    protected $hidden = ['password'];

    protected function casts(): array
    {
        return [
            'password' => 'encrypted',
            'requires_mfa' => 'boolean',
        ];
    }

    public function target(): BelongsTo
    {
        return $this->belongsTo(Target::class);
    }
}
