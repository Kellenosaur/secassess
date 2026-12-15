<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\Target;
use App\Models\TargetCredential;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class TargetCredentialController extends Controller
{
    public function store(Request $request, Target $target)
    {
        $data = $request->validate([
            'label' => ['required', 'string', 'max:120'],
            'role' => ['required', Rule::in(TargetCredential::ROLES)],
            'username' => ['required', 'string', 'max:255'],
            'password' => ['required', 'string', 'max:255'],
            'requires_mfa' => ['boolean'],
            'login_path' => ['nullable', 'string', 'max:255'],
            'username_field' => ['nullable', 'string', 'max:50'],
            'password_field' => ['nullable', 'string', 'max:50'],
            'mfa_path' => ['nullable', 'string', 'max:255'],
            'mfa_field' => ['nullable', 'string', 'max:50'],
        ]);

        $target->credentials()->create([
            ...$data,
            'requires_mfa' => $data['requires_mfa'] ?? false,
            'login_path' => ($data['login_path'] ?? null) ?: '/login',
            'username_field' => ($data['username_field'] ?? null) ?: 'email',
            'password_field' => ($data['password_field'] ?? null) ?: 'password',
            'mfa_field' => ($data['mfa_field'] ?? null) ?: 'code',
        ]);

        ActivityLog::record('credential.added', "Added {$data['role']} test account \"{$data['label']}\"", $target);

        return back()->with('success', 'Test account saved. The password is encrypted at rest.');
    }

    public function destroy(Target $target, TargetCredential $credential)
    {
        abort_unless($credential->target_id === $target->id, 404);

        $credential->delete();
        ActivityLog::record('credential.removed', "Removed test account \"{$credential->label}\"", $target);

        return back()->with('success', 'Test account removed.');
    }
}
