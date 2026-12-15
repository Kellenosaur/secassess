<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use App\Models\ScopeRule;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Http\Request;
use Illuminate\Validation\Rule;

class ScopeRuleController extends Controller
{
    public function store(Request $request, Target $target)
    {
        $data = $request->validate([
            'type' => ['required', Rule::in(ScopeRule::TYPES)],
            'value' => ['required', 'string', 'max:255'],
            'in_scope' => ['required', 'boolean'],
            'notes' => ['nullable', 'string', 'max:255'],
        ]);

        if ($data['type'] === 'port') {
            try {
                ScopeGuard::parsePortSpec($data['value']);
            } catch (\InvalidArgumentException) {
                return back()->withErrors(['value' => 'Use a port (8000), a range (8000-8010) or a list (80,443).']);
            }
        }
        if ($data['type'] === 'url_prefix' && ! str_starts_with($data['value'], '/')) {
            $data['value'] = '/'.$data['value'];
        }

        $rule = $target->scopeRules()->create($data);

        $label = $rule->in_scope ? 'in-scope' : 'out-of-scope';
        ActivityLog::record('scope.added', "Added {$label} {$rule->type} rule \"{$rule->value}\"", $target);

        return back()->with('success', 'Scope rule added.');
    }

    public function destroy(Target $target, ScopeRule $rule)
    {
        abort_unless($rule->target_id === $target->id, 404);

        $rule->delete();
        ActivityLog::record('scope.removed', "Removed {$rule->type} rule \"{$rule->value}\"", $target);

        return back()->with('success', 'Scope rule removed.');
    }

    /** Lets the assessor test whether a URL would be allowed before scanning it. */
    public function check(Request $request, Target $target, ScopeGuard $guard)
    {
        $data = $request->validate(['url' => ['required', 'string', 'max:500']]);

        $target->load('scopeRules');
        $result = $guard->checkUrl($target, $data['url']);

        return back()->with($result['allowed'] ? 'success' : 'error', ($result['allowed'] ? 'ALLOWED: ' : 'BLOCKED: ').$result['reason']);
    }
}
