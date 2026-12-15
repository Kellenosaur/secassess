<?php

namespace Tests\Feature;

use App\Models\Target;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class TargetManagementTest extends TestCase
{
    use RefreshDatabase;

    private function user(string $role): User
    {
        return User::factory()->create(['role' => $role]);
    }

    private function validTarget(array $overrides = []): array
    {
        return array_merge([
            'name' => "Anvy's Hub",
            'base_url' => 'http://127.0.0.1:8000',
            'environment' => 'local',
            'authorized_by' => 'Instructor',
        ], $overrides);
    }

    public function test_guests_are_redirected_to_login(): void
    {
        $this->get('/dashboard')->assertRedirect('/login');
        $this->get('/targets')->assertRedirect('/login');
    }

    public function test_user_can_log_in_and_see_dashboard(): void
    {
        $user = $this->user('assessor');

        $this->post('/login', ['email' => $user->email, 'password' => 'password'])->assertRedirect('/dashboard');
        $this->get('/dashboard')->assertOk();
        $this->assertDatabaseHas('activity_logs', ['user_id' => $user->id, 'action' => 'auth.login']);
    }

    public function test_login_is_rate_limited(): void
    {
        $user = $this->user('assessor');

        foreach (range(1, 5) as $i) {
            $this->post('/login', ['email' => $user->email, 'password' => 'wrong']);
        }

        $this->post('/login', ['email' => $user->email, 'password' => 'password'])
            ->assertSessionHasErrors('email');
        $this->assertGuest();
    }

    public function test_assessor_can_register_target_with_default_scope(): void
    {
        $this->actingAs($this->user('assessor'))
            ->post('/targets', $this->validTarget())
            ->assertRedirect();

        $target = Target::firstOrFail();
        $this->assertSame(2, $target->scopeRules()->count());
        $this->assertDatabaseHas('scope_rules', ['target_id' => $target->id, 'type' => 'host', 'value' => '127.0.0.1', 'in_scope' => true]);
        $this->assertDatabaseHas('scope_rules', ['target_id' => $target->id, 'type' => 'port', 'value' => '8000']);
        $this->assertDatabaseHas('activity_logs', ['action' => 'target.created', 'target_id' => $target->id]);
    }

    public function test_target_requires_valid_url_and_authorization(): void
    {
        $this->actingAs($this->user('admin'))
            ->post('/targets', $this->validTarget(['base_url' => 'javascript:alert(1)', 'authorized_by' => '']))
            ->assertSessionHasErrors(['base_url', 'authorized_by']);
    }

    public function test_viewer_is_read_only(): void
    {
        $viewer = $this->user('viewer');
        $target = Target::create($this->validTarget());

        $this->actingAs($viewer)->get('/targets')->assertOk();
        $this->actingAs($viewer)->get("/targets/{$target->id}")->assertOk();
        $this->actingAs($viewer)->post('/targets', $this->validTarget())->assertForbidden();
        $this->actingAs($viewer)->post("/targets/{$target->id}/scope", ['type' => 'host', 'value' => 'x', 'in_scope' => true])->assertForbidden();
    }

    public function test_scope_rules_can_be_added_and_removed(): void
    {
        $user = $this->user('assessor');
        $target = Target::create($this->validTarget());

        $this->actingAs($user)->post("/targets/{$target->id}/scope", [
            'type' => 'url_prefix', 'value' => 'dev', 'in_scope' => false,
        ])->assertRedirect();

        $rule = $target->scopeRules()->firstOrFail();
        $this->assertSame('/dev', $rule->value);

        $this->actingAs($user)->delete("/targets/{$target->id}/scope/{$rule->id}")->assertRedirect();
        $this->assertDatabaseCount('scope_rules', 0);
    }

    public function test_scope_rule_of_another_target_cannot_be_deleted(): void
    {
        $user = $this->user('assessor');
        $a = Target::create($this->validTarget());
        $b = Target::create($this->validTarget(['name' => 'Other']));
        $rule = $b->scopeRules()->create(['type' => 'host', 'value' => 'x', 'in_scope' => true]);

        $this->actingAs($user)->delete("/targets/{$a->id}/scope/{$rule->id}")->assertNotFound();
        $this->assertDatabaseHas('scope_rules', ['id' => $rule->id]);
    }

    public function test_scope_check_reports_blocked_url(): void
    {
        $target = Target::create($this->validTarget());
        $target->scopeRules()->create(['type' => 'url_prefix', 'value' => '/dev', 'in_scope' => false]);

        $this->actingAs($this->user('assessor'))
            ->post("/targets/{$target->id}/scope/check", ['url' => 'http://127.0.0.1:8000/dev/fake-ip'])
            ->assertSessionHas('error', fn ($msg) => str_starts_with($msg, 'BLOCKED'));
    }
}
