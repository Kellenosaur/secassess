<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Scan;
use App\Models\Target;
use App\Models\TargetCredential;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class SecurityCheckTest extends TestCase
{
    use RefreshDatabase;

    private User $user;
    private Target $target;

    protected function setUp(): void
    {
        parent::setUp();
        $this->user = User::factory()->create(['role' => 'assessor']);
        $this->target = Target::create([
            'name' => 'Hub', 'base_url' => 'http://127.0.0.1:8000', 'environment' => 'local',
            'authorized_by' => 'Instructor', 'status' => 'active',
        ]);
        foreach ([['host', '127.0.0.1', true], ['port', '8000', true], ['url_prefix', '/dev', false]] as [$t, $v, $in]) {
            $this->target->scopeRules()->create(['type' => $t, 'value' => $v, 'in_scope' => $in]);
        }
    }

    private function runScan(string $tool, array $extra = []): Scan
    {
        $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => $tool, ...$extra]);

        return Scan::where('tool', $tool)->latest('id')->firstOrFail();
    }

    public function test_security_config_check_flags_missing_headers_and_debug(): void
    {
        Http::fake([
            '127.0.0.1:8000/secassess-*' => Http::response('<h1>Whoops</h1> Illuminate\\Foundation error, vendor/laravel/framework', 500),
            '127.0.0.1:8000/' => Http::response('<html></html>', 200, ['X-Powered-By' => 'PHP/8.2.12']),
        ]);

        $scan = $this->runScan('security_config');

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        $this->assertDatabaseHas('findings', ['target_id' => $this->target->id, 'category' => 'security_config', 'fingerprint' => $this->fp('security_config', 'missing-header:content-security-policy')]);
        $this->assertDatabaseHas('findings', ['category' => 'info_disclosure', 'severity' => 'high']); // debug mode
        $this->assertDatabaseHas('findings', ['title' => 'X-Powered-By header discloses software version']);
        // localhost http is only low severity
        $this->assertDatabaseHas('findings', ['fingerprint' => $this->fp('security_config', 'no-https'), 'severity' => 'low']);
    }

    public function test_exposed_files_check_only_flags_matching_signatures(): void
    {
        Http::fake([
            '127.0.0.1:8000/secassess-baseline-*' => Http::response('<html>login</html>', 404),
            '127.0.0.1:8000/.env' => Http::response("APP_KEY=base64:xxxx\nDB_PASSWORD=secret", 200),
            '127.0.0.1:8000/.git/config' => Http::response('<html>login page</html>', 200), // 200 but not a git file -> not flagged
            '*' => Http::response('<html>login</html>', 404),
        ]);

        $scan = $this->runScan('exposed_files');

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        $this->assertDatabaseHas('findings', ['category' => 'exposed_files', 'severity' => 'critical', 'fingerprint' => $this->fp('exposed_files', 'exposed:/.env')]);
        $this->assertDatabaseMissing('findings', ['fingerprint' => $this->fp('exposed_files', 'exposed:/.git/config')]);
    }

    public function test_reruns_update_findings_instead_of_duplicating(): void
    {
        Http::fake([
            '127.0.0.1:8000/secassess-*' => Http::response('not found', 404),
            '127.0.0.1:8000/' => Http::response('<html></html>', 200),
        ]);

        $this->runScan('security_config');
        $first = Finding::count();
        $this->runScan('security_config');

        $this->assertSame($first, Finding::count(), 'Re-running a check should not duplicate findings');
    }

    public function test_rerun_preserves_verification_decision(): void
    {
        Http::fake([
            '127.0.0.1:8000/secassess-*' => Http::response('not found', 404),
            '127.0.0.1:8000/' => Http::response('<html></html>', 200),
        ]);

        $this->runScan('security_config');
        $finding = Finding::where('fingerprint', $this->fp('security_config', 'missing-header:content-security-policy'))->firstOrFail();
        $finding->update(['status' => 'confirmed', 'verified_by' => $this->user->id, 'verified_at' => now()]);

        $this->runScan('security_config');

        $this->assertSame('confirmed', $finding->fresh()->status, 'Verification decision must survive a re-scan');
    }

    public function test_session_check_requires_a_credential(): void
    {
        $scan = $this->runScan('session');
        $this->assertSame('blocked', $scan->status);
        $this->assertStringContainsString('test account', $scan->error);
    }

    public function test_session_check_flags_insecure_cookie_flags(): void
    {
        TargetCredential::create([
            'target_id' => $this->target->id, 'label' => 'Staff', 'role' => 'staff',
            'username' => 'staff@anvys.com', 'password' => 'secret', 'requires_mfa' => false,
        ]);

        Http::fake([
            '127.0.0.1:8000/login' => Http::sequence()
                ->push('<meta name="csrf-token" content="tok">', 200, ['Set-Cookie' => 'laravel-session=preloginvalue000; path=/'])
                ->push('', 302, ['Set-Cookie' => 'laravel-session=postloginvalue999; path=/; httponly', 'Location' => 'http://127.0.0.1:8000/staff/attendance']),
            '*' => Http::response('', 200),
        ]);

        $scan = $this->runScan('session', ['test_logout' => false]);

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        // Cookie has HttpOnly but no SameSite -> low finding; on http Secure is not flagged.
        $this->assertDatabaseHas('findings', ['category' => 'session', 'fingerprint' => $this->fp('session', 'cookie-samesite')]);
        $this->assertDatabaseMissing('findings', ['fingerprint' => $this->fp('session', 'cookie-no-httponly')]);
    }

    public function test_lowercase_samesite_attribute_is_recognised(): void
    {
        TargetCredential::create([
            'target_id' => $this->target->id, 'label' => 'Staff', 'role' => 'staff',
            'username' => 'staff@anvys.com', 'password' => 'secret', 'requires_mfa' => false,
        ]);
        Http::fake([
            '127.0.0.1:8000/login' => Http::sequence()
                ->push('<meta name="csrf-token" content="tok">', 200, ['Set-Cookie' => 'laravel-session=preloginvalue000; path=/; httponly; samesite=lax'])
                ->push('', 302, ['Set-Cookie' => 'laravel-session=postloginvalue999; path=/; httponly; samesite=lax', 'Location' => 'http://127.0.0.1:8000/staff/attendance']),
            '*' => Http::response('', 200),
        ]);

        $scan = $this->runScan('session', ['test_logout' => false]);

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        $this->assertSame('lax', $scan->summary['flags']['samesite']);
        $this->assertDatabaseMissing('findings', ['fingerprint' => $this->fp('session', 'cookie-samesite')]);
    }

    public function test_session_check_never_calls_out_of_scope_logout(): void
    {
        $this->target->scopeRules()->create(['type' => 'url_prefix', 'value' => '/logout', 'in_scope' => false]);
        TargetCredential::create([
            'target_id' => $this->target->id, 'label' => 'Staff', 'role' => 'staff',
            'username' => 'staff@anvys.com', 'password' => 'secret', 'requires_mfa' => false,
        ]);
        Http::fake([
            '127.0.0.1:8000/login' => Http::sequence()
                ->push('<meta name="csrf-token" content="tok">', 200, ['Set-Cookie' => 'laravel-session=preloginvalue000; path=/'])
                ->push('', 302, ['Set-Cookie' => 'laravel-session=postloginvalue999; path=/; httponly; samesite=lax', 'Location' => 'http://127.0.0.1:8000/staff/attendance']),
            '*' => Http::response('', 200),
        ]);

        $scan = $this->runScan('session', ['test_logout' => true]);

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        Http::assertNotSent(fn ($r) => str_contains($r->url(), '/logout'));
        $this->assertFalse($scan->summary['logout_assessed']);
        $this->assertStringNotContainsString('staff@anvys.com', $scan->command);
    }

    public function test_access_control_flags_unauthenticated_admin_access(): void
    {
        Http::fake([
            '127.0.0.1:8000/admin/dashboard' => Http::response('<h1>Admin dashboard</h1>', 200),
            '127.0.0.1:8000/admin/employees' => Http::response('', 302, ['Location' => 'http://127.0.0.1:8000/login']),
            '*' => Http::response('', 302, ['Location' => 'http://127.0.0.1:8000/login']),
        ]);

        $scan = $this->runScan('access_control');

        $this->assertSame('completed', $scan->status, (string) $scan->error);
        $this->assertDatabaseHas('findings', [
            'category' => 'access_control', 'severity' => 'critical',
            'fingerprint' => $this->fp('access_control', 'anon-access:/admin/dashboard'),
        ]);
        // The properly-protected page must NOT be flagged.
        $this->assertDatabaseMissing('findings', ['fingerprint' => $this->fp('access_control', 'anon-access:/admin/employees')]);
    }

    public function test_assessor_can_verify_finding_and_only_confirmed_count(): void
    {
        $finding = Finding::create([
            'target_id' => $this->target->id, 'title' => 'Test', 'category' => 'session',
            'severity' => 'medium', 'source' => 'tool', 'status' => 'pending',
        ]);

        $this->actingAs($this->user)->post("/findings/{$finding->id}/verify", [
            'status' => 'confirmed', 'severity' => 'high', 'verification_notes' => 'Reproduced manually',
        ])->assertRedirect();

        $finding->refresh();
        $this->assertSame('confirmed', $finding->status);
        $this->assertSame('high', $finding->severity);
        $this->assertSame($this->user->id, $finding->verified_by);
        $this->assertDatabaseHas('activity_logs', ['action' => 'finding.confirmed']);
    }

    public function test_viewer_cannot_verify_findings(): void
    {
        $viewer = User::factory()->create(['role' => 'viewer']);
        $finding = Finding::create([
            'target_id' => $this->target->id, 'title' => 'Test', 'category' => 'session',
            'severity' => 'medium', 'source' => 'tool', 'status' => 'pending',
        ]);

        $this->actingAs($viewer)->post("/findings/{$finding->id}/verify", ['status' => 'confirmed', 'severity' => 'high'])->assertForbidden();
        $this->actingAs($viewer)->get('/findings')->assertOk();
    }

    public function test_credential_password_is_encrypted_and_hidden(): void
    {
        $this->actingAs($this->user)->post("/targets/{$this->target->id}/credentials", [
            'label' => 'Staff', 'role' => 'staff', 'username' => 'staff@anvys.com', 'password' => 'PlainSecret123',
        ])->assertRedirect();

        $cred = TargetCredential::firstOrFail();
        $this->assertSame('PlainSecret123', $cred->password); // decrypted via cast
        $raw = \DB::table('target_credentials')->where('id', $cred->id)->value('password');
        $this->assertNotSame('PlainSecret123', $raw, 'Password must be encrypted at rest');
        $this->assertArrayNotHasKey('password', $cred->toArray(), 'Password must be hidden in serialization');
    }

    private function fp(string $category, string $key): string
    {
        return hash('sha256', $this->target->id.'|'.$category.'|'.$key);
    }
}
