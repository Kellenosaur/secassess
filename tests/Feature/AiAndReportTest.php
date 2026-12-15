<?php

namespace Tests\Feature;

use App\Models\AiAnalysis;
use App\Models\Finding;
use App\Models\Report;
use App\Models\Scan;
use App\Models\Target;
use App\Models\TargetCredential;
use App\Models\User;
use App\Services\Ai\Redactor;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Tests\TestCase;

class AiAndReportTest extends TestCase
{
    use RefreshDatabase;

    private User $user;
    private Target $target;

    protected function setUp(): void
    {
        parent::setUp();
        config(['secassess.ai.provider' => 'gemini', 'secassess.ai.gemini.key' => 'test-key']);
        $this->user = User::factory()->create(['role' => 'assessor']);
        $this->target = Target::create([
            'name' => 'Hub', 'base_url' => 'http://127.0.0.1:8000', 'environment' => 'local',
            'authorized_by' => 'Instructor', 'status' => 'active',
        ]);
        TargetCredential::create([
            'target_id' => $this->target->id, 'label' => 'Staff', 'role' => 'staff',
            'username' => 'staff@anvys.com', 'password' => 'Anvystaff@2026',
        ]);
    }

    private function fakeGemini(array $json): void
    {
        Http::fake(['generativelanguage.googleapis.com/*' => Http::response([
            'candidates' => [['content' => ['parts' => [['text' => json_encode($json)]]]]],
        ])]);
    }

    private function finding(array $attrs = []): Finding
    {
        return Finding::create(array_merge([
            'target_id' => $this->target->id, 'title' => 'CSP missing', 'category' => 'security_config',
            'severity' => 'medium', 'source' => 'tool', 'status' => 'pending',
            'evidence' => "Set-Cookie: laravel-session=abcdefabcdefabcdef123456; path=/\nlogin as staff@anvys.com with Anvystaff@2026",
        ], $attrs));
    }

    public function test_redactor_removes_credentials_cookies_tokens_and_emails(): void
    {
        $this->target->load('credentials');
        $text = "POST /login email=staff@anvys.com&password=Anvystaff@2026\n"
            ."Set-Cookie: laravel-session=eyJpdiI6IjRqZ3Z5aGVkIn0abc123def456ghi789jkl012mno345; path=/\n"
            ."APP_KEY=base64:Zm9vYmFyYmF6cXV4\nAuthorization: Bearer abc.def.ghi\nContact owner@example.com\n"
            .'GET http://127.0.0.1:8000/admin/dashboard -> 302';

        $out = (new Redactor($this->target))->redact($text);

        $this->assertStringNotContainsString('Anvystaff@2026', $out);
        $this->assertStringNotContainsString('staff@anvys.com', $out);
        $this->assertStringNotContainsString('eyJpdiI6', $out);
        $this->assertStringNotContainsString('Zm9vYmFyYmF6cXV4', $out);
        $this->assertStringNotContainsString('abc.def.ghi', $out);
        $this->assertStringNotContainsString('owner@example.com', $out);
        // Analysis-relevant context is kept.
        $this->assertStringContainsString('laravel-session=', $out);
        $this->assertStringContainsString('http://127.0.0.1:8000/admin/dashboard -> 302', $out);
    }

    public function test_explain_finding_stores_explanation_and_sends_only_redacted_data(): void
    {
        $this->fakeGemini(['explanation' => 'No CSP.', 'remediation_steps' => ['Add a CSP header'], 'suggested_severity' => 'medium']);
        $finding = $this->finding();

        $this->actingAs($this->user)->post("/findings/{$finding->id}/ai/explain")->assertSessionHas('success');

        $this->assertSame('No CSP.', json_decode($finding->fresh()->ai_explanation, true)['explanation']);
        Http::assertSent(function ($request) {
            $body = $request->body();

            return ! str_contains($body, 'Anvystaff@2026') && ! str_contains($body, 'staff@anvys.com') && ! str_contains($body, 'abcdefabcdefabcdef123456');
        });
        $analysis = AiAnalysis::firstOrFail();
        $this->assertSame('completed', $analysis->status);
        $this->assertStringNotContainsString('Anvystaff@2026', $analysis->prompt);
    }

    public function test_interpret_scan_creates_ai_findings_as_pending(): void
    {
        $scan = Scan::create(['target_id' => $this->target->id, 'tool' => 'nmap', 'status' => 'completed', 'summary' => ['open_ports' => 1], 'raw_output' => '<nmaprun/>']);
        $this->fakeGemini([
            'summary' => 'One HTTP port.', 'key_observations' => ['8000 open'],
            'suggested_findings' => [['title' => 'Development server exposed', 'category' => 'security_config', 'severity' => 'low', 'description' => 'd', 'evidence' => 'e', 'recommendation' => 'r']],
            'recommended_tests' => [['test' => 'Check debug mode', 'reason' => 'x', 'how' => 'y']],
        ]);

        $this->actingAs($this->user)->post("/scans/{$scan->id}/ai/interpret")->assertSessionHas('success');

        $f = Finding::where('source', 'ai')->firstOrFail();
        $this->assertSame('pending', $f->status, 'AI findings must await human verification');
        $this->assertSame('Development server exposed', $f->title);

        // Re-running does not duplicate the AI finding.
        $this->actingAs($this->user)->post("/scans/{$scan->id}/ai/interpret");
        $this->assertSame(1, Finding::where('source', 'ai')->count());
    }

    public function test_prioritize_sets_ai_priority(): void
    {
        $a = $this->finding(['title' => 'A']);
        $b = $this->finding(['title' => 'B', 'severity' => 'low']);
        $this->fakeGemini(['overall_risk' => 'medium', 'summary' => 's', 'ranking' => [['id' => $b->id, 'priority' => 1], ['id' => $a->id, 'priority' => 2], ['id' => 9999, 'priority' => 3]]]);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/ai/prioritize")->assertSessionHas('success');

        $this->assertSame(1, $b->fresh()->ai_priority);
        $this->assertSame(2, $a->fresh()->ai_priority);
    }

    public function test_busy_model_falls_back_to_next_model(): void
    {
        config(['secassess.ai.gemini.model' => 'main-model', 'secassess.ai.gemini.fallback_models' => ['backup-model']]);
        Http::fake([
            '*/models/main-model:generateContent' => Http::response(['error' => ['message' => 'high demand']], 503),
            '*/models/backup-model:generateContent' => Http::response([
                'candidates' => [['content' => ['parts' => [['text' => json_encode(['explanation' => 'From backup.'])]]]]],
            ]),
        ]);
        $finding = $this->finding();

        $this->actingAs($this->user)->post("/findings/{$finding->id}/ai/explain")->assertSessionHas('success');

        $analysis = AiAnalysis::firstOrFail();
        $this->assertSame('completed', $analysis->status);
        $this->assertSame('backup-model', $analysis->model);
        $this->assertStringContainsString('main-model: busy (503)', $analysis->error);
        $this->assertSame('From backup.', json_decode($finding->fresh()->ai_explanation, true)['explanation']);
    }

    public function test_invalid_key_does_not_try_fallbacks(): void
    {
        config(['secassess.ai.gemini.model' => 'main-model', 'secassess.ai.gemini.fallback_models' => ['backup-model']]);
        Http::fake(['*' => Http::response(['error' => ['message' => 'API key not valid']], 400)]);

        $this->actingAs($this->user)->post("/findings/{$this->finding()->id}/ai/explain")->assertSessionHas('error');

        Http::assertSentCount(1);
    }

    public function test_ai_failure_is_logged_and_reported(): void
    {
        Http::fake(['generativelanguage.googleapis.com/*' => Http::response(['error' => ['message' => 'quota exceeded']], 429)]);
        $finding = $this->finding();

        $this->actingAs($this->user)->post("/findings/{$finding->id}/ai/explain")->assertSessionHas('error');

        $this->assertSame('failed', AiAnalysis::firstOrFail()->status);
        $this->assertNull($finding->fresh()->ai_explanation);
    }

    public function test_report_includes_only_confirmed_findings_and_pdf_downloads(): void
    {
        $this->fakeGemini(['overall_risk' => 'medium', 'executive_summary' => 'Posture is fair.', 'key_risks' => ['CSP'], 'top_recommendations' => ['Add CSP']]);
        $this->finding(['title' => 'Confirmed one', 'status' => 'confirmed', 'verified_by' => $this->user->id, 'verified_at' => now()]);
        $this->finding(['title' => 'Still pending']);
        $this->finding(['title' => 'Rejected', 'status' => 'false_positive']);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/reports", ['ai_summary' => true])->assertRedirect();

        $report = Report::firstOrFail();
        $titles = collect($report->snapshot['findings'])->pluck('title')->all();
        $this->assertSame(['Confirmed one'], $titles);
        $this->assertSame('ai', $report->snapshot['summary']['source']);
        $this->assertSame(1, $report->snapshot['totals']['pending']);

        $pdf = $this->actingAs($this->user)->get("/reports/{$report->id}/pdf");
        $pdf->assertOk();
        $this->assertSame('application/pdf', $pdf->headers->get('Content-Type'));
    }

    public function test_report_works_without_ai(): void
    {
        config(['secassess.ai.gemini.key' => null]);
        $this->finding(['status' => 'confirmed']);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/reports", ['ai_summary' => true])->assertRedirect();

        $this->assertSame('template', Report::firstOrFail()->snapshot['summary']['source']);
    }

    public function test_viewer_cannot_trigger_ai_or_reports(): void
    {
        $viewer = User::factory()->create(['role' => 'viewer']);
        $finding = $this->finding();

        $this->actingAs($viewer)->post("/findings/{$finding->id}/ai/explain")->assertForbidden();
        $this->actingAs($viewer)->post("/targets/{$this->target->id}/reports")->assertForbidden();
        $this->actingAs($viewer)->get('/ai')->assertOk();
        $this->actingAs($viewer)->get('/reports')->assertOk();
    }
}
