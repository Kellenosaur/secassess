<?php

namespace Tests\Feature;

use App\Models\Scan;
use App\Models\Target;
use App\Models\User;
use App\Services\ScopeGuard;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Process;
use Tests\TestCase;

class ReconScanTest extends TestCase
{
    use RefreshDatabase;

    private const NMAP_XML = <<<'XML'
<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sT -Pn -p 8000,5173 host.docker.internal" version="7.98">
<host><status state="up" reason="user-set"/>
<address addr="192.168.65.254" addrtype="ipv4"/>
<hostnames><hostname name="host.docker.internal" type="user"/></hostnames>
<ports>
<port protocol="tcp" portid="5173"><state state="closed" reason="conn-refused"/><service name="unknown" method="table" conf="3"/></port>
<port protocol="tcp" portid="8000"><state state="open" reason="syn-ack"/><service name="http" extrainfo="PHP 8.2.12" method="probed" conf="10"/></port>
</ports></host>
<runstats><finished elapsed="12.34"/><hosts up="1" down="0" total="1"/></runstats>
</nmaprun>
XML;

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
        foreach ([['host', '127.0.0.1', true], ['port', '8000', true], ['port', '5173', true], ['port', '3306', false], ['url_prefix', '/dev', false]] as [$t, $v, $in]) {
            $this->target->scopeRules()->create(['type' => $t, 'value' => $v, 'in_scope' => $in]);
        }
    }

    public function test_port_spec_parsing(): void
    {
        $this->assertSame([80, 443, 8000, 8001, 8002], ScopeGuard::parsePortSpec('443, 80,8000-8002'));
        $this->expectException(\InvalidArgumentException::class);
        ScopeGuard::parsePortSpec('80;rm -rf /');
    }

    public function test_nmap_scan_only_scans_in_scope_ports_and_parses_results(): void
    {
        Process::fake(['*' => Process::result(self::NMAP_XML)]);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => 'nmap', 'profile' => 'top1000'])
            ->assertRedirect();

        $scan = Scan::firstOrFail();
        $this->assertSame('completed', $scan->status);

        Process::assertRan(function ($process) {
            $cmd = $process->command;

            return $cmd[0] === 'docker'
                && in_array('-sT', $cmd, true)
                && in_array('5173,8000', $cmd, true)           // allow-list overrides "top 1000"
                && ! in_array('--top-ports', $cmd, true)
                && end($cmd) === 'host.docker.internal';      // local target reached through Docker host alias
        });

        $this->assertSame(1, $scan->summary['open_ports']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'port', 'port' => 8000, 'state' => 'open', 'service' => 'http', 'version' => '(PHP 8.2.12)']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'port', 'port' => 5173, 'state' => 'closed']);
        $this->assertDatabaseHas('activity_logs', ['action' => 'scan.completed', 'target_id' => $this->target->id]);
    }

    public function test_custom_ports_outside_scope_are_denied(): void
    {
        Process::fake(['*' => Process::result(self::NMAP_XML)]);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => 'nmap', 'profile' => 'custom', 'ports' => '3306,8000,9000']);

        $scan = Scan::firstOrFail();
        $this->assertSame([8000], $scan->parameters['scope']['scanned_ports']);
        $this->assertArrayHasKey(3306, $scan->parameters['scope']['denied_ports']);
        $this->assertArrayHasKey(9000, $scan->parameters['scope']['denied_ports']);
    }

    public function test_scan_with_only_out_of_scope_ports_is_blocked_and_nothing_runs(): void
    {
        Process::fake();

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => 'nmap', 'profile' => 'custom', 'ports' => '3306']);

        $this->assertSame('blocked', Scan::firstOrFail()->status);
        Process::assertNothingRan();
        $this->assertDatabaseHas('activity_logs', ['action' => 'scan.blocked']);
    }

    public function test_archived_target_cannot_be_scanned(): void
    {
        Process::fake();
        Http::fake();
        $this->target->update(['status' => 'archived']);

        foreach (['nmap', 'dns', 'http_recon'] as $tool) {
            $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => $tool]);
        }

        $this->assertSame(3, Scan::where('status', 'blocked')->count());
        Process::assertNothingRan();
        Http::assertNothingSent();
    }

    public function test_custom_ports_reject_injection(): void
    {
        $this->actingAs($this->user)
            ->post("/targets/{$this->target->id}/scans", ['tool' => 'nmap', 'profile' => 'custom', 'ports' => '80; whoami'])
            ->assertSessionHasErrors('ports');
        $this->assertDatabaseCount('scans', 0);
    }

    public function test_http_recon_discovers_endpoints_and_respects_scope(): void
    {
        $html = <<<'HTML'
<html><head><title>Login</title>
<script>const Ziggy = {"url":"http:\/\/127.0.0.1:8000","routes":{"login":{"uri":"login","methods":["GET","HEAD"]},"admin.dashboard":{"uri":"admin\/dashboard","methods":["GET","HEAD"]},"dev":{"uri":"dev\/fake-ip","methods":["GET","HEAD"]}}};</script>
<script type="module" src="http://127.0.0.1:8000/build/assets/app.js"></script></head>
<body><div id="app" data-page="{&quot;component&quot;:&quot;Auth/Login&quot;,&quot;props&quot;:{&quot;auth&quot;:null},&quot;version&quot;:&quot;abc&quot;}"></div>
<a href="/dev/fake-ip">dev</a><a href="https://evil.example/">x</a>
<form method="post" action="/login"><input name="email"><input name="password"></form></body></html>
HTML;

        Http::fake([
            '127.0.0.1:8000/robots.txt' => Http::response("User-agent: *\nDisallow:", 200, ['Content-Type' => 'text/plain']),
            '127.0.0.1:8000/sitemap.xml' => Http::response('Not found', 404, ['Content-Type' => 'text/html']),
            '127.0.0.1:8000/' => Http::response('', 302, ['Location' => 'http://127.0.0.1:8000/login']),
            '127.0.0.1:8000/login' => Http::response($html, 200, [
                'Content-Type' => 'text/html; charset=utf-8',
                'X-Powered-By' => 'PHP/8.2.12',
                'Vary' => 'X-Inertia',
                'Set-Cookie' => 'laravel-session=abcdefghijklmnopqrstuvwxyz; path=/; httponly',
            ]),
            '*' => Http::response('unexpected', 500),
        ]);

        $this->actingAs($this->user)->post("/targets/{$this->target->id}/scans", ['tool' => 'http_recon']);

        $scan = Scan::firstOrFail();
        $this->assertSame('completed', $scan->status, (string) $scan->error);

        // Out-of-scope and foreign URLs were never requested
        Http::assertNotSent(fn ($r) => str_contains($r->url(), '/dev/'));
        Http::assertNotSent(fn ($r) => str_contains($r->url(), 'evil.example'));
        Http::assertNotSent(fn ($r) => $r->method() !== 'GET');

        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'endpoint', 'url' => '/admin/dashboard', 'state' => 'in_scope']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'endpoint', 'url' => '/dev/fake-ip', 'state' => 'out_of_scope']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'endpoint', 'url' => '/login', 'service' => 'GET,POST']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'technology', 'service' => 'Laravel']);
        $this->assertDatabaseHas('assets', ['scan_id' => $scan->id, 'type' => 'technology', 'service' => 'PHP', 'version' => '8.2.12']);

        $observations = implode("\n", $scan->summary['observations']);
        $this->assertStringContainsString('X-Powered-By header discloses PHP/8.2.12', $observations);
        $this->assertStringContainsString('3 routes including 1 /admin routes', $observations);

        // Cookie values are shortened in the evidence transcript
        $this->assertStringNotContainsString('abcdefghijklmnopqrstuvwxyz', $scan->raw_output);
    }

    public function test_viewer_cannot_run_scans_but_can_view_them(): void
    {
        $viewer = User::factory()->create(['role' => 'viewer']);
        Process::fake();

        $this->actingAs($viewer)->post("/targets/{$this->target->id}/scans", ['tool' => 'nmap'])->assertForbidden();
        $this->actingAs($viewer)->get('/scans')->assertOk();
    }
}
