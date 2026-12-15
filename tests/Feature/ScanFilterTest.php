<?php

namespace Tests\Feature;

use App\Models\Scan;
use App\Models\Target;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class ScanFilterTest extends TestCase
{
    use RefreshDatabase;

    private User $user;
    private Target $a;
    private Target $b;

    protected function setUp(): void
    {
        parent::setUp();
        $this->user = User::factory()->create(['role' => 'viewer']);
        $this->a = Target::create(['name' => 'Hub', 'base_url' => 'http://127.0.0.1:8000', 'environment' => 'local', 'authorized_by' => 'x', 'status' => 'active']);
        $this->b = Target::create(['name' => 'Other', 'base_url' => 'http://127.0.0.1:9000', 'environment' => 'local', 'authorized_by' => 'x', 'status' => 'active']);

        foreach ([
            [$this->a, 'nmap', 'completed', 'docker run --rm instrumentisto/nmap -p 8000'],
            [$this->a, 'nmap', 'blocked', null],
            [$this->a, 'session', 'completed', 'Authenticated session analysis'],
            [$this->a, 'security_config', 'failed', 'GET http://127.0.0.1:8000/'],
            [$this->b, 'dns', 'completed', 'nslookup 127.0.0.1'],
        ] as [$t, $tool, $status, $cmd]) {
            Scan::create(['target_id' => $t->id, 'tool' => $tool, 'status' => $status, 'command' => $cmd]);
        }
    }

    private function ids(array $query): array
    {
        $ids = [];
        $this->actingAs($this->user)->get('/scans?'.http_build_query($query))
            ->assertOk()
            ->assertInertia(function (Assert $page) use (&$ids) {
                $ids = collect($page->toArray()['props']['scans']['data'])->pluck('tool', 'id')->all();
            });

        return $ids;
    }

    public function test_filters_by_type_tool_status_and_target(): void
    {
        $this->assertSame(['session', 'security_config'], array_values($this->sorted($this->ids(['type' => 'checks']))));
        $this->assertCount(3, $this->ids(['type' => 'recon']));
        $this->assertCount(2, $this->ids(['tool' => 'nmap']));
        $this->assertSame(['nmap'], array_values($this->ids(['tool' => 'nmap', 'status' => 'blocked'])));
        $this->assertSame(['dns'], array_values($this->ids(['target' => $this->b->id])));
    }

    public function test_search_matches_tool_label_command_and_scan_number(): void
    {
        $this->assertSame(['session'], array_values($this->ids(['q' => 'Session management'])));
        $this->assertSame(['dns'], array_values($this->ids(['q' => 'nslookup'])));
        $first = Scan::orderBy('id')->first();
        $this->assertSame([$first->id], array_keys($this->ids(['q' => '#'.$first->id])));
    }

    public function test_unknown_filter_values_are_ignored(): void
    {
        $this->assertCount(5, $this->ids(['tool' => 'rm -rf', 'status' => 'nope', 'type' => 'x']));
    }

    public function test_faceted_counts_ignore_their_own_group(): void
    {
        $this->actingAs($this->user)->get('/scans?tool=nmap')
            ->assertInertia(fn (Assert $page) => $page
                ->where('counts.all', 5)
                ->where('counts.tool.session', 1)        // other tools still counted while nmap is selected
                ->where('counts.status.completed', 1)    // statuses counted within nmap
                ->where('counts.status.blocked', 1)
                ->where('counts.type.checks', 2));
    }

    private function sorted(array $ids): array
    {
        ksort($ids);

        return $ids;
    }
}
