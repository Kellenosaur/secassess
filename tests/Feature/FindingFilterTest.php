<?php

namespace Tests\Feature;

use App\Models\Finding;
use App\Models\Target;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Inertia\Testing\AssertableInertia as Assert;
use Tests\TestCase;

class FindingFilterTest extends TestCase
{
    use RefreshDatabase;

    private User $user;

    protected function setUp(): void
    {
        parent::setUp();
        $this->user = User::factory()->create(['role' => 'viewer']);
        $t = Target::create(['name' => 'Hub', 'base_url' => 'http://127.0.0.1:8000', 'environment' => 'local', 'authorized_by' => 'x', 'status' => 'active']);

        foreach ([
            ['CSP header missing', 'security_config', 'medium', 'tool', 'pending', 'http://127.0.0.1:8000/'],
            ['X-Frame-Options missing', 'security_config', 'medium', 'tool', 'confirmed', 'http://127.0.0.1:8000/'],
            ['.htaccess readable', 'exposed_files', 'low', 'tool', 'confirmed', 'http://127.0.0.1:8000/.htaccess'],
            ['SameSite weak', 'session', 'low', 'tool', 'false_positive', null],
            ['PHP version (AI)', 'info_disclosure', 'low', 'ai', 'pending', null],
        ] as [$title, $cat, $sev, $src, $status, $url]) {
            Finding::create(['target_id' => $t->id, 'title' => $title, 'category' => $cat, 'severity' => $sev, 'source' => $src, 'status' => $status, 'affected_url' => $url]);
        }
    }

    private function titles(array $query): array
    {
        $titles = [];
        $this->actingAs($this->user)->get('/findings?'.http_build_query($query))->assertOk()
            ->assertInertia(function (Assert $page) use (&$titles) {
                $titles = collect($page->toArray()['props']['findings']['data'])->pluck('title')->sort()->values()->all();
            });

        return $titles;
    }

    public function test_chip_filters_combine(): void
    {
        $this->assertSame(['CSP header missing', 'PHP version (AI)'], $this->titles(['status' => 'pending']));
        $this->assertSame(['.htaccess readable'], $this->titles(['status' => 'confirmed', 'severity' => 'low']));
        $this->assertSame(['PHP version (AI)'], $this->titles(['source' => 'ai']));
        $this->assertSame(['CSP header missing', 'X-Frame-Options missing'], $this->titles(['category' => 'security_config']));
    }

    public function test_search_matches_title_and_url(): void
    {
        $this->assertSame(['X-Frame-Options missing'], $this->titles(['q' => 'frame']));
        $this->assertSame(['.htaccess readable'], $this->titles(['q' => '.htaccess']));
    }

    public function test_unknown_values_are_ignored(): void
    {
        $this->assertCount(5, $this->titles(['severity' => 'extreme', 'status' => 'x', 'category' => 'y', 'source' => 'z', 'sort' => 'drop table']));
    }

    public function test_faceted_counts(): void
    {
        $this->actingAs($this->user)->get('/findings?status=pending')->assertInertia(fn (Assert $p) => $p
            ->where('counts.all', 5)
            ->where('counts.status_all', 5)
            ->where('counts.status.confirmed', 2)   // other statuses still counted
            ->where('counts.severity.medium', 1)    // within pending
            ->where('counts.source.ai', 1));
    }
}
