<?php

namespace Tests\Unit;

use App\Models\ScopeRule;
use App\Models\Target;
use App\Services\ScopeGuard;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

class ScopeGuardTest extends TestCase
{
    private function target(array $overrides = []): Target
    {
        $target = new Target(array_merge([
            'name' => 'Test',
            'base_url' => 'http://127.0.0.1:8000',
            'status' => 'active',
        ], $overrides));

        $rules = collect([
            ['host', '127.0.0.1', true],
            ['port', '8000', true],
            ['port', '3306', false],
            ['url_prefix', '/dev', false],
            ['url_prefix', '/admin/payroll', false],
        ])->map(fn ($r) => new ScopeRule(['type' => $r[0], 'value' => $r[1], 'in_scope' => $r[2]]));

        $target->setRelation('scopeRules', $rules);

        return $target;
    }

    public static function urls(): array
    {
        return [
            'login page' => ['http://127.0.0.1:8000/login', true],
            'root' => ['http://127.0.0.1:8000/', true],
            'admin dashboard' => ['http://127.0.0.1:8000/admin/dashboard', true],
            'excluded dev route' => ['http://127.0.0.1:8000/dev/fake-ip', false],
            'excluded payroll' => ['http://127.0.0.1:8000/admin/payroll/5', false],
            'prefix is not substring' => ['http://127.0.0.1:8000/admin/payrollx', true],
            'other host' => ['http://example.com/login', false],
            'mysql port' => ['http://127.0.0.1:3306/', false],
            'unlisted port' => ['http://127.0.0.1:9000/', false],
            'garbage' => ['not a url', false],
        ];
    }

    #[DataProvider('urls')]
    public function test_url_scope(string $url, bool $allowed): void
    {
        $result = (new ScopeGuard)->checkUrl($this->target(), $url);

        $this->assertSame($allowed, $result['allowed'], $result['reason']);
    }

    public function test_archived_target_is_blocked(): void
    {
        $result = (new ScopeGuard)->checkUrl($this->target(['status' => 'archived']), 'http://127.0.0.1:8000/login');

        $this->assertFalse($result['allowed']);
    }

    public function test_expired_authorization_window_is_blocked(): void
    {
        $target = $this->target(['authorized_until' => now()->subDay()->toDateString()]);

        $this->assertFalse((new ScopeGuard)->checkUrl($target, 'http://127.0.0.1:8000/login')['allowed']);
    }

    public function test_out_of_scope_host_rule_wins(): void
    {
        $target = $this->target();
        $target->scopeRules->push(new ScopeRule(['type' => 'host', 'value' => '127.0.0.1', 'in_scope' => false]));

        $this->assertFalse((new ScopeGuard)->checkHost($target, '127.0.0.1', 8000)['allowed']);
    }
}
