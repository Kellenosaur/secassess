<?php

namespace App\Services;

use App\Models\Target;

/**
 * Enforces the testing boundaries of a target.
 *
 * Every scan module must ask the ScopeGuard before sending a single packet.
 * Rules:
 *   1. The target must be active and inside its authorization window.
 *   2. The host must be in scope (target host, or an in-scope "host" rule)
 *      and must not match an out-of-scope "host" rule.
 *   3. If in-scope "port" rules exist, the port must be one of them;
 *      out-of-scope "port" rules are always rejected.
 *   4. Paths matching an out-of-scope "url_prefix" rule are rejected; if
 *      in-scope "url_prefix" rules exist, the path must match one of them.
 *
 * Out-of-scope rules always win over in-scope rules.
 */
class ScopeGuard
{
    /**
     * @return array{allowed: bool, reason: string}
     */
    public function checkUrl(Target $target, string $url): array
    {
        $parts = parse_url($url);
        if ($parts === false || empty($parts['host'])) {
            return $this->deny("Invalid URL: {$url}");
        }

        $scheme = strtolower($parts['scheme'] ?? 'http');
        $port = $parts['port'] ?? ($scheme === 'https' ? 443 : 80);
        $path = $parts['path'] ?? '/';

        $hostCheck = $this->checkHost($target, $parts['host'], (int) $port);
        if (! $hostCheck['allowed']) {
            return $hostCheck;
        }

        $rules = $target->scopeRules->where('type', 'url_prefix');

        foreach ($rules->where('in_scope', false) as $rule) {
            if ($this->pathMatches($path, $rule->value)) {
                return $this->deny("Path {$path} is excluded by out-of-scope rule \"{$rule->value}\"");
            }
        }

        $inScopePrefixes = $rules->where('in_scope', true);
        if ($inScopePrefixes->isNotEmpty()
            && ! $inScopePrefixes->contains(fn ($rule) => $this->pathMatches($path, $rule->value))) {
            return $this->deny("Path {$path} is not covered by any in-scope path rule");
        }

        return $this->allow("{$url} is in scope");
    }

    /**
     * @return array{allowed: bool, reason: string}
     */
    public function checkHost(Target $target, string $host, ?int $port = null): array
    {
        if ($target->status !== 'active') {
            return $this->deny('Target is archived; testing is not authorized');
        }
        if (! $target->isWithinAuthorizationWindow()) {
            return $this->deny('Today is outside the authorized testing window');
        }

        $host = strtolower(trim($host, '[]'));
        $rules = $target->scopeRules;

        $hostRules = $rules->where('type', 'host');
        foreach ($hostRules->where('in_scope', false) as $rule) {
            if ($this->hostMatches($host, $rule->value)) {
                return $this->deny("Host {$host} is explicitly out of scope");
            }
        }

        $allowedHosts = $hostRules->where('in_scope', true)->pluck('value')->push($target->host())->filter();
        if (! $allowedHosts->contains(fn ($pattern) => $this->hostMatches($host, $pattern))) {
            return $this->deny("Host {$host} is not an authorized target");
        }

        if ($port !== null) {
            $portRules = $rules->where('type', 'port');

            if ($portRules->where('in_scope', false)->contains(fn ($r) => $this->portMatches($port, $r->value))) {
                return $this->deny("Port {$port} is explicitly out of scope");
            }

            $inScopePorts = $portRules->where('in_scope', true);
            if ($inScopePorts->isNotEmpty() && ! $inScopePorts->contains(fn ($r) => $this->portMatches($port, $r->value))) {
                return $this->deny("Port {$port} is not an authorized port");
            }
        }

        return $this->allow("Host {$host}" . ($port ? ":{$port}" : '') . ' is in scope');
    }

    /**
     * Splits requested ports into allowed / denied for a host.
     * When the target has in-scope port rules and no ports were requested,
     * the in-scope ports themselves are returned as the allowed set.
     *
     * @param  int[]|null  $requested  null = "whatever the scope allows"
     * @return array{allowed: int[], denied: array<int, string>, excluded: int[], restricted: bool}
     *                                 restricted=false means no port allow-list exists (scan any port except "excluded").
     */
    public function resolvePorts(Target $target, ?array $requested): array
    {
        $portRules = $target->scopeRules->where('type', 'port');
        $excluded = $this->expandPortRules($portRules->where('in_scope', false));
        $allowList = $this->expandPortRules($portRules->where('in_scope', true));
        $restricted = $allowList !== [];

        if ($requested === null) {
            return [
                'allowed' => array_values(array_diff($allowList, $excluded)),
                'denied' => [],
                'excluded' => $excluded,
                'restricted' => $restricted,
            ];
        }

        $allowed = [];
        $denied = [];
        foreach (array_unique($requested) as $port) {
            if (in_array($port, $excluded, true)) {
                $denied[$port] = 'explicitly out of scope';
            } elseif ($restricted && ! in_array($port, $allowList, true)) {
                $denied[$port] = 'not an authorized port';
            } else {
                $allowed[] = $port;
            }
        }
        sort($allowed);

        return ['allowed' => $allowed, 'denied' => $denied, 'excluded' => $excluded, 'restricted' => true];
    }

    /** Parses "80", "8000-8010", "80,443,8000-8002" into a sorted list of ports. */
    public static function parsePortSpec(string $spec, int $limit = 5000): array
    {
        $ports = [];
        foreach (preg_split('/\s*,\s*/', trim($spec), -1, PREG_SPLIT_NO_EMPTY) as $part) {
            if (preg_match('/^(\d{1,5})-(\d{1,5})$/', $part, $m)) {
                [$from, $to] = [(int) $m[1], (int) $m[2]];
                if ($from > $to || $to - $from > $limit) {
                    throw new \InvalidArgumentException("Invalid port range: {$part}");
                }
                $ports = array_merge($ports, range($from, $to));
            } elseif (ctype_digit($part)) {
                $ports[] = (int) $part;
            } else {
                throw new \InvalidArgumentException("Invalid port: {$part}");
            }
        }

        foreach ($ports as $p) {
            if ($p < 1 || $p > 65535) {
                throw new \InvalidArgumentException("Port out of range: {$p}");
            }
        }

        $ports = array_values(array_unique($ports));
        sort($ports);

        return $ports;
    }

    private function expandPortRules(iterable $rules): array
    {
        $ports = [];
        foreach ($rules as $rule) {
            try {
                $ports = array_merge($ports, self::parsePortSpec($rule->value));
            } catch (\InvalidArgumentException) {
                // ignore malformed legacy rules
            }
        }
        $ports = array_values(array_unique($ports));
        sort($ports);

        return $ports;
    }

    private function portMatches(int $port, string $ruleValue): bool
    {
        try {
            return in_array($port, self::parsePortSpec($ruleValue), true);
        } catch (\InvalidArgumentException) {
            return false;
        }
    }

    /** Exact match, or wildcard like "*.example.test". */
    private function hostMatches(string $host, string $pattern): bool
    {
        $pattern = strtolower(trim($pattern));

        if (str_starts_with($pattern, '*.')) {
            return str_ends_with($host, substr($pattern, 1));
        }

        return $host === $pattern;
    }

    /** "/admin" matches "/admin" and "/admin/users" but not "/administrator". */
    private function pathMatches(string $path, string $prefix): bool
    {
        $prefix = '/' . ltrim(trim($prefix), '/');
        if ($prefix === '/') {
            return true;
        }
        $prefix = rtrim($prefix, '/');

        return $path === $prefix || str_starts_with($path, $prefix . '/');
    }

    private function allow(string $reason): array
    {
        return ['allowed' => true, 'reason' => $reason];
    }

    private function deny(string $reason): array
    {
        return ['allowed' => false, 'reason' => $reason];
    }
}
