<?php

namespace App\Services\Recon;

use App\Exceptions\ScopeViolation;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Support\Facades\Process;

/**
 * DNS reconnaissance using the system "nslookup" utility plus PHP's resolver
 * (which also honours the local hosts file).
 */
class DnsLookup
{
    private const RECORD_TYPES = [
        DNS_A => 'A', DNS_AAAA => 'AAAA', DNS_CNAME => 'CNAME',
        DNS_MX => 'MX', DNS_NS => 'NS', DNS_TXT => 'TXT',
    ];

    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        // Target host + any extra in-scope host rules (wildcards cannot be looked up).
        $hosts = $target->scopeRules
            ->where('type', 'host')->where('in_scope', true)
            ->pluck('value')
            ->push($target->host())
            ->filter(fn ($h) => $h && ! str_contains($h, '*') && preg_match('/^[A-Za-z0-9.\-:]+$/', $h))
            ->map(fn ($h) => strtolower($h))
            ->unique()->values();

        $hosts = $hosts->filter(fn ($h) => $this->guard->checkHost($target, $h)['allowed'])->values();
        if ($hosts->isEmpty()) {
            throw new ScopeViolation('No in-scope hosts to look up.');
        }

        $raw = [];
        $results = [];
        $observations = [];
        $commands = [];

        foreach ($hosts as $host) {
            $isIp = filter_var($host, FILTER_VALIDATE_IP) !== false;

            // 1) System DNS utility (evidence of the tool output)
            $commands[] = "nslookup {$host}";
            $proc = Process::timeout(20)->run(['nslookup', $host]);
            $nsOut = trim($proc->output()."\n".$proc->errorOutput());
            $raw[] = "$ nslookup {$host}\n{$nsOut}";

            $server = preg_match('/Server:\s*(.+)/', $nsOut, $m) ? trim($m[1]) : null;
            $serverAddr = preg_match('/Server:.*\R\s*Address:\s*(\S+)/', $nsOut, $m) ? trim($m[1]) : null;

            // 2) PHP resolver (includes hosts file)
            $records = [];
            if ($isIp) {
                $ptr = @gethostbyaddr($host);
                if ($ptr && $ptr !== $host) {
                    $records[] = ['type' => 'PTR', 'value' => $ptr, 'ttl' => null, 'source' => 'resolver'];
                }
            } else {
                foreach (self::RECORD_TYPES as $flag => $type) {
                    foreach (@dns_get_record($host, $flag) ?: [] as $r) {
                        $value = $r['ip'] ?? $r['ipv6'] ?? $r['target'] ?? $r['txt'] ?? null;
                        if ($type === 'MX') {
                            $value = ($r['pri'] ?? '').' '.($r['target'] ?? '');
                        }
                        if ($value !== null) {
                            $records[] = ['type' => $type, 'value' => trim($value), 'ttl' => $r['ttl'] ?? null, 'source' => 'dns'];
                        }
                    }
                }
                if (! collect($records)->whereIn('type', ['A', 'AAAA'])->count()) {
                    foreach (@gethostbynamel($host) ?: [] as $ip) {
                        $records[] = ['type' => 'A', 'value' => $ip, 'ttl' => null, 'source' => 'hosts file / resolver'];
                    }
                }
            }

            $raw[] = "$ php resolver {$host}\n".($records
                ? collect($records)->map(fn ($r) => "{$r['type']}\t{$r['value']}\t({$r['source']})")->implode("\n")
                : '(no records)');

            foreach ($records as $r) {
                $target->assets()->create([
                    'scan_id' => $scan->id,
                    'type' => 'dns_record',
                    'host' => $host,
                    'service' => $r['type'],
                    'version' => mb_substr($r['value'], 0, 255),
                    'data' => $r,
                ]);
            }

            $isLoopback = $host === 'localhost' || ($isIp && str_starts_with($host, '127.')) || $host === '::1'
                || collect($records)->contains(fn ($r) => str_starts_with($r['value'], '127.'));
            $isPrivate = $isIp && ! $isLoopback && filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;

            if ($isLoopback) {
                $observations[] = "{$host} is a loopback address: the application is only reachable from this machine, not from the network.";
            } elseif ($isPrivate) {
                $observations[] = "{$host} is a private (internal) address.";
            }
            if (! $records) {
                $observations[] = "No DNS records found for {$host}.";
            }

            $results[] = [
                'host' => $host,
                'is_ip' => $isIp,
                'loopback' => $isLoopback,
                'dns_server' => $server,
                'dns_server_address' => $serverAddr,
                'records' => $records,
            ];
        }

        $scan->command = implode(' && ', $commands);
        $scan->raw_output = implode("\n\n", $raw);
        $scan->summary = ['hosts' => $results, 'record_count' => collect($results)->sum(fn ($r) => count($r['records'])), 'observations' => $observations];
    }
}
