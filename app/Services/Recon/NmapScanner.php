<?php

namespace App\Services\Recon;

use App\Exceptions\ScopeViolation;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Support\Facades\Process;
use RuntimeException;

/**
 * Port & service discovery with Nmap.
 *
 * - TCP connect scan (-sT): needs no admin rights and works through Docker's network proxy.
 * - Ports are always derived from the scope rules: out-of-scope ports are never scanned.
 * - The command is passed as an argument array (no shell), so target data cannot inject commands.
 * - Output is Nmap XML (-oX -), stored unmodified as evidence and parsed into assets.
 */
class NmapScanner
{
    public const PROFILES = [
        'scope' => 'In-scope ports only',
        'top100' => 'Top 100 ports',
        'top1000' => 'Top 1000 ports',
        'custom' => 'Custom port list',
    ];

    private const LOCAL_HOSTS = ['127.0.0.1', 'localhost', '::1'];

    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $host = $target->host();
        if (! $host || ! preg_match('/^[A-Za-z0-9.\-:]+$/', $host)) {
            throw new ScopeViolation('Target host is missing or contains invalid characters.');
        }

        $hostCheck = $this->guard->checkHost($target, $host);
        if (! $hostCheck['allowed']) {
            throw new ScopeViolation($hostCheck['reason']);
        }

        [$portArgs, $scopeInfo] = $this->portArguments($target, $options);

        $args = ['-sT', '-Pn', '-T4', '--max-retries', '2', '--host-timeout', '240s'];
        if ($options['service_detection'] ?? true) {
            array_push($args, '-sV', '--version-light');
        }
        $args = array_merge($args, $portArgs);

        $mode = config('secassess.nmap.mode');
        $scanHost = $host;
        if ($mode === 'docker') {
            if (in_array(strtolower($host), self::LOCAL_HOSTS, true)) {
                $scanHost = config('secassess.docker_host_alias');
                $scopeInfo['note'] = "Local target reached from the Nmap container via {$scanHost}";
            }
            $command = array_merge(['docker', 'run', '--rm', config('secassess.nmap.docker_image')], $args, ['-oX', '-', $scanHost]);
        } else {
            $command = array_merge([config('secassess.nmap.binary')], $args, ['-oX', '-', $scanHost]);
        }

        $scan->update(['command' => implode(' ', $command), 'parameters' => array_merge($options, ['scope' => $scopeInfo])]);

        $result = Process::timeout(config('secassess.nmap.timeout'))->run($command);
        $xml = $result->output();

        if (! $result->successful() || ! str_contains($xml, '<nmaprun')) {
            $error = trim($result->errorOutput() ?: $xml);
            if ($mode === 'docker' && preg_match('/docker (API|daemon)|dockerDesktopLinuxEngine|is the docker daemon running/i', $error)) {
                throw new RuntimeException('Docker Desktop is not running. Start Docker Desktop and run the scan again.');
            }
            throw new RuntimeException('Nmap failed: '.mb_substr($error, 0, 1000));
        }

        $scan->raw_output = $xml;
        $scan->summary = $this->parse($xml, $scan, $target, $scanHost, $scopeInfo);
    }

    /** @return array{0: string[], 1: array} */
    private function portArguments(Target $target, array $options): array
    {
        $profile = $options['profile'] ?? 'scope';

        if ($profile === 'custom') {
            $requested = ScopeGuard::parsePortSpec($options['ports'] ?? '');
            $res = $this->guard->resolvePorts($target, $requested);
            if ($res['allowed'] === []) {
                throw new ScopeViolation('None of the requested ports are in scope: '.implode(', ', array_map(fn ($p, $why) => "{$p} ({$why})", array_keys($res['denied']), $res['denied'])));
            }

            return [['-p', implode(',', $res['allowed'])], ['profile' => $profile, 'scanned_ports' => $res['allowed'], 'denied_ports' => $res['denied']]];
        }

        $res = $this->guard->resolvePorts($target, null);

        if ($res['restricted']) {
            // An allow-list exists: whatever profile was chosen, only allow-listed ports are scanned.
            if ($res['allowed'] === []) {
                throw new ScopeViolation('The scope has no scannable ports.');
            }

            return [['-p', implode(',', $res['allowed'])], [
                'profile' => $profile,
                'scanned_ports' => $res['allowed'],
                'excluded_ports' => $res['excluded'],
                'note' => $profile === 'scope' ? null : 'Port allow-list in scope rules overrides the "'.self::PROFILES[$profile].'" profile',
            ]];
        }

        $top = $profile === 'top1000' ? 1000 : 100;
        $args = ['--top-ports', (string) $top];
        if ($res['excluded'] !== []) {
            array_push($args, '--exclude-ports', implode(',', $res['excluded']));
        }

        return [$args, ['profile' => $profile, 'top_ports' => $top, 'excluded_ports' => $res['excluded']]];
    }

    private function parse(string $xml, Scan $scan, Target $target, string $scanHost, array $scopeInfo): array
    {
        $doc = simplexml_load_string($xml, 'SimpleXMLElement', LIBXML_NONET | LIBXML_NOCDATA);
        if ($doc === false) {
            throw new RuntimeException('Could not parse Nmap XML output.');
        }

        $ports = [];
        $observations = [];
        $hostsUp = 0;

        foreach ($doc->host as $h) {
            $state = (string) $h->status['state'];
            if ($state === 'up') {
                $hostsUp++;
            }

            $target->assets()->create([
                'scan_id' => $scan->id,
                'type' => 'host',
                'host' => $target->host(),
                'state' => $state,
                'data' => [
                    'scanned_as' => $scanHost,
                    'address' => (string) ($h->address['addr'] ?? ''),
                    'hostnames' => collect($h->hostnames->hostname ?? [])->map(fn ($n) => (string) $n['name'])->values()->all(),
                ],
            ]);

            foreach ($h->ports->port ?? [] as $p) {
                $svc = $p->service;
                $version = trim(implode(' ', array_filter([
                    (string) ($svc['product'] ?? ''),
                    (string) ($svc['version'] ?? ''),
                    (string) ($svc['extrainfo'] ?? '') !== '' ? '('.$svc['extrainfo'].')' : '',
                ])));

                $row = [
                    'port' => (int) $p['portid'],
                    'protocol' => (string) $p['protocol'],
                    'state' => (string) $p->state['state'],
                    'reason' => (string) $p->state['reason'],
                    'service' => (string) ($svc['name'] ?? ''),
                    'version' => $version,
                ];
                $ports[] = $row;

                $target->assets()->create([
                    'scan_id' => $scan->id,
                    'type' => 'port',
                    'host' => $target->host(),
                    'port' => $row['port'],
                    'protocol' => $row['protocol'],
                    'state' => $row['state'],
                    'service' => $row['service'] ?: null,
                    'version' => $version ?: null,
                ]);

                if ($row['state'] === 'open' && $version !== '') {
                    $observations[] = "{$row['port']}/{$row['protocol']} ({$row['service']}) discloses its software version: {$version}";
                }
                if ($row['state'] === 'open' && $row['service'] === 'http') {
                    $observations[] = "{$row['port']}/{$row['protocol']} serves plain HTTP (no TLS)";
                }
            }
        }

        $finished = $doc->runstats->finished ?? null;

        return [
            'nmap_version' => (string) $doc['version'],
            'arguments' => (string) $doc['args'],
            'elapsed_seconds' => $finished ? (float) $finished['elapsed'] : null,
            'hosts_up' => $hostsUp,
            'open_ports' => count(array_filter($ports, fn ($p) => $p['state'] === 'open')),
            'ports' => $ports,
            'scope' => $scopeInfo,
            'observations' => $observations,
        ];
    }
}
