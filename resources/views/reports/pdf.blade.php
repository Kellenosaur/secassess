@php
    $sevColor = ['critical' => '#991b1b', 'high' => '#c2410c', 'medium' => '#b45309', 'low' => '#0369a1', 'info' => '#475569'];
    $sevBg = ['critical' => '#fee2e2', 'high' => '#ffedd5', 'medium' => '#fef3c7', 'low' => '#e0f2fe', 'info' => '#f1f5f9'];
    $t = $s['target'];
    $sum = $s['summary'];
    $date = \Carbon\Carbon::parse($s['generated_at'])->format('F j, Y g:i A');
@endphp
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>{{ $report->title }}</title>
<style>
    @page { margin: 2cm 1.8cm 2cm 1.8cm; }
    body { font-family: DejaVu Sans, sans-serif; font-size: 10pt; color: #1e293b; line-height: 1.45; }
    h1 { font-size: 22pt; margin: 0 0 6pt 0; color: #0f172a; }
    h2 { font-size: 14pt; color: #0f172a; border-bottom: 1.5pt solid #059669; padding-bottom: 3pt; margin: 18pt 0 8pt 0; }
    h3 { font-size: 11.5pt; margin: 12pt 0 4pt 0; color: #0f172a; }
    p { margin: 0 0 6pt 0; }
    .muted { color: #64748b; }
    .small { font-size: 8.5pt; }
    table { width: 100%; border-collapse: collapse; margin: 4pt 0 8pt 0; }
    th { background: #f1f5f9; text-align: left; font-size: 8.5pt; text-transform: uppercase; color: #475569; padding: 5pt; border-bottom: 1pt solid #cbd5e1; }
    td { padding: 5pt; border-bottom: 0.5pt solid #e2e8f0; vertical-align: top; }
    .kv td:first-child { width: 32%; color: #64748b; }
    .badge { display: inline-block; padding: 1pt 6pt; border-radius: 3pt; font-size: 8.5pt; font-weight: bold; }
    pre { font-family: DejaVu Sans Mono, monospace; font-size: 7.5pt; background: #0f172a; color: #e2e8f0; padding: 7pt; white-space: pre-wrap; word-wrap: break-word; border-radius: 3pt; }
    .box { border: 0.8pt solid #e2e8f0; border-radius: 4pt; padding: 8pt 10pt; margin-bottom: 10pt; }
    .cover { text-align: left; padding-top: 120pt; }
    .cover .brand { color: #059669; font-weight: bold; letter-spacing: 1pt; font-size: 10pt; }
    .page-break { page-break-after: always; }
    .finding { page-break-inside: avoid; }
    ul { margin: 2pt 0 6pt 14pt; padding: 0; }
    li { margin-bottom: 2pt; }
    .footer { position: fixed; bottom: -1.2cm; left: 0; right: 0; font-size: 7.5pt; color: #94a3b8; }
</style>
</head>
<body>
<div class="footer">SecAssess · {{ $t['name'] }} · Confidential: authorized recipients only</div>

{{-- Cover --}}
<div class="cover">
    <p class="brand">SECASSESS · SECURITY ASSESSMENT REPORT</p>
    <h1>{{ $t['name'] }}</h1>
    <p style="font-size: 12pt;">{{ $t['base_url'] }}</p>
    <br>
    <table class="kv" style="width: 70%;">
        <tr><td>Report date</td><td>{{ $date }}</td></tr>
        <tr><td>Prepared by</td><td>{{ $report->generator->name ?? '—' }}</td></tr>
        <tr><td>Environment</td><td>{{ ucfirst($t['environment']) }}</td></tr>
        <tr><td>Authorized by</td><td>{{ $t['authorized_by'] }}</td></tr>
        <tr><td>Testing window</td><td>{{ $t['authorized_from'] ?? '—' }} to {{ $t['authorized_until'] ?? '—' }}</td></tr>
        <tr><td>Overall risk</td><td><span class="badge" style="background: {{ $sevBg[$sum['overall_risk']] ?? '#f1f5f9' }}; color: {{ $sevColor[$sum['overall_risk']] ?? '#475569' }};">{{ strtoupper($sum['overall_risk']) }}</span></td></tr>
    </table>
    <br><br>
    <p class="muted small">Classification: Confidential. This assessment was performed on an application owned by the assessment team, running locally with synthetic data, under written authorization. Only findings verified by a human assessor are reported as vulnerabilities.</p>
</div>
<div class="page-break"></div>

{{-- 1. Executive summary --}}
<h2>1. Executive summary</h2>
@foreach (preg_split('/\n\s*\n/', trim($sum['text'])) as $para)
    <p>{{ $para }}</p>
@endforeach
@if ($sum['source'] === 'ai')
    <p class="muted small">Summary drafted with AI assistance ({{ $sum['model'] }}) from verified findings only, and reviewed by the assessor.</p>
@endif

<table>
    <tr>
        @foreach (['critical', 'high', 'medium', 'low', 'info'] as $sev)
            <th style="text-align: center;">{{ $sev }}</th>
        @endforeach
        <th style="text-align: center;">Total confirmed</th>
    </tr>
    <tr>
        @foreach (['critical', 'high', 'medium', 'low', 'info'] as $sev)
            <td style="text-align: center; font-size: 14pt; font-weight: bold; color: {{ $sevColor[$sev] }};">{{ $s['counts'][$sev] ?? 0 }}</td>
        @endforeach
        <td style="text-align: center; font-size: 14pt; font-weight: bold;">{{ $s['totals']['confirmed'] }}</td>
    </tr>
</table>
<p class="muted small">Not counted: {{ $s['totals']['pending'] }} finding(s) still awaiting verification, {{ $s['totals']['false_positive'] }} rejected as false positives, {{ $s['totals']['resolved'] }} resolved.</p>

@if (! empty($sum['key_risks']))
    <h3>Key risks</h3>
    <ul>@foreach ($sum['key_risks'] as $k)<li>{{ $k }}</li>@endforeach</ul>
@endif
@if (! empty($sum['top_recommendations']))
    <h3>Top recommendations</h3>
    <ol style="margin-left: 14pt;">@foreach ($sum['top_recommendations'] as $k)<li>{{ $k }}</li>@endforeach</ol>
@endif

{{-- 2. Scope --}}
<h2>2. Scope and rules of engagement</h2>
<table class="kv">
    <tr><td>Application</td><td>{{ $t['name'] }}: {{ $t['description'] }}</td></tr>
    <tr><td>Base URL</td><td>{{ $t['base_url'] }}</td></tr>
    <tr><td>System owner</td><td>{{ $t['owner_name'] ?? '—' }}</td></tr>
</table>
@if ($t['authorization_notes'])
    <div class="box small">{!! nl2br(e($t['authorization_notes'])) !!}</div>
@endif
<table>
    <tr><th>Type</th><th>Value</th><th>Scope</th><th>Notes</th></tr>
    @foreach ($s['scope'] as $r)
        <tr>
            <td>{{ ['host' => 'Host', 'url_prefix' => 'Path', 'port' => 'Port'][$r['type']] ?? $r['type'] }}</td>
            <td>{{ $r['value'] }}</td>
            <td style="color: {{ $r['in_scope'] ? '#047857' : '#b91c1c' }};">{{ $r['in_scope'] ? 'In scope' : 'Out of scope' }}</td>
            <td class="small">{{ $r['notes'] }}</td>
        </tr>
    @endforeach
</table>
@if (count($s['accounts']))
    <p class="small">Test accounts used (synthetic): @foreach ($s['accounts'] as $a){{ $a['label'] }} ({{ $a['role'] }}{{ $a['mfa'] ? ', MFA' : '' }})@if (! $loop->last), @endif @endforeach. Credentials are stored encrypted and are not reproduced in this report.</p>
@endif

{{-- 3. Methodology --}}
<h2>3. Methodology</h2>
<p>The assessment followed the phases of the OWASP Web Security Testing Guide (WSTG) and the Penetration Testing Execution Standard (PTES), and findings are mapped to the OWASP Top 10 (2021) and CWE.</p>
<table>
    <tr><th style="width: 4%;">#</th><th style="width: 24%;">Phase</th><th>Activities</th></tr>
    <tr><td>1</td><td>Scope definition</td><td>Target, authorization window, in-scope and out-of-scope hosts, ports and paths. Every request is checked by the platform's scope guard before it is sent.</td></tr>
    <tr><td>2</td><td>Reconnaissance</td><td>DNS lookups, HTTP fingerprinting of the technology stack, and endpoint discovery from pages, forms, robots.txt and the client-side route list.</td></tr>
    <tr><td>3</td><td>Scanning</td><td>Nmap TCP connect scan with service/version detection on in-scope ports only.</td></tr>
    <tr><td>4</td><td>Security assessment</td><td>Automated checks for security configuration and HTTPS, exposed files, session management, access control and information disclosure. Non-destructive GET requests, plus logins with synthetic test accounts.</td></tr>
    <tr><td>5</td><td>AI analysis</td><td>An AI model interpreted scan output, explained findings, suggested remediation, ranked risks and drafted this summary. Secrets were redacted before every request.</td></tr>
    <tr><td>6</td><td>Human verification</td><td>The assessor reviewed every tool- and AI-generated finding and confirmed it or rejected it as a false positive. Only confirmed findings appear in section 4.</td></tr>
    <tr><td>7</td><td>Risk assessment</td><td>Severity assigned per finding (Critical, High, Medium, Low, Info) considering exploitability and impact; adjusted by the assessor where needed.</td></tr>
    <tr><td>8</td><td>Reporting</td><td>This report, generated from a frozen snapshot of the verified results.</td></tr>
</table>
<h3>Tools</h3>
<ul>@foreach ($s['tools'] as $tool)<li>{{ $tool }}</li>@endforeach</ul>
<h3>Severity definitions</h3>
<table class="small">
    <tr><td style="width: 16%; color: {{ $sevColor['critical'] }}; font-weight: bold;">Critical</td><td>Directly exploitable; leads to full compromise or exposure of sensitive data without authentication.</td></tr>
    <tr><td style="color: {{ $sevColor['high'] }}; font-weight: bold;">High</td><td>Exploitable with little effort; significant impact on confidentiality, integrity or access control.</td></tr>
    <tr><td style="color: {{ $sevColor['medium'] }}; font-weight: bold;">Medium</td><td>Requires specific conditions or combination with other issues; moderate impact.</td></tr>
    <tr><td style="color: {{ $sevColor['low'] }}; font-weight: bold;">Low</td><td>Limited impact; defence-in-depth or hardening issue.</td></tr>
    <tr><td style="color: {{ $sevColor['info'] }}; font-weight: bold;">Info</td><td>Observation with no direct security impact.</td></tr>
</table>

<div class="page-break"></div>

{{-- 4. Findings --}}
<h2>4. Findings</h2>
@if (count($s['findings']) === 0)
    <p>No findings were confirmed by the assessor.</p>
@else
    <table>
        <tr><th style="width: 5%;">#</th><th>Finding</th><th style="width: 13%;">Severity</th><th style="width: 22%;">Category</th><th style="width: 11%;">OWASP</th></tr>
        @foreach ($s['findings'] as $i => $f)
            <tr>
                <td>{{ $i + 1 }}</td>
                <td>{{ $f['title'] }}</td>
                <td><span class="badge" style="background: {{ $sevBg[$f['severity']] }}; color: {{ $sevColor[$f['severity']] }};">{{ ucfirst($f['severity']) }}</span></td>
                <td class="small">{{ $f['category'] }}</td>
                <td class="small">{{ $f['owasp'] ?? '—' }}</td>
            </tr>
        @endforeach
    </table>

    @foreach ($s['findings'] as $i => $f)
        <div class="finding">
            <h3>4.{{ $i + 1 }} {{ $f['title'] }}</h3>
            <table class="kv small">
                <tr><td>Severity</td><td><span class="badge" style="background: {{ $sevBg[$f['severity']] }}; color: {{ $sevColor[$f['severity']] }};">{{ ucfirst($f['severity']) }}</span>@if ($f['ai_priority']) &nbsp; AI fix priority: #{{ $f['ai_priority'] }}@endif</td></tr>
                <tr><td>Category</td><td>{{ $f['category'] }}</td></tr>
                <tr><td>Reference</td><td>{{ $f['owasp'] ?? '—' }} · {{ $f['cwe'] ?? '—' }}</td></tr>
                @if ($f['url'])<tr><td>Affected URL</td><td>{{ $f['url'] }}</td></tr>@endif
                <tr><td>Detected by</td><td>{{ $f['source'] === 'ai' ? 'AI analysis (verified by assessor)' : 'Automated check (verified by assessor)' }}</td></tr>
                <tr><td>Verified</td><td>{{ $f['verified_by'] ?? '—' }}, {{ $f['verified_at'] ?? '' }}</td></tr>
            </table>
            @if ($f['description'])<p><b>Description.</b> {{ $f['description'] }}</p>@endif
            @if (! empty($f['ai']['impact']))<p><b>Risk and impact.</b> {{ $f['ai']['impact'] }}</p>@endif
            @if (! empty($f['ai']['attack_scenario']))<p><b>Attack scenario.</b> {{ $f['ai']['attack_scenario'] }}</p>@endif
            @if ($f['evidence'])
                <p><b>Evidence.</b></p>
                <pre>{{ \Illuminate\Support\Str::limit($f['evidence'], 1800) }}</pre>
            @endif
            <p><b>Recommendation.</b> {{ $f['recommendation'] }}</p>
            @if (! empty($f['ai']['remediation_steps']))
                <ol style="margin-left: 14pt;" class="small">@foreach ($f['ai']['remediation_steps'] as $step)<li>{{ $step }}</li>@endforeach</ol>
            @endif
            @if (! empty($f['ai']['code_example']))<pre>{{ $f['ai']['code_example'] }}</pre>@endif
            @if ($f['notes'])<p class="small muted"><b>Assessor notes:</b> {{ $f['notes'] }}</p>@endif
        </div>
    @endforeach
@endif

<div class="page-break"></div>

{{-- Appendices --}}
<h2>Appendix A. Scan log</h2>
<table class="small">
    <tr><th style="width: 6%;">#</th><th style="width: 22%;">Tool / check</th><th style="width: 18%;">Date</th><th>Command</th></tr>
    @foreach ($s['scans'] as $sc)
        <tr><td>{{ $sc['id'] }}</td><td>{{ $sc['tool'] }}</td><td>{{ $sc['date'] }}</td><td style="font-family: DejaVu Sans Mono, monospace; font-size: 7pt;">{{ \Illuminate\Support\Str::limit($sc['command'], 220) }}</td></tr>
    @endforeach
</table>

<h2>Appendix B. Use of AI and its limitations</h2>
<p>AI was used as an assistant, not as a decision maker ({{ $s['ai_used'] }} AI analyses recorded for this target). Before every request the platform removed credentials, cookie and session values, tokens and email addresses. All prompts and responses are stored in the platform's AI log as evidence.</p>
<ul>
    <li>AI output can be wrong or overstated. Every AI-suggested finding was verified by an assessor before inclusion.</li>
    <li>AI only sees the evidence it is given; it cannot test the application itself.</li>
    <li>Severity suggested by AI was reviewed and may have been adjusted by the assessor.</li>
</ul>
@if ($s['note'])<p class="muted small">{{ $s['note'] }}</p>@endif
</body>
</html>
