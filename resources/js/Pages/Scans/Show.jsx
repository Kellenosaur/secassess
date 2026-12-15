import { useState } from 'react';
import { AlertTriangle, Ban, Copy, Download, Eye } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import { DnsTable, EndpointsTable, PortsTable, TechList } from '../../Components/AttackSurface';
import { Link } from '@inertiajs/react';
import AiButton, { AiNotice } from '../../Components/AiButton';
import { Badge, Button, Card, PageHeader, SeverityBadge, StatusBadge, formatDate } from '../../Components/ui';
import { duration } from './Index';

function ScopeDecision({ scope }) {
    if (!scope) return null;
    const denied = Object.entries(scope.denied_ports ?? {});
    return (
        <div className="space-y-2 text-sm">
            {scope.scanned_ports && (
                <p>
                    <span className="text-slate-500">Ports scanned: </span>
                    <span className="font-mono">{scope.scanned_ports.join(', ')}</span>
                </p>
            )}
            {scope.top_ports && (
                <p>
                    <span className="text-slate-500">Ports scanned: </span>top {scope.top_ports}
                </p>
            )}
            {scope.excluded_ports?.length > 0 && (
                <p>
                    <span className="text-slate-500">Excluded (out of scope): </span>
                    <span className="font-mono text-red-700">{scope.excluded_ports.join(', ')}</span>
                </p>
            )}
            {denied.length > 0 && (
                <p>
                    <span className="text-slate-500">Requested but denied: </span>
                    <span className="font-mono text-red-700">{denied.map(([p, why]) => `${p} (${why})`).join(', ')}</span>
                </p>
            )}
            {scope.note && <p className="text-slate-500">{scope.note}</p>}
        </div>
    );
}

function AiInterpretation({ scan, analysis }) {
    const d = analysis?.data;
    return (
        <Card
            title="AI interpretation"
            description="Plain-language reading of this scan, suggested findings and recommended next tests."
            actions={scan.status === 'completed' && <AiButton href={`/scans/${scan.id}/ai/interpret`} variant={d ? 'secondary' : 'primary'}>{d ? 'Re-analyze' : 'Analyze with AI'}</AiButton>}
        >
            {!d ? (
                <p className="text-sm text-slate-500">Not analyzed yet.</p>
            ) : (
                <div className="space-y-4 text-sm">
                    <p className="leading-relaxed text-slate-700">{d.summary}</p>
                    {d.key_observations?.length > 0 && (
                        <ul className="list-disc space-y-1 pl-5 text-slate-700">
                            {d.key_observations.map((o, i) => <li key={i}>{o}</li>)}
                        </ul>
                    )}
                    {d.recommended_tests?.length > 0 && (
                        <div>
                            <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">Recommended next tests</p>
                            <ul className="space-y-2">
                                {d.recommended_tests.map((t, i) => (
                                    <li key={i} className="rounded-lg border border-violet-100 bg-violet-50/50 p-3">
                                        <p className="font-medium text-slate-900">{t.test}</p>
                                        <p className="mt-0.5 text-slate-600">{t.reason}</p>
                                        {t.how && <p className="mt-1 font-mono text-xs text-slate-500">{t.how}</p>}
                                    </li>
                                ))}
                            </ul>
                        </div>
                    )}
                    {d.suggested_findings?.length > 0 && (
                        <p className="text-slate-600">{d.suggested_findings.length} AI-suggested finding(s) were added as <b>pending</b>; see the list below.</p>
                    )}
                    <AiNotice model={analysis.model} />
                </div>
            )}
        </Card>
    );
}

export default function ScanShow({ scan, toolLabel, isCheck, rawOutput, rawTruncated, assets, findings = [], aiAnalysis }) {
    const [showRaw, setShowRaw] = useState(false);
    const summary = scan.summary ?? {};
    const by = (type) => assets.filter((a) => a.type === type);
    const observations = summary.observations ?? [];
    const blocked = Object.entries(summary.blocked_by_scope ?? {});

    return (
        <AppLayout title={`Scan #${scan.id}`}>
            <PageHeader
                back={{ href: '/scans', label: 'Scans' }}
                title={`${toolLabel}`}
                description={
                    <>
                        Scan #{scan.id} against <span className="font-medium text-slate-700">{scan.target.name}</span>
                    </>
                }
                actions={
                    rawOutput && (
                        <a
                            href={`/scans/${scan.id}/raw`}
                            className="inline-flex items-center gap-2 rounded-lg bg-white px-3.5 py-2 text-sm font-medium text-slate-700 ring-1 ring-inset ring-slate-300 hover:bg-slate-50"
                        >
                            <Download size={16} /> Download raw output
                        </a>
                    )
                }
            />

            {scan.status === 'blocked' && (
                <div className="flex items-start gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
                    <Ban size={18} className="mt-0.5 shrink-0" />
                    <div>
                        <p className="font-medium">Blocked by the scope guard: nothing was sent to the target.</p>
                        <p className="mt-0.5">{scan.error}</p>
                    </div>
                </div>
            )}
            {scan.status === 'failed' && (
                <div className="flex items-start gap-3 rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900">
                    <AlertTriangle size={18} className="mt-0.5 shrink-0" />
                    <p className="whitespace-pre-wrap">{scan.error}</p>
                </div>
            )}

            <div className="grid gap-6 lg:grid-cols-3">
                <Card title="Run details" className="lg:col-span-1">
                    <dl className="space-y-3 text-sm">
                        {[
                            ['Status', <StatusBadge key="s" status={scan.status} />],
                            ['Run by', scan.triggered_by?.name ?? '—'],
                            ['Started', formatDate(scan.started_at, true)],
                            ['Duration', duration(scan)],
                            ...(summary.nmap_version ? [['Nmap version', summary.nmap_version]] : []),
                            ...(summary.open_ports !== undefined ? [['Open ports', summary.open_ports]] : []),
                            ...(summary.endpoint_count !== undefined ? [['Endpoints', summary.endpoint_count]] : []),
                            ...(summary.record_count !== undefined ? [['DNS records', summary.record_count]] : []),
                        ].map(([k, v]) => (
                            <div key={k} className="flex justify-between gap-4">
                                <dt className="text-slate-500">{k}</dt>
                                <dd className="text-right text-slate-900">{v}</dd>
                            </div>
                        ))}
                    </dl>
                    {scan.parameters?.scope && (
                        <div className="mt-4 border-t border-slate-100 pt-4">
                            <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">Scope decision</p>
                            <ScopeDecision scope={scan.parameters.scope} />
                        </div>
                    )}
                </Card>

                <Card title="Command executed" description="Exact command, kept as evidence." className="lg:col-span-2">
                    <div className="relative">
                        <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-emerald-300">
                            {scan.command ?? '(not executed)'}
                        </pre>
                        {scan.command && (
                            <button
                                onClick={() => navigator.clipboard?.writeText(scan.command)}
                                className="absolute right-2 top-2 cursor-pointer rounded p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white"
                                aria-label="Copy command"
                            >
                                <Copy size={14} />
                            </button>
                        )}
                    </div>
                </Card>
            </div>

            {observations.length > 0 && (
                <Card title="Observations" description="Notable details detected during this scan.">
                    <ul className="space-y-2">
                        {observations.map((o, i) => (
                            <li key={i} className="flex gap-2 text-sm text-slate-700">
                                <Eye size={16} className="mt-0.5 shrink-0 text-amber-600" />
                                {o}
                            </li>
                        ))}
                    </ul>
                </Card>
            )}

            {scan.status === 'completed' && <AiInterpretation scan={scan} analysis={aiAnalysis} />}

            {(isCheck || findings.length > 0) && scan.status === 'completed' && (
                <Card
                    title="Findings from this scan"
                    description={findings.length ? 'Each finding needs assessor verification before it counts as a vulnerability.' : undefined}
                    bodyClassName={findings.length ? 'p-0' : 'p-5'}
                >
                    {findings.length === 0 ? (
                        <p className="text-sm text-slate-500">No issues were detected by this check.</p>
                    ) : (
                        <ul className="divide-y divide-slate-100">
                            {findings.map((f) => (
                                <li key={f.id}>
                                    <Link href={`/findings/${f.id}`} className="flex items-center justify-between gap-3 px-5 py-3 hover:bg-slate-50">
                                        <span className="flex items-center gap-3">
                                            <SeverityBadge severity={f.severity} />
                                            <span className="text-sm font-medium text-slate-900">{f.title}</span>
                                            {f.source === 'ai' && <Badge className="bg-violet-50 text-violet-700 ring-violet-200">AI-suggested</Badge>}
                                        </span>
                                        <StatusBadge status={f.status} />
                                    </Link>
                                </li>
                            ))}
                        </ul>
                    )}
                </Card>
            )}

            {scan.tool === 'nmap' && scan.status === 'completed' && (
                <Card title="Ports & services" bodyClassName="p-0">
                    <PortsTable ports={by('port')} />
                </Card>
            )}

            {scan.tool === 'http_recon' && scan.status === 'completed' && (
                <>
                    <Card title="Pages requested" bodyClassName="p-0">
                        <table className="min-w-full text-sm">
                            <tbody className="divide-y divide-slate-100">
                                {(summary.pages ?? []).map((p, i) => (
                                    <tr key={i}>
                                        <td className="w-16 px-5 py-2">
                                            <Badge className={p.status >= 400 || !p.status ? 'bg-slate-100 text-slate-600 ring-slate-200' : 'bg-emerald-50 text-emerald-800 ring-emerald-200'}>
                                                {p.status ?? 'ERR'}
                                            </Badge>
                                        </td>
                                        <td className="px-5 py-2 font-mono text-xs">{p.url}</td>
                                        <td className="px-5 py-2 text-xs text-slate-500">{p.title ?? p.redirect ?? p.content_type}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                        {blocked.length > 0 && (
                            <div className="border-t border-slate-100 px-5 py-3 text-xs text-slate-500">
                                <p className="mb-1 font-medium text-red-700">Not requested (out of scope):</p>
                                {blocked.map(([u, why]) => (
                                    <p key={u} className="font-mono">
                                        {u}: {why}
                                    </p>
                                ))}
                            </div>
                        )}
                    </Card>
                    <div className="grid gap-6 lg:grid-cols-3">
                        <Card title="Technologies" bodyClassName="p-0" className="lg:col-span-1">
                            <TechList technologies={by('technology')} />
                        </Card>
                        <Card title="Endpoints" bodyClassName="p-0" className="lg:col-span-2">
                            <EndpointsTable endpoints={by('endpoint')} />
                        </Card>
                    </div>
                </>
            )}

            {scan.tool === 'dns' && scan.status === 'completed' && (
                <Card title="DNS records" bodyClassName="p-0">
                    <DnsTable records={by('dns_record')} />
                </Card>
            )}

            {rawOutput && (
                <Card
                    title="Raw tool output"
                    description={rawTruncated ? 'Truncated here; download the full output with the button above.' : 'Unmodified output as produced by the tool.'}
                    actions={
                        <Button variant="ghost" onClick={() => setShowRaw(!showRaw)}>
                            {showRaw ? 'Hide' : 'Show'}
                        </Button>
                    }
                    bodyClassName={showRaw ? 'p-0' : 'hidden'}
                >
                    <pre className="max-h-[32rem] overflow-auto rounded-b-xl bg-slate-900 p-4 font-mono text-xs leading-relaxed text-slate-200">{rawOutput}</pre>
                </Card>
            )}
        </AppLayout>
    );
}
