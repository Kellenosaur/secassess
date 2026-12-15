import { Link, router } from '@inertiajs/react';
import { ShieldCheck } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import AiButton, { AiNotice } from '../../Components/AiButton';
import FindingFilters from '../../Components/FindingFilters';
import { Card, EmptyState, PageHeader, SeverityBadge, StatusBadge, formatDate } from '../../Components/ui';

function Prioritization({ targets, latest, filters }) {
    const targetId = filters.target ?? latest?.target_id ?? targets[0]?.id;
    const d = latest?.data;
    if (!targetId) return null;

    return (
        <Card
            title="AI risk prioritization"
            description="Ranks the open findings by what to fix first, considering exploitability and impact."
            actions={<AiButton href={`/targets/${targetId}/ai/prioritize`} variant={d ? 'secondary' : 'primary'}>{d ? 'Re-prioritize' : 'Prioritize with AI'}</AiButton>}
        >
            {!d ? (
                <p className="text-sm text-slate-500">Not prioritized yet.</p>
            ) : (
                <div className="space-y-3 text-sm">
                    <div className="flex flex-wrap items-center gap-2">
                        <span className="text-slate-500">Overall risk:</span>
                        <SeverityBadge severity={d.overall_risk} />
                    </div>
                    <p className="leading-relaxed text-slate-700">{d.summary}</p>
                    <div className="flex flex-wrap items-center gap-3">
                        <Link href="/findings?sort=priority" className="text-sm font-medium text-violet-700 hover:underline">
                            Sort findings by AI priority →
                        </Link>
                        <span className="text-xs text-slate-400">{formatDate(latest.created_at, true)}</span>
                    </div>
                    <AiNotice />
                </div>
            )}
        </Card>
    );
}

export default function FindingsIndex({ findings, targets, categories, severities, statuses, counts, filters, latestPrioritization }) {
    const filtered = ['target', 'status', 'severity', 'category', 'source', 'q'].some((k) => filters[k]);

    return (
        <AppLayout title="Findings">
            <PageHeader title="Findings" description="Issues detected by the security checks. Each must be verified by an assessor before it counts as a confirmed vulnerability." />

            <Prioritization targets={targets} latest={latestPrioritization} filters={filters} />

            <Card
                title="All findings"
                description={filtered ? `Showing ${findings.total} of ${counts.all} findings` : `${findings.total} findings`}
                bodyClassName="p-0"
            >
                <FindingFilters filters={filters} counts={counts} targets={targets} categories={categories} severities={severities} statuses={statuses} />

                {findings.data.length === 0 ? (
                    filtered ? (
                        <EmptyState
                            icon={ShieldCheck}
                            title="No findings match these filters"
                            description="Try another severity or status, or clear the filters."
                            action={
                                <button
                                    type="button"
                                    onClick={() => router.get('/findings', {}, { preserveScroll: true })}
                                    className="cursor-pointer text-sm font-medium text-emerald-700 hover:underline"
                                >
                                    Clear filters
                                </button>
                            }
                        />
                    ) : (
                        <EmptyState icon={ShieldCheck} title="No findings yet" description="Run the security checks on a target." />
                    )
                ) : (
                    <div className="overflow-x-auto">
                        <table className="min-w-full text-sm">
                            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                                <tr>
                                    <th className="px-5 py-3">Priority</th>
                                    <th className="px-5 py-3">Severity</th>
                                    <th className="px-5 py-3">Finding</th>
                                    <th className="px-5 py-3">Category</th>
                                    <th className="px-5 py-3">Status</th>
                                    <th className="px-5 py-3">Found</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {findings.data.map((f) => (
                                    <tr key={f.id} className="hover:bg-slate-50">
                                        <td className="px-5 py-3 font-mono text-xs text-violet-700">{f.ai_priority ? `#${f.ai_priority}` : '—'}</td>
                                        <td className="px-5 py-3"><SeverityBadge severity={f.severity} /></td>
                                        <td className="px-5 py-3">
                                            <Link href={`/findings/${f.id}`} className="font-medium text-slate-900 hover:text-emerald-700">{f.title}</Link>
                                            {f.source === 'ai' && <span className="ml-2 rounded bg-violet-50 px-1.5 py-0.5 text-[11px] font-medium text-violet-700">AI</span>}
                                            {f.affected_url && <p className="font-mono text-xs text-slate-500">{f.affected_url}</p>}
                                        </td>
                                        <td className="px-5 py-3 text-slate-600">{categories[f.category] ?? f.category}</td>
                                        <td className="px-5 py-3"><StatusBadge status={f.status} /></td>
                                        <td className="whitespace-nowrap px-5 py-3 text-slate-500">{formatDate(f.created_at)}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </Card>

            {findings.last_page > 1 && (
                <div className="flex justify-center gap-1">
                    {findings.links.map((link, i) =>
                        link.url ? (
                            <Link key={i} href={link.url} preserveState className={`rounded-md px-3 py-1.5 text-sm ${link.active ? 'bg-emerald-600 text-white' : 'text-slate-600 hover:bg-slate-100'}`} dangerouslySetInnerHTML={{ __html: link.label }} />
                        ) : (
                            <span key={i} className="px-3 py-1.5 text-sm text-slate-300" dangerouslySetInnerHTML={{ __html: link.label }} />
                        ),
                    )}
                </div>
            )}
        </AppLayout>
    );
}
