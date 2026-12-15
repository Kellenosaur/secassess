import { Link, router, usePage } from '@inertiajs/react';
import { Radar } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import ScanLauncher from '../../Components/ScanLauncher';
import ScanFilters from '../../Components/ScanFilters';
import { Card, EmptyState, PageHeader, StatusBadge, formatDate } from '../../Components/ui';

export function duration(scan) {
    if (!scan.started_at || !scan.finished_at) return '—';
    const s = Math.round((new Date(scan.finished_at) - new Date(scan.started_at)) / 1000);
    return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

export default function ScansIndex({ scans, targets, tools, checkTools, statuses, nmapProfiles, filters, counts }) {
    const canEdit = usePage().props.auth.user.can_edit;
    const allTools = { ...tools };
    const filtered = ['target', 'type', 'tool', 'status', 'q'].some((k) => filters[k]);

    return (
        <AppLayout title="Scans">
            <PageHeader title="Scans & security checks" description="Every tool run is stored with its exact command and raw output as evidence." />

            {canEdit && targets.length > 0 && (
                <Card title="New scan" description="Each scan is checked against the target's scope rules before it runs.">
                    <ScanLauncher targets={targets} tools={tools} checkTools={checkTools} nmapProfiles={nmapProfiles} />
                </Card>
            )}

            <Card
                title="Scan history"
                description={filtered ? `Showing ${scans.total} of ${counts.all} scans` : `${scans.total} scans`}
                bodyClassName="p-0"
            >
                <ScanFilters filters={filters} counts={counts} tools={tools} checkTools={checkTools} statuses={statuses} targets={targets} />
                {scans.data.length === 0 ? (
                    filtered ? (
                        <EmptyState
                            icon={Radar}
                            title="No scans match these filters"
                            description="Try another tool or status, or clear the filters."
                            action={
                                <button
                                    type="button"
                                    onClick={() => router.get('/scans', {}, { preserveScroll: true })}
                                    className="cursor-pointer text-sm font-medium text-emerald-700 hover:underline"
                                >
                                    Clear filters
                                </button>
                            }
                        />
                    ) : (
                        <EmptyState icon={Radar} title="No scans yet" description="Run your first reconnaissance scan above." />
                    )
                ) : (
                    <div className="overflow-x-auto">
                        <table className="min-w-full text-sm">
                            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                                <tr>
                                    <th className="px-5 py-3">#</th>
                                    <th className="px-5 py-3">Tool</th>
                                    <th className="px-5 py-3">Target</th>
                                    <th className="px-5 py-3">Status</th>
                                    <th className="px-5 py-3 text-right">Assets</th>
                                    <th className="px-5 py-3">Duration</th>
                                    <th className="px-5 py-3">Run by</th>
                                    <th className="px-5 py-3">When</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {scans.data.map((s) => (
                                    <tr key={s.id} className="hover:bg-slate-50">
                                        <td className="px-5 py-3 text-slate-400">{s.id}</td>
                                        <td className="px-5 py-3">
                                            <Link href={`/scans/${s.id}`} className="font-medium text-slate-900 hover:text-emerald-700">
                                                {allTools[s.tool] ?? s.tool}
                                            </Link>
                                        </td>
                                        <td className="px-5 py-3 text-slate-600">{s.target?.name}</td>
                                        <td className="px-5 py-3">
                                            <StatusBadge status={s.status} />
                                        </td>
                                        <td className="px-5 py-3 text-right tabular-nums">{s.assets_count}</td>
                                        <td className="px-5 py-3 tabular-nums text-slate-600">{duration(s)}</td>
                                        <td className="px-5 py-3 text-slate-600">{s.triggered_by?.name ?? '—'}</td>
                                        <td className="whitespace-nowrap px-5 py-3 text-slate-500">{formatDate(s.created_at, true)}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </Card>

            {scans.last_page > 1 && (
                <div className="flex justify-center gap-1">
                    {scans.links.map((link, i) =>
                        link.url ? (
                            <Link
                                key={i}
                                href={link.url}
                                className={`rounded-md px-3 py-1.5 text-sm ${link.active ? 'bg-emerald-600 text-white' : 'text-slate-600 hover:bg-slate-100'}`}
                                dangerouslySetInnerHTML={{ __html: link.label }}
                            />
                        ) : (
                            <span key={i} className="px-3 py-1.5 text-sm text-slate-300" dangerouslySetInnerHTML={{ __html: link.label }} />
                        ),
                    )}
                </div>
            )}
        </AppLayout>
    );
}
