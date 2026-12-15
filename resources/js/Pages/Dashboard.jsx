import { Link } from '@inertiajs/react';
import { AlertTriangle, Check, Radar, ShieldAlert, Target } from 'lucide-react';
import AppLayout from '../Layouts/AppLayout';
import { Card, EmptyState, PageHeader, SEVERITY_STYLES, StatCard, formatDate } from '../Components/ui';

function SeverityBreakdown({ bySeverity }) {
    const entries = Object.entries(bySeverity);
    const max = Math.max(1, ...entries.map(([, v]) => v));
    const total = entries.reduce((sum, [, v]) => sum + v, 0);

    if (total === 0) {
        return (
            <EmptyState icon={ShieldAlert} title="No confirmed findings yet" />
        );
    }

    return (
        <div className="space-y-3">
            {entries.map(([severity, count]) => (
                <div key={severity} className="grid grid-cols-[5rem_1fr_2.5rem] items-center gap-3 text-sm">
                    <span className="text-slate-600">{SEVERITY_STYLES[severity].label}</span>
                    <div className="h-2.5 rounded-full bg-slate-100">
                        <div className={`h-2.5 rounded-full ${SEVERITY_STYLES[severity].bar}`} style={{ width: `${(count / max) * 100}%` }} />
                    </div>
                    <span className="text-right font-medium tabular-nums text-slate-900">{count}</span>
                </div>
            ))}
        </div>
    );
}

function Pipeline({ steps }) {
    return (
        <ol className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {steps.map((step, i) => (
                <li
                    key={step.key}
                    className={`relative rounded-lg border px-4 py-3 ${step.done ? 'border-emerald-200 bg-emerald-50/60' : 'border-slate-200 bg-white'}`}
                >
                    <span className="font-mono text-xs text-slate-500">{String(i + 1).padStart(2, '0')}</span>
                    <div className="mt-1 flex items-center gap-2">
                        {step.done ? (
                            <span className="rounded-full bg-emerald-600 p-0.5 text-white">
                                <Check size={12} strokeWidth={3} />
                            </span>
                        ) : (
                            <span className="h-4 w-4 rounded-full border-2 border-slate-300" />
                        )}
                        <span className={`text-sm font-medium ${step.done ? 'text-emerald-900' : 'text-slate-700'}`}>{step.label}</span>
                    </div>
                </li>
            ))}
        </ol>
    );
}

export default function Dashboard({ stats, bySeverity, byCategory, pipeline, recentActivity }) {
    return (
        <AppLayout title="Dashboard">
            <PageHeader title="Dashboard" description="Assessment progress and verified vulnerability summary." />

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <StatCard label="Active targets" value={stats.targets} icon={Target} tone="emerald" />
                <StatCard label="Scans run" value={stats.scans} icon={Radar} tone="sky" />
                <StatCard label="Awaiting verification" value={stats.pending} icon={AlertTriangle} tone="amber" />
                <StatCard label="Confirmed vulnerabilities" value={stats.confirmed} hint={`${stats.falsePositive} false positives`} icon={ShieldAlert} tone="red" />
            </div>

            <Card title="Assessment progress">
                <Pipeline steps={pipeline} />
            </Card>

            <div className="grid gap-6 lg:grid-cols-2">
                <Card title="Confirmed findings by severity">
                    <SeverityBreakdown bySeverity={bySeverity} />
                </Card>

                <Card title="Confirmed findings by category" bodyClassName="p-0">
                    {byCategory.some((c) => c.total) ? (
                        <ul className="divide-y divide-slate-100">
                            {byCategory
                                .filter((c) => c.total)
                                .map((c) => (
                                    <li key={c.key} className="flex items-center justify-between px-5 py-2.5 text-sm">
                                        <span className="text-slate-600">{c.label}</span>
                                        <span className="font-medium tabular-nums text-slate-900">{c.total}</span>
                                    </li>
                                ))}
                        </ul>
                    ) : (
                        <EmptyState icon={ShieldAlert} title="No confirmed findings yet" />
                    )}
                </Card>
            </div>

            <Card title="Recent activity" actions={<Link href="/activity" className="text-sm text-emerald-700 hover:underline">View all</Link>} bodyClassName="p-0">
                {recentActivity.length === 0 ? (
                    <EmptyState title="No activity yet" />
                ) : (
                    <ul className="divide-y divide-slate-100">
                        {recentActivity.map((log) => (
                            <li key={log.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-sm">
                                <div>
                                    <span className="font-medium text-slate-900">{log.user?.name ?? 'System'}</span>{' '}
                                    <span className="text-slate-600">{log.description}</span>
                                </div>
                                <span className="text-xs text-slate-400">{formatDate(log.created_at, true)}</span>
                            </li>
                        ))}
                    </ul>
                )}
            </Card>
        </AppLayout>
    );
}
