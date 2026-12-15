import { Download, ExternalLink } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import { Card, PageHeader, SeverityBadge, formatDate } from '../../Components/ui';
import { AiNotice } from '../../Components/AiButton';

export default function ReportShow({ report }) {
    const s = report.snapshot;
    const linkCls = 'inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium';

    return (
        <AppLayout title={report.title}>
            <PageHeader
                back={{ href: '/reports', label: 'Reports' }}
                title={report.title}
                description={`Generated ${formatDate(report.created_at, true)} by ${report.generator?.name ?? '—'}`}
                actions={
                    <>
                        <a href={`/reports/${report.id}/pdf?inline=1`} target="_blank" rel="noreferrer" className={`${linkCls} bg-white text-slate-700 ring-1 ring-inset ring-slate-300 hover:bg-slate-50`}>
                            <ExternalLink size={16} /> Open PDF
                        </a>
                        <a href={`/reports/${report.id}/pdf`} className={`${linkCls} bg-emerald-600 text-white hover:bg-emerald-700`}>
                            <Download size={16} /> Download PDF
                        </a>
                    </>
                }
            />

            <div className="grid gap-6 lg:grid-cols-3">
                <Card title="Executive summary" className="lg:col-span-2">
                    <div className="space-y-3">
                        <div className="flex items-center gap-2 text-sm">
                            <span className="text-slate-500">Overall risk:</span> <SeverityBadge severity={s.summary.overall_risk} />
                        </div>
                        {s.summary.text.split(/\n\s*\n/).map((p, i) => (
                            <p key={i} className="text-sm leading-relaxed text-slate-700">
                                {p}
                            </p>
                        ))}
                        {s.summary.source === 'ai' && <AiNotice model={s.summary.model} />}
                    </div>
                </Card>
                <Card title="Confirmed findings">
                    <div className="space-y-2">
                        {Object.entries(s.counts).map(([sev, n]) => (
                            <div key={sev} className="flex items-center justify-between text-sm">
                                <SeverityBadge severity={sev} />
                                <span className="font-medium tabular-nums">{n}</span>
                            </div>
                        ))}
                        <p className="border-t border-slate-100 pt-2 text-xs text-slate-500">
                            Excluded: {s.totals.pending} pending, {s.totals.false_positive} false positive, {s.totals.resolved} resolved.
                        </p>
                    </div>
                </Card>
            </div>

            <Card title="Preview" bodyClassName="p-0">
                <iframe title="Report PDF" src={`/reports/${report.id}/pdf?inline=1`} className="h-[80vh] w-full rounded-b-xl" />
            </Card>
        </AppLayout>
    );
}
