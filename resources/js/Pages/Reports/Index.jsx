import { Link, useForm, usePage } from '@inertiajs/react';
import { FileText, Loader2 } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import { Button, Card, EmptyState, Field, PageHeader, SEVERITY_STYLES, SeverityBadge, formatDate, inputClass } from '../../Components/ui';

function GenerateForm({ targets }) {
    const { ai } = usePage().props;
    const { data, setData, post, processing } = useForm({ target_id: targets[0]?.id ?? '', ai_summary: true });
    const t = targets.find((x) => String(x.id) === String(data.target_id));

    return (
        <form
            onSubmit={(e) => {
                e.preventDefault();
                post(`/targets/${data.target_id}/reports`);
            }}
            className="space-y-4"
        >
            <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Target">
                    <select className={inputClass} value={data.target_id} onChange={(e) => setData('target_id', e.target.value)}>
                        {targets.map((x) => (
                            <option key={x.id} value={x.id}>
                                {x.name}
                            </option>
                        ))}
                    </select>
                </Field>
                <label className="flex items-center gap-2 self-end pb-2 text-sm text-slate-700">
                    <input type="checkbox" checked={data.ai_summary && ai.enabled} disabled={!ai.enabled} onChange={(e) => setData('ai_summary', e.target.checked)} />
                    Draft the executive summary with AI{!ai.enabled && ' (AI not configured)'}
                </label>
            </div>
            {t && (
                <p className="text-sm text-slate-500">
                    {t.confirmed_count} confirmed finding(s) will be included.
                    {t.pending_count > 0 && ` ${t.pending_count} pending finding(s) are excluded until verified.`}
                </p>
            )}
            <Button type="submit" disabled={processing || !data.target_id}>
                {processing ? <Loader2 size={16} className="animate-spin" /> : <FileText size={16} />}
                {processing ? 'Generating…' : 'Generate report'}
            </Button>
        </form>
    );
}

export default function ReportsIndex({ reports, targets }) {
    const canEdit = usePage().props.auth.user.can_edit;

    return (
        <AppLayout title="Reports">
            <PageHeader title="Reports" description="Security assessment reports built from verified findings, downloadable as PDF." />

            {canEdit && targets.length > 0 && (
                <Card title="Generate a report">
                    <GenerateForm targets={targets} />
                </Card>
            )}

            <Card title="Generated reports" bodyClassName="p-0">
                {reports.length === 0 ? (
                    <EmptyState icon={FileText} title="No reports yet" />
                ) : (
                    <ul className="divide-y divide-slate-100">
                        {reports.map((r) => (
                            <li key={r.id}>
                                <Link href={`/reports/${r.id}`} className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 hover:bg-slate-50">
                                    <div>
                                        <p className="text-sm font-medium text-slate-900">{r.title}</p>
                                        <p className="text-xs text-slate-500">
                                            {formatDate(r.created_at, true)} · by {r.generator?.name ?? '—'}
                                            {r.ai_summary && ' · AI summary'}
                                        </p>
                                    </div>
                                    <div className="flex items-center gap-3">
                                        <div className="flex gap-1">
                                            {Object.entries(r.counts)
                                                .filter(([, n]) => n > 0)
                                                .map(([sev, n]) => (
                                                    <span key={sev} className={`rounded px-1.5 py-0.5 text-xs font-medium ${SEVERITY_STYLES[sev].badge}`}>
                                                        {n} {sev}
                                                    </span>
                                                ))}
                                        </div>
                                        {r.overall_risk && <SeverityBadge severity={r.overall_risk} />}
                                    </div>
                                </Link>
                            </li>
                        ))}
                    </ul>
                )}
            </Card>
        </AppLayout>
    );
}
