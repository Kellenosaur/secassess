import { useForm, usePage } from '@inertiajs/react';
import { BadgeCheck, CircleSlash, FlaskConical, Wrench } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import AiButton, { AiNotice } from '../../Components/AiButton';
import { Badge, Button, Card, Field, PageHeader, SeverityBadge, StatusBadge, formatDate, inputClass } from '../../Components/ui';

function Meta({ label, children }) {
    return (
        <div className="flex justify-between gap-4 py-1.5 text-sm">
            <dt className="text-slate-500">{label}</dt>
            <dd className="text-right text-slate-900">{children}</dd>
        </div>
    );
}

function VerifyPanel({ finding, severities }) {
    const { data, setData, post, processing, errors } = useForm({
        status: finding.status === 'pending' ? 'confirmed' : finding.status,
        severity: finding.severity,
        verification_notes: finding.verification_notes ?? '',
    });

    const submit = (status) => {
        setData('status', status);
        post(`/findings/${finding.id}/verify`, { preserveScroll: true, data: { ...data, status } });
    };

    return (
        <Card title="Verification" description="Confirm or reject this finding. Only confirmed findings are counted as vulnerabilities.">
            <div className="space-y-4">
                <Field label="Severity" error={errors.severity}>
                    <select className={inputClass} value={data.severity} onChange={(e) => setData('severity', e.target.value)}>
                        {severities.map((s) => (
                            <option key={s} value={s}>{s}</option>
                        ))}
                    </select>
                </Field>
                <Field label="Verification notes" error={errors.verification_notes} hint="Optional: why you confirmed or rejected it.">
                    <textarea rows={3} className={inputClass} value={data.verification_notes} onChange={(e) => setData('verification_notes', e.target.value)} />
                </Field>
                <div className="grid grid-cols-2 gap-2">
                    <Button type="button" disabled={processing} onClick={() => submit('confirmed')}>
                        <BadgeCheck size={16} /> Confirm
                    </Button>
                    <Button type="button" variant="danger" disabled={processing} onClick={() => submit('false_positive')}>
                        <CircleSlash size={16} /> False positive
                    </Button>
                    <Button type="button" variant="secondary" disabled={processing} onClick={() => submit('resolved')}>
                        <Wrench size={16} /> Resolved
                    </Button>
                    <Button type="button" variant="ghost" disabled={processing} onClick={() => submit('pending')}>
                        Reset to pending
                    </Button>
                </div>
            </div>
        </Card>
    );
}

function AiExplanation({ finding }) {
    let d = null;
    try {
        d = finding.ai_explanation ? JSON.parse(finding.ai_explanation) : null;
    } catch {
        d = null;
    }

    return (
        <Card
            title="AI explanation & remediation"
            actions={<AiButton href={`/findings/${finding.id}/ai/explain`} variant={d ? 'secondary' : 'primary'}>{d ? 'Regenerate' : 'Explain with AI'}</AiButton>}
        >
            {!d ? (
                <p className="text-sm text-slate-500">Ask the AI to explain this finding, describe how it could be abused, and suggest a fix.</p>
            ) : (
                <div className="space-y-4 text-sm leading-relaxed text-slate-700">
                    <p>{d.explanation}</p>
                    {d.attack_scenario && (
                        <div>
                            <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">Attack scenario</p>
                            <p>{d.attack_scenario}</p>
                        </div>
                    )}
                    {d.impact && (
                        <div>
                            <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">Impact</p>
                            <p>{d.impact}</p>
                        </div>
                    )}
                    {d.suggested_severity && (
                        <div className="flex flex-wrap items-center gap-2 rounded-lg bg-slate-50 p-3">
                            <span className="text-xs font-medium uppercase tracking-wide text-slate-500">Suggested severity</span>
                            <SeverityBadge severity={d.suggested_severity} />
                            <span className="text-slate-600">{d.severity_rationale}</span>
                        </div>
                    )}
                    {d.remediation_steps?.length > 0 && (
                        <div>
                            <p className="mb-1 text-xs font-medium uppercase tracking-wide text-slate-500">Remediation steps</p>
                            <ol className="list-decimal space-y-1 pl-5">
                                {d.remediation_steps.map((s, i) => <li key={i}>{s}</li>)}
                            </ol>
                        </div>
                    )}
                    {d.code_example && (
                        <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs whitespace-pre-wrap text-emerald-300">{d.code_example}</pre>
                    )}
                    {d.verification && (
                        <p>
                            <span className="font-medium text-slate-900">How to verify the fix: </span>
                            {d.verification}
                        </p>
                    )}
                    <AiNotice />
                </div>
            )}
        </Card>
    );
}

export default function FindingShow({ finding, categoryLabel, severities }) {
    const canEdit = usePage().props.auth.user.can_edit;

    return (
        <AppLayout title={finding.title}>
            <PageHeader
                back={{ href: '/findings', label: 'Findings' }}
                title={finding.title}
                description={
                    <span className="flex flex-wrap items-center gap-2">
                        <SeverityBadge severity={finding.severity} />
                        <StatusBadge status={finding.status} />
                        <Badge className="bg-slate-100 text-slate-600 ring-slate-200">{categoryLabel}</Badge>
                        {finding.source === 'tool' && <Badge className="bg-slate-100 text-slate-600 ring-slate-200">detected by tool</Badge>}
                        {finding.source === 'ai' && <Badge className="bg-violet-50 text-violet-700 ring-violet-200">AI-suggested, verify before relying on it</Badge>}
                        {finding.ai_priority && <Badge className="bg-violet-50 text-violet-700 ring-violet-200">AI priority #{finding.ai_priority}</Badge>}
                    </span>
                }
            />

            <div className="grid gap-6 lg:grid-cols-3">
                <div className="space-y-6 lg:col-span-2">
                    {finding.description && (
                        <Card title="Description">
                            <p className="whitespace-pre-line text-sm leading-relaxed text-slate-700">{finding.description}</p>
                        </Card>
                    )}

                    {finding.evidence && (
                        <Card title="Evidence" description="Captured by the check. This is the proof behind the finding.">
                            <pre className="overflow-x-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-200">{finding.evidence}</pre>
                        </Card>
                    )}

                    <AiExplanation finding={finding} />

                    {finding.recommendation && (
                        <Card title="Recommendation">
                            <div className="flex gap-3">
                                <Wrench size={18} className="mt-0.5 shrink-0 text-emerald-600" />
                                <p className="whitespace-pre-line text-sm leading-relaxed text-slate-700">{finding.recommendation}</p>
                            </div>
                        </Card>
                    )}
                </div>

                <div className="space-y-6">
                    <Card title="Details">
                        <dl className="divide-y divide-slate-100">
                            <Meta label="Target">{finding.target?.name}</Meta>
                            {finding.affected_url && <Meta label="Affected URL"><span className="font-mono text-xs">{finding.affected_url}</span></Meta>}
                            {finding.owasp_ref && <Meta label="OWASP">{finding.owasp_ref}</Meta>}
                            {finding.cwe && <Meta label="CWE">{finding.cwe}</Meta>}
                            {finding.cvss_score && <Meta label="CVSS">{finding.cvss_score}</Meta>}
                            {finding.scan && <Meta label="From scan">#{finding.scan.id} {finding.scan.tool}</Meta>}
                            <Meta label="First detected">{formatDate(finding.created_at, true)}</Meta>
                            {finding.verified_at && (
                                <>
                                    <Meta label="Verified by">{finding.verifier?.name ?? '—'}</Meta>
                                    <Meta label="Verified at">{formatDate(finding.verified_at, true)}</Meta>
                                </>
                            )}
                        </dl>
                        {finding.verification_notes && (
                            <div className="mt-3 rounded-lg bg-slate-50 p-3 text-sm text-slate-700">
                                <p className="mb-1 flex items-center gap-1.5 text-xs font-medium text-slate-500"><FlaskConical size={13} /> Assessor notes</p>
                                {finding.verification_notes}
                            </div>
                        )}
                    </Card>

                    {canEdit && <VerifyPanel finding={finding} severities={severities} />}
                </div>
            </div>
        </AppLayout>
    );
}
