import AppLayout from '../../Layouts/AppLayout';
import { Card, PageHeader, StatusBadge, formatDate } from '../../Components/ui';

export default function AiShow({ analysis, typeLabel }) {
    return (
        <AppLayout title={`AI analysis #${analysis.id}`}>
            <PageHeader
                back={{ href: '/ai', label: 'AI analysis log' }}
                title={typeLabel}
                description={
                    <span className="flex flex-wrap items-center gap-2">
                        <StatusBadge status={analysis.status} />
                        <span className="font-mono text-xs">
                            {analysis.provider} / {analysis.model}
                        </span>
                        <span>· {analysis.target?.name}</span>
                        <span>· {formatDate(analysis.created_at, true)}</span>
                    </span>
                }
            />

            {analysis.error && (
                <div
                    className={`rounded-lg border px-4 py-3 text-sm ${
                        analysis.status === 'completed' ? 'border-slate-200 bg-slate-50 text-slate-700' : 'border-red-200 bg-red-50 text-red-900'
                    }`}
                >
                    {analysis.error}
                </div>
            )}

            <div className="grid gap-6 lg:grid-cols-2">
                <Card title="Prompt sent to the AI" description="After redaction. This is exactly what left the machine.">
                    <pre className="max-h-[40rem] overflow-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-slate-200">
                        {analysis.prompt}
                    </pre>
                </Card>
                <Card title="Response" description="Raw structured output returned by the model.">
                    <pre className="max-h-[40rem] overflow-auto rounded-lg bg-slate-900 p-4 font-mono text-xs leading-relaxed whitespace-pre-wrap text-violet-200">
                        {analysis.response ?? '(no response)'}
                    </pre>
                </Card>
            </div>
        </AppLayout>
    );
}
