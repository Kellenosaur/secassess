import { Link, usePage } from '@inertiajs/react';
import { AlertTriangle, Sparkles } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import { Card, EmptyState, PageHeader, StatusBadge, formatDate } from '../../Components/ui';

export default function AiIndex({ analyses, types }) {
    const { ai } = usePage().props;

    return (
        <AppLayout title="AI analysis">
            <PageHeader
                title="AI analysis log"
                description="Every request sent to the AI provider, with the redacted prompt and the raw response."
            />

            {!ai.enabled && (
                <div className="flex items-start gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
                    <AlertTriangle size={18} className="mt-0.5 shrink-0" />
                    <span>
                        No AI provider is configured. Add <code className="font-mono">AI_PROVIDER=gemini</code> and{' '}
                        <code className="font-mono">GEMINI_API_KEY=…</code> to the platform's .env file.
                    </span>
                </div>
            )}

            <Card bodyClassName="p-0">
                {analyses.data.length === 0 ? (
                    <EmptyState
                        icon={Sparkles}
                        title="No AI analyses yet"
                        description="Use the AI buttons on a scan, a finding or the findings list."
                    />
                ) : (
                    <div className="overflow-x-auto">
                        <table className="min-w-full text-sm">
                            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                                <tr>
                                    <th className="px-5 py-3">#</th>
                                    <th className="px-5 py-3">Function</th>
                                    <th className="px-5 py-3">Subject</th>
                                    <th className="px-5 py-3">Model</th>
                                    <th className="px-5 py-3">Status</th>
                                    <th className="px-5 py-3">When</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {analyses.data.map((a) => (
                                    <tr key={a.id} className="hover:bg-slate-50">
                                        <td className="px-5 py-3 text-slate-400">{a.id}</td>
                                        <td className="px-5 py-3">
                                            <Link href={`/ai/${a.id}`} className="font-medium text-slate-900 hover:text-violet-700">
                                                {types[a.type] ?? a.type}
                                            </Link>
                                        </td>
                                        <td className="px-5 py-3 text-slate-600">
                                            {a.finding ? a.finding.title : a.scan ? `Scan #${a.scan.id} (${a.scan.tool})` : a.target?.name}
                                        </td>
                                        <td className="px-5 py-3 font-mono text-xs text-slate-500">
                                            {a.provider} / {a.model}
                                        </td>
                                        <td className="px-5 py-3">
                                            <StatusBadge status={a.status} />
                                        </td>
                                        <td className="whitespace-nowrap px-5 py-3 text-slate-500">{formatDate(a.created_at, true)}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </Card>
        </AppLayout>
    );
}
