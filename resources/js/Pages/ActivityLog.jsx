import { Link } from '@inertiajs/react';
import AppLayout from '../Layouts/AppLayout';
import { Card, EmptyState, PageHeader, formatDate } from '../Components/ui';

export default function ActivityLog({ logs }) {
    return (
        <AppLayout title="Activity log">
            <PageHeader title="Activity log" description="Audit trail of every testing activity: who did what, when, and from where." />

            <Card bodyClassName="p-0">
                {logs.data.length === 0 ? (
                    <EmptyState title="No activity recorded" />
                ) : (
                    <div className="overflow-x-auto">
                        <table className="min-w-full text-sm">
                            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                                <tr>
                                    <th className="px-5 py-3">When</th>
                                    <th className="px-5 py-3">User</th>
                                    <th className="px-5 py-3">Action</th>
                                    <th className="px-5 py-3">Details</th>
                                    <th className="px-5 py-3">Target</th>
                                    <th className="px-5 py-3">IP</th>
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {logs.data.map((log) => (
                                    <tr key={log.id}>
                                        <td className="whitespace-nowrap px-5 py-3 text-slate-500">{formatDate(log.created_at, true)}</td>
                                        <td className="px-5 py-3 text-slate-900">{log.user?.name ?? 'System'}</td>
                                        <td className="px-5 py-3">
                                            <code className="rounded bg-slate-100 px-1.5 py-0.5 text-xs">{log.action}</code>
                                        </td>
                                        <td className="px-5 py-3 text-slate-600">{log.description}</td>
                                        <td className="px-5 py-3">
                                            {log.target ? (
                                                <Link href={`/targets/${log.target.id}`} className="text-emerald-700 hover:underline">
                                                    {log.target.name}
                                                </Link>
                                            ) : (
                                                '—'
                                            )}
                                        </td>
                                        <td className="px-5 py-3 font-mono text-xs text-slate-500">{log.ip_address}</td>
                                    </tr>
                                ))}
                            </tbody>
                        </table>
                    </div>
                )}
            </Card>

            {logs.last_page > 1 && (
                <div className="flex justify-center gap-1">
                    {logs.links.map((link, i) =>
                        link.url ? (
                            <Link
                                key={i}
                                href={link.url}
                                preserveScroll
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
