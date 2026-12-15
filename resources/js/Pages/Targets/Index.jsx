import { Link, usePage } from '@inertiajs/react';
import { Globe, Plus } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import { Button, Card, EmptyState, PageHeader, StatusBadge } from '../../Components/ui';

export default function TargetsIndex({ targets }) {
    const canEdit = usePage().props.auth.user.can_edit;

    return (
        <AppLayout title="Targets">
            <PageHeader
                title="Targets & Scope"
                description="Web applications your group is authorized to assess, and their testing boundaries."
                actions={
                    canEdit && (
                        <Button href="/targets/create">
                            <Plus size={16} /> Register target
                        </Button>
                    )
                }
            />

            <Card bodyClassName="p-0">
                {targets.length === 0 ? (
                    <EmptyState
                        icon={Globe}
                        title="No targets registered"
                        description="Register the web application approved for your group before running any scan."
                        action={canEdit && <Button href="/targets/create">Register target</Button>}
                    />
                ) : (
                    <div className="overflow-x-auto">
                        <table className="min-w-full text-sm">
                            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                                <tr>
                                    <th className="px-5 py-3">Target</th>
                                    <th className="px-5 py-3">Environment</th>
                                    <th className="px-5 py-3">Status</th>
                                    <th className="px-5 py-3 text-right">Scope rules</th>
                                    <th className="px-5 py-3 text-right">Scans</th>
                                    <th className="px-5 py-3 text-right">Pending</th>
                                    <th className="px-5 py-3 text-right">Confirmed</th>
                                    {canEdit && <th className="px-5 py-3"><span className="sr-only">Actions</span></th>}
                                </tr>
                            </thead>
                            <tbody className="divide-y divide-slate-100">
                                {targets.map((t) => (
                                    <tr key={t.id} className="hover:bg-slate-50">
                                        <td className="px-5 py-3">
                                            <Link href={`/targets/${t.id}`} className="font-medium text-slate-900 hover:text-emerald-700">
                                                {t.name}
                                            </Link>
                                            <p className="font-mono text-xs text-slate-500">{t.base_url}</p>
                                        </td>
                                        <td className="px-5 py-3 capitalize text-slate-600">{t.environment}</td>
                                        <td className="px-5 py-3">
                                            <StatusBadge status={t.status} />
                                        </td>
                                        <td className="px-5 py-3 text-right tabular-nums">{t.scope_rules_count}</td>
                                        <td className="px-5 py-3 text-right tabular-nums">{t.scans_count}</td>
                                        <td className="px-5 py-3 text-right tabular-nums text-amber-700">{t.pending_findings_count}</td>
                                        <td className="px-5 py-3 text-right tabular-nums text-red-700">{t.confirmed_findings_count}</td>
                                        {canEdit && (
                                            <td className="whitespace-nowrap px-5 py-3 text-right">
                                                <Link href={`/targets/${t.id}`} className="text-sm text-slate-600 hover:text-emerald-700">
                                                    Open
                                                </Link>
                                                <span className="mx-2 text-slate-300">·</span>
                                                <Link href={`/targets/${t.id}/edit`} className="text-sm font-medium text-emerald-700 hover:underline">
                                                    Edit
                                                </Link>
                                            </td>
                                        )}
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
