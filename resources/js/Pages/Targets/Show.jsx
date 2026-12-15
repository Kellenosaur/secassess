import { useState } from 'react';
import { Link, router, useForm, usePage } from '@inertiajs/react';
import { AlertTriangle, Archive, Ban, CheckCircle2, KeyRound, Pencil, RotateCcw, ShieldCheck, Trash2 } from 'lucide-react';
import AppLayout from '../../Layouts/AppLayout';
import AttackSurface from '../../Components/AttackSurface';
import ScanLauncher from '../../Components/ScanLauncher';
import { Badge, Button, Card, EmptyState, Field, PageHeader, SEVERITY_STYLES, StatCard, StatusBadge, formatDate, inputClass } from '../../Components/ui';

const TYPE_LABELS = { host: 'Host', url_prefix: 'Path', port: 'Port' };
const PLACEHOLDERS = { host: '127.0.0.1', url_prefix: '/logout', port: '8000 or 8000-8010' };

function ScopeRules({ target, scopeTypes, canEdit }) {
    const { data, setData, post, processing, errors, reset } = useForm({ type: 'url_prefix', value: '', in_scope: false, notes: '' });

    const add = (e) => {
        e.preventDefault();
        post(`/targets/${target.id}/scope`, { preserveScroll: true, onSuccess: () => reset('value', 'notes') });
    };

    const remove = (rule) => {
        if (confirm(`Remove ${TYPE_LABELS[rule.type].toLowerCase()} rule "${rule.value}"?`)) {
            router.delete(`/targets/${target.id}/scope/${rule.id}`, { preserveScroll: true });
        }
    };

    const groups = [
        { inScope: true, title: 'In scope', icon: CheckCircle2, tone: 'text-emerald-700' },
        { inScope: false, title: 'Out of scope', icon: Ban, tone: 'text-red-700' },
    ];

    return (
        <Card title="Scope & testing boundaries" description="Out-of-scope rules always win. Every scan is checked against these rules before it runs." bodyClassName="p-0">
            <div className="grid divide-y divide-slate-100 md:grid-cols-2 md:divide-x md:divide-y-0">
                {groups.map((g) => {
                    const rules = target.scope_rules.filter((r) => r.in_scope === g.inScope);
                    return (
                        <div key={g.title} className="p-5">
                            <h3 className={`mb-3 flex items-center gap-2 text-sm font-semibold ${g.tone}`}>
                                <g.icon size={16} /> {g.title}
                            </h3>
                            {rules.length === 0 ? (
                                <p className="text-sm text-slate-400">No rules.</p>
                            ) : (
                                <ul className="space-y-2">
                                    {rules.map((r) => (
                                        <li key={r.id} className="flex items-start justify-between gap-3 rounded-lg bg-slate-50 px-3 py-2">
                                            <div className="min-w-0">
                                                <div className="flex items-center gap-2">
                                                    <Badge className="bg-white text-slate-600 ring-slate-200">{TYPE_LABELS[r.type]}</Badge>
                                                    <code className="truncate text-sm text-slate-900">{r.value}</code>
                                                </div>
                                                {r.notes && <p className="mt-1 text-xs text-slate-500">{r.notes}</p>}
                                            </div>
                                            {canEdit && (
                                                <button onClick={() => remove(r)} className="cursor-pointer rounded p-1 text-slate-400 hover:bg-red-50 hover:text-red-600" aria-label="Remove rule">
                                                    <Trash2 size={15} />
                                                </button>
                                            )}
                                        </li>
                                    ))}
                                </ul>
                            )}
                        </div>
                    );
                })}
            </div>

            {canEdit && (
                <form onSubmit={add} className="grid gap-3 border-t border-slate-100 bg-slate-50/60 p-5 sm:grid-cols-[8rem_9rem_1fr_1fr_auto] sm:items-end">
                    <Field label="Type">
                        <select className={inputClass} value={data.type} onChange={(e) => setData('type', e.target.value)}>
                            {scopeTypes.map((t) => (
                                <option key={t} value={t}>
                                    {TYPE_LABELS[t]}
                                </option>
                            ))}
                        </select>
                    </Field>
                    <Field label="Scope">
                        <select className={inputClass} value={data.in_scope ? '1' : '0'} onChange={(e) => setData('in_scope', e.target.value === '1')}>
                            <option value="1">In scope</option>
                            <option value="0">Out of scope</option>
                        </select>
                    </Field>
                    <Field label="Value" error={errors.value}>
                        <input className={`${inputClass} font-mono`} placeholder={PLACEHOLDERS[data.type]} value={data.value} onChange={(e) => setData('value', e.target.value)} required />
                    </Field>
                    <Field label="Reason (optional)">
                        <input className={inputClass} value={data.notes} onChange={(e) => setData('notes', e.target.value)} placeholder="e.g. destructive action" />
                    </Field>
                    <Button type="submit" disabled={processing}>
                        Add rule
                    </Button>
                </form>
            )}
        </Card>
    );
}

function TestAccounts({ target, credentialRoles }) {
    const { data, setData, post, processing, errors, reset } = useForm({
        label: '', role: 'staff', username: '', password: '', requires_mfa: false,
        login_path: '/login', username_field: 'email', password_field: 'password', mfa_path: '/mfa/verify', mfa_field: 'code',
    });
    const [open, setOpen] = useState(false);

    const add = (e) => {
        e.preventDefault();
        post(`/targets/${target.id}/credentials`, { preserveScroll: true, onSuccess: () => { reset(); setOpen(false); } });
    };

    const remove = (cred) => {
        if (confirm(`Remove test account "${cred.label}"?`)) {
            router.delete(`/targets/${target.id}/credentials/${cred.id}`, { preserveScroll: true });
        }
    };

    return (
        <Card
            title="Test accounts"
            description="Synthetic accounts the authenticated checks (session, access control) log in with. Passwords are encrypted and never sent to AI services."
            actions={<Button variant="secondary" onClick={() => setOpen(!open)}>{open ? 'Cancel' : 'Add account'}</Button>}
            bodyClassName="p-0"
        >
            {target.credentials.length === 0 ? (
                <div className="px-5 py-4 text-sm text-slate-500">No test accounts yet. Add a staff account for session and access-control checks.</div>
            ) : (
                <ul className="divide-y divide-slate-100">
                    {target.credentials.map((c) => (
                        <li key={c.id} className="flex items-center justify-between px-5 py-3">
                            <div className="flex items-center gap-3">
                                <KeyRound size={16} className="text-slate-400" />
                                <div>
                                    <p className="text-sm font-medium text-slate-900">
                                        {c.label} <Badge className="ml-1 bg-slate-100 text-slate-600 ring-slate-200">{c.role}</Badge>
                                        {c.requires_mfa && <Badge className="ml-1 bg-amber-50 text-amber-800 ring-amber-200">MFA</Badge>}
                                    </p>
                                    <p className="font-mono text-xs text-slate-500">{c.username} · password hidden</p>
                                </div>
                            </div>
                            <button onClick={() => remove(c)} className="cursor-pointer rounded p-1 text-slate-400 hover:bg-red-50 hover:text-red-600" aria-label="Remove account">
                                <Trash2 size={15} />
                            </button>
                        </li>
                    ))}
                </ul>
            )}

            {open && (
                <form onSubmit={add} className="grid gap-4 border-t border-slate-100 bg-slate-50/60 p-5 sm:grid-cols-2">
                    <Field label="Label" error={errors.label}>
                        <input className={inputClass} value={data.label} onChange={(e) => setData('label', e.target.value)} placeholder="Staff test account" required />
                    </Field>
                    <Field label="Role" error={errors.role}>
                        <select className={inputClass} value={data.role} onChange={(e) => setData('role', e.target.value)}>
                            {credentialRoles.map((r) => (
                                <option key={r} value={r}>{r}</option>
                            ))}
                        </select>
                    </Field>
                    <Field label="Username / email" error={errors.username}>
                        <input className={inputClass} value={data.username} onChange={(e) => setData('username', e.target.value)} required />
                    </Field>
                    <Field label="Password" error={errors.password} hint="Stored encrypted.">
                        <input type="password" className={inputClass} value={data.password} onChange={(e) => setData('password', e.target.value)} required />
                    </Field>
                    <label className="flex items-center gap-2 text-sm text-slate-700 sm:col-span-2">
                        <input type="checkbox" checked={data.requires_mfa} onChange={(e) => setData('requires_mfa', e.target.checked)} />
                        This account uses MFA (a code will be requested at scan time)
                    </label>
                    <div className="sm:col-span-2">
                        <Button type="submit" disabled={processing}>Save account</Button>
                    </div>
                </form>
            )}
        </Card>
    );
}

function ScopeTester({ target }) {
    const { data, setData, post, processing } = useForm({ url: `${target.base_url.replace(/\/$/, '')}/login` });
    return (
        <Card title="Scope check" description="Test whether a URL would be allowed before scanning it.">
            <form
                onSubmit={(e) => {
                    e.preventDefault();
                    post(`/targets/${target.id}/scope/check`, { preserveScroll: true });
                }}
                className="flex flex-col gap-2 sm:flex-row"
            >
                <input className={`${inputClass} font-mono`} value={data.url} onChange={(e) => setData('url', e.target.value)} />
                <Button type="submit" variant="secondary" disabled={processing}>
                    <ShieldCheck size={16} /> Check
                </Button>
            </form>
        </Card>
    );
}

export default function TargetShow({ target, withinWindow, scopeTypes, tools, checkTools, nmapProfiles, credentialRoles, surface, stats, recentScans, activity }) {
    const canEdit = usePage().props.auth.user.can_edit;
    const archived = target.status === 'archived';

    return (
        <AppLayout title={target.name}>
            <PageHeader
                back={{ href: '/targets', label: 'Targets' }}
                title={target.name}
                description={<span className="font-mono">{target.base_url}</span>}
                actions={
                    canEdit && (
                        <>
                            <Button variant="secondary" href={`/targets/${target.id}/edit`}>
                                <Pencil size={16} /> Edit
                            </Button>
                            <Button
                                variant={archived ? 'secondary' : 'danger'}
                                onClick={() => router.post(`/targets/${target.id}/toggle-status`, {}, { preserveScroll: true })}
                            >
                                {archived ? <RotateCcw size={16} /> : <Archive size={16} />} {archived ? 'Re-activate' : 'Archive'}
                            </Button>
                        </>
                    )
                }
            />

            {(archived || !withinWindow) && (
                <div className="flex items-start gap-3 rounded-lg border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-900">
                    <AlertTriangle size={18} className="mt-0.5 shrink-0" />
                    {archived ? 'This target is archived. All scans against it are blocked.' : 'Today is outside the authorized testing window. All scans are blocked.'}
                </div>
            )}

            <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                <StatCard label="Scans" value={stats.scans} />
                <StatCard label="Discovered assets" value={stats.assets} hint="Hosts, ports, endpoints" />
                <StatCard label="Pending verification" value={stats.pending} />
                <StatCard label="Confirmed" value={stats.confirmed} />
            </div>

            <div className="grid gap-6 lg:grid-cols-3">
                <Card title="Authorization" className="lg:col-span-1">
                    <dl className="space-y-3 text-sm">
                        {[
                            ['Status', <StatusBadge key="s" status={target.status} />],
                            ['Environment', <span key="e" className="capitalize">{target.environment}</span>],
                            ['System owner', target.owner_name || '—'],
                            ['Authorized by', target.authorized_by || '—'],
                            ['Window', `${formatDate(target.authorized_from)} → ${formatDate(target.authorized_until)}`],
                            ['Registered by', target.creator?.name ?? '—'],
                        ].map(([k, v]) => (
                            <div key={k} className="flex justify-between gap-4">
                                <dt className="text-slate-500">{k}</dt>
                                <dd className="text-right text-slate-900">{v}</dd>
                            </div>
                        ))}
                    </dl>
                    {target.authorization_notes && (
                        <div className="mt-4 rounded-lg bg-slate-50 p-3 text-sm whitespace-pre-line text-slate-700">{target.authorization_notes}</div>
                    )}
                </Card>

                <div className="space-y-6 lg:col-span-2">
                    <ScopeRules target={target} scopeTypes={scopeTypes} canEdit={canEdit} />
                    {canEdit && <ScopeTester target={target} />}
                </div>
            </div>

            {canEdit && <TestAccounts target={target} credentialRoles={credentialRoles} />}

            {canEdit && !archived && withinWindow && (
                <Card title="Run a scan or security check" description="Scans are checked against the scope rules above before anything is sent.">
                    <ScanLauncher
                        target={{ ...target, credentials_count: target.credentials.length, mfa_credentials_count: target.credentials.filter((c) => c.role === 'admin').length }}
                        tools={tools}
                        checkTools={checkTools}
                        nmapProfiles={nmapProfiles}
                    />
                </Card>
            )}

            <Card title="Attack surface" description="What the latest scans discovered: hosts, ports, services, technologies and endpoints." bodyClassName="p-0">
                <AttackSurface surface={surface} />
            </Card>

            <div className="grid gap-6 lg:grid-cols-2">
                <Card title="Confirmed findings by severity">
                    <div className="grid grid-cols-5 gap-2 text-center">
                        {Object.entries(stats.bySeverity).map(([sev, n]) => (
                            <div key={sev} className="rounded-lg bg-slate-50 py-3">
                                <p className="text-2xl font-semibold tabular-nums text-slate-900">{n}</p>
                                <p className="mt-1 flex items-center justify-center gap-1 text-xs text-slate-500">
                                    <span className={`h-2 w-2 rounded-full ${SEVERITY_STYLES[sev].bar}`} />
                                    {SEVERITY_STYLES[sev].label}
                                </p>
                            </div>
                        ))}
                    </div>
                </Card>

                <Card title="Recent scans" bodyClassName="p-0" actions={<Link href={`/scans?target=${target.id}`} className="text-sm text-emerald-700 hover:underline">All scans</Link>}>
                    {recentScans.length === 0 ? (
                        <EmptyState title="No scans yet" description="Run reconnaissance above." />
                    ) : (
                        <ul className="divide-y divide-slate-100">
                            {recentScans.map((s) => (
                                <li key={s.id}>
                                    <Link href={`/scans/${s.id}`} className="flex items-center justify-between px-5 py-3 text-sm hover:bg-slate-50">
                                        <span>
                                            <span className="text-slate-400">#{s.id}</span> <span className="font-medium text-slate-900">{tools[s.tool] ?? s.tool}</span>
                                        </span>
                                        <span className="flex items-center gap-3">
                                            <span className="text-xs text-slate-400">{formatDate(s.created_at, true)}</span>
                                            <StatusBadge status={s.status} />
                                        </span>
                                    </Link>
                                </li>
                            ))}
                        </ul>
                    )}
                </Card>
            </div>

            <Card title="Activity on this target" bodyClassName="p-0">
                {activity.length === 0 ? (
                    <EmptyState title="No activity yet" />
                ) : (
                    <ul className="divide-y divide-slate-100">
                        {activity.map((log) => (
                            <li key={log.id} className="flex flex-wrap items-center justify-between gap-2 px-5 py-3 text-sm">
                                <span>
                                    <span className="font-medium text-slate-900">{log.user?.name ?? 'System'}</span> <span className="text-slate-600">{log.description}</span>
                                </span>
                                <span className="text-xs text-slate-400">{formatDate(log.created_at, true)}</span>
                            </li>
                        ))}
                    </ul>
                )}
            </Card>
        </AppLayout>
    );
}
