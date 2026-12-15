import { useState } from 'react';
import { Badge, EmptyState } from './ui';

const TABS = [
    { key: 'ports', label: 'Ports & services' },
    { key: 'technologies', label: 'Technologies' },
    { key: 'endpoints', label: 'Endpoints' },
    { key: 'dns', label: 'DNS' },
];

function StateBadge({ state }) {
    const map = {
        open: 'bg-emerald-50 text-emerald-800 ring-emerald-200',
        closed: 'bg-slate-100 text-slate-600 ring-slate-200',
        filtered: 'bg-amber-50 text-amber-800 ring-amber-200',
        in_scope: 'bg-emerald-50 text-emerald-800 ring-emerald-200',
        out_of_scope: 'bg-red-50 text-red-700 ring-red-200',
    };
    return <Badge className={map[state] ?? map.closed}>{state?.replaceAll('_', ' ')}</Badge>;
}

export function PortsTable({ ports }) {
    if (!ports.length) return <EmptyState title="No ports discovered" description="Run an Nmap scan." />;
    return (
        <div className="overflow-x-auto">
            <table className="min-w-full text-sm">
                <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                    <tr>
                        <th className="px-5 py-2.5">Port</th>
                        <th className="px-5 py-2.5">State</th>
                        <th className="px-5 py-2.5">Service</th>
                        <th className="px-5 py-2.5">Version / banner</th>
                    </tr>
                </thead>
                <tbody className="divide-y divide-slate-100">
                    {ports.map((p) => (
                        <tr key={p.id}>
                            <td className="px-5 py-2.5 font-mono">
                                {p.port}/{p.protocol}
                            </td>
                            <td className="px-5 py-2.5">
                                <StateBadge state={p.state} />
                            </td>
                            <td className="px-5 py-2.5">{p.service ?? '—'}</td>
                            <td className="px-5 py-2.5 font-mono text-xs text-slate-600">{p.version ?? '—'}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

export function TechList({ technologies }) {
    if (!technologies.length) return <EmptyState title="No technologies identified" description="Run HTTP fingerprinting." />;
    return (
        <ul className="divide-y divide-slate-100">
            {technologies.map((t) => (
                <li key={t.id} className="px-5 py-3">
                    <p className="text-sm font-medium text-slate-900">
                        {t.service} {t.version && <span className="font-mono text-xs text-slate-500">{t.version}</span>}
                    </p>
                    <p className="mt-0.5 text-xs text-slate-500">Evidence: {(t.data?.evidence ?? []).join(' · ')}</p>
                </li>
            ))}
        </ul>
    );
}

export function EndpointsTable({ endpoints }) {
    const [filter, setFilter] = useState('all');
    if (!endpoints.length) return <EmptyState title="No endpoints discovered" description="Run HTTP fingerprinting." />;
    const shown = endpoints.filter((e) => filter === 'all' || e.state === filter);
    return (
        <div>
            <div className="flex flex-wrap gap-2 border-b border-slate-100 px-5 py-3 text-xs">
                {[
                    ['all', `All (${endpoints.length})`],
                    ['in_scope', `In scope (${endpoints.filter((e) => e.state === 'in_scope').length})`],
                    ['out_of_scope', `Out of scope (${endpoints.filter((e) => e.state === 'out_of_scope').length})`],
                ].map(([k, label]) => (
                    <button
                        key={k}
                        onClick={() => setFilter(k)}
                        className={`cursor-pointer rounded-md px-2.5 py-1 ${filter === k ? 'bg-slate-900 text-white' : 'bg-slate-100 text-slate-600 hover:bg-slate-200'}`}
                    >
                        {label}
                    </button>
                ))}
            </div>
            <div className="max-h-[28rem] overflow-auto">
                <table className="min-w-full text-sm">
                    <thead className="sticky top-0 bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                        <tr>
                            <th className="px-5 py-2.5">Methods</th>
                            <th className="px-5 py-2.5">Path</th>
                            <th className="px-5 py-2.5">Found via</th>
                            <th className="px-5 py-2.5">Scope</th>
                        </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100">
                        {shown.map((e) => (
                            <tr key={e.id}>
                                <td className="whitespace-nowrap px-5 py-2 font-mono text-xs text-slate-500">{e.service}</td>
                                <td className="px-5 py-2">
                                    <span className="font-mono text-slate-900">{e.url}</span>
                                    {e.data?.status && <span className="ml-2 text-xs text-slate-400">HTTP {e.data.status}</span>}
                                    {e.data?.form_fields && <p className="text-xs text-slate-500">form fields: {e.data.form_fields.join(', ')}</p>}
                                </td>
                                <td className="px-5 py-2 text-xs text-slate-500">{(e.data?.sources ?? []).join(', ')}</td>
                                <td className="px-5 py-2">
                                    <StateBadge state={e.state} />
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>
        </div>
    );
}

export function DnsTable({ records }) {
    if (!records.length) return <EmptyState title="No DNS records" description="Run a DNS lookup." />;
    return (
        <table className="min-w-full text-sm">
            <thead className="bg-slate-50 text-left text-xs font-medium uppercase tracking-wide text-slate-500">
                <tr>
                    <th className="px-5 py-2.5">Host</th>
                    <th className="px-5 py-2.5">Type</th>
                    <th className="px-5 py-2.5">Value</th>
                    <th className="px-5 py-2.5">Source</th>
                </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
                {records.map((r) => (
                    <tr key={r.id}>
                        <td className="px-5 py-2.5 font-mono">{r.host}</td>
                        <td className="px-5 py-2.5">{r.service}</td>
                        <td className="px-5 py-2.5 font-mono">{r.version}</td>
                        <td className="px-5 py-2.5 text-xs text-slate-500">{r.data?.source}</td>
                    </tr>
                ))}
            </tbody>
        </table>
    );
}

export default function AttackSurface({ surface }) {
    const [tab, setTab] = useState('ports');
    return (
        <div>
            <div className="flex gap-1 overflow-x-auto border-b border-slate-100 px-3" role="tablist">
                {TABS.map((t) => (
                    <button
                        key={t.key}
                        role="tab"
                        aria-selected={tab === t.key}
                        onClick={() => setTab(t.key)}
                        className={`cursor-pointer whitespace-nowrap border-b-2 px-3 py-2.5 text-sm ${
                            tab === t.key ? 'border-emerald-600 font-medium text-slate-900' : 'border-transparent text-slate-500 hover:text-slate-800'
                        }`}
                    >
                        {t.label} <span className="text-xs text-slate-400">{surface[t.key].length}</span>
                    </button>
                ))}
            </div>
            {tab === 'ports' && <PortsTable ports={surface.ports} />}
            {tab === 'technologies' && <TechList technologies={surface.technologies} />}
            {tab === 'endpoints' && <EndpointsTable endpoints={surface.endpoints} />}
            {tab === 'dns' && <DnsTable records={surface.dns} />}
        </div>
    );
}
