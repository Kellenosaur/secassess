import { useForm } from '@inertiajs/react';
import { Bug, FileWarning, Globe, KeyRound, Loader2, Lock, Network, Play, Radar, ShieldAlert } from 'lucide-react';
import { Button, Field, inputClass } from './ui';

const TOOL_META = {
    nmap: { icon: Radar, tool: 'Nmap (Docker)', blurb: 'Open ports, services and versions.', group: 'recon' },
    dns: { icon: Network, tool: 'nslookup + resolver', blurb: 'DNS / reverse-DNS records.', group: 'recon' },
    http_recon: { icon: Globe, tool: 'HTTP client', blurb: 'Tech stack, pages and routes.', group: 'recon' },
    security_config: { icon: Lock, tool: 'Header analysis', blurb: 'HTTPS, security headers, debug mode.', group: 'check' },
    exposed_files: { icon: FileWarning, tool: 'Path probing', blurb: '.env, .git, logs, backups.', group: 'check' },
    session: { icon: KeyRound, tool: 'Authenticated', blurb: 'Cookie flags, fixation, logout.', group: 'check', needsCred: true },
    access_control: { icon: ShieldAlert, tool: 'Authenticated', blurb: 'Guest/staff vs admin-only pages.', group: 'check', needsCred: true },
    info_disclosure: { icon: Bug, tool: 'Recon review', blurb: 'Exposed routes, versions, listings.', group: 'check' },
};

function ToolButton({ toolKey, label, active, onClick }) {
    const meta = TOOL_META[toolKey];
    return (
        <button
            type="button"
            role="radio"
            aria-checked={active}
            onClick={onClick}
            className={`cursor-pointer rounded-lg border p-3 text-left transition-colors ${
                active ? 'border-emerald-500 bg-emerald-50 ring-1 ring-emerald-500' : 'border-slate-200 hover:border-slate-300'
            }`}
        >
            <div className="flex items-center gap-2">
                <meta.icon size={16} className={active ? 'text-emerald-700' : 'text-slate-500'} />
                <span className="text-sm font-medium text-slate-900">{label}</span>
            </div>
            <p className="mt-1 text-xs text-slate-500">{meta.blurb}</p>
        </button>
    );
}

export default function ScanLauncher({ target, targets, tools, checkTools, nmapProfiles }) {
    const activeTarget = target ?? null;
    const { data, setData, post, processing, errors } = useForm({
        target_id: target?.id ?? targets?.[0]?.id ?? '',
        tool: 'nmap',
        profile: 'scope',
        ports: '',
        service_detection: true,
        test_logout: true,
        mfa_code: '',
    });

    const selectedTarget = activeTarget ?? targets?.find((t) => String(t.id) === String(data.target_id));
    const hasCreds = (selectedTarget?.credentials_count ?? 0) > 0;
    const hasAdminCred = (selectedTarget?.mfa_credentials_count ?? 0) > 0;
    const meta = TOOL_META[data.tool];

    const reconTools = Object.entries(tools).filter(([k]) => TOOL_META[k]?.group === 'recon');
    const checkToolEntries = Object.entries(tools).filter(([k]) => TOOL_META[k]?.group === 'check');

    const submit = (e) => {
        e.preventDefault();
        post(`/targets/${data.target_id}/scans`, { preserveScroll: true });
    };

    return (
        <form onSubmit={submit} className="space-y-4">
            {!target && (
                <Field label="Target">
                    <select className={inputClass} value={data.target_id} onChange={(e) => setData('target_id', e.target.value)}>
                        {targets.map((t) => (
                            <option key={t.id} value={t.id}>
                                {t.name} ({t.base_url})
                            </option>
                        ))}
                    </select>
                </Field>
            )}

            <div>
                <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">Reconnaissance</p>
                <div className="grid gap-3 sm:grid-cols-3" role="radiogroup" aria-label="Reconnaissance tools">
                    {reconTools.map(([key, label]) => (
                        <ToolButton key={key} toolKey={key} label={label} active={data.tool === key} onClick={() => setData('tool', key)} />
                    ))}
                </div>
            </div>

            <div>
                <p className="mb-2 text-xs font-medium uppercase tracking-wide text-slate-500">Security checks</p>
                <div className="grid gap-3 sm:grid-cols-3" role="radiogroup" aria-label="Security checks">
                    {checkToolEntries.map(([key, label]) => (
                        <ToolButton key={key} toolKey={key} label={label} active={data.tool === key} onClick={() => setData('tool', key)} />
                    ))}
                </div>
            </div>

            {data.tool === 'nmap' && (
                <div className="grid gap-4 rounded-lg bg-slate-50 p-4 sm:grid-cols-3">
                    <Field label="Port selection" hint="Out-of-scope ports are always removed.">
                        <select className={inputClass} value={data.profile} onChange={(e) => setData('profile', e.target.value)}>
                            {Object.entries(nmapProfiles).map(([k, v]) => (
                                <option key={k} value={k}>
                                    {v}
                                </option>
                            ))}
                        </select>
                    </Field>
                    {data.profile === 'custom' && (
                        <Field label="Ports" error={errors.ports} hint="e.g. 80,443,8000-8010">
                            <input className={`${inputClass} font-mono`} value={data.ports} onChange={(e) => setData('ports', e.target.value)} />
                        </Field>
                    )}
                    <label className="flex items-center gap-2 self-end pb-2 text-sm text-slate-700">
                        <input type="checkbox" checked={data.service_detection} onChange={(e) => setData('service_detection', e.target.checked)} />
                        Service / version detection
                    </label>
                </div>
            )}

            {data.tool === 'session' && (
                <div className="rounded-lg bg-slate-50 p-4">
                    <label className="flex items-center gap-2 text-sm text-slate-700">
                        <input type="checkbox" checked={data.test_logout} onChange={(e) => setData('test_logout', e.target.checked)} />
                        Also test logout invalidation (logs in and out with a test account)
                    </label>
                </div>
            )}

            {data.tool === 'access_control' && hasAdminCred && (
                <div className="rounded-lg bg-slate-50 p-4">
                    <Field label="Admin MFA code (optional)" error={errors.mfa_code} hint="6-digit code from the authenticator. Used once to confirm admin-only pages are a genuine baseline. Leave blank to test guest and staff only.">
                        <input className={`${inputClass} w-40 font-mono tracking-widest`} inputMode="numeric" maxLength={6} placeholder="123456" value={data.mfa_code} onChange={(e) => setData('mfa_code', e.target.value.replace(/\D/g, ''))} />
                    </Field>
                </div>
            )}

            {meta?.needsCred && !hasCreds && (
                <div className="flex items-start gap-2 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-sm text-amber-900">
                    <KeyRound size={16} className="mt-0.5 shrink-0" />
                    This check logs in to the target. Add a test account to this target first (Test accounts section below).
                </div>
            )}

            <div className="flex flex-wrap items-center gap-3">
                <Button type="submit" disabled={processing || !data.target_id || (meta?.needsCred && !hasCreds)}>
                    {processing ? <Loader2 size={16} className="animate-spin" /> : <Play size={16} />}
                    {processing ? 'Running…' : 'Run scan'}
                </Button>
                {processing && <span className="text-sm text-slate-500">This can take up to a minute.</span>}
            </div>
        </form>
    );
}
