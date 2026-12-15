import { Link } from '@inertiajs/react';

export const SEVERITY_STYLES = {
    critical: { label: 'Critical', badge: 'bg-red-100 text-red-800 ring-red-200', bar: 'bg-red-700' },
    high: { label: 'High', badge: 'bg-orange-100 text-orange-800 ring-orange-200', bar: 'bg-orange-500' },
    medium: { label: 'Medium', badge: 'bg-amber-100 text-amber-800 ring-amber-200', bar: 'bg-amber-400' },
    low: { label: 'Low', badge: 'bg-sky-100 text-sky-800 ring-sky-200', bar: 'bg-sky-500' },
    info: { label: 'Info', badge: 'bg-slate-100 text-slate-700 ring-slate-200', bar: 'bg-slate-400' },
};

export const STATUS_STYLES = {
    pending: { label: 'Pending verification', badge: 'bg-amber-50 text-amber-800 ring-amber-200' },
    confirmed: { label: 'Confirmed', badge: 'bg-red-50 text-red-800 ring-red-200' },
    false_positive: { label: 'False positive', badge: 'bg-slate-100 text-slate-600 ring-slate-200' },
    resolved: { label: 'Resolved', badge: 'bg-emerald-50 text-emerald-800 ring-emerald-200' },
    active: { label: 'Active', badge: 'bg-emerald-50 text-emerald-800 ring-emerald-200' },
    archived: { label: 'Archived', badge: 'bg-slate-100 text-slate-600 ring-slate-200' },
    completed: { label: 'Completed', badge: 'bg-emerald-50 text-emerald-800 ring-emerald-200' },
    running: { label: 'Running', badge: 'bg-sky-50 text-sky-800 ring-sky-200' },
    queued: { label: 'Queued', badge: 'bg-slate-100 text-slate-600 ring-slate-200' },
    failed: { label: 'Failed', badge: 'bg-red-50 text-red-800 ring-red-200' },
    blocked: { label: 'Blocked by scope', badge: 'bg-red-50 text-red-800 ring-red-200' },
};

export function Badge({ className = '', children }) {
    return (
        <span className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${className}`}>
            {children}
        </span>
    );
}

export function SeverityBadge({ severity }) {
    const s = SEVERITY_STYLES[severity] ?? SEVERITY_STYLES.info;
    return <Badge className={s.badge}>{s.label}</Badge>;
}

export function StatusBadge({ status }) {
    const s = STATUS_STYLES[status] ?? { label: status, badge: 'bg-slate-100 text-slate-700 ring-slate-200' };
    return <Badge className={s.badge}>{s.label}</Badge>;
}

export function Card({ title, description, actions, className = '', bodyClassName = 'p-5', children }) {
    return (
        <section className={`rounded-xl border border-slate-200 bg-white shadow-sm ${className}`}>
            {(title || actions) && (
                <header className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-100 px-5 py-4">
                    <div>
                        {title && <h2 className="text-sm font-semibold text-slate-900">{title}</h2>}
                        {description && <p className="mt-0.5 text-sm text-slate-500">{description}</p>}
                    </div>
                    {actions && <div className="flex items-center gap-2">{actions}</div>}
                </header>
            )}
            <div className={bodyClassName}>{children}</div>
        </section>
    );
}

const BUTTON_VARIANTS = {
    primary: 'bg-emerald-600 text-white hover:bg-emerald-700 focus-visible:outline-emerald-600',
    secondary: 'bg-white text-slate-700 ring-1 ring-inset ring-slate-300 hover:bg-slate-50',
    danger: 'bg-white text-red-700 ring-1 ring-inset ring-red-200 hover:bg-red-50',
    ghost: 'text-slate-600 hover:bg-slate-100',
};

export function Button({ variant = 'primary', href, className = '', children, ...props }) {
    const cls = `inline-flex items-center justify-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors focus-visible:outline-2 focus-visible:outline-offset-2 disabled:cursor-not-allowed disabled:opacity-50 cursor-pointer ${BUTTON_VARIANTS[variant]} ${className}`;
    if (href) {
        return (
            <Link href={href} className={cls} {...props}>
                {children}
            </Link>
        );
    }
    return (
        <button className={cls} {...props}>
            {children}
        </button>
    );
}

export function Field({ label, error, hint, children, className = '' }) {
    return (
        <label className={`block ${className}`}>
            <span className="text-sm font-medium text-slate-700">{label}</span>
            <div className="mt-1.5">{children}</div>
            {hint && !error && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
            {error && <p className="mt-1 text-xs text-red-600">{error}</p>}
        </label>
    );
}

export const inputClass =
    'block w-full rounded-lg border-0 bg-white px-3 py-2 text-sm text-slate-900 ring-1 ring-inset ring-slate-300 placeholder:text-slate-400 focus:ring-2 focus:ring-inset focus:ring-emerald-600';

export function StatCard({ label, value, hint, icon: Icon, tone = 'slate' }) {
    const tones = {
        slate: 'bg-slate-100 text-slate-600',
        emerald: 'bg-emerald-50 text-emerald-700',
        amber: 'bg-amber-50 text-amber-700',
        red: 'bg-red-50 text-red-700',
        sky: 'bg-sky-50 text-sky-700',
    };
    return (
        <div className="rounded-xl border border-slate-200 bg-white p-5 shadow-sm">
            <div className="flex items-center justify-between">
                <p className="text-sm font-medium text-slate-500">{label}</p>
                {Icon && (
                    <span className={`rounded-lg p-2 ${tones[tone]}`}>
                        <Icon size={16} />
                    </span>
                )}
            </div>
            <p className="mt-2 text-3xl font-semibold tabular-nums text-slate-900">{value}</p>
            {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
        </div>
    );
}

export function PageHeader({ title, description, actions, back }) {
    return (
        <div className="flex flex-wrap items-end justify-between gap-4">
            <div>
                {back && (
                    <Link href={back.href} className="mb-2 inline-block text-sm text-slate-500 hover:text-slate-800">
                        ← {back.label}
                    </Link>
                )}
                <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
                {description && <p className="mt-1 text-sm text-slate-500">{description}</p>}
            </div>
            {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
    );
}

export function EmptyState({ icon: Icon, title, description, action }) {
    return (
        <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
            {Icon && (
                <span className="mb-3 rounded-full bg-slate-100 p-3 text-slate-500">
                    <Icon size={20} />
                </span>
            )}
            <p className="text-sm font-medium text-slate-900">{title}</p>
            {description && <p className="mt-1 max-w-sm text-sm text-slate-500">{description}</p>}
            {action && <div className="mt-4">{action}</div>}
        </div>
    );
}

export function formatDate(value, withTime = false) {
    if (!value) return '—';
    const d = new Date(value);
    return withTime
        ? d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
        : d.toLocaleDateString(undefined, { dateStyle: 'medium' });
}
