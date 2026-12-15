import { router } from '@inertiajs/react';
import { Search, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';

/** Shared building blocks for the chip-style filter bars (Scans, Findings). */

export function useFilters(path, filters, only) {
    const apply = (changes) => {
        const next = { ...filters, ...changes };
        Object.keys(next).forEach((k) => (next[k] === null || next[k] === '' || next[k] === undefined) && delete next[k]);
        router.get(path, next, { preserveState: true, preserveScroll: true, replace: true, only });
    };
    const clear = (keep = {}) => router.get(path, keep, { preserveState: true, preserveScroll: true, replace: true, only });

    return { apply, clear };
}

export function Chip({ active, onClick, children, count, dot }) {
    const empty = count === 0 && !active;
    return (
        <button
            type="button"
            onClick={onClick}
            aria-pressed={active}
            disabled={empty}
            className={`inline-flex cursor-pointer items-center gap-2 rounded-full border px-3.5 py-1.5 text-sm font-medium transition-all disabled:cursor-not-allowed disabled:opacity-40 ${
                active
                    ? 'border-emerald-600 bg-emerald-600 text-white shadow-sm shadow-emerald-600/30'
                    : 'border-slate-200 bg-white text-slate-700 hover:border-slate-300 hover:bg-slate-50'
            }`}
        >
            {dot && <span className={`h-2 w-2 rounded-full ${active ? 'bg-white' : dot}`} />}
            {children}
            {count !== undefined && (
                <span className={`rounded-full px-1.5 text-xs tabular-nums ${active ? 'bg-white/20 text-white' : 'bg-slate-100 text-slate-500'}`}>{count}</span>
            )}
        </button>
    );
}

export function Segmented({ value, onChange, options, label }) {
    return (
        <div className="inline-flex flex-wrap rounded-xl bg-slate-100 p-1" role="tablist" aria-label={label}>
            {options.map((o) => {
                const active = (value ?? '') === o.value;
                return (
                    <button
                        key={o.value || 'all'}
                        type="button"
                        role="tab"
                        aria-selected={active}
                        onClick={() => onChange(o.value)}
                        className={`inline-flex cursor-pointer items-center gap-2 rounded-lg px-4 py-1.5 text-sm font-medium transition-all ${
                            active ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-500 hover:text-slate-800'
                        }`}
                    >
                        {o.dot && <span className={`h-2 w-2 rounded-full ${o.dot}`} />}
                        {o.label}
                        <span className={`text-xs tabular-nums ${active ? 'text-emerald-700' : 'text-slate-400'}`}>{o.count}</span>
                    </button>
                );
            })}
        </div>
    );
}

/** Search box that applies its value after the user stops typing (300 ms). */
export function SearchBox({ value, onSearch, placeholder, label }) {
    const [q, setQ] = useState(value ?? '');
    const skip = useRef(true);

    useEffect(() => {
        if (skip.current) {
            skip.current = false;
            return;
        }
        const t = setTimeout(() => onSearch(q), 300);
        return () => clearTimeout(t);
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [q]);

    // Follow outside resets (e.g. "Clear filters") without searching again.
    useEffect(() => {
        if ((value ?? '') !== q) {
            skip.current = true;
            setQ(value ?? '');
        }
        // eslint-disable-next-line react-hooks/exhaustive-deps
    }, [value]);

    return (
        <div className="relative min-w-60 flex-1">
            <Search size={16} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
            <input
                type="search"
                value={q}
                onChange={(e) => setQ(e.target.value)}
                placeholder={placeholder}
                aria-label={label}
                className="block w-full rounded-xl border-0 bg-white py-2.5 pl-10 pr-3 text-sm text-slate-900 shadow-sm ring-1 ring-inset ring-slate-200 placeholder:text-slate-400 focus:ring-2 focus:ring-emerald-600"
            />
        </div>
    );
}

export const selectClass =
    'rounded-xl border-0 bg-white py-2.5 pl-3 pr-9 text-sm text-slate-700 shadow-sm ring-1 ring-inset ring-slate-200 focus:ring-2 focus:ring-emerald-600';

export function ClearButton({ count, onClick }) {
    if (!count) return null;
    return (
        <button
            type="button"
            onClick={onClick}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-xl px-3 py-2.5 text-sm font-medium text-slate-600 hover:bg-slate-100 hover:text-slate-900"
        >
            <X size={15} /> Clear filters
            <span className="rounded-full bg-emerald-100 px-1.5 text-xs text-emerald-800">{count}</span>
        </button>
    );
}

export function FilterRow({ label, icon: Icon, children }) {
    return (
        <div className="flex flex-wrap items-center gap-2">
            <span className="mr-1 inline-flex w-20 items-center gap-1.5 text-xs font-medium uppercase tracking-wide text-slate-400">
                {Icon && <Icon size={13} />} {label}
            </span>
            {children}
        </div>
    );
}

export function FilterPanel({ children }) {
    return <div className="space-y-4 border-b border-slate-100 bg-linear-to-b from-slate-50/80 to-white px-5 py-4">{children}</div>;
}
