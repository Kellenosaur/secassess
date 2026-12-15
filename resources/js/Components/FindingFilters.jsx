import { ArrowDownWideNarrow } from 'lucide-react';
import { Chip, ClearButton, FilterPanel, FilterRow, SearchBox, Segmented, selectClass, useFilters } from './Filters';

const SEVERITY_DOT = { critical: 'bg-red-700', high: 'bg-orange-500', medium: 'bg-amber-400', low: 'bg-sky-500', info: 'bg-slate-400' };
const STATUS_DOT = { pending: 'bg-amber-500', confirmed: 'bg-red-500', false_positive: 'bg-slate-400', resolved: 'bg-emerald-500' };
const STATUS_SHORT = { pending: 'Pending', confirmed: 'Confirmed', false_positive: 'False positive', resolved: 'Resolved' };
const SOURCE_LABEL = { tool: 'Tool', ai: 'AI-suggested', manual: 'Manual' };

export default function FindingFilters({ filters, counts, targets, categories, severities, statuses }) {
    const { apply, clear } = useFilters('/findings', filters, ['findings', 'counts', 'filters']);
    const activeCount = ['target', 'status', 'severity', 'category', 'source', 'q'].filter((k) => filters[k]).length;

    // Categories with no findings in the current view are hidden to keep the bar short.
    const categoryEntries = Object.entries(categories).filter(([k]) => (counts.category[k] ?? 0) > 0 || filters.category === k);
    const sourceEntries = Object.keys(SOURCE_LABEL).filter((k) => (counts.source[k] ?? 0) > 0 || filters.source === k);

    return (
        <FilterPanel>
            <div className="flex flex-wrap items-center gap-3">
                <SearchBox value={filters.q} onSearch={(q) => apply({ q })} placeholder="Search title, URL, description or #id" label="Search findings" />
                <select value={filters.target ?? ''} onChange={(e) => apply({ target: e.target.value || null })} aria-label="Filter by target" className={selectClass}>
                    <option value="">All targets</option>
                    {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                            {t.name}
                        </option>
                    ))}
                </select>
                <label className="relative">
                    <span className="sr-only">Sort</span>
                    <ArrowDownWideNarrow size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-slate-400" />
                    <select value={filters.sort ?? ''} onChange={(e) => apply({ sort: e.target.value || null })} className={`${selectClass} pl-9`}>
                        <option value="">Sort: severity</option>
                        <option value="priority">Sort: AI priority</option>
                        <option value="newest">Sort: newest</option>
                    </select>
                </label>
                <ClearButton count={activeCount} onClick={() => clear(filters.sort ? { sort: filters.sort } : {})} />
            </div>

            <Segmented
                label="Verification status"
                value={filters.status}
                onChange={(status) => apply({ status: status || null })}
                options={[
                    { value: '', label: 'All', count: counts.status_all },
                    ...Object.keys(statuses).map((s) => ({ value: s, label: STATUS_SHORT[s] ?? s, count: counts.status[s] ?? 0, dot: STATUS_DOT[s] })),
                ]}
            />

            <FilterRow label="Severity">
                {severities.map((s) => (
                    <Chip key={s} active={filters.severity === s} dot={SEVERITY_DOT[s]} count={counts.severity[s] ?? 0} onClick={() => apply({ severity: filters.severity === s ? null : s })}>
                        {s.charAt(0).toUpperCase() + s.slice(1)}
                    </Chip>
                ))}
            </FilterRow>

            {categoryEntries.length > 0 && (
                <FilterRow label="Category">
                    {categoryEntries.map(([k, label]) => (
                        <Chip key={k} active={filters.category === k} count={counts.category[k] ?? 0} onClick={() => apply({ category: filters.category === k ? null : k })}>
                            {label}
                        </Chip>
                    ))}
                </FilterRow>
            )}

            {sourceEntries.length > 1 && (
                <FilterRow label="Source">
                    {sourceEntries.map((k) => (
                        <Chip key={k} active={filters.source === k} count={counts.source[k] ?? 0} onClick={() => apply({ source: filters.source === k ? null : k })}>
                            {SOURCE_LABEL[k]}
                        </Chip>
                    ))}
                </FilterRow>
            )}
        </FilterPanel>
    );
}
