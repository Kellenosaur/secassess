import { SlidersHorizontal } from 'lucide-react';
import { Chip, ClearButton, FilterPanel, FilterRow, SearchBox, Segmented, selectClass, useFilters } from './Filters';

const STATUS_DOT = {
    completed: 'bg-emerald-500',
    failed: 'bg-red-500',
    blocked: 'bg-orange-500',
    running: 'bg-sky-500',
};
const STATUS_LABEL = { completed: 'Completed', failed: 'Failed', blocked: 'Blocked by scope', running: 'Running' };

export default function ScanFilters({ filters, counts, tools, checkTools, statuses, targets }) {
    const { apply, clear } = useFilters('/scans', filters, ['scans', 'counts', 'filters']);

    const isCheck = (key) => checkTools.includes(key);
    const visibleTools = Object.entries(tools).filter(([key]) =>
        filters.type === 'checks' ? isCheck(key) : filters.type === 'recon' ? !isCheck(key) : true,
    );
    const activeCount = ['target', 'type', 'tool', 'status', 'q'].filter((k) => filters[k]).length;

    const setType = (type) => {
        const toolStillVisible = filters.tool && (type === 'checks' ? isCheck(filters.tool) : type === 'recon' ? !isCheck(filters.tool) : true);
        apply({ type: type || null, tool: toolStillVisible ? filters.tool : null });
    };

    return (
        <FilterPanel>
            <div className="flex flex-wrap items-center gap-3">
                <SearchBox value={filters.q} onSearch={(q) => apply({ q })} placeholder="Search by tool, command or scan #" label="Search scans" />
                <select value={filters.target ?? ''} onChange={(e) => apply({ target: e.target.value || null })} aria-label="Filter by target" className={selectClass}>
                    <option value="">All targets</option>
                    {targets.map((t) => (
                        <option key={t.id} value={t.id}>
                            {t.name}
                        </option>
                    ))}
                </select>
                <ClearButton count={activeCount} onClick={() => clear()} />
            </div>

            <Segmented
                label="Scan type"
                value={filters.type}
                onChange={setType}
                options={[
                    { value: '', label: 'All', count: counts.type.all },
                    { value: 'recon', label: 'Reconnaissance', count: counts.type.recon },
                    { value: 'checks', label: 'Security checks', count: counts.type.checks },
                ]}
            />

            <FilterRow label="Tool" icon={SlidersHorizontal}>
                {visibleTools.map(([key, label]) => (
                    <Chip key={key} active={filters.tool === key} count={counts.tool[key] ?? 0} onClick={() => apply({ tool: filters.tool === key ? null : key })}>
                        {label}
                    </Chip>
                ))}
            </FilterRow>

            <FilterRow label="Status">
                {statuses.map((s) => (
                    <Chip key={s} active={filters.status === s} dot={STATUS_DOT[s]} count={counts.status[s] ?? 0} onClick={() => apply({ status: filters.status === s ? null : s })}>
                        {STATUS_LABEL[s]}
                    </Chip>
                ))}
            </FilterRow>
        </FilterPanel>
    );
}
