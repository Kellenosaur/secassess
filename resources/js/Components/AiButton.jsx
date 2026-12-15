import { router, usePage } from '@inertiajs/react';
import { Loader2, Sparkles } from 'lucide-react';
import { useState } from 'react';

/** Posts to an AI endpoint. Disabled (with a reason) when no AI provider is configured. */
export default function AiButton({ href, children, variant = 'primary', className = '' }) {
    const { ai, auth } = usePage().props;
    const [busy, setBusy] = useState(false);

    if (!auth.user.can_edit) return null;

    const styles =
        variant === 'primary'
            ? 'bg-violet-600 text-white hover:bg-violet-700'
            : 'bg-white text-violet-700 ring-1 ring-inset ring-violet-200 hover:bg-violet-50';

    const run = () => {
        setBusy(true);
        router.post(href, {}, { preserveScroll: true, onFinish: () => setBusy(false) });
    };

    return (
        <button
            type="button"
            onClick={run}
            disabled={busy || !ai?.enabled}
            title={ai?.enabled ? undefined : 'AI provider not configured (set AI_PROVIDER and its API key in .env)'}
            className={`inline-flex cursor-pointer items-center gap-2 rounded-lg px-3.5 py-2 text-sm font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${styles} ${className}`}
        >
            {busy ? <Loader2 size={16} className="animate-spin" /> : <Sparkles size={16} />}
            {busy ? 'Analyzing…' : children}
        </button>
    );
}

/** Small notice shown next to AI output. */
export function AiNotice({ model }) {
    return (
        <p className="flex items-center gap-1.5 text-xs text-violet-700">
            <Sparkles size={12} /> AI-generated{model ? ` · ${model}` : ''} · secrets redacted before sending · verify before relying on it
        </p>
    );
}
