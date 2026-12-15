import { Head, Link, router, usePage } from '@inertiajs/react';
import { useEffect, useState } from 'react';
import {
    Activity,
    CheckCircle2,
    FileText,
    Sparkles,
    LayoutDashboard,
    LogOut,
    Menu,
    Radar,
    ShieldCheck,
    Target,
    X,
    XCircle,
} from 'lucide-react';

const NAV = [
    { name: 'Dashboard', href: '/dashboard', icon: LayoutDashboard },
    { name: 'Targets & Scope', href: '/targets', icon: Target },
    { name: 'Scans', href: '/scans', icon: Radar },
    { name: 'Findings', href: '/findings', icon: ShieldCheck },
    { name: 'AI analysis', href: '/ai', icon: Sparkles },
    { name: 'Reports', href: '/reports', icon: FileText },
    { name: 'Activity log', href: '/activity', icon: Activity },
];

function Flash() {
    const { flash } = usePage().props;
    const [visible, setVisible] = useState(null);

    useEffect(() => {
        if (flash?.success) setVisible({ type: 'success', text: flash.success });
        else if (flash?.error) setVisible({ type: 'error', text: flash.error });
        else return;
        const t = setTimeout(() => setVisible(null), 6000);
        return () => clearTimeout(t);
    }, [flash]);

    if (!visible) return null;
    const ok = visible.type === 'success';
    return (
        <div
            role="status"
            className={`fixed right-4 top-4 z-50 flex max-w-md items-start gap-3 rounded-lg border px-4 py-3 text-sm shadow-lg ${
                ok ? 'border-emerald-200 bg-emerald-50 text-emerald-900' : 'border-red-200 bg-red-50 text-red-900'
            }`}
        >
            {ok ? <CheckCircle2 size={18} className="mt-0.5 shrink-0" /> : <XCircle size={18} className="mt-0.5 shrink-0" />}
            <span className="flex-1">{visible.text}</span>
            <button onClick={() => setVisible(null)} className="cursor-pointer opacity-60 hover:opacity-100" aria-label="Dismiss">
                <X size={16} />
            </button>
        </div>
    );
}

function Sidebar({ onNavigate }) {
    const { url, props } = usePage();
    const user = props.auth.user;

    return (
        <div className="flex h-full flex-col bg-slate-900 text-slate-300">
            <div className="flex h-16 items-center gap-2.5 border-b border-slate-800 px-5">
                <span className="rounded-lg bg-emerald-500/15 p-1.5 text-emerald-400">
                    <ShieldCheck size={20} />
                </span>
                <div>
                    <p className="text-sm font-semibold text-white">SecAssess</p>
                    <p className="text-[11px] text-slate-500">Security assessment</p>
                </div>
            </div>

            <nav className="flex-1 space-y-1 overflow-y-auto px-3 py-4">
                {NAV.map((item) => {
                    const active = url.startsWith(item.href);
                    return (
                        <Link
                            key={item.name}
                            href={item.href}
                            onClick={onNavigate}
                            className={`flex items-center gap-3 rounded-lg px-3 py-2 text-sm transition-colors ${
                                active ? 'bg-slate-800 font-medium text-white' : 'hover:bg-slate-800/60 hover:text-white'
                            }`}
                        >
                            <item.icon size={18} className={active ? 'text-emerald-400' : ''} />
                            {item.name}
                        </Link>
                    );
                })}
            </nav>

            <div className="border-t border-slate-800 p-3">
                <div className="mb-2 px-3">
                    <p className="truncate text-sm font-medium text-white">{user?.name}</p>
                    <p className="text-xs capitalize text-slate-500">{user?.role}</p>
                </div>
                <button
                    onClick={() => router.post('/logout')}
                    className="flex w-full cursor-pointer items-center gap-3 rounded-lg px-3 py-2 text-sm hover:bg-slate-800 hover:text-white"
                >
                    <LogOut size={18} />
                    Sign out
                </button>
            </div>
        </div>
    );
}

export default function AppLayout({ title, children }) {
    const [open, setOpen] = useState(false);

    return (
        <div className="min-h-screen">
            <Head title={title} />
            <Flash />

            {/* Desktop sidebar */}
            <aside className="fixed inset-y-0 left-0 hidden w-64 lg:block">
                <Sidebar />
            </aside>

            {/* Mobile sidebar */}
            {open && (
                <div className="fixed inset-0 z-40 lg:hidden">
                    <div className="absolute inset-0 bg-slate-900/50" onClick={() => setOpen(false)} />
                    <aside className="absolute inset-y-0 left-0 w-64">
                        <Sidebar onNavigate={() => setOpen(false)} />
                    </aside>
                </div>
            )}

            <div className="lg:pl-64">
                <div className="sticky top-0 z-30 flex h-14 items-center border-b border-slate-200 bg-white/80 px-4 backdrop-blur lg:hidden">
                    <button onClick={() => setOpen(true)} className="cursor-pointer rounded-lg p-2 text-slate-600 hover:bg-slate-100" aria-label="Open menu">
                        <Menu size={20} />
                    </button>
                    <span className="ml-2 text-sm font-semibold">SecAssess</span>
                </div>
                <main className="mx-auto max-w-7xl space-y-6 px-4 py-8 sm:px-6 lg:px-8">{children}</main>
            </div>
        </div>
    );
}
