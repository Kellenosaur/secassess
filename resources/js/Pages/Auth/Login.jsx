import { Head, useForm } from '@inertiajs/react';
import { ShieldCheck } from 'lucide-react';
import { Button, Field, inputClass } from '../../Components/ui';

export default function Login() {
    const { data, setData, post, processing, errors } = useForm({ email: '', password: '', remember: false });

    const submit = (e) => {
        e.preventDefault();
        post('/login');
    };

    return (
        <div className="flex min-h-screen items-center justify-center bg-slate-900 px-4">
            <Head title="Sign in" />
            <div className="w-full max-w-sm">
                <div className="mb-8 flex flex-col items-center text-center">
                    <span className="mb-3 rounded-xl bg-emerald-500/15 p-3 text-emerald-400">
                        <ShieldCheck size={28} />
                    </span>
                    <h1 className="text-xl font-semibold text-white">SecAssess</h1>
                    <p className="mt-1 text-sm text-slate-400">Sign in to continue</p>
                </div>

                <form onSubmit={submit} className="space-y-4 rounded-xl bg-white p-6 shadow-xl">
                    <Field label="Email" error={errors.email}>
                        <input type="email" autoComplete="username" required autoFocus className={inputClass} value={data.email} onChange={(e) => setData('email', e.target.value)} />
                    </Field>
                    <Field label="Password" error={errors.password}>
                        <input type="password" autoComplete="current-password" required className={inputClass} value={data.password} onChange={(e) => setData('password', e.target.value)} />
                    </Field>
                    <label className="flex items-center gap-2 text-sm text-slate-600">
                        <input type="checkbox" className="rounded border-slate-300 text-emerald-600" checked={data.remember} onChange={(e) => setData('remember', e.target.checked)} />
                        Remember me
                    </label>
                    <Button type="submit" disabled={processing} className="w-full">
                        Sign in
                    </Button>
                </form>

                <p className="mt-6 text-center text-xs text-slate-500">
                    For authorized testing only. All activity is logged.
                </p>
            </div>
        </div>
    );
}
