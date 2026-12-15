import { useForm } from '@inertiajs/react';
import AppLayout from '../../Layouts/AppLayout';
import { Button, Card, Field, PageHeader, inputClass } from '../../Components/ui';

const toDateInput = (v) => (v ? String(v).slice(0, 10) : '');

export default function TargetForm({ target, environments }) {
    const editing = Boolean(target);
    const { data, setData, post, put, processing, errors } = useForm({
        name: target?.name ?? '',
        base_url: target?.base_url ?? 'http://127.0.0.1:8000',
        description: target?.description ?? '',
        environment: target?.environment ?? 'local',
        owner_name: target?.owner_name ?? '',
        authorized_by: target?.authorized_by ?? '',
        authorization_notes: target?.authorization_notes ?? '',
        authorized_from: toDateInput(target?.authorized_from),
        authorized_until: toDateInput(target?.authorized_until),
    });

    const submit = (e) => {
        e.preventDefault();
        editing ? put(`/targets/${target.id}`) : post('/targets');
    };

    return (
        <AppLayout title={editing ? 'Edit target' : 'Register target'}>
            <PageHeader
                title={editing ? `Edit ${target.name}` : 'Register target'}
                description="Only register applications you have written permission to test."
                back={editing ? { href: `/targets/${target.id}`, label: target.name } : { href: '/targets', label: 'Targets' }}
            />

            <form onSubmit={submit} className="space-y-6">
                <Card title="Application" description="The web application to be assessed.">
                    <div className="grid gap-5 sm:grid-cols-2">
                        <Field label="Name" error={errors.name}>
                            <input className={inputClass} value={data.name} onChange={(e) => setData('name', e.target.value)} placeholder="Anvy's Hub" required />
                        </Field>
                        <Field label="Base URL" error={errors.base_url} hint="Where the app runs, e.g. http://127.0.0.1:8000">
                            <input className={`${inputClass} font-mono`} value={data.base_url} onChange={(e) => setData('base_url', e.target.value)} required />
                        </Field>
                        <Field label="Environment" error={errors.environment}>
                            <select className={inputClass} value={data.environment} onChange={(e) => setData('environment', e.target.value)}>
                                {environments.map((env) => (
                                    <option key={env} value={env}>
                                        {env.charAt(0).toUpperCase() + env.slice(1)}
                                    </option>
                                ))}
                            </select>
                        </Field>
                        <Field label="System owner" error={errors.owner_name}>
                            <input className={inputClass} value={data.owner_name} onChange={(e) => setData('owner_name', e.target.value)} />
                        </Field>
                        <Field label="Description" error={errors.description} className="sm:col-span-2">
                            <textarea rows={3} className={inputClass} value={data.description} onChange={(e) => setData('description', e.target.value)} />
                        </Field>
                    </div>
                </Card>

                <Card title="Authorization" description="Who approved this test and for how long. Scans are blocked outside this window.">
                    <div className="grid gap-5 sm:grid-cols-2">
                        <Field label="Authorized by" error={errors.authorized_by} hint="Person or organization that approved this test" className="sm:col-span-2">
                            <input className={inputClass} value={data.authorized_by} onChange={(e) => setData('authorized_by', e.target.value)} required />
                        </Field>
                        <Field label="Authorized from" error={errors.authorized_from}>
                            <input type="date" className={inputClass} value={data.authorized_from} onChange={(e) => setData('authorized_from', e.target.value)} />
                        </Field>
                        <Field label="Authorized until" error={errors.authorized_until}>
                            <input type="date" className={inputClass} value={data.authorized_until} onChange={(e) => setData('authorized_until', e.target.value)} />
                        </Field>
                        <Field label="Rules of engagement" error={errors.authorization_notes} className="sm:col-span-2" hint="Allowed techniques, restrictions, test accounts to use, etc.">
                            <textarea rows={4} className={inputClass} value={data.authorization_notes} onChange={(e) => setData('authorization_notes', e.target.value)} />
                        </Field>
                    </div>
                </Card>

                <div className="flex justify-end gap-2">
                    <Button variant="secondary" href={editing ? `/targets/${target.id}` : '/targets'}>
                        Cancel
                    </Button>
                    <Button type="submit" disabled={processing}>
                        {editing ? 'Save changes' : 'Register target'}
                    </Button>
                </div>
            </form>
        </AppLayout>
    );
}
