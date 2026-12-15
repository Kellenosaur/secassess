<?php

namespace Database\Seeders;

use App\Models\ActivityLog;
use App\Models\Target;
use App\Models\User;
use Illuminate\Database\Seeder;

class DatabaseSeeder extends Seeder
{
    /**
     * Test accounts only (synthetic data). Change SEED_PASSWORD in .env if you like.
     */
    public function run(): void
    {
        $password = env('SEED_PASSWORD', 'Assess!2026');

        $admin = User::updateOrCreate(['email' => 'admin@secassess.test'], [
            'name' => 'Lead Assessor', 'role' => 'admin', 'password' => $password,
        ]);
        User::updateOrCreate(['email' => 'assessor@secassess.test'], [
            'name' => 'Assessor', 'role' => 'assessor', 'password' => $password,
        ]);
        User::updateOrCreate(['email' => 'viewer@secassess.test'], [
            'name' => 'Instructor (read-only)', 'role' => 'viewer', 'password' => $password,
        ]);

        // Quick-login account for local development only.
        if (app()->environment('local')) {
            User::updateOrCreate(['email' => 'test@gmail.com'], [
                'name' => 'Test Admin', 'role' => 'admin', 'password' => 'passwordtest',
            ]);
        }

        if (Target::where('name', "Anvy's Hub")->exists()) {
            return;
        }

        $target = Target::create([
            'name' => "Anvy's Hub",
            'base_url' => 'http://127.0.0.1:8000',
            'description' => 'Business management system (POS, inventory, HR, payroll, events). Laravel 12 + React/Inertia + MySQL. Our own project from last year, running locally with synthetic data.',
            'environment' => 'local',
            'owner_name' => "Anvy's Hub project team",
            'authorized_by' => 'Course instructor',
            'authorization_notes' => "Target chosen by the group and approved for the final project.\n"
                ."- Test only the local instance at 127.0.0.1:8000.\n"
                ."- Use seeded test accounts and synthetic data only.\n"
                ."- No denial-of-service, no destructive actions, no data deletion.\n"
                .'- Do not send credentials or secrets to external AI services (redact first).',
            'authorized_from' => now()->toDateString(),
            'authorized_until' => now()->addWeeks(3)->toDateString(),
            'status' => 'active',
            'created_by' => $admin->id,
        ]);

        $rules = [
            ['host', '127.0.0.1', true, 'Local Anvy\'s Hub instance'],
            ['port', '8000', true, 'Laravel web server (php artisan serve)'],
            ['port', '5173', true, 'Vite dev server used by the app during development (npm run dev)'],
            ['port', '8001', false, 'SecAssess platform itself, never scan the scanner'],
            ['port', '3306', false, 'MySQL database, direct database attacks not authorized'],
            ['url_prefix', '/dev', false, 'Demo helper routes that change app state'],
            ['url_prefix', '/admin/payroll', false, 'Payroll processing, financial actions, avoid side effects'],
            ['url_prefix', '/logout', false, 'Would end the authenticated test session'],
        ];

        foreach ($rules as [$type, $value, $inScope, $notes]) {
            $target->scopeRules()->create(['type' => $type, 'value' => $value, 'in_scope' => $inScope, 'notes' => $notes]);
        }

        // Synthetic test accounts on the target (Anvy's Hub seeded accounts).
        $target->credentials()->create([
            'label' => 'Staff test account', 'role' => 'staff',
            'username' => 'staff@anvys.com', 'password' => 'Anvystaff@2026',
            'requires_mfa' => false, 'login_path' => '/login',
            'username_field' => 'email', 'password_field' => 'password',
        ]);
        $target->credentials()->create([
            'label' => 'Admin test account', 'role' => 'admin',
            'username' => 'admin@anvys.com', 'password' => 'Anvyadmin@2026',
            'requires_mfa' => true, 'login_path' => '/login',
            'username_field' => 'email', 'password_field' => 'password',
            'mfa_path' => '/mfa/verify', 'mfa_field' => 'code',
        ]);

        ActivityLog::create([
            'user_id' => $admin->id,
            'target_id' => $target->id,
            'action' => 'target.created',
            'description' => "Registered target Anvy's Hub (http://127.0.0.1:8000) with ".count($rules).' scope rules',
        ]);
    }
}
