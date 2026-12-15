<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Test accounts on the target application, used for authenticated checks.
        // Passwords are stored encrypted and never sent to AI providers.
        Schema::create('target_credentials', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->string('label');                     // e.g. "Staff test account"
            $table->string('role', 20);                  // admin | staff | user
            $table->string('username');
            $table->text('password');                    // encrypted cast
            $table->boolean('requires_mfa')->default(false);
            $table->string('login_path')->default('/login');
            $table->string('username_field', 50)->default('email');
            $table->string('password_field', 50)->default('password');
            $table->string('mfa_path')->nullable();      // e.g. /mfa/verify
            $table->string('mfa_field', 50)->default('code');
            $table->timestamps();
        });

        // Stable identity of a finding so re-running a check updates it instead of duplicating it.
        Schema::table('findings', function (Blueprint $table) {
            $table->string('fingerprint', 64)->nullable()->after('scan_id');
            $table->index(['target_id', 'fingerprint']);
        });
    }

    public function down(): void
    {
        Schema::table('findings', function (Blueprint $table) {
            $table->dropIndex(['target_id', 'fingerprint']);
            $table->dropColumn('fingerprint');
        });
        Schema::dropIfExists('target_credentials');
    }
};
