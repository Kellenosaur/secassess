<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // A web application that the group is authorized to assess.
        Schema::create('targets', function (Blueprint $table) {
            $table->id();
            $table->string('name');
            $table->string('base_url');                       // e.g. http://127.0.0.1:8000
            $table->text('description')->nullable();
            $table->string('environment', 20)->default('local'); // local | staging | production
            $table->string('owner_name')->nullable();          // system owner
            $table->string('authorized_by')->nullable();       // who approved the test (instructor)
            $table->text('authorization_notes')->nullable();   // reference / rules of engagement
            $table->date('authorized_from')->nullable();
            $table->date('authorized_until')->nullable();
            $table->string('status', 20)->default('active');   // active | archived
            $table->foreignId('created_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
        });

        // In-scope / out-of-scope assets and testing boundaries for a target.
        Schema::create('scope_rules', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->string('type', 20);          // host | url_prefix | port
            $table->string('value');             // e.g. 127.0.0.1 | /admin | 8000
            $table->boolean('in_scope')->default(true);
            $table->string('notes')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('scope_rules');
        Schema::dropIfExists('targets');
    }
};
