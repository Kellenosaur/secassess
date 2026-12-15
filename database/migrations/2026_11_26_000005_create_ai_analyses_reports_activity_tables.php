<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // Every AI call is logged so the AI output can be shown as evidence
        // and so we can prove what (redacted) data was sent to the provider.
        Schema::create('ai_analyses', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->foreignId('scan_id')->nullable()->constrained()->nullOnDelete();
            $table->foreignId('finding_id')->nullable()->constrained()->nullOnDelete();
            $table->string('type', 30);       // interpret_scan | prioritize | remediation | summary
            $table->string('provider', 20);   // gemini | groq | claude | ollama
            $table->string('model', 80)->nullable();
            $table->longText('prompt');       // already redacted before sending
            $table->longText('response')->nullable();
            $table->string('status', 20)->default('completed'); // completed | failed
            $table->text('error')->nullable();
            $table->foreignId('created_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
        });

        Schema::create('reports', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->string('title');
            $table->longText('executive_summary')->nullable();
            $table->json('snapshot')->nullable();      // counts by severity at generation time
            $table->string('file_path')->nullable();   // generated PDF
            $table->foreignId('generated_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamps();
        });

        // Audit trail of testing activities (who did what, when).
        Schema::create('activity_logs', function (Blueprint $table) {
            $table->id();
            $table->foreignId('user_id')->nullable()->constrained()->nullOnDelete();
            $table->foreignId('target_id')->nullable()->constrained()->nullOnDelete();
            $table->string('action', 60);       // target.created, scan.started, finding.confirmed, ...
            $table->text('description')->nullable();
            $table->json('meta')->nullable();
            $table->string('ip_address', 45)->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('activity_logs');
        Schema::dropIfExists('reports');
        Schema::dropIfExists('ai_analyses');
    }
};
