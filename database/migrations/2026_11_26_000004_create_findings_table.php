<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('findings', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->foreignId('scan_id')->nullable()->constrained()->nullOnDelete();

            $table->string('title');
            $table->string('category', 40);    // see App\Models\Finding::CATEGORIES
            $table->string('severity', 10);    // critical | high | medium | low | info
            $table->decimal('cvss_score', 3, 1)->nullable();
            $table->string('owasp_ref', 20)->nullable(); // e.g. A05:2021
            $table->string('cwe', 20)->nullable();       // e.g. CWE-693

            // Where the finding came from. AI/tool findings are only *suggestions*
            // until an assessor verifies them.
            $table->string('source', 10)->default('tool'); // tool | ai | manual
            $table->string('status', 20)->default('pending'); // pending | confirmed | false_positive | resolved

            $table->string('affected_url')->nullable();
            $table->text('description')->nullable();
            $table->longText('evidence')->nullable();    // request/response, tool output excerpt
            $table->text('recommendation')->nullable();  // remediation
            $table->longText('ai_explanation')->nullable();
            $table->unsignedTinyInteger('ai_priority')->nullable(); // 1 = fix first

            // Human verification
            $table->foreignId('verified_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamp('verified_at')->nullable();
            $table->text('verification_notes')->nullable();

            $table->timestamps();
            $table->index(['target_id', 'status']);
            $table->index(['target_id', 'severity']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('findings');
    }
};
