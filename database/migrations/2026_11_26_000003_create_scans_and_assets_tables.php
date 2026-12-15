<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        // One run of a security tool (Nmap, DNS lookup, ZAP, header check, ...).
        Schema::create('scans', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->string('tool', 40);                 // nmap | dns | http_headers | exposed_files | session | access_control | zap_baseline
            $table->string('status', 20)->default('queued'); // queued | running | completed | failed | blocked
            $table->json('parameters')->nullable();
            $table->text('command')->nullable();        // exact command executed (evidence)
            $table->longText('raw_output')->nullable(); // unmodified tool output (evidence)
            $table->json('summary')->nullable();        // parsed / structured result
            $table->text('error')->nullable();
            $table->foreignId('triggered_by')->nullable()->constrained('users')->nullOnDelete();
            $table->timestamp('started_at')->nullable();
            $table->timestamp('finished_at')->nullable();
            $table->timestamps();
        });

        // Things discovered during reconnaissance: hosts, ports, services, endpoints, DNS records.
        Schema::create('assets', function (Blueprint $table) {
            $table->id();
            $table->foreignId('target_id')->constrained()->cascadeOnDelete();
            $table->foreignId('scan_id')->nullable()->constrained()->nullOnDelete();
            $table->string('type', 20);                 // host | port | endpoint | dns_record
            $table->string('host')->nullable();
            $table->unsignedInteger('port')->nullable();
            $table->string('protocol', 10)->nullable(); // tcp | udp
            $table->string('state', 20)->nullable();    // open | closed | filtered
            $table->string('service')->nullable();      // http, mysql, ...
            $table->string('version')->nullable();      // Apache 2.4.58, ...
            $table->string('url')->nullable();          // for endpoints
            $table->json('data')->nullable();
            $table->timestamps();
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('assets');
        Schema::dropIfExists('scans');
    }
};
