<?php

use App\Http\Controllers\ActivityLogController;
use App\Http\Controllers\AiController;
use App\Http\Controllers\ReportController;
use App\Http\Controllers\Auth\LoginController;
use App\Http\Controllers\DashboardController;
use App\Http\Controllers\FindingController;
use App\Http\Controllers\ScanController;
use App\Http\Controllers\TargetCredentialController;
use App\Http\Controllers\ScopeRuleController;
use App\Http\Controllers\TargetController;
use Illuminate\Support\Facades\Route;

Route::redirect('/', '/dashboard');

Route::middleware('guest')->group(function () {
    Route::get('/login', [LoginController::class, 'show'])->name('login');
    Route::post('/login', [LoginController::class, 'login'])->name('login.post');
});

Route::middleware('auth')->group(function () {
    Route::post('/logout', [LoginController::class, 'logout'])->name('logout');

    Route::get('/dashboard', [DashboardController::class, 'index'])->name('dashboard');
    Route::get('/activity', [ActivityLogController::class, 'index'])->name('activity');

    // Read-only for every role
    Route::get('/targets', [TargetController::class, 'index'])->name('targets.index');

    // Changes: admin + assessor only (viewers are read-only)
    Route::middleware('role:admin,assessor')->group(function () {
        Route::get('/targets/create', [TargetController::class, 'create'])->name('targets.create');
        Route::post('/targets', [TargetController::class, 'store'])->name('targets.store');
        Route::get('/targets/{target}/edit', [TargetController::class, 'edit'])->name('targets.edit');
        Route::put('/targets/{target}', [TargetController::class, 'update'])->name('targets.update');
        Route::post('/targets/{target}/toggle-status', [TargetController::class, 'toggleStatus'])->name('targets.toggle');

        Route::post('/targets/{target}/scope', [ScopeRuleController::class, 'store'])->name('scope.store');
        Route::delete('/targets/{target}/scope/{rule}', [ScopeRuleController::class, 'destroy'])->name('scope.destroy');
        Route::post('/targets/{target}/scope/check', [ScopeRuleController::class, 'check'])->name('scope.check');

        Route::post('/targets/{target}/scans', [ScanController::class, 'store'])->name('scans.store');

        Route::post('/targets/{target}/credentials', [TargetCredentialController::class, 'store'])->name('credentials.store');
        Route::delete('/targets/{target}/credentials/{credential}', [TargetCredentialController::class, 'destroy'])->name('credentials.destroy');

        Route::post('/findings/{finding}/verify', [FindingController::class, 'verify'])->name('findings.verify');

        Route::post('/scans/{scan}/ai/interpret', [AiController::class, 'interpretScan'])->name('ai.interpret');
        Route::post('/findings/{finding}/ai/explain', [AiController::class, 'explainFinding'])->name('ai.explain');
        Route::post('/targets/{target}/ai/prioritize', [AiController::class, 'prioritize'])->name('ai.prioritize');

        Route::post('/targets/{target}/reports', [ReportController::class, 'store'])->name('reports.store');
    });

    Route::get('/ai', [AiController::class, 'index'])->name('ai.index');
    Route::get('/ai/{analysis}', [AiController::class, 'show'])->name('ai.show');

    Route::get('/reports', [ReportController::class, 'index'])->name('reports.index');
    Route::get('/reports/{report}', [ReportController::class, 'show'])->name('reports.show');
    Route::get('/reports/{report}/pdf', [ReportController::class, 'pdf'])->name('reports.pdf');

    Route::get('/targets/{target}', [TargetController::class, 'show'])->name('targets.show');

    Route::get('/scans', [ScanController::class, 'index'])->name('scans.index');
    Route::get('/scans/{scan}', [ScanController::class, 'show'])->name('scans.show');
    Route::get('/scans/{scan}/raw', [ScanController::class, 'raw'])->name('scans.raw');

    Route::get('/findings', [FindingController::class, 'index'])->name('findings.index');
    Route::get('/findings/{finding}', [FindingController::class, 'show'])->name('findings.show');
});
