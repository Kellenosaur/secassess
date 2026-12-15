<?php

namespace App\Http\Controllers;

use App\Models\ActivityLog;
use Inertia\Inertia;

class ActivityLogController extends Controller
{
    public function index()
    {
        return Inertia::render('ActivityLog', [
            'logs' => ActivityLog::with(['user:id,name', 'target:id,name'])->latest()->paginate(25),
        ]);
    }
}
