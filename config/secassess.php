<?php

return [

    /*
    |--------------------------------------------------------------------------
    | Nmap
    |--------------------------------------------------------------------------
    | mode "docker" runs Nmap in a container (no install needed, Docker Desktop
    | must be running). mode "native" runs an Nmap binary installed on this PC.
    */
    'nmap' => [
        'mode' => env('NMAP_MODE', 'docker'),
        'binary' => env('NMAP_BINARY', 'nmap'),
        'docker_image' => env('NMAP_DOCKER_IMAGE', 'instrumentisto/nmap'),
        'timeout' => (int) env('NMAP_TIMEOUT', 300),
    ],

    /*
    | Inside a Docker container "127.0.0.1" is the container itself, so local
    | targets are reached through Docker Desktop's host alias instead.
    */
    'docker_host_alias' => env('DOCKER_HOST_ALIAS', 'host.docker.internal'),

    /*
    |--------------------------------------------------------------------------
    | HTTP reconnaissance
    |--------------------------------------------------------------------------
    */
    'http' => [
        'timeout' => (int) env('RECON_HTTP_TIMEOUT', 10),
        'max_pages' => (int) env('RECON_MAX_PAGES', 15),
        'user_agent' => 'SecAssess/1.0 (authorized security assessment)',
    ],

    /*
    |--------------------------------------------------------------------------
    | AI provider
    |--------------------------------------------------------------------------
    | Everything sent to the provider passes through App\Services\Ai\Redactor
    | first, so credentials, cookies, tokens and emails never leave this machine.
    */
    'ai' => [
        'provider' => env('AI_PROVIDER', 'gemini'), // gemini | groq
        // Per-attempt timeout. If the main model is overloaded or slow, the next
        // fallback model is tried, so a request finishes in well under 3 minutes.
        'timeout' => (int) env('AI_TIMEOUT', 40),
        'gemini' => [
            'key' => env('GEMINI_API_KEY'),
            'model' => env('GEMINI_MODEL', 'gemini-3.5-flash'),
            'fallback_models' => array_filter(array_map('trim', explode(',', env('GEMINI_FALLBACK_MODELS', 'gemini-3.5-flash-lite,gemini-flash-lite-latest')))),
            'endpoint' => 'https://generativelanguage.googleapis.com/v1beta/models',
        ],
        'groq' => [
            'key' => env('GROQ_API_KEY'),
            'model' => env('GROQ_MODEL', 'openai/gpt-oss-120b'),
            'endpoint' => 'https://api.groq.com/openai/v1/chat/completions',
        ],
    ],
];
