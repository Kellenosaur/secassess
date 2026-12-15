<?php

namespace App\Services\Checks;

use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use Illuminate\Support\Facades\Http;

/**
 * Exposed files & directories (OWASP A05:2021).
 *
 * Probes a fixed list of well-known sensitive paths with GET requests only.
 * A path is flagged as exposed when it returns 200 AND the body actually looks
 * like the sensitive file (not the SPA/login HTML the app returns for unknown routes).
 */
class ExposedFilesCheck
{
    /** path => [severity, title, signature regex|null, note] */
    private const PATHS = [
        '/.env' => ['critical', 'Environment file (.env) is publicly accessible', '/APP_KEY=|DB_PASSWORD=|DB_DATABASE=/', 'Contains the app key, database credentials and other secrets.'],
        '/.env.example' => ['info', 'Sample environment file (.env.example) is accessible', '/APP_KEY=|DB_CONNECTION=/', 'Reveals configuration structure. Low impact as it ships with the framework.'],
        '/.git/config' => ['high', 'Git repository is exposed (.git/config)', '/\[core\]|repositoryformatversion/', 'The whole source history may be downloadable.'],
        '/.git/HEAD' => ['high', 'Git repository is exposed (.git/HEAD)', '/ref:\s*refs\//', 'The whole source history may be downloadable.'],
        '/composer.json' => ['low', 'composer.json is publicly accessible', '/"require"|"laravel\/framework"/', 'Reveals PHP dependencies and their versions.'],
        '/composer.lock' => ['low', 'composer.lock is publicly accessible', '/"packages"|"content-hash"/', 'Reveals exact dependency versions, useful for matching known CVEs.'],
        '/package.json' => ['low', 'package.json is publicly accessible', '/"dependencies"|"devDependencies"/', 'Reveals JavaScript dependencies and their versions.'],
        '/storage/logs/laravel.log' => ['high', 'Application log file is publicly accessible', '/\[\d{4}-\d{2}-\d{2}|production\.|local\./', 'Log files often contain stack traces, queries and user data.'],
        '/phpinfo.php' => ['medium', 'phpinfo() page is accessible', '/phpinfo\(\)|PHP Version/', 'Discloses full PHP configuration and loaded modules.'],
        '/.htaccess' => ['low', '.htaccess file is readable', '/RewriteEngine|<IfModule/', 'May reveal rewrite rules and server configuration.'],
        '/.vscode/sftp.json' => ['high', 'Editor deployment config (.vscode/sftp.json) is accessible', '/"password"|"host"|"username"/', 'May contain deployment/server credentials.'],
        '/backup.sql' => ['critical', 'Database backup (backup.sql) is accessible', '/INSERT INTO|CREATE TABLE/', 'A full database dump may be downloadable.'],
        '/.DS_Store' => ['info', '.DS_Store file is accessible', null, 'Can reveal directory and file names.'],
    ];

    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $base = rtrim($target->base_url, '/');
        $recorder = new FindingRecorder($target, $scan);

        // Baseline: what does the app return for a definitely-unknown path?
        $baseline = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
            ->withoutRedirecting()->timeout(config('secassess.http.timeout'))
            ->get($base.'/secassess-baseline-'.substr(md5((string) $scan->id), 0, 8));
        $baselineLen = strlen($baseline->body());

        $tested = [];
        $transcript = [];
        $exposed = 0;

        foreach (self::PATHS as $path => [$severity, $title, $signature, $note]) {
            $url = $base.$path;
            if (! $this->guard->checkUrl($target, $url)['allowed']) {
                $tested[] = ['path' => $path, 'status' => null, 'result' => 'skipped (out of scope)'];

                continue;
            }

            $resp = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
                ->withoutRedirecting()->timeout(config('secassess.http.timeout'))->get($url);
            $status = $resp->status();
            $body = $resp->body();

            // Exposed only if 200, content signature matches, and it isn't just the generic app page.
            $looksGeneric = $status === $baseline->status() && abs(strlen($body) - $baselineLen) < 64 && $signature === null;
            $signatureMatches = $signature === null ? ($status === 200 && ! $looksGeneric) : (bool) preg_match($signature, $body);
            $isExposed = $status === 200 && $signatureMatches;

            $tested[] = ['path' => $path, 'status' => $status, 'result' => $isExposed ? 'EXPOSED' : 'not accessible'];
            $transcript[] = "GET {$url}\nHTTP {$status}, ".strlen($body).' bytes'.($isExposed ? "  <-- EXPOSED (signature matched)" : '');

            if ($isExposed) {
                $exposed++;
                $recorder->add([
                    'title' => $title,
                    'category' => 'exposed_files',
                    'severity' => $severity,
                    'key' => "exposed:{$path}",
                    'owasp_ref' => 'A05:2021',
                    'cwe' => 'CWE-538',
                    'affected_url' => $url,
                    'description' => "{$note} The file was retrieved with a plain GET request and returned HTTP 200 with matching content.",
                    'evidence' => "GET {$url}\nHTTP {$status}\nFirst 300 bytes:\n".mb_substr($body, 0, 300),
                    'recommendation' => 'Block public access to this path at the web server, and ensure only the application\'s public/ directory is served as the web root.',
                ]);
            }
        }

        $counts = $recorder->persist();
        $scan->command = "GET on ".count(self::PATHS)." well-known sensitive paths under {$base}";
        $scan->raw_output = implode("\n\n", $transcript);
        $scan->summary = [
            'paths_tested' => count($tested),
            'exposed' => $exposed,
            'results' => $tested,
            'by_severity' => $counts,
        ];
    }
}
