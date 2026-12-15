<?php

namespace App\Services\Recon;

use App\Exceptions\ScopeViolation;
use App\Models\Scan;
use App\Models\Target;
use App\Services\ScopeGuard;
use DOMDocument;
use DOMXPath;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * Unauthenticated HTTP reconnaissance:
 *  - fingerprints the technology stack from headers, cookies and markup
 *  - discovers endpoints from links, forms, robots.txt, sitemap.xml and
 *    client-side route lists (Laravel Ziggy) embedded in pages
 *
 * Only GET requests are sent, only to in-scope URLs on the target's origin,
 * and at most `secassess.http.max_pages` pages. Forms are recorded, never submitted.
 */
class HttpRecon
{
    private array $endpoints = [];
    private array $technologies = [];
    private array $observations = [];
    private array $pages = [];
    private array $transcript = [];
    private array $blocked = [];

    public function __construct(private ScopeGuard $guard)
    {
    }

    public function run(Scan $scan, Target $target, array $options): void
    {
        $base = rtrim($target->base_url, '/');
        $check = $this->guard->checkUrl($target, $base.'/');
        if (! $check['allowed']) {
            throw new ScopeViolation($check['reason']);
        }

        $origin = $this->origin($base);
        $queue = [$base.'/', $base.'/robots.txt', $base.'/sitemap.xml'];
        $visited = [];
        $max = config('secassess.http.max_pages');

        while ($queue && count($visited) < $max) {
            $url = $this->normalize(array_shift($queue));
            if (isset($visited[$url])) {
                continue;
            }

            $decision = $this->guard->checkUrl($target, $url);
            if (! $decision['allowed']) {
                $this->blocked[$url] = $decision['reason'];
                continue;
            }
            $visited[$url] = true;

            $response = $this->fetch($url);
            if (! $response) {
                continue;
            }

            foreach ($this->analyse($url, $response, $origin, $target) as $next) {
                if (! isset($visited[$this->normalize($next)])) {
                    $queue[] = $next;
                }
            }
        }

        $this->persist($scan, $target);

        $scan->command = 'GET '.implode(', GET ', array_keys($visited));
        $scan->raw_output = implode("\n\n", $this->transcript);
        $scan->summary = [
            'pages' => $this->pages,
            'technologies' => array_values($this->technologies),
            'endpoint_count' => count($this->endpoints),
            'endpoints_in_scope' => count(array_filter($this->endpoints, fn ($e) => $e['in_scope'])),
            'endpoints_out_of_scope' => count(array_filter($this->endpoints, fn ($e) => ! $e['in_scope'])),
            'blocked_by_scope' => $this->blocked,
            'observations' => array_values(array_unique($this->observations)),
        ];
    }

    private function fetch(string $url): ?Response
    {
        try {
            $response = Http::withHeaders(['User-Agent' => config('secassess.http.user_agent')])
                ->withoutRedirecting()
                ->timeout(config('secassess.http.timeout'))
                ->get($url);
        } catch (ConnectionException $e) {
            $this->transcript[] = "GET {$url}\n!! connection failed: {$e->getMessage()}";
            $this->pages[] = ['url' => $url, 'status' => null, 'error' => 'Connection failed'];

            return null;
        }

        // Evidence transcript: status line + headers (cookie values shortened).
        $lines = ["GET {$url}", "HTTP {$response->status()} {$response->reason()}"];
        foreach ($response->headers() as $name => $values) {
            foreach ($values as $v) {
                if (strcasecmp($name, 'Set-Cookie') === 0) {
                    $v = preg_replace('/^([^=]+=)([^;]{12})[^;]*/', '$1$2…', $v);
                }
                $lines[] = "{$name}: {$v}";
            }
        }
        $this->transcript[] = implode("\n", $lines);

        return $response;
    }

    /** @return string[] URLs to crawl next */
    private function analyse(string $url, Response $response, string $origin, Target $target): array
    {
        $status = $response->status();
        $type = strtolower($response->header('Content-Type'));
        $body = $response->body();
        $path = parse_url($url, PHP_URL_PATH) ?: '/';
        $next = [];

        $page = ['url' => $url, 'status' => $status, 'content_type' => $type ?: null, 'bytes' => strlen($body)];
        $this->addEndpoint($target, $path, ['GET'], 'crawl', ['status' => $status]);

        $this->fingerprintHeaders($response);

        if ($status >= 300 && $status < 400 && ($loc = $response->header('Location'))) {
            $abs = $this->resolve($loc, $url);
            $page['redirect'] = $abs;
            if ($this->origin($abs) === $origin) {
                $next[] = $abs;
            }
        }

        if (str_ends_with($path, '/robots.txt') && $status === 200 && str_contains($type, 'text/plain')) {
            $this->transcript[] = "--- robots.txt ---\n".mb_substr($body, 0, 2000);
            foreach (preg_split('/\R/', $body) as $line) {
                if (preg_match('/^\s*(Allow|Disallow)\s*:\s*(\S+)/i', $line, $m) && $m[2] !== '/') {
                    $this->addEndpoint($target, $m[2], ['GET'], 'robots.txt');
                    $this->observations[] = "robots.txt lists path {$m[2]}";
                }
                if (preg_match('/^\s*Sitemap\s*:\s*(\S+)/i', $line, $m)) {
                    $next[] = $m[1];
                }
            }
        }

        if (str_ends_with($path, '/sitemap.xml') && $status === 200 && str_contains($body, '<urlset')) {
            preg_match_all('#<loc>\s*([^<]+)\s*</loc>#i', $body, $mm);
            foreach ($mm[1] as $loc) {
                if ($this->origin($loc) === $origin) {
                    $next[] = $loc;
                    $this->addEndpoint($target, parse_url($loc, PHP_URL_PATH) ?: '/', ['GET'], 'sitemap.xml');
                }
            }
        }

        if (str_contains($type, 'text/html') && $body !== '') {
            $page['title'] = preg_match('#<title[^>]*>(.*?)</title>#is', $body, $m) ? trim(html_entity_decode(strip_tags($m[1]))) : null;
            $next = array_merge($next, $this->parseHtml($body, $url, $origin, $target));
        }

        $this->pages[] = $page;

        return $next;
    }

    private function parseHtml(string $html, string $url, string $origin, Target $target): array
    {
        $next = [];

        $dom = new DOMDocument;
        libxml_use_internal_errors(true);
        $dom->loadHTML($html, LIBXML_NONET | LIBXML_NOERROR | LIBXML_NOWARNING);
        libxml_clear_errors();
        $xp = new DOMXPath($dom);

        foreach ($xp->query('//a[@href]') as $a) {
            $abs = $this->resolve($a->getAttribute('href'), $url);
            if ($this->origin($abs) === $origin) {
                $this->addEndpoint($target, parse_url($abs, PHP_URL_PATH) ?: '/', ['GET'], 'link');
                $next[] = $abs;
            }
        }

        foreach ($xp->query('//form') as $form) {
            $abs = $this->resolve($form->getAttribute('action') ?: $url, $url);
            if ($this->origin($abs) === $origin) {
                $fields = [];
                foreach ($xp->query('.//input[@name]|.//select[@name]|.//textarea[@name]', $form) as $input) {
                    $fields[] = $input->getAttribute('name');
                }
                $method = strtoupper($form->getAttribute('method') ?: 'GET');
                $this->addEndpoint($target, parse_url($abs, PHP_URL_PATH) ?: '/', [$method], 'form', ['fields' => $fields]);
            }
        }

        foreach ($xp->query('//script[@src]') as $s) {
            $src = $s->getAttribute('src');
            if (preg_match('#/build/assets/#', $src)) {
                $this->tech('Vite', null, "Built assets served from /build/assets ({$src})");
            }
            if (preg_match('#@vite/client|:5173/#', $src)) {
                $this->tech('Vite dev server', null, "Page loads {$src}");
                $this->observations[] = 'Page loads scripts from the Vite development server (development mode exposed).';
            }
        }

        foreach ($xp->query('//meta[@name="generator"]') as $meta) {
            $this->tech($meta->getAttribute('content'), null, 'meta generator tag');
        }

        // Inertia.js page object
        foreach ($xp->query('//*[@data-page]') as $el) {
            $page = json_decode($el->getAttribute('data-page'), true);
            if (is_array($page)) {
                $this->tech('Inertia.js', null, "data-page attribute (component \"{$page['component']}\")");
                if (! empty($page['version'])) {
                    $this->observations[] = "Inertia asset version exposed: {$page['version']}";
                }
                $propKeys = array_keys($page['props'] ?? []);
                if ($propKeys) {
                    $this->observations[] = 'Inertia page props sent to the browser on '.(parse_url($url, PHP_URL_PATH) ?: '/').': '.implode(', ', $propKeys);
                }
            }
        }

        // Laravel Ziggy: client-side copy of the server's named routes
        if (preg_match('/Ziggy\s*=\s*(\{.+?\})\s*;/s', $html, $m)) {
            $ziggy = json_decode($m[1], true);
            if (is_array($ziggy['routes'] ?? null)) {
                $routes = $ziggy['routes'];
                $this->tech('Ziggy (Laravel routes in JavaScript)', null, 'Ziggy route configuration embedded in page');
                $admin = 0;
                foreach ($routes as $name => $route) {
                    $uri = '/'.ltrim($route['uri'] ?? '', '/');
                    $methods = array_values(array_diff($route['methods'] ?? ['GET'], ['HEAD']));
                    $this->addEndpoint($target, $uri, $methods, 'ziggy', ['route_name' => $name, 'parameters' => $route['parameters'] ?? []]);
                    if (str_starts_with($uri, '/admin')) {
                        $admin++;
                    }
                }
                $where = parse_url($url, PHP_URL_PATH) ?: '/';
                $this->observations[] = sprintf(
                    'Page %s embeds the full route list (Ziggy): %d routes including %d /admin routes are visible to unauthenticated visitors.',
                    $where, count($routes), $admin,
                );
                $this->transcript[] = "--- Ziggy route list found on {$where} (".count($routes)." routes) ---\n"
                    .collect($routes)->map(fn ($r, $n) => str_pad(implode('|', array_diff($r['methods'] ?? [], ['HEAD'])), 18).' /'.ltrim($r['uri'], '/')."  ({$n})")->implode("\n");
            }
        }

        return $next;
    }

    private function fingerprintHeaders(Response $response): void
    {
        if ($server = $response->header('Server')) {
            $this->tech($server, null, 'Server header');
            if (preg_match('/\d/', $server)) {
                $this->observations[] = "Server header discloses software version: {$server}";
            }
        }
        if ($powered = $response->header('X-Powered-By')) {
            [$name, $ver] = array_pad(explode('/', $powered, 2), 2, null);
            $this->tech($name, $ver, "X-Powered-By: {$powered}");
            $this->observations[] = "X-Powered-By header discloses {$powered}";
        }
        if (str_contains(strtolower($response->header('Vary')), 'x-inertia')) {
            $this->tech('Inertia.js', null, 'Vary: X-Inertia header');
        }

        foreach ($response->headers()['Set-Cookie'] ?? $response->headers()['set-cookie'] ?? [] as $cookie) {
            $name = strtok($cookie, '=');
            if (preg_match('/^(laravel[_-]session|XSRF-TOKEN)$/i', $name)) {
                $this->tech('Laravel', null, "Cookie {$name}");
            }
            if (preg_match('/^PHPSESSID$/i', $name)) {
                $this->tech('PHP sessions', null, "Cookie {$name}");
            }
        }
    }

    private function tech(string $name, ?string $version, string $evidence): void
    {
        $key = strtolower($name);
        if (! isset($this->technologies[$key])) {
            $this->technologies[$key] = ['name' => $name, 'version' => $version, 'evidence' => []];
        }
        if ($version && ! $this->technologies[$key]['version']) {
            $this->technologies[$key]['version'] = $version;
        }
        if (! in_array($evidence, $this->technologies[$key]['evidence'], true) && count($this->technologies[$key]['evidence']) < 5) {
            $this->technologies[$key]['evidence'][] = $evidence;
        }
    }

    private function addEndpoint(Target $target, string $path, array $methods, string $source, array $extra = []): void
    {
        $path = '/'.ltrim(strtok($path, '?#') ?: '/', '/');
        $key = $path;

        if (! isset($this->endpoints[$key])) {
            $url = rtrim($target->base_url, '/').$path;
            $this->endpoints[$key] = [
                'path' => $path,
                'url' => $url,
                'methods' => [],
                'sources' => [],
                'in_scope' => $this->guard->checkUrl($target, $url)['allowed'],
            ];
        }

        $e = &$this->endpoints[$key];
        $e['methods'] = array_values(array_unique(array_merge($e['methods'], $methods)));
        $e['sources'] = array_values(array_unique(array_merge($e['sources'], [$source])));
        if (isset($extra['status'])) {
            $e['status'] = $extra['status'];
        }
        if (isset($extra['route_name'])) {
            $e['route_names'] = array_values(array_unique(array_merge($e['route_names'] ?? [], [$extra['route_name']])));
        }
        if (! empty($extra['parameters'])) {
            $e['parameters'] = $extra['parameters'];
        }
        if (! empty($extra['fields'])) {
            $e['form_fields'] = $extra['fields'];
        }
    }

    private function persist(Scan $scan, Target $target): void
    {
        ksort($this->endpoints);
        foreach ($this->endpoints as $e) {
            $target->assets()->create([
                'scan_id' => $scan->id,
                'type' => 'endpoint',
                'host' => $target->host(),
                'port' => $target->port(),
                'url' => mb_substr($e['path'], 0, 255),
                'state' => $e['in_scope'] ? 'in_scope' : 'out_of_scope',
                'service' => implode(',', $e['methods']),
                'data' => $e,
            ]);
        }

        foreach ($this->technologies as $t) {
            $target->assets()->create([
                'scan_id' => $scan->id,
                'type' => 'technology',
                'host' => $target->host(),
                'service' => mb_substr($t['name'], 0, 255),
                'version' => $t['version'],
                'data' => ['evidence' => $t['evidence']],
            ]);
        }
    }

    private function origin(string $url): string
    {
        $p = parse_url($url);
        $scheme = strtolower($p['scheme'] ?? 'http');
        $port = $p['port'] ?? ($scheme === 'https' ? 443 : 80);

        return $scheme.'://'.strtolower($p['host'] ?? '').':'.$port;
    }

    private function resolve(string $href, string $base): string
    {
        $href = trim($href);
        if ($href === '' || str_starts_with($href, '#') || preg_match('/^(mailto|tel|javascript|data):/i', $href)) {
            return $base;
        }
        if (preg_match('#^https?://#i', $href)) {
            return $href;
        }
        $b = parse_url($base);
        $root = $b['scheme'].'://'.$b['host'].(isset($b['port']) ? ':'.$b['port'] : '');
        if (str_starts_with($href, '//')) {
            return $b['scheme'].':'.$href;
        }
        if (str_starts_with($href, '/')) {
            return $root.$href;
        }
        $dir = rtrim(dirname($b['path'] ?? '/'), '/\\');

        return $root.$dir.'/'.$href;
    }

    private function normalize(string $url): string
    {
        return strtok($url, '#');
    }
}
