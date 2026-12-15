<?php

namespace App\Services\Assessment;

use App\Exceptions\ScopeViolation;
use App\Models\Target;
use App\Models\TargetCredential;
use App\Services\ScopeGuard;
use GuzzleHttp\Cookie\CookieJar;
use GuzzleHttp\Cookie\SetCookie;
use Illuminate\Http\Client\ConnectionException;
use Illuminate\Http\Client\Response;
use Illuminate\Support\Facades\Http;

/**
 * HTTP client used by the security checks.
 *
 *  - Every request is checked by the ScopeGuard first (throws ScopeViolation otherwise).
 *  - Keeps its own cookie jar, so one probe = one browser session (guest, staff, admin...).
 *  - Never follows redirects automatically, so redirects can be inspected.
 *  - Records a transcript of every request/response as evidence, with cookie values
 *    shortened and passwords masked.
 */
class HttpProbe
{
    public CookieJar $jar;

    /** @var string[] */
    public array $transcript = [];

    public int $requests = 0;

    public function __construct(
        private ScopeGuard $guard,
        private Target $target,
        public string $identity = 'guest',
    ) {
        $this->jar = new CookieJar;
    }

    public function url(string $pathOrUrl): string
    {
        if (preg_match('#^https?://#i', $pathOrUrl)) {
            return $pathOrUrl;
        }

        return rtrim($this->target->base_url, '/').'/'.ltrim($pathOrUrl, '/');
    }

    public function inScope(string $pathOrUrl): bool
    {
        return $this->guard->checkUrl($this->