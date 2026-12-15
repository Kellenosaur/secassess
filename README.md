# SecAssess: AI-Assisted Security Assessment Platform

Final project for the cybersecurity course. SecAssess combines existing security tools
(Nmap, DNS utilities, OWASP ZAP, curl-style HTTP checks) with AI to assess an
**authorized** web application. A human assessor must verify every finding before it
counts as a confirmed vulnerability.

**Assessed target:** Anvy's Hub (`../anvys-hub`), running locally at `http://127.0.0.1:8000`.

## Tech stack

- Laravel 12 (PHP 8.2) + MySQL (XAMPP)
- React 19 + Inertia.js 2 + Tailwind CSS 4
- Docker Desktop (runs Nmap in a container)
- Google Gemini API (or Groq), configured in `.env`

## Setup on a new computer

**You need:** PHP 8.2+, Composer, Node.js 20+, XAMPP (MySQL), Docker Desktop, Git.

### 1. Get both projects side by side

```bash
mkdir anvy && cd anvy
git clone -b feature-adjustments https://github.com/earljonas/anvys-hub.git   # the target
git clone https://github.com/Kellenosaur/secassess.git secassess             # the platform
```

### 2. Set up the target, Anvy's Hub (port 8000)

```bash
cd anvys-hub
composer config --unset cafile   # its composer.json points to a certificate on the original author's PC
composer install
npm install
cp .env.example .env          # set DB_DATABASE=anvys_hub (create it in phpMyAdmin first)
php artisan key:generate
php artisan migrate --seed
npm run build
php artisan serve --port=8000
```

Test accounts: `staff@anvys.com` / `Anvystaff@2026`, `admin@anvys.com` / `Anvyadmin@2026` (asks you to set up MFA on first login).

### 3. Set up SecAssess (port 8001), in a second terminal

```bash
cd secassess
composer install
npm install
cp .env.example .env          # create an empty "secassess" database in phpMyAdmin first
php artisan key:generate
php artisan migrate --seed    # creates test users + Anvy's Hub as the target
npm run build
php artisan serve --port=8001
```

### 4. Add your own AI key (optional, for the AI buttons)

Get a free key at https://aistudio.google.com → **Get API key**, and put it in `secassess/.env`:

```
GEMINI_API_KEY=your-key-here
```

Then run `php artisan config:clear`. **Never commit your `.env` file or share your key.**

### 5. Open it

- Start **Docker Desktop** (only needed for Nmap scans).
- Go to http://127.0.0.1:8001 and sign in with a test account below.

### Test accounts (synthetic)

| Email | Role | Can do |
|---|---|---|
| admin@secassess.test | admin | everything |
| assessor@secassess.test | assessor | manage targets, scans, verify findings |
| viewer@secassess.test | viewer | read-only (e.g. instructor) |

Password for all: `Assess!2026` (override with `SEED_PASSWORD` in `.env` before seeding).
In the local environment the seeder also creates a quick-login admin, `test@gmail.com` / `passwordtest`.

### Tests

```bash
php artisan test
```
Tests use an in-memory SQLite database, so they never touch your MySQL data.

## Modules and progress

| # | Module | Status |
|---|---|---|
| 01 | Target & scope management (targets, in/out-of-scope rules, authorization window, scope guard) | ✅ Done |
| 02 | Reconnaissance & scanning: Nmap (Docker), DNS (nslookup + resolver), HTTP fingerprinting & endpoint discovery | ✅ Done |
| 03 | Web application assessment: security config/HTTPS, exposed files, session, access control, information disclosure (5 categories) | ✅ Done |
| 04 | AI integration: scan interpretation + test recommendations, explanation + remediation, risk prioritization, executive summary (Gemini / Groq, secrets redacted) | ✅ Done |
| 05 | Findings verification & risk assessment (list, evidence, verify, severity) | ✅ Done |
| 06 | Dashboard & report generation (PDF report from a frozen snapshot of verified findings) | ✅ Done |
| | Audit trail of all testing activity | ✅ Done |

## Database design

| Table | Purpose |
|---|---|
| `users` | Platform users with role (admin / assessor / viewer) |
| `targets` | Authorized web applications + authorization details and testing window |
| `scope_rules` | In-scope / out-of-scope hosts, ports and URL paths per target |
| `scans` | Each tool run: command executed, raw output (evidence), parsed summary |
| `assets` | Discovered hosts, ports, services, endpoints, DNS records |
| `findings` | Vulnerabilities: category, severity, CVSS, evidence, remediation, verification status |
| `ai_analyses` | Every AI request (redacted prompt) and response, kept as evidence |
| `reports` | Generated assessment reports |
| `activity_logs` | Audit trail of who did what and when |

## Reconnaissance tools (feature 02)

| Tool | How it runs | Discovers |
|---|---|---|
| **Nmap** | `docker run --rm instrumentisto/nmap -sT -Pn -sV …` (TCP connect scan, XML output parsed) | Open ports, services, versions |
| **DNS** | System `nslookup` + PHP resolver (includes hosts file) | A/AAAA/CNAME/MX/NS/TXT/PTR records |
| **HTTP recon** | GET-only crawler (max 15 pages, same origin, in scope) | Tech stack (headers, cookies, markup), pages, forms, robots.txt/sitemap.xml paths, Laravel Ziggy route list |

- Ports to scan are derived from scope rules: with a port allow-list, only those ports are scanned; out-of-scope ports are always excluded.
- Local targets (`127.0.0.1`) are reached from the Nmap container via `host.docker.internal`.
- Commands are executed as argument arrays (no shell), and custom port input is validated, so no command injection.
- Every scan stores the exact command and raw output (downloadable as evidence) plus parsed results.
- Config: `config/secassess.php` (`NMAP_MODE=native` to use an installed Nmap instead of Docker).

## Security checks (feature 03)

Each check turns tool output into **findings** with a severity, evidence (the exact
request/response), an OWASP/CWE reference and a remediation. Findings start as
`pending` and only count as vulnerabilities once an assessor confirms them. Re-running
a check updates existing findings (matched by fingerprint) without creating duplicates
and without overwriting a verification decision.

| Check | Category | What it tests |
|---|---|---|
| Security configuration & HTTPS | `security_config` | HTTPS/HSTS, CSP, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, debug-mode error pages |
| Exposed files & directories | `exposed_files` | `.env`, `.git`, logs, backups, `composer.json`, phpinfo — flagged only when the body matches the file's signature (no false positives from the SPA 404 page) |
| Session management | `session` | Cookie Secure/HttpOnly/SameSite flags, session-id rotation on login (fixation), logout invalidation |
| Access control | `access_control` | Compares what anonymous / staff / admin can reach; flags unauthenticated or staff access to admin-only pages |
| Information disclosure | `info_disclosure` | Exposed client-side route map (Ziggy), version headers, directory listings |

Authenticated checks (session, access control) log in using **test accounts** stored
per target. Passwords are encrypted at rest (`encrypted` cast), hidden from API
responses, and never sent to AI services. Accounts that use MFA prompt for a one-time
code at scan time. The scope guard still applies to every request a check makes.

## AI functions (feature 04)

Configure in `.env`: `AI_PROVIDER=gemini` + `GEMINI_API_KEY=…` (or `AI_PROVIDER=groq` + `GROQ_API_KEY=…`).

| Function | Where | Result |
|---|---|---|
| Interpret scan results & recommend tests | Scan page → **Analyze with AI** | Plain-language summary, observations, next tests; suggested findings added as **pending** (source `ai`) |
| Explain vulnerability & suggest remediation | Finding page → **Explain with AI** | Explanation, attack scenario, impact, suggested severity, fix steps, code example, how to verify |
| Prioritize risks | Findings page → **Prioritize with AI** | Overall risk + fix-first ranking (`ai_priority`) |
| Executive summary | Reports → **Generate report** | Summary of confirmed findings for the PDF report |

Every request goes through `App\Services\Ai\Redactor` (removes test-account credentials,
cookie/session values, tokens, key=value secrets, JWTs and emails) and is logged with the
redacted prompt and raw response under **AI analysis**. AI output never confirms a
vulnerability by itself.

## Reports (feature 06)

**Reports → Generate report** builds a PDF (cover, executive summary, scope, methodology
with OWASP WSTG/PTES phases, findings with evidence and remediation, scan log, AI-usage
appendix) from a frozen snapshot of **confirmed findings only**.

## Ethical safeguards built in

- Every scan must pass the **ScopeGuard** (`app/Services/ScopeGuard.php`): target active,
  inside the authorization window, host/port/path in scope. Out-of-scope rules always win.
- AI suggestions are stored as `pending` and only become `confirmed` after an assessor verifies them.
- Secrets are redacted before any data is sent to an AI provider (upcoming milestone).
- All activity is logged with user, time and IP.
