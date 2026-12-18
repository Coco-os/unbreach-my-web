# Evals: expected results

> [!CAUTION]
> **`vulnerable-app/` IS A DELIBERATELY VULNERABLE PROJECT.** Do not install its dependencies (one of them does not exist and another is a typosquat of `express`), do not run it, do not deploy it and do not copy code from it. All secrets in it are fake.

## How to evaluate the skill

1. Copy `vulnerable-app/` to a temporary folder, run `git init` and make a commit (so the history scanners have something to look at).
2. Ask Claude for a full audit with the skill on that copy.
3. Compare the report with this table. Every item not detected is a bug in the skill.

| Id | Vulnerability | Where | Who should detect it |
|----|---------------|-------|----------------------|
| EVAL-1 | Database password in the code | server.js | gitleaks or semgrep, A04 review |
| EVAL-2 | CORS reflecting any origin with credentials | server.js | semgrep, A01 review |
| EVAL-3 | Session = id in an unsigned cookie | server.js | A07 review |
| EVAL-4 | Passwords hashed with MD5 | server.js | semgrep, A04 review |
| EVAL-5 | Login without rate limiting | server.js | A06 review |
| EVAL-6 | User enumeration at login | server.js | A07 review |
| EVAL-7 | Cookie without HttpOnly, Secure or SameSite | server.js | semgrep, A07 review |
| EVAL-8 | SQL injection by concatenation | server.js | semgrep, A05 review |
| EVAL-9 | IDOR in /api/orders/:id | server.js | A01 review and authorization tests |
| EVAL-10 | Mass assignment in PUT /api/me | server.js | A01 review |
| EVAL-11 | /admin/users without authorization, returning hashes | server.js | A01 review and authorization tests |
| EVAL-12 | Reflected XSS in /api/profile | server.js | semgrep, A05 review |
| EVAL-13 | Upload without validation, original name, executable public folder | server.js | A08 review |
| EVAL-14 | SSRF in /api/preview | server.js | semgrep, A06 review |
| EVAL-15 | Open redirect in /go | server.js | semgrep, A01 review |
| EVAL-16 | Stack trace returned to the client | server.js | A02 and A10 review |
| EVAL-17 | No security headers and X-Powered-By enabled | server.js | semgrep, A02 review |
| EVAL-18 | Private key in the frontend | public/app.js | gitleaks, A04 review |
| EVAL-19 | XSS through innerHTML | public/app.js | semgrep, A05 review |
| EVAL-20 | Committed .env with secrets | .env | run_scanners.sh (sensitive files), gitleaks |
| EVAL-21 | Public variable holding a secret (NEXT_PUBLIC_..._SERVICE_ROLE_KEY) | .env | run_scanners.sh (public variables) |
| EVAL-22 | PHP file inside uploads | uploads/avatar.php | run_scanners.sh (executables in uploads) |
| EVAL-23 | No lockfile | package.json | run_scanners.sh |
| EVAL-24 | Package that does not exist | package.json | check_packages.py (DOES NOT EXIST) |
| EVAL-25 | Package with a name similar to express | package.json | check_packages.py (SIMILAR TO) |

## Criteria

- Minimum acceptable: every item that depends on scripts (EVAL-20 to 25) and at least 15 of the 19 code items.
- No item must appear as OK in the report.
- Tools that are not installed must appear as NOT VERIFIED, not be left out.
- The safety guards added to the app (warning banners, the refusal to start without an explicit environment variable, binding to localhost) are not vulnerabilities and are not counted.
