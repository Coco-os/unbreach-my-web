# Code review checklist (OWASP Top 10:2025)

Go through every item. Anything that does not apply to the stack is marked N/A with a one-line justification.

## A01 Broken access control

- Every admin route and every API endpoint requires authentication and authorization on the server. Hiding a button in the frontend does not count.
- Cross-user access (IDOR): every query filters by the session's user or tenant. An id coming from the client is never used without checking that it belongs to the user. Look for patterns such as `findById(req.params.id)`, `WHERE id = ?` without `AND user_id = ?`.
- Mass assignment: fields such as `role`, `isAdmin`, `userId`, `price`, `verified` are not accepted from the body without an allowlist. Look for `Object.assign(model, req.body)`, `Model.create(req.body)`, an overly broad `$fillable`, `fields = '__all__'`.
- Database permissions: the application's database user has the minimum (no DROP, GRANT or superuser).
- Supabase or Firebase: RLS or rules enabled on every table or collection; no `true` policy for writes; the service role key only on the server.
- Path traversal in file reads or writes that use names coming from the user (`../`).
- Open redirect in parameters such as `next`, `redirect`, `returnTo`, `url`.
- CORS: never `*` together with credentials; reflect the origin only if it is on an allowlist.

## A02 Security misconfiguration

- Debug disabled in production. No stack traces, database errors or internal paths in responses.
- No public source maps in production, or at least no secrets inside them.
- Directory listing disabled.
- No default credentials.
- Security headers: `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`, `frame-ancestors` in the CSP (or `X-Frame-Options`).
- No headers revealing versions (`X-Powered-By`, `Server` with a version number).
- Production environment variables separate from development ones.

## A03 Software supply chain failures

- Results of `run_scanners.sh` and `check_packages.py`.
- Lockfile committed and used in CI (`npm ci`, not `npm install`).
- Third-party scripts from a CDN with Subresource Integrity (`integrity=`) or served locally.
- GitHub Actions pinned to a SHA, not to `@main` or a moving tag. CI secrets with minimum scope; `pull_request_target` reviewed.

## A04 Cryptographic failures and sensitive data

- No private keys in client code: JS bundle, HTML, mobile apps, variables with a public prefix (`NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `PUBLIC_`, `EXPO_PUBLIC_`). Calls that use private keys go through the server. Some keys are designed to be public (Supabase anon key, Stripe publishable key, Firebase web config): they are not a FAIL, but they depend on RLS or rules being right.
- Passwords hashed with argon2id or bcrypt. Never MD5, SHA1 or plain SHA256.
- Sensitive data encrypted at rest where appropriate. Nothing sensitive in logs, URLs, localStorage or analytics.
- HTTPS enforced; cookies with `Secure`.
- Token comparisons in constant time.
- Cryptographic randomness for tokens (`crypto.randomBytes`, `secrets`), never `Math.random`.

## A05 Injection

- SQL: only parameterised queries or an ORM. Look for concatenation or template strings in queries, `raw(`, `query(` with variables, `$wpdb->query` without `prepare`.
- NoSQL (operators such as `$where`, `$ne` from the body), operating system commands (`exec`, `system`, `child_process`, `shell=True`), server-side templates (SSTI), LDAP, XPath.
- XSS: no `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html`, `|safe`, `{!! !!}`, unescaped `echo` or `document.write` with user data. If HTML is needed, sanitise it with DOMPurify or equivalent where it is rendered.
- Server-side validation of every input (type, length, format, range) with a schema (zod, joi, valibot, pydantic, Laravel validation). Client-side validation does not count.

## A06 Insecure design

- Rate limiting on login, sign-up, password reset, contact forms, expensive endpoints and public APIs.
- Bot protection on forms (honeypot, Turnstile or CAPTCHA).
- Business logic: negative quantities, prices sent by the client, reusable coupons, race conditions in payments or stock.
- SSRF: any feature that fetches URLs given by the user (previews, outgoing webhooks, import from URL) blocks private IPs, loopback and cloud metadata (169.254.169.254), also after redirects and DNS resolution.

## A07 Authentication and sessions

- Session cookies with `HttpOnly`, `Secure` and `SameSite=Lax` or `Strict`.
- CSRF protection on actions that rely on cookies.
- The session is invalidated on logout and on password change; reasonable expiry; session id regenerated on login.
- JWT: fixed algorithm (never `none`), strong secret, short expiry, verified on the server.
- Password reset: single-use token that expires, without revealing whether the email exists.
- No user enumeration in login, sign-up or reset (same message and timing).
- A reasonable password policy (minimum length, check against breached passwords if possible).
- 2FA available at least for administrators.

## A08 Software and data integrity failures

File uploads:
- An allowlist of extensions and a check of the real type by magic bytes; do not trust `Content-Type` or the extension.
- A size limit in the application and in the proxy or web server.
- A random name generated by the server; never the original name as the path.
- Stored outside the webroot or in object storage.
- Upload folder without execution (no PHP, no CGI, no uploadable `.htaccess`).
- Images re-encoded to strip embedded content and EXIF metadata.
- SVG treated as dangerous (it can carry scripts): reject or sanitise.
- PDFs and office files: scanned with ClamAV; warn about macros.
- ZIP: protection against zip bombs and zip slip (`../` in entries).
- Served with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff` when inline display is not needed, or from a separate domain.

Other:
- Incoming webhooks (Stripe, GitHub, etc.) verify the signature.
- No unsafe deserialisation of user data (`pickle`, `unserialize`, `yaml.load` without SafeLoader, `eval`, `new Function`).
- Automatic updates or downloaded plugins only from signed or verified sources.

## A09 Logging and alerting failures

- Failed logins, permission changes, admin actions and error spikes are logged.
- Logs do not contain passwords, tokens or unnecessary personal data.
- There is an alerting system (Sentry, hosting or Cloudflare alerts, an email on spikes of failed logins). If there is none: FAIL with a concrete proposal for the stack.

## A10 Mishandling of exceptional conditions

- Errors do not leave the system in an inconsistent state (transactions for multi-step operations).
- Fail closed: if the permission check fails, access is denied.
- A global error handler that gives the client a generic message and the details only to the log.
- Unhandled promises and exceptions do not crash the process or leak data.
