---
name: "unbreach-my-web"
description: "Full pre-deploy security audit of your own or a client's website: deterministic scanners, OWASP code review, live checks, authorization tests and a list of manual tasks."
---

# Unbreach my web

Pre-deploy security audit. The goal is to reduce risk as much as possible and to keep an honest record of what was checked, what was not, and what a person has to do.

## Structure of this skill

- `scripts/run_scanners.sh`: runs every available deterministic scanner and saves the outputs.
- `scripts/check_packages.py`: checks each dependency against the official registries: that it exists, its age, its install scripts and how close its name is to popular packages.
- `scripts/check_live.sh`: passive checks on a deployed domain (headers, TLS, exposed files, source maps, DNS).
- `rules/ubmw.yml`: custom semgrep rules (JS/TS, PHP, Python) that work offline. `run_scanners.sh` always applies them and, when there is network access, adds the official rulesets from the semgrep registry.
- `references/checklist.md`: code review checklist organised by OWASP Top 10:2025 category.
- `references/wordpress.md`, `references/gdpr.md`: read only if they apply.
- `references/manual-tasks.md`: tasks only a person can do.
- `references/authz-tests.md`: how to prove that cross-user access fails.
- `assets/report-template.md`: template for the final report.
- `evals/`: a project with planted vulnerabilities to check that the skill finds them. It is deliberately vulnerable. Never audit `evals/` as if it were the user's project, never install its dependencies, never run or deploy it.

Paths are relative to this skill's folder. Run the scripts by passing the project path as an argument; do not copy them into the project.

## Rules that are never broken

1. **Authorized systems only.** Audit the user's code and deployments that belong to the user or to clients who have given permission. Live checks go against staging or the user's own domain, never against third parties. If it is not clear that the domain belongs to the user, ask.
2. **Nothing is marked OK without evidence.** Every item carries evidence (command and summarised output, or file and line). If a tool did not run, the item stays NOT VERIFIED.
3. **LLM review does not replace the scanners.** Phase 1 always runs. Reading the code complements it.
4. **Never invent packages, versions or CVEs.** Every fact about dependencies comes from a command or a registry.
5. **Never print secrets.** Show the type, file, commit and at most the last 4 characters.
6. **No fixes without permission.** Report first; then fixes grouped by priority once the user confirms. After each fix, repeat the check that found the problem.
7. **Step by step for operational work.** When the user has to do something themselves (rotate keys, DNS, dashboards, 2FA), guide them one step at a time.
8. **Second pass.** Before closing, review the full diff of the fixes looking for regressions.
9. **No emojis** in the report or in generated files.

## Language

This repository is written in English, but the report and the conversation follow the user. Write the report in the language the user writes in. Ask which language they want only when they write in a lingua franca (for example English), since the report may be meant for a client who reads another language. Status labels (OK, FAIL, PARTIAL, NOT VERIFIED, MANUAL, N/A) may be translated, as long as they are used consistently.

## Statuses

OK (with evidence) · FAIL (critical, high, medium or low) · PARTIAL (say what is missing) · NOT VERIFIED (say why and how to verify it) · MANUAL (human action) · N/A (justify).

## Phase 0: Context

Find out and write down: stack (language, framework, package manager, database, ORM, auth, hosting, CDN, CMS), whether there is git history, staging and production URLs (and that they belong to the user or the client), and what personal or sensitive data the site handles.

Check the tools: `which gitleaks trufflehog osv-scanner semgrep clamscan testssl.sh wpscan docker dig`. Offer to install the missing ones. Any that cannot be installed leave their items as NOT VERIFIED.

## Phase 1: Scanners

```bash
bash <skill>/scripts/run_scanners.sh <project> [output_folder]
```

Runs the scanners in parallel; with `SERIAL=1` it runs them one by one for debugging. By default it writes to `<project>/security-audit/` (make sure that folder is in `.gitignore`). Read `summary.txt`: it says which tool ran, which did not and why. If `semgrep (registry)` shows NOT VERIFIED, only the local rules were applied: say so in the report. Local rules find patterns, not absences (rate limiting, missing authorization, IDOR): those come from Phase 3 and Phase 5. Then read each output and move the findings into the report table. False positives are marked as such with a justification, never deleted.

If the project has a non-standard uploads folder, pass it with `UPLOAD_DIRS="path1 path2"` before the command.

## Phase 2: Packages

```bash
python3 <skill>/scripts/check_packages.py <project>
```

Reviews `package.json`, `requirements*.txt` and `composer.json`, querying the registries in parallel. Exits with code 1 if there is any FAIL. With `--json <file>` it saves the details. Any package flagged as DOES NOT EXIST, VERY NEW, SIMILAR TO or with install scripts is reviewed by hand with the user. A package that does not exist is a critical FAIL (it may be a hallucination that someone else registers with malware).

## Phase 3: Code review

Read `references/checklist.md` and go through every item. If the project is WordPress, also read `references/wordpress.md`. If the site handles personal data of users in the EU, read `references/gdpr.md`.

For each FAIL: file, line, why it is exploitable, severity and proposed fix.

## Phase 4: Live checks

Only on domains confirmed to belong to the user or the client.

```bash
bash <skill>/scripts/check_live.sh https://<domain>
```

Optional and only against staging: passive scan with `docker run -t zaproxy/zap-stable zap-baseline.py -t https://<staging>`. Never run active scans against production without explicit permission. Also recommend Mozilla Observatory and SSL Labs.

## Phase 5: Authorization tests

Read `references/authz-tests.md`. Claiming that cross-user access is impossible requires tests, not just reading the code.

## Phase 6: Manual tasks

Read `references/manual-tasks.md` and include the ones that apply in the report, with status MANUAL.

## Phase 7: Report

Copy `assets/report-template.md` to `<project>/security-audit/REPORT.md` and fill it in. While there is any critical or high FAIL, the recommendation is not to deploy.

Then ask which fixes to apply, starting with the blockers. After applying them: repeat the affected checks, do a second pass over the diff, update the report.

## Testing the skill itself

To validate changes to the skill, audit a copy of `evals/vulnerable-app/` and compare the result with `evals/expected.md`. Every planted vulnerability that is not detected is a bug in the skill that must be fixed.
