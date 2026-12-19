# Unbreach my web

A full pre-deploy security audit for your own or a client's website. It is a skill for Claude.

> Recommended soundtrack while auditing: [Toni Braxton - Unbreak My Heart](https://www.youtube.com/watch?v=p2Rch6WvPJE&list=RDp2Rch6WvPJE&start_radio=1).

> [!CAUTION]
> **`evals/vulnerable-app/` IS DELIBERATELY VULNERABLE.** It exists only to test that the skill finds the bugs planted in it. **Do not install its dependencies, do not run it, do not deploy it and do not copy code from it.** Its `package.json` lists a package that does not exist and another with a typosquatted name on purpose. All secrets in it are fake.

## What it does

1. Context: stack, domains and the data the site handles.
2. Deterministic scanners in parallel: secrets (gitleaks, trufflehog), dependencies (osv-scanner and native auditors), static analysis (semgrep with offline custom rules and, when there is network access, the official rulesets), sensitive files, malware and executables in upload folders.
3. Package verification on npm, PyPI and Packagist: that each package exists, its age, install scripts and typosquatting.
4. Code review with the OWASP Top 10:2025 checklist, plus WordPress and GDPR when they apply.
5. Passive live checks: headers, redirects, exposed files, source maps, DNS, email and TLS.
6. Cross-user authorization tests and admin route tests.
7. A list of manual tasks: rotate keys, 2FA, backups, alerts.
8. A report with a status and evidence for every item. Nothing is marked OK without evidence.

## Installation

Copy this folder (or the packaged `.skill` file from the releases, when there is one) into your Claude skills. In Claude Code, that means placing it under `~/.claude/skills/unbreach-my-web/`. Then ask Claude for a security audit of your project.

The report is written in the language you write in.

## Structure

```
SKILL.md                    instructions for Claude
scripts/run_scanners.sh     scanners in parallel
scripts/check_packages.py   dependency verification (standard library only)
scripts/check_live.sh       passive checks on the deployed domain
rules/ubmw.yml              custom semgrep rules (JS/TS, PHP, Python)
references/                 OWASP checklist, WordPress, GDPR, authorization tests, manual tasks
assets/report-template.md   report template
evals/                      DELIBERATELY VULNERABLE app with 25 planted flaws and expected results
```

## Recommended tools

None is mandatory: missing ones show up as NOT VERIFIED in the report.

gitleaks, trufflehog, osv-scanner, semgrep, clamav (clamscan), testssl.sh, dig, docker (for ZAP baseline) and, for WordPress, wpscan.

## Running the scripts by hand

```bash
bash scripts/run_scanners.sh /path/to/project
python3 scripts/check_packages.py /path/to/project
bash scripts/check_live.sh https://your-domain
```

## Limits

Only for your own systems or systems you are authorized to test. The audit reduces risk; it does not remove it, and it does not replace a professional penetration test for critical projects.

## Testing the skill

Audit a copy of `evals/vulnerable-app/` and compare the report with `evals/expected.md`. Remember: `vulnerable-app` is vulnerable on purpose. Do not install, run or deploy it.

## Contributing

Contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
