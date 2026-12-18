# Contributing

Thanks for wanting to help. Issues and pull requests are welcome.

## Ground rules

- Everything in the repository is in English. The skill itself answers users in their own language.
- No emojis in the skill, the report template or generated files.
- The skill must stay honest: nothing is marked OK without evidence, and a tool that did not run leaves its items as NOT VERIFIED.
- Scripts should keep working without network access where possible, and `check_packages.py` should keep using only the Python standard library.

## Good first contributions

- New semgrep rules in `rules/ubmw.yml` (with a planted case in `evals/vulnerable-app/` and a row in `evals/expected.md`).
- Checklist items for stacks that are not covered yet.
- More popular package names in `check_packages.py` for typosquatting detection.
- Bug reports with the command, the output and what you expected.

## Testing your change

1. Copy `evals/vulnerable-app/` to a temporary folder, run `git init` and commit.
2. Run the audit with the skill on that copy, or at least the scripts:
   ```bash
   bash scripts/run_scanners.sh /tmp/vulnerable-copy
   python3 scripts/check_packages.py /tmp/vulnerable-copy
   ```
3. Compare with `evals/expected.md`. A change must not make any planted flaw go undetected.

`evals/vulnerable-app/` is deliberately vulnerable. Do not install its dependencies, run it or deploy it, and do not add real secrets to it: every secret there must be obviously fake.

## Security issues in the skill itself

If you find a problem in the skill that could hurt the people who use it (for example a script that leaks secrets into its output), please open a private security advisory on GitHub instead of a public issue.

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
