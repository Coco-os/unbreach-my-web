# Manual tasks

None of these is solved by changing code. They go into the report with status MANUAL. If the user wants to do them right away, guide them one step at a time.

## Rotate leaked keys

Removing a key from git history does not undo the leak: if it was ever published, it is compromised. For each key:
1. Create the new key in the provider's dashboard.
2. Put it in the hosting's environment variables and deploy.
3. Revoke the old one.
4. Check that the old one no longer works.
5. Check the provider's dashboard for unrecognised use while it was exposed.

Cleaning the history (`git filter-repo`) is optional and comes afterwards; it does not replace rotation.

## Enable 2FA

On: hosting, domain registrar, DNS or Cloudflare, GitHub or GitLab, the domain's email, the site's admin panel, the payment gateway and any service whose API keys the site uses. Prefer an authenticator app or a hardware key over SMS. Store the recovery codes.

## Backups

Automatic, off the server, encrypted, kept for several days, and with a tested restore. A backup that has never been restored is not verified.

## Alerts

Set up monitoring (errors, site down, spikes of failed logins, certificate about to expire) and confirm that a test alert arrives.

## Maintenance

- Dependabot or Renovate enabled on the repository.
- Review who has access to hosting, repository, database and dashboards; remove anyone who should no longer have it.
- Production environment variables reviewed in the hosting dashboard.
- A written incident response plan: who to notify, how to put the site in maintenance mode, where the backups are.
