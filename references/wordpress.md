# WordPress

- Core, themes and plugins up to date. Delete (not just deactivate) the ones that are not used.
- Plugins and themes only from the official repository or verified vendors. Never "nulled" versions: they are the most common way malware gets in.
- `wpscan --url <staging> --enumerate vp,vt,u` with an API token to see known vulnerabilities.
- `wp-config.php`: `define('DISALLOW_FILE_EDIT', true);`, unique keys and salts, `WP_DEBUG` set to false in production, permissions 400 or 440, outside the webroot if the hosting allows it.
- `xmlrpc.php` disabled if not used (Jetpack and some apps need it: ask).
- User enumeration blocked: `/?author=1` and `/wp-json/wp/v2/users` must not reveal logins.
- No user called `admin`; administrators with 2FA.
- Login attempt limits (plugin, or at server or Cloudflare level).
- `wp-content/uploads` without PHP execution (a rule in `.htaccess` or in the nginx configuration).
- A table prefix other than `wp_` on new installations (minor measure, not a blocker).
- Custom queries with `$wpdb->prepare`; output with `esc_html`, `esc_attr`, `esc_url`, `wp_kses`; nonces (`wp_verify_nonce`) and `current_user_can` on admin and AJAX actions.
- Backups of files and database off the server.
