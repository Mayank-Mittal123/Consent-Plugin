=== ConsentGuard — GDPR & CCPA Cookie Consent ===
Contributors: consentguard
Tags: gdpr, ccpa, cookie consent, google consent mode, wp consent api, privacy
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.0.6
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Complete GDPR & CCPA cookie consent plugin with granular categories, prior script blocking, Google Consent Mode v2, WP Consent API compatibility, and an anonymized consent audit log.

== Description ==

ConsentGuard gives WordPress sites a lightweight, self-hosted consent management platform with zero third-party SaaS dependencies.

= Key Features =

* **Full GDPR & CCPA Compliance**: Supports GDPR opt-in, CCPA opt-out ("Do Not Sell or Share My Personal Information"), or Dual GDPR + CCPA mode.
* **Granular Consent Categories**: Necessary (always active), Preferences, Analytics, and Marketing with customizable titles and descriptions.
* **Prior Script & Iframe Blocking**: Automatically blocks matching enqueued scripts and inline/HTML `<script>` or `<iframe>` tags until consent is granted, then executes them seamlessly without requiring a page reload.
* **Google Consent Mode v2**: Emits default consent signals early in `<head>` (`ad_storage`, `ad_user_data`, `ad_personalization`, `analytics_storage`, `functionality_storage`, `personalization_storage`, `security_storage`) and dynamically pushes updates via `gtag('consent', 'update', ...)` and `dataLayer`.
* **WP Consent API Compatibility**: Automatically registers with the official WP Consent API plugin and synchronizes consent states in real time.
* **Consent Audit Log**: Stores anonymized, tamper-evident consent records (salted SHA-256 IP hash, consent UUID, version, categories, action, timestamp) in a dedicated database table with admin filtering, CSV export, and automatic retention cleanup.
* **Customizable UI & Shortcodes**: Configure layout position, colors, copy, privacy policy link, floating reopen trigger, and embed `[consent_guard_settings]` or `[consent_guard_do_not_sell]` anywhere on your site.

== Installation ==

1. Upload `consent-guard.zip` via **Plugins > Add New > Upload Plugin** in your WordPress admin dashboard, or extract the `consent-guard` folder into `/wp-content/plugins/`.
2. Activate **ConsentGuard** through the **Plugins** menu.
3. Navigate to **ConsentGuard** in the WordPress admin sidebar to customize your banner, script blocking rules, and integrations.

== Shortcodes ==

* `[consent_guard_settings label="Cookie Settings"]` — Renders a button/link that reopens the consent preferences modal.
* `[consent_guard_do_not_sell label="Do Not Sell or Share My Personal Information"]` — Renders a CCPA opt-out button that opens preferences or triggers instant marketing opt-out.
* `[consent_guard_status]` — Displays the visitor's current consent ID and active categories (useful on Privacy Policy pages).

== Frequently Asked Questions ==

= How do I manually tag a custom script for consent blocking? =

Add `type="text/plain"` and `data-consent-category="analytics"` (or `preferences` / `marketing`) to any `<script>` tag. ConsentGuard will automatically execute it as soon as the visitor consents to that category.

= Does ConsentGuard store raw visitor IP addresses? =

No. Before saving any record to the consent audit log, ConsentGuard hashes the visitor IP with a site-specific cryptographic salt (`SHA-256`) so records remain verifiable without storing raw PII.

== Changelog ==

= 1.0.6 =
* Security hardening: prevent PHP 8+ TypeError DoS from malformed array cookies and POST settings inputs, add `Sec-Fetch-Site: cross-site` rejection and fixed-window rate limiting on the REST audit log endpoint, return proper HTTP 403/405/500 error status codes, and re-validate CSS hex colors on output.
* Bug fixes: fixed "Restore Defaults" on the Script Blocking tab failing to persist, fixed prior script-blocking bypass on multi-tag `script_loader_tag` outputs and unquoted `src`/`type` attributes for `<script>` and `<iframe>` tags, fixed sequential external/inline script unblocking execution order, stopped premature Google Consent Mode v2 `update` calls before explicit consent, added `wp_consent_type` / `wp_consent_type_defined` WP Consent API signaling, hid shortcodes when the plugin is disabled, added modal keyboard focus trapping, added `DELETE FROM` fallback for `TRUNCATE TABLE`, added PHP 8.4 `fputcsv()` compatibility, removed the 100-site Multisite cap (`number => 0`), and fixed mobile banner padding CSS specificity.

= 1.0.5 =
* Security hardening: prevent IP header spoofing on REST rate limiting, reject malformed/null Origin and Referer headers, enforce POST for destructive admin actions, tighten REST parameter validation, escape inline JSON against script-tag breakout, and strengthen CSV formula-injection escaping.
* Bug fixes: restored Customize button in the consent banner and Appearance settings, restored Floating Reopen Button admin settings and frontend rendering, fixed cookie name case-sanitization consistency, fixed PCRE null-return safety and `data-src`/`data-type` regex collisions in the script/iframe blocker, stopped revoked iframes from playing in the background, added `gpc_opt_out` and `withdraw` to log summary statistics, deferred module initialization to `init` for WordPress 6.7+ translation compliance, and added Multisite activation/deactivation/uninstall support.

= 1.0.0 =
* Initial release with GDPR/CCPA modes, granular categories, prior script/iframe blocker, Google Consent Mode v2, WP Consent API compatibility, admin customization UI, and anonymized consent audit log.
