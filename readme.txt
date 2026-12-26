=== ConsentGuard — GDPR & CCPA Cookie Consent ===
Contributors: mayankmittal123
Tags: gdpr, ccpa, cookie consent, google consent mode, wp consent api, privacy
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.0.8
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Complete GDPR & CCPA cookie consent plugin with granular categories, prior script blocking, Google Consent Mode v2, WP Consent API compatibility, and an anonymized consent audit log.

== Description ==

ConsentGuard gives WordPress sites a lightweight, self-hosted consent management platform with zero third-party SaaS dependencies.

Source & Issue Tracker: https://github.com/Mayank-Mittal123/Consent-Plugin

= Key Features =

* **Full GDPR & CCPA Compliance**: Supports GDPR opt-in, CCPA opt-out ("Do Not Sell or Share My Personal Information"), or Dual GDPR + CCPA mode, with consistent server- and client-side Global Privacy Control (GPC) enforcement.
* **Granular Consent Categories**: Necessary (always active), Preferences, Analytics, and Marketing with customizable titles and descriptions.
* **Prior Script & Iframe Blocking**: Uses an HTML-aware tokenizer to automatically block matching enqueued scripts and inline/HTML `<script>` or `<iframe>` tags (including both `src` and `srcdoc`, HTML-encoded URLs, and HTML fragments) until consent is granted, then executes them via a centralized dependency-ordered scheduler.
* **Google Consent Mode v2**: Emits default consent signals early in `<head>` (`ad_storage`, `ad_user_data`, `ad_personalization`, `analytics_storage`, `functionality_storage`, `personalization_storage`, `security_storage`) and dynamically pushes updates via `gtag('consent', 'update', ...)` and `dataLayer`.
* **WP Consent API Compatibility**: Automatically registers with the official WP Consent API plugin and synchronizes consent states in real time.
* **Consent Audit Log**: Stores anonymized, privacy-minimized, idempotent consent records (salted SHA-256 IP hash, consent UUID, unique event ID, validated policy version, categories, action, query-stripped page URL, timestamp) in a dedicated database table with admin filtering, keyset-paginated CSV export, legacy URL sanitization, and automatic retention cleanup.
* **Customizable UI & Shortcodes**: Configure layout position, colors, copy, privacy policy link, persistent floating Cookie Settings reopen button (enabled by default), and embed `[consent_guard_settings]`, `[consent_guard_do_not_sell]`, or `[consent_guard_status]` anywhere on your site.

== Installation ==

1. Upload `consent-guard-v1.0.8.zip` (which extracts into the stable `consent-guard/` plugin directory) via **Plugins > Add New > Upload Plugin** in your WordPress admin dashboard, or extract the `consent-guard` folder into `/wp-content/plugins/`.
2. Activate **ConsentGuard** through the **Plugins** menu.
3. Navigate to **ConsentGuard** in the WordPress admin sidebar to customize your banner, script blocking rules, and integrations.

== Shortcodes ==

* `[consent_guard_settings label="Cookie Settings"]` — Renders a button/link that reopens the consent preferences modal.
* `[consent_guard_do_not_sell label="Do Not Sell or Share My Personal Information"]` — Renders a CCPA opt-out button that opens preferences or triggers instant marketing opt-out.
* `[consent_guard_status]` — Displays the visitor's current consent ID and active categories (useful on Privacy Policy pages).

== Frequently Asked Questions ==

= How do I manually tag a custom script for consent blocking? =

Add `type="text/plain"` and `data-consent-category="analytics"` (or `preferences` / `marketing`) to any `<script>` tag. ConsentGuard will automatically execute it as soon as the visitor consents to that category — including elements added dynamically to the DOM after page load. For programmatic dynamic scripts, use `window.ConsentGuard.loadScript('analytics', 'https://...')` or `window.ConsentGuard.onConsent('marketing', callback)`.

= What are the script-blocking coverage boundaries? =

ConsentGuard's prior blocker gates WordPress-enqueued scripts, server-rendered `<script>` and `<iframe>` tags (both `src` and `srcdoc`), HTML fragments, and dynamically inserted elements carrying `data-consent-category` or registered via `window.ConsentGuard.loadScript()`. Third-party scripts dynamically injected at runtime by external tag managers (such as Google Tag Manager containers), standalone tracking `<img>` pixels, or unconfigured third-party domains should be governed via Google Consent Mode v2 triggers inside GTM or by adding custom rules in **ConsentGuard > Script Blocking**. On withdrawal, ConsentGuard invokes provider-specific revocation hooks (GA4 `ga-disable-*`, Meta `fbq('consent', 'revoke')`, Clarity `clarity('consent', false)`, TikTok `ttq.revokeConsent()`), clears known first-party tracker cookies and storage keys, synchronizes across open tabs, dispatches `consentGuardRevoked`, and reloads the page by default (`reload_on_revoke`).

= Does ConsentGuard store raw visitor IP addresses or URL query parameters? =

No. Before saving any record to the consent audit log, ConsentGuard hashes the visitor IP with a site-specific cryptographic salt (`SHA-256`) and strips query strings, fragments, and credentials from recorded page URLs so personal data or tokens in URLs are never retained.

== Changelog ==

= 1.0.8 =
* Script engine & HTML tokenizer hardening: centralized the frontend ordered script execution scheduler to track in-flight external dependencies and eliminate queue race conditions on rescans, dynamic DOM insertions, preference saves, and mid-load withdrawals; parsed all ordinary opening tags in the HTML tokenizer so literal script-like markup inside quoted attributes is never modified; decoded HTML character references (`html_entity_decode`) on attribute values before rule matching so encoded tracking URLs cannot bypass rules; enabled blocking on HTML fragments without requiring `<html>` while excluding JSON/XML/non-HTML responses; aligned closing-tag matching with tolerant HTML5 browser parsing (`</script ...>`).
* Consent & audit integrity: enforced server-side GPC policy in REST audit validation (rejecting `accept_all` / `marketing: true` when `Sec-GPC: 1` is active); persisted and audited automatic GPC opt-out transitions when an active GPC signal restricts a previously saved marketing grant; synchronized withdrawals and preference changes across open tabs via `BroadcastChannel`, `storage`, `focus`, and `visibilitychange`; added unique `event_id` with `UNIQUE KEY uniq_event_id` for idempotent retry deduplication; enforced strict `Content-Type: application/json` and JSON-only request body parsing (HTTP 415/400 on non-JSON/query-param requests); validated `consent_version` against tracked current and historical site policy versions (`consent_guard_allowed_versions` filter); replaced transient read-modify-write fallback with an atomic SQL row-level counter on `$wpdb->options`.
* Coverage, revocation & upgrade safety: added provider-specific revocation hooks (GA4, Meta Pixel, Clarity, TikTok) and storage cleanup; exposed `window.ConsentGuard.onConsent()` and `window.ConsentGuard.loadScript()` for consent-aware dynamic scripts; added batched historical audit URL sanitization (`Sanitize Historical URLs Now`) and a non-destructive admin Configuration & Upgrade Checklist for existing sites; packaged release ZIP under the stable `consent-guard/` plugin root directory.

= 1.0.7 =
* Consent & GPC enforcement: unified server- and client-side Global Privacy Control (GPC) enforcement so saved cookies and Accept All cannot override an active GPC signal; strict consent cookie validation (ID format, version, integer timestamp, expiry window, strict booleans) failing closed on stale or malformed state; fixed allowlist + own-property checks rejecting unknown or inherited prototype category names; enabled persistent Cookie Settings reopen button and reload-on-revoke by default, plus best-effort first-party tracker cookie cleanup and `consentGuardRevoked` event on withdrawal.
* Script & iframe blocker hardening: replaced whole-HTML regexes with a linear-time HTML-aware tokenizer preserving comments, `<textarea>`, `<style>`, `<title>`, `<xmp>`, `<noscript>`, and `<template>` verbatim and safely handling quoted `>` attributes; restricted `data-consent-ignore` and exemption checks to opening-tag attributes only; gated both `src` and `srcdoc` on `<iframe>` elements; excluded non-HTML HTTP responses; canceled queued scripts on consent change (`consentGeneration` recheck); replaced script placeholders cleanly to eliminate duplicate IDs; added `module`, `nomodule`, `async`, `defer`, CSP `nonce`, and dynamic `MutationObserver` support; improved keyboard focus trapping and focus restoration for both preferences modal and centered-modal banner.
* REST API, database, settings & compatibility: stripped query strings and fragments from audit URLs on both client and server; enforced full normalized origin validation (scheme, host, effective port); rejected non-boolean category values and contradictory action/category payloads; added payload size cap, per-consent-ID burst limit, and atomic object-cache rate limiting; separated tab-specific vs programmatic full-object settings sanitization; switched CSV export to keyset pagination; verified schema columns and indexes on install/upgrade (MySQL & SQLite); returned explicit database status and admin error notices on purge/clear failures; added per-blog Multisite settings cache isolation, subdirectory cookie path scoping, and `wp_initialize_site` auto-provisioning; regenerated complete `.pot` translation template and updated plugin metadata.

= 1.0.6 =
* Security hardening: prevent PHP 8+ TypeError DoS from malformed array cookies and POST settings inputs, add `Sec-Fetch-Site: cross-site` rejection and fixed-window rate limiting on the REST audit log endpoint, return proper HTTP 403/405/500 error status codes, and re-validate CSS hex colors on output.
* Bug fixes: fixed "Restore Defaults" on the Script Blocking tab failing to persist, fixed prior script-blocking bypass on multi-tag `script_loader_tag` outputs and unquoted `src`/`type` attributes for `<script>` and `<iframe>` tags, fixed sequential external/inline script unblocking execution order, stopped premature Google Consent Mode v2 `update` calls before explicit consent, added `wp_consent_type` / `wp_consent_type_defined` WP Consent API signaling, hid shortcodes when the plugin is disabled, added modal keyboard focus trapping, added `DELETE FROM` fallback for `TRUNCATE TABLE`, added PHP 8.4 `fputcsv()` compatibility, removed the 100-site Multisite cap (`number => 0`), and fixed mobile banner padding CSS specificity.

= 1.0.5 =
* Security hardening: prevent IP header spoofing on REST rate limiting, reject malformed/null Origin and Referer headers, enforce POST for destructive admin actions, tighten REST parameter validation, escape inline JSON against script-tag breakout, and strengthen CSV formula-injection escaping.
* Bug fixes: restored Customize button in the consent banner and Appearance settings, restored Floating Reopen Button admin settings and frontend rendering, fixed cookie name case-sanitization consistency, fixed PCRE null-return safety and `data-src`/`data-type` regex collisions in the script/iframe blocker, stopped revoked iframes from playing in the background, added `gpc_opt_out` and `withdraw` to log summary statistics, deferred module initialization to `init` for WordPress 6.7+ translation compliance, and added Multisite activation/deactivation/uninstall support.

= 1.0.0 =
* Initial release with GDPR/CCPA modes, granular categories, prior script/iframe blocker, Google Consent Mode v2, WP Consent API compatibility, admin customization UI, and anonymized consent audit log.
