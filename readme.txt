=== ConsentGuard — GDPR & CCPA Cookie Consent ===
Contributors: mayankmittal123
Tags: gdpr, ccpa, cookie consent, google consent mode, wp consent api, privacy
Requires at least: 6.0
Tested up to: 6.7
Requires PHP: 7.4
Stable tag: 1.1.1
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Complete GDPR & CCPA cookie consent plugin with granular categories, prior script blocking, Google Consent Mode v2, WP Consent API compatibility, and an anonymized consent audit log.

== Description ==

ConsentGuard gives WordPress sites a lightweight, self-hosted consent management platform with zero third-party SaaS dependencies.

Source & Issue Tracker: https://github.com/Mayank-Mittal123/Consent-Plugin

= Key Features =

* **Full GDPR & CCPA Compliance**: Supports GDPR opt-in, CCPA opt-out ("Do Not Sell or Share My Personal Information"), or Dual GDPR + CCPA mode, with consistent server- and client-side Global Privacy Control (GPC) enforcement.
* **Granular Consent Categories**: Necessary (always active), Preferences, Analytics, and Marketing with customizable titles and descriptions.
* **Prior Script & Iframe Blocking**: Uses an HTML-aware tokenizer with standards-aligned URL/host normalization to automatically block matching enqueued scripts and inline/HTML `<script>` or `<iframe>` tags (including both `src` and `srcdoc`, HTML-encoded and percent-encoded URLs, Unicode dot separators, and HTML fragments) until consent is granted, then executes them via a centralized dependency-aware scheduler.
* **Google Consent Mode v2**: Emits default consent signals early in `<head>` (`ad_storage`, `ad_user_data`, `ad_personalization`, `analytics_storage`, `functionality_storage`, `personalization_storage`, `security_storage`) and dynamically pushes updates via `gtag('consent', 'update', ...)` and `dataLayer`.
* **WP Consent API Compatibility**: Automatically registers with the official WP Consent API plugin and synchronizes consent states in real time.
* **Consent Audit Log**: Stores anonymized, privacy-minimized, idempotent consent records (salted SHA-256 IP hash, consent UUID, required unique event ID with full canonical conflict detection, validated policy version, categories, action, query-stripped page URL, event occurrence time, and server receipt time) in a dedicated indexed database table with aligned occurrence-ordered admin views and composite-keyset CSV export.
* **Customizable UI & Shortcodes**: Configure layout position, colors, copy, privacy policy link, persistent floating Cookie Settings reopen button (enabled by default), and embed `[consent_guard_settings]`, `[consent_guard_do_not_sell]`, or `[consent_guard_status]` anywhere on your site.

== Installation ==

1. Upload `consent-guard-v1.1.1.zip` (which extracts into the stable `consent-guard/` plugin directory) via **Plugins > Add New > Upload Plugin** in your WordPress admin dashboard, or extract the `consent-guard` folder into `/wp-content/plugins/`.
2. Activate **ConsentGuard** through the **Plugins** menu.
3. Navigate to **ConsentGuard** in the WordPress admin sidebar to customize your banner, script blocking rules, and integrations.

== Shortcodes ==

* `[consent_guard_settings label="Cookie Settings"]` — Renders a button/link that reopens the consent preferences modal.
* `[consent_guard_do_not_sell label="Do Not Sell or Share My Personal Information"]` — Renders a CCPA opt-out button that opens preferences or triggers instant marketing opt-out.
* `[consent_guard_status]` — Displays the visitor's current consent ID and active categories (useful on Privacy Policy pages).

== Frequently Asked Questions ==

= How do I manually tag a custom script for consent blocking? =

Add `type="text/plain"` and `data-consent-category="analytics"` (or `preferences` / `marketing`) to any `<script>` tag. ConsentGuard will automatically execute it as soon as the visitor consents to that category — including elements added dynamically to the DOM after page load. For programmatic dynamic scripts, use `window.ConsentGuard.loadScript('analytics', 'https://...', { group: 'gtm' })` or `window.ConsentGuard.onConsent('marketing', callback)`. Use `data-consent-group` or `data-consent-depends-on` when dependent scripts span categories.

= What are the script-blocking coverage and withdrawal boundaries? =

ConsentGuard's prior blocker gates WordPress-enqueued scripts, server-rendered `<script>` and `<iframe>` tags (both `src` and `srcdoc`), HTML fragments, and dynamically inserted elements carrying `data-consent-category` or registered via `window.ConsentGuard.loadScript()`. Arbitrary unmarked scripts injected at runtime by third-party code, standalone tracking `<img>` pixels, direct fetch/beacon calls, or server-side trackers cannot be universally intercepted by client-side DOM observation alone and should be governed via Google Consent Mode v2 triggers inside GTM or registered through `ConsentGuard.loadScript()` / `ConsentGuard.onConsent()`. On withdrawal, ConsentGuard invokes provider-specific revocation hooks (GA4 `ga-disable-*`, Meta `fbq('consent', 'revoke')`, Clarity `clarity('consent', false)`, TikTok `ttq.revokeConsent()` — and coordinates external opt-outs via `ConsentGuard.setExternalProviderOptOut()` and the cancelable `consentGuardBeforeProviderRestore` event), clears accessible first-party tracker cookies and storage keys, synchronizes across open tabs, and reloads the page by default (`reload_on_revoke`). Note that already-in-flight network requests, already-running third-party JS timers, and `HttpOnly`/third-party cookies cannot be universally halted without a page reload.

= Does ConsentGuard store raw visitor IP addresses or URL query parameters? =

No. Before saving any record to the consent audit log, ConsentGuard hashes the visitor IP with a site-specific cryptographic salt (`SHA-256`) and strips query strings, fragments, and credentials from recorded page URLs so personal data or tokens in URLs are never retained.

== Changelog ==

= 1.1.1 =
* Browser-equivalent tracking URL normalization: upgraded `Consent_Guard_Script_Blocker` to decode numeric character references directly via UTF-8 code points (fixing `&#13;`, `&#9;`, `&#10;`, and semicolon-less numeric refs), percent-decode hostnames (`%62` -> `b`), and normalize UTS #46 Unicode dot separators (`。`, `．`, `｡` -> `.`) on both `<script>` and `<iframe>` URLs without altering path/query parameters.
* Scheduler & provider coordination: differentiated `load` success vs `error` vs `timeout` in the frontend script scheduler so timed-out or failed external dependencies never release unresolved dependents (with late-load recovery, `consentGuardScriptDependencyFailed` event, and `ConsentGuard.retryCategory()`); added explicit cross-category dependency groups (`data-consent-group` / `data-consent-depends-on`); added `ConsentGuard.setExternalProviderOptOut()` and cancelable `consentGuardBeforeProviderRestore` event for coordinating external provider opt-outs during withdrawal.
* Rate-limit fault handling & audit chronology: routed external object-cache failures through `consent_guard_rate_limit_cache_error` and the unified SQL fallback / fail-closed policy instead of failing open; hardened fallback persistence to take `max(transient, in-memory)` count and fail closed when `set_transient()` fails (`consent_guard_rate_limit_persistence_error`); added `idx_occurred_created_id` chronological index, backfilled legacy NULL `occurred_at` rows on upgrade, removed unindexed `COALESCE` sorting from `get_logs()`, aligned CSV export to composite chronological keyset pagination `(occurred_at, created_at, id)`, and added `consent_guard_legacy_missing_event_id_used` monitoring hook.

= 1.1.0 =
* Script blocker & provider state fixes: normalized tracking URLs per HTML5/WHATWG rules (decoding semicolon-less numeric character references and stripping ASCII tab/CR/LF characters before rule matching); preserved pre-existing `window['ga-disable-*'] === true` opt-out flags so re-granting consent only restores flags changed by ConsentGuard.
* Scheduler, loader & storage fixes: scoped external script dependency waiting per category with a bounded safety timeout so a slow or revoked dependency in one category never delays unrelated consented categories; fixed boolean `nomodule: false` handling in `ConsentGuard.loadScript()` to omit false boolean attributes; added non-destructive startup cleanup removing legacy v1.0.8 `consent_guard_sync_evt` `localStorage` payloads.
* Audit integrity, admin chronology & operational hardening: included supplied `occurred_at` in canonical `event_id` conflict checks (returning HTTP 409 on timestamp mismatch while keeping retries idempotent); updated admin audit log ordering to `COALESCE(occurred_at, created_at) DESC, created_at DESC, id DESC` and displayed both **Occurred (UTC)** and **Received (UTC)** columns; upgraded rate-limit bucket housekeeping to keyset pagination with a persisted cursor (`cg_rl_gc_cursor`); replaced silent fail-open on SQL rate-limit DB errors with monitoring (`consent_guard_rate_limit_db_error`), optional fail-closed filter (`consent_guard_rate_limit_fail_closed`), and a bounded conservative fallback; added upgrade cache-invalidation hooks (`WP Rocket`, `LiteSpeed`, `W3TC`, `consent_guard_upgraded`) and opt-in `consent_guard_allow_legacy_missing_event_id` migration filter for cached pre-v1.0.8 clients.

= 1.0.9 =
* Consent & script-loader blockers fixed: hardened `ConsentGuard.loadScript()` with a strict safe-attribute allowlist so callers cannot bypass consent gating or overwrite `type`, `src`, or `data-consent-*` attributes (preserving `type="module"` safely via `data-consent-original-type`); fixed Google Consent Mode remaining `granted` after cookie clearing/invalidation by forcing an explicit GCM `update` on reset; retained in-flight external script dependencies across rapid withdrawal/re-grant toggles so dependent inline scripts never execute before their dependency settles.
* HTML parser & provider lifecycle fixes: aligned `<?` handling with HTML5 bogus comment state (terminating at the next `>`) so malformed processing instructions cannot bypass trailing scripts; tracked and restored plugin-set GA4 `ga-disable-*`, Clarity, Meta `fbq`, and TikTok `ttq` revocation flags on re-grant when `reload_on_revoke` is disabled.
* Audit integrity, storage & upgrade hardening: enforced canonical content comparison on `event_id` reuse (returning HTTP 409 Conflict on mismatched payloads while keeping identical retries idempotent); made `event_id` required in the REST `/log` contract; added validated `occurred_at` occurrence timestamp alongside server `created_at` receipt time (and `idx_consent_occurred` index + CSV columns); minimized cross-tab `localStorage` signaling to a site-namespaced, non-identifying signal removed immediately after dispatch; added bounded scheduled and opportunistic cleanup plus uninstall removal for `cg_rlb_*` SQL rate-limit bucket options; fixed false-positive `@` path warnings in historical URL counting by comparing against `sanitize_audit_url()`; preserved pre-upgrade `consent_version` in `consent_guard_known_versions` during schema upgrade and before version updates.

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
