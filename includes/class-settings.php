<?php
/**
 * Settings management and sanitization for ConsentGuard.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Settings {

	/**
	 * Option name in wp_options.
	 */
	const OPTION_NAME = 'consent_guard_settings';

	/**
	 * Per-blog cached merged settings (isolated across Multisite switch_to_blog calls).
	 *
	 * @var array<int, array>
	 */
	private static $cache = array();

	/**
	 * Resolve current site/blog cache key.
	 *
	 * @return int
	 */
	private static function get_cache_key() {
		return function_exists( 'get_current_blog_id' ) ? (int) get_current_blog_id() : 0;
	}

	/**
	 * Clear the in-memory settings cache for the current blog (or all blogs).
	 *
	 * @param bool $all_sites Clear all cached site entries when true.
	 * @return void
	 */
	public static function clear_cache( $all_sites = false ) {
		if ( true === $all_sites ) {
			self::$cache = array();
			return;
		}
		unset( self::$cache[ self::get_cache_key() ] );
	}

	/**
	 * Sanitize a cookie name consistently across storage and runtime reads.
	 *
	 * @param string $cookie_name Raw cookie name.
	 * @return string
	 */
	public static function sanitize_cookie_name( $cookie_name ) {
		if ( ! is_scalar( $cookie_name ) ) {
			return 'consent_guard_consent';
		}
		$cleaned = preg_replace( '/[^a-zA-Z0-9_-]/', '', (string) $cookie_name );
		$cleaned = substr( (string) $cleaned, 0, 64 );
		return '' !== $cleaned ? $cleaned : 'consent_guard_consent';
	}

	/**
	 * Supported consent categories.
	 *
	 * @return string[]
	 */
	public static function get_categories() {
		return array( 'necessary', 'preferences', 'analytics', 'marketing' );
	}

	/**
	 * Determine whether the HTTP Global Privacy Control signal (Sec-GPC: 1) is active
	 * and honored by plugin settings.
	 *
	 * @return bool
	 */
	public static function is_gpc_active() {
		if ( ! self::get( 'respect_dnt_gpc', true ) ) {
			return false;
		}
		return isset( $_SERVER['HTTP_SEC_GPC'] ) && is_string( $_SERVER['HTTP_SEC_GPC'] ) && '1' === trim( $_SERVER['HTTP_SEC_GPC'] );
	}

	/**
	 * Default built-in script blocking rules.
	 *
	 * @return array[]
	 */
	public static function get_default_script_rules() {
		return array(
			array(
				'id'         => 'ga4-gtag',
				'name'       => 'Google Analytics / GA4',
				'pattern'    => 'google-analytics.com, googletagmanager.com/gtag',
				'match_type' => 'src_or_inline',
				'category'   => 'analytics',
				'enabled'    => true,
			),
			array(
				'id'         => 'gtm',
				'name'       => 'Google Tag Manager (GTM)',
				'pattern'    => 'googletagmanager.com/gtm.js',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'gtm-noscript',
				'name'       => 'Google Tag Manager (Noscript Iframe)',
				'pattern'    => 'googletagmanager.com/ns.html',
				'match_type' => 'iframe',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'hotjar',
				'name'       => 'Hotjar',
				'pattern'    => 'static.hotjar.com, _hjSettings',
				'match_type' => 'src_or_inline',
				'category'   => 'analytics',
				'enabled'    => true,
			),
			array(
				'id'         => 'ms-clarity',
				'name'       => 'Microsoft Clarity',
				'pattern'    => 'clarity.ms/tag',
				'match_type' => 'src_or_inline',
				'category'   => 'analytics',
				'enabled'    => true,
			),
			array(
				'id'         => 'meta-pixel',
				'name'       => 'Meta / Facebook Pixel',
				'pattern'    => 'connect.facebook.net, fbq(',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'google-ads',
				'name'       => 'Google Ads / DoubleClick',
				'pattern'    => 'googlesyndication.com, doubleclick.net, googleadservices.com',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'linkedin-insight',
				'name'       => 'LinkedIn Insight Tag',
				'pattern'    => 'snap.licdn.com',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'tiktok-pixel',
				'name'       => 'TikTok Pixel',
				'pattern'    => 'analytics.tiktok.com',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'bing-uet',
				'name'       => 'Microsoft Advertising (Bing UET)',
				'pattern'    => 'bat.bing.com/bat.js',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'pinterest-tag',
				'name'       => 'Pinterest Tag',
				'pattern'    => 's.pinimg.com/ct/',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'snap-pixel',
				'name'       => 'Snapchat Pixel',
				'pattern'    => 'sc-static.net/scevent.min.js',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'x-pixel',
				'name'       => 'X (Twitter) Pixel',
				'pattern'    => 'static.ads-twitter.com',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'reddit-pixel',
				'name'       => 'Reddit Pixel',
				'pattern'    => 'redditstatic.com/ads/',
				'match_type' => 'src_or_inline',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'vimeo-embeds',
				'name'       => 'Vimeo Embedded Videos',
				'pattern'    => 'player.vimeo.com/video',
				'match_type' => 'iframe',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'google-maps-embeds',
				'name'       => 'Google Maps Embeds',
				'pattern'    => 'google.com/maps, maps.google.com',
				'match_type' => 'iframe',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'youtube-embeds',
				'name'       => 'YouTube Embedded Videos',
				'pattern'    => 'youtube.com/embed, youtube-nocookie.com/embed',
				'match_type' => 'iframe',
				'category'   => 'marketing',
				'enabled'    => true,
			),
			array(
				'id'         => 'tracking-pixels',
				'name'       => 'Tracking Pixels (Meta / LinkedIn / Bing)',
				'pattern'    => 'facebook.com/tr, px.ads.linkedin.com, bat.bing.com/action',
				'match_type' => 'pixel',
				'category'   => 'marketing',
				'enabled'    => true,
			),
		);
	}

	/**
	 * Non-destructively merge newly introduced default script rules into existing
	 * saved settings once per rule ID, without overwriting custom or modified rules.
	 *
	 * @param string[] $rule_ids Default rule IDs to merge if missing.
	 * @return int Number of rules added.
	 */
	public static function merge_missing_default_rules( array $rule_ids ) {
		$saved = get_option( self::OPTION_NAME, false );
		if ( ! is_array( $saved ) || ! isset( $saved['script_rules'] ) || ! is_array( $saved['script_rules'] ) ) {
			return 0;
		}

		$already_merged = get_option( 'consent_guard_merged_default_rules', array() );
		if ( ! is_array( $already_merged ) ) {
			$already_merged = array();
		}

		$existing_ids = array();
		foreach ( $saved['script_rules'] as $r ) {
			if ( is_array( $r ) && ! empty( $r['id'] ) ) {
				$existing_ids[ (string) $r['id'] ] = true;
			}
		}

		$defaults_by_id = array();
		foreach ( self::get_default_script_rules() as $def_rule ) {
			$defaults_by_id[ (string) $def_rule['id'] ] = $def_rule;
		}

		$added = 0;
		foreach ( $rule_ids as $rid ) {
			$rid = (string) $rid;
			if ( in_array( $rid, $already_merged, true ) ) {
				continue;
			}
			if ( ! isset( $existing_ids[ $rid ] ) && isset( $defaults_by_id[ $rid ] ) ) {
				$saved['script_rules'][] = $defaults_by_id[ $rid ];
				$existing_ids[ $rid ]    = true;
				++$added;
			}
			$already_merged[] = $rid;
		}

		if ( $added > 0 ) {
			update_option( self::OPTION_NAME, $saved );
			self::clear_cache();
		}
		update_option( 'consent_guard_merged_default_rules', array_values( array_unique( $already_merged ) ), false );

		return $added;
	}

	/**
	 * Default plugin settings.
	 *
	 * @return array
	 */
	public static function get_defaults() {
		return array(
			// General & Compliance.
			'enabled'                  => true,
			'compliance_mode'          => 'both', // 'gdpr', 'ccpa', 'both'.
			'respect_dnt_gpc'          => true,
			'consent_version'          => '1.0',
			'cookie_name'              => 'consent_guard_consent',
			'cookie_expiry_days'       => 180,
			'reload_on_revoke'         => true,
			'show_reopen_button'       => true,
			'reopen_button_position'   => 'bottom-left',
			'reopen_button_label'      => __( 'Cookie Settings', 'consent-guard' ),
			'privacy_policy_url'       => '',
			'privacy_policy_label'     => __( 'Privacy Policy', 'consent-guard' ),
			'delete_data_on_uninstall' => false,

			// Appearance & Copy.
			'banner_position'          => 'bottom-bar', // 'bottom-bar', 'top-bar', 'bottom-left', 'bottom-right', 'center-modal'.
			'banner_title'             => __( 'We value your privacy', 'consent-guard' ),
			'banner_message'           => __( 'We use cookies and similar technologies to enhance your browsing experience, analyze site traffic, and deliver personalized content. You can accept all cookies or reject non-essential cookies.', 'consent-guard' ),
			'accept_all_label'         => __( 'Accept All', 'consent-guard' ),
			'reject_all_label'         => __( 'Reject All', 'consent-guard' ),
			'customize_label'          => __( 'Customize', 'consent-guard' ),
			'save_preferences_label'   => __( 'Save Preferences', 'consent-guard' ),
			'do_not_sell_label'        => __( 'Do Not Sell or Share My Personal Information', 'consent-guard' ),
			'bg_color'                 => '#ffffff',
			'text_color'               => '#1e293b',
			'accent_color'             => '#2563eb',
			'primary_btn_bg'           => '#2563eb',
			'primary_btn_text'         => '#ffffff',
			'secondary_btn_bg'         => '#f1f5f9',
			'secondary_btn_text'       => '#0f172a',
			'border_radius'            => 12,

			// Category Titles & Descriptions.
			'cat_necessary_title'      => __( 'Necessary', 'consent-guard' ),
			'cat_necessary_desc'       => __( 'Essential for core website functionality, security, and remembering your consent choices. These cannot be disabled.', 'consent-guard' ),
			'cat_preferences_title'    => __( 'Preferences', 'consent-guard' ),
			'cat_preferences_desc'     => __( 'Remembers your site preferences such as language, region, and display settings.', 'consent-guard' ),
			'cat_analytics_title'      => __( 'Analytics', 'consent-guard' ),
			'cat_analytics_desc'       => __( 'Helps us understand how visitors interact with our website by collecting and reporting aggregated usage insights.', 'consent-guard' ),
			'cat_marketing_title'      => __( 'Marketing', 'consent-guard' ),
			'cat_marketing_desc'       => __( 'Used to deliver relevant advertising, measure campaign performance, and limit how often you see an ad.', 'consent-guard' ),

			// Script Blocker.
			'script_blocking_enabled'  => true,
			'output_buffer_blocking'   => true,
			'script_rules'             => self::get_default_script_rules(),

			// Integrations.
			'gcm_enabled'              => true,
			'gcm_wait_for_update'      => 500,
			'gcm_ads_data_redaction'   => true,
			'gcm_url_passthrough'      => false,
			'gcm_push_datalayer_event' => true,
			'wp_consent_api_enabled'   => true,

			// Audit Log & Proxy.
			'audit_log_enabled'        => true,
			'audit_log_retention_days' => 365,
			'trusted_proxy_header'     => '',
			'trusted_proxy_ips'        => '',
		);
	}

	/**
	 * Seed default options if none exist yet.
	 *
	 * @return void
	 */
	public static function seed_defaults() {
		if ( false === get_option( self::OPTION_NAME ) ) {
			add_option( self::OPTION_NAME, self::get_defaults() );
			self::clear_cache();
		}

		if ( false === get_option( 'consent_guard_salt' ) ) {
			add_option( 'consent_guard_salt', wp_generate_password( 64, true, true ), '', false );
		}

		self::record_known_consent_version( (string) self::get( 'consent_version', '1.0' ) );
	}

	/**
	 * Record a policy version string in the site's known historical/current version registry.
	 *
	 * @param string $version Policy version identifier.
	 * @return void
	 */
	public static function record_known_consent_version( $version ) {
		if ( ! is_scalar( $version ) ) {
			return;
		}
		$version = substr( sanitize_text_field( (string) $version ), 0, 32 );
		if ( '' === $version ) {
			return;
		}

		$known = get_option( 'consent_guard_known_versions', array() );
		if ( ! is_array( $known ) ) {
			$known = array();
		}

		if ( ! in_array( $version, $known, true ) ) {
			$known[] = $version;
			// Cap historical list to most recent 50 versions.
			if ( count( $known ) > 50 ) {
				$known = array_slice( $known, -50 );
			}
			update_option( 'consent_guard_known_versions', $known, false );
		}
	}

	/**
	 * Return all permitted current and historical consent policy versions for audit logging.
	 *
	 * @return string[]
	 */
	public static function get_allowed_consent_versions() {
		$current = (string) self::get( 'consent_version', '1.0' );
		$known   = get_option( 'consent_guard_known_versions', array() );
		if ( ! is_array( $known ) ) {
			$known = array();
		}
		if ( '' !== $current && ! in_array( $current, $known, true ) ) {
			$known[] = $current;
		}

		/**
		 * Filter the list of permitted consent policy versions accepted by the REST audit endpoint.
		 *
		 * @param string[] $known Permitted current and historical policy versions.
		 */
		$filtered = apply_filters( 'consent_guard_allowed_versions', $known );
		if ( ! is_array( $filtered ) ) {
			return $known;
		}

		return array_values( array_unique( array_filter( array_map( 'strval', $filtered ) ) ) );
	}

	/**
	 * Retrieve all settings merged with defaults (per-blog cached).
	 *
	 * @return array
	 */
	public static function get_all() {
		$blog_id = self::get_cache_key();
		if ( isset( self::$cache[ $blog_id ] ) ) {
			return self::$cache[ $blog_id ];
		}

		$saved    = get_option( self::OPTION_NAME, array() );
		$defaults = self::get_defaults();

		if ( ! is_array( $saved ) ) {
			$saved = array();
		}

		unset( $saved['_active_tab'] );

		self::$cache[ $blog_id ] = wp_parse_args( $saved, $defaults );
		return self::$cache[ $blog_id ];
	}

	/**
	 * Retrieve a single setting by key.
	 *
	 * @param string $key     Setting key.
	 * @param mixed  $default Fallback value.
	 * @return mixed
	 */
	public static function get( $key, $default = null ) {
		$all = self::get_all();
		if ( array_key_exists( $key, $all ) ) {
			return $all[ $key ];
		}
		return $default;
	}

	/**
	 * Get resolved Privacy Policy URL (custom setting or WP core privacy policy).
	 *
	 * @return string
	 */
	public static function get_privacy_policy_url() {
		$custom = trim( (string) self::get( 'privacy_policy_url', '' ) );
		if ( '' !== $custom ) {
			return esc_url( $custom );
		}
		$wp_url = get_privacy_policy_url();
		return $wp_url ? esc_url( $wp_url ) : '';
	}

	/**
	 * Return default consent states based on active compliance mode.
	 *
	 * GDPR and Dual mode require opt-in (non-essential default denied).
	 * CCPA-only mode defaults non-essential to granted unless opted out (or GPC enabled).
	 *
	 * Pass `$include_request_gpc = false` when embedding defaults into page-cacheable
	 * HTML/JS so a single visitor's `Sec-GPC: 1` header never poisons full-page caches
	 * (client JS applies `navigator.globalPrivacyControl` per visitor).
	 *
	 * @param bool $include_request_gpc Whether to apply current request's HTTP Sec-GPC header.
	 * @return array
	 */
	public static function get_default_consent_state( $include_request_gpc = true ) {
		$mode = self::get( 'compliance_mode', 'both' );

		if ( 'ccpa' === $mode ) {
			return array(
				'necessary'   => true,
				'preferences' => true,
				'analytics'   => true,
				'marketing'   => $include_request_gpc ? ! self::is_gpc_active() : true,
			);
		}

		return array(
			'necessary'   => true,
			'preferences' => false,
			'analytics'   => false,
			'marketing'   => false,
		);
	}

	/**
	 * Return the permitted future clock-skew tolerance (in seconds) when validating
	 * client-written consent cookie timestamps against server or local time.
	 *
	 * Defaults to 24 hours (`DAY_IN_SECONDS`) so visitors with fast device clocks
	 * are not treated as having no consent while the browser enforces cookie expiry.
	 *
	 * @return int
	 */
	public static function get_cookie_clock_skew_seconds() {
		$default = defined( 'DAY_IN_SECONDS' ) ? DAY_IN_SECONDS : 86400;
		/**
		 * Filter the permitted future clock-skew tolerance (in seconds) for consent cookies.
		 *
		 * @param int $seconds Permitted future clock skew in seconds.
		 */
		return max( 0, (int) apply_filters( 'consent_guard_cookie_clock_skew_seconds', $default ) );
	}

	/**
	 * Read and strictly validate the visitor's consent cookie.
	 *
	 * Fails closed (returns null) if ID, version, timestamp, expiration, or
	 * strict boolean category types are invalid.
	 *
	 * @return array|null Associative array with categories/version/id/timestamp, or null if absent/invalid/expired.
	 */
	public static function get_visitor_consent_cookie() {
		$cookie_name = self::sanitize_cookie_name( self::get( 'cookie_name', 'consent_guard_consent' ) );

		if ( empty( $_COOKIE[ $cookie_name ] ) || ! is_string( $_COOKIE[ $cookie_name ] ) ) {
			return null;
		}

		$raw     = wp_unslash( $_COOKIE[ $cookie_name ] );
		$decoded = json_decode( rawurldecode( $raw ), true );

		if ( ! is_array( $decoded ) ) {
			return null;
		}

		// Validate consent ID format.
		if ( empty( $decoded['id'] ) || ! is_string( $decoded['id'] ) || ! preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $decoded['id'] ) ) {
			return null;
		}

		// Validate consent version matches current policy version.
		$current_version = (string) self::get( 'consent_version', '1.0' );
		if ( ! isset( $decoded['version'] ) || ! is_string( $decoded['version'] ) || $decoded['version'] !== $current_version ) {
			return null;
		}

		// Validate timestamp is an integer within the configured expiry window (with clock-skew allowance).
		if ( ! isset( $decoded['timestamp'] ) || ! is_int( $decoded['timestamp'] ) || $decoded['timestamp'] <= 0 ) {
			return null;
		}

		$now         = time();
		$expiry_days = max( 1, absint( self::get( 'cookie_expiry_days', 180 ) ) );
		$max_age     = $expiry_days * DAY_IN_SECONDS;
		$future_skew = self::get_cookie_clock_skew_seconds();
		if ( $decoded['timestamp'] > ( $now + $future_skew ) || ( $now - $decoded['timestamp'] ) > $max_age ) {
			return null;
		}

		// Validate categories map with strict booleans (rejects truthy strings like "false").
		if ( empty( $decoded['categories'] ) || ! is_array( $decoded['categories'] ) ) {
			return null;
		}

		$raw_cats = $decoded['categories'];
		if (
			! array_key_exists( 'necessary', $raw_cats ) || true !== $raw_cats['necessary'] ||
			! array_key_exists( 'preferences', $raw_cats ) || ! is_bool( $raw_cats['preferences'] ) ||
			! array_key_exists( 'analytics', $raw_cats ) || ! is_bool( $raw_cats['analytics'] ) ||
			! array_key_exists( 'marketing', $raw_cats ) || ! is_bool( $raw_cats['marketing'] )
		) {
			return null;
		}

		$categories = array(
			'necessary'   => true,
			'preferences' => $raw_cats['preferences'],
			'analytics'   => $raw_cats['analytics'],
			'marketing'   => self::is_gpc_active() ? false : $raw_cats['marketing'],
		);

		return array(
			'id'         => $decoded['id'],
			'version'    => $current_version,
			'categories' => $categories,
			'timestamp'  => $decoded['timestamp'],
		);
	}

	/**
	 * Determine whether a visitor currently has consent for a specific category.
	 *
	 * @param string $category Category slug.
	 * @return bool
	 */
	public static function visitor_has_consent( $category ) {
		if ( ! is_string( $category ) || ! in_array( $category, self::get_categories(), true ) ) {
			return false;
		}

		if ( 'necessary' === $category ) {
			return true;
		}

		if ( 'marketing' === $category && self::is_gpc_active() ) {
			return false;
		}

		$cookie = self::get_visitor_consent_cookie();
		if ( null !== $cookie ) {
			return true === $cookie['categories'][ $category ];
		}

		$defaults = self::get_default_consent_state();
		return ! empty( $defaults[ $category ] );
	}

	/**
	 * Sanitize settings submitted from the WordPress Settings API or programmatic updates.
	 *
	 * - When `_active_tab` is explicitly provided (admin form submit), sanitizes only that tab's
	 *   fields (handling unchecked checkboxes) and preserves all other tabs.
	 * - When `_active_tab` is omitted (programmatic `update_option`), sanitizes all sections for
	 *   any keys present in `$input` without ignoring non-general tabs.
	 *
	 * @param array $input Raw submitted or programmatic option values.
	 * @return array Sanitized settings array.
	 */
	public static function sanitize( $input ) {
		$current = self::get_all();

		if ( ! is_array( $input ) ) {
			return $current;
		}

		$defaults    = self::get_defaults();
		$valid_tabs  = array( 'general', 'appearance', 'scripts', 'integrations' );
		$is_tab_form = isset( $input['_active_tab'] ) && is_scalar( $input['_active_tab'] ) && in_array( sanitize_key( (string) $input['_active_tab'] ), $valid_tabs, true );

		if ( $is_tab_form ) {
			$tab = sanitize_key( (string) $input['_active_tab'] );
			if ( 'general' === $tab ) {
				$current = self::sanitize_general_section( $input, $current, $defaults, true );
			} elseif ( 'appearance' === $tab ) {
				$current = self::sanitize_appearance_section( $input, $current, $defaults, true );
			} elseif ( 'scripts' === $tab ) {
				$current = self::sanitize_scripts_section( $input, $current, true );
			} elseif ( 'integrations' === $tab ) {
				$current = self::sanitize_integrations_section( $input, $current, true );
			}
		} else {
			$current = self::sanitize_general_section( $input, $current, $defaults, false );
			$current = self::sanitize_appearance_section( $input, $current, $defaults, false );
			$current = self::sanitize_scripts_section( $input, $current, false );
			$current = self::sanitize_integrations_section( $input, $current, false );
		}

		unset( $current['_active_tab'] );
		self::clear_cache();

		return $current;
	}

	/**
	 * Sanitize General & Compliance settings section.
	 *
	 * @param array $input       Raw input.
	 * @param array $current     Existing settings.
	 * @param array $defaults    Default settings.
	 * @param bool  $is_tab_form True for HTML form submissions where unchecked checkboxes are absent.
	 * @return array
	 */
	private static function sanitize_general_section( array $input, array $current, array $defaults, $is_tab_form ) {
		$bool_keys = array( 'enabled', 'respect_dnt_gpc', 'reload_on_revoke', 'show_reopen_button', 'delete_data_on_uninstall' );
		foreach ( $bool_keys as $key ) {
			if ( $is_tab_form || array_key_exists( $key, $input ) ) {
				$current[ $key ] = ! empty( $input[ $key ] );
			}
		}

		if ( $is_tab_form || array_key_exists( 'compliance_mode', $input ) ) {
			$compliance_mode            = isset( $input['compliance_mode'] ) && is_scalar( $input['compliance_mode'] ) ? (string) $input['compliance_mode'] : 'both';
			$current['compliance_mode'] = in_array( $compliance_mode, array( 'gdpr', 'ccpa', 'both' ), true ) ? $compliance_mode : 'both';
		}

		if ( $is_tab_form || array_key_exists( 'consent_version', $input ) ) {
			if ( ! empty( $current['consent_version'] ) ) {
				self::record_known_consent_version( (string) $current['consent_version'] );
			}
			$version                    = ! empty( $input['consent_version'] ) && is_scalar( $input['consent_version'] ) ? substr( sanitize_text_field( (string) $input['consent_version'] ), 0, 32 ) : '1.0';
			$current['consent_version'] = '' !== $version ? $version : '1.0';
			self::record_known_consent_version( $current['consent_version'] );
		}

		if ( $is_tab_form || array_key_exists( 'cookie_name', $input ) ) {
			$current['cookie_name'] = self::sanitize_cookie_name( $input['cookie_name'] ?? 'consent_guard_consent' );
		}

		if ( $is_tab_form || array_key_exists( 'cookie_expiry_days', $input ) ) {
			$current['cookie_expiry_days'] = max( 1, min( 730, absint( $input['cookie_expiry_days'] ?? 180 ) ) );
		}

		if ( $is_tab_form || array_key_exists( 'reopen_button_position', $input ) ) {
			$reopen_position                   = isset( $input['reopen_button_position'] ) && is_scalar( $input['reopen_button_position'] ) ? (string) $input['reopen_button_position'] : 'bottom-left';
			$current['reopen_button_position'] = in_array( $reopen_position, array( 'bottom-left', 'bottom-right' ), true ) ? $reopen_position : 'bottom-left';
		}

		if ( $is_tab_form || array_key_exists( 'reopen_button_label', $input ) ) {
			$reopen_label                   = isset( $input['reopen_button_label'] ) && is_scalar( $input['reopen_button_label'] ) ? sanitize_text_field( (string) $input['reopen_button_label'] ) : $current['reopen_button_label'];
			$current['reopen_button_label'] = '' !== $reopen_label ? $reopen_label : $defaults['reopen_button_label'];
		}

		if ( $is_tab_form || array_key_exists( 'privacy_policy_url', $input ) ) {
			$current['privacy_policy_url'] = isset( $input['privacy_policy_url'] ) && is_string( $input['privacy_policy_url'] ) ? esc_url_raw( $input['privacy_policy_url'] ) : '';
		}

		if ( $is_tab_form || array_key_exists( 'privacy_policy_label', $input ) ) {
			$privacy_label                   = isset( $input['privacy_policy_label'] ) && is_scalar( $input['privacy_policy_label'] ) ? sanitize_text_field( (string) $input['privacy_policy_label'] ) : $current['privacy_policy_label'];
			$current['privacy_policy_label'] = '' !== $privacy_label ? $privacy_label : $defaults['privacy_policy_label'];
		}

		return $current;
	}

	/**
	 * Sanitize Appearance & Copy settings section.
	 *
	 * @param array $input       Raw input.
	 * @param array $current     Existing settings.
	 * @param array $defaults    Default settings.
	 * @param bool  $is_tab_form True for HTML form submissions.
	 * @return array
	 */
	private static function sanitize_appearance_section( array $input, array $current, array $defaults, $is_tab_form ) {
		if ( $is_tab_form || array_key_exists( 'banner_position', $input ) ) {
			$positions                  = array( 'bottom-bar', 'top-bar', 'bottom-left', 'bottom-right', 'center-modal' );
			$banner_position            = isset( $input['banner_position'] ) && is_scalar( $input['banner_position'] ) ? (string) $input['banner_position'] : 'bottom-bar';
			$current['banner_position'] = in_array( $banner_position, $positions, true ) ? $banner_position : 'bottom-bar';
		}

		if ( $is_tab_form || array_key_exists( 'banner_title', $input ) ) {
			$current['banner_title'] = isset( $input['banner_title'] ) && is_scalar( $input['banner_title'] ) ? sanitize_text_field( (string) $input['banner_title'] ) : '';
		}

		if ( $is_tab_form || array_key_exists( 'banner_message', $input ) ) {
			$current['banner_message'] = isset( $input['banner_message'] ) && is_string( $input['banner_message'] ) ? wp_kses_post( $input['banner_message'] ) : '';
		}

		$label_keys = array( 'accept_all_label', 'reject_all_label', 'customize_label', 'save_preferences_label', 'do_not_sell_label' );
		foreach ( $label_keys as $key ) {
			if ( $is_tab_form || array_key_exists( $key, $input ) ) {
				$val             = isset( $input[ $key ] ) && is_scalar( $input[ $key ] ) ? sanitize_text_field( (string) $input[ $key ] ) : $current[ $key ];
				$current[ $key ] = '' !== $val ? $val : $defaults[ $key ];
			}
		}

		$color_fallbacks = array(
			'bg_color'           => '#ffffff',
			'text_color'         => '#1e293b',
			'accent_color'       => '#2563eb',
			'primary_btn_bg'     => '#2563eb',
			'primary_btn_text'   => '#ffffff',
			'secondary_btn_bg'   => '#f1f5f9',
			'secondary_btn_text' => '#0f172a',
		);
		foreach ( $color_fallbacks as $key => $fallback ) {
			if ( $is_tab_form || array_key_exists( $key, $input ) ) {
				$current[ $key ] = self::sanitize_hex( $input[ $key ] ?? '', $fallback );
			}
		}

		if ( $is_tab_form || array_key_exists( 'border_radius', $input ) ) {
			$current['border_radius'] = max( 0, min( 32, absint( $input['border_radius'] ?? 12 ) ) );
		}

		foreach ( self::get_categories() as $cat ) {
			$title_key = "cat_{$cat}_title";
			$desc_key  = "cat_{$cat}_desc";
			if ( $is_tab_form || array_key_exists( $title_key, $input ) ) {
				$cat_title             = isset( $input[ $title_key ] ) && is_scalar( $input[ $title_key ] ) ? sanitize_text_field( (string) $input[ $title_key ] ) : $current[ $title_key ];
				$current[ $title_key ] = '' !== $cat_title ? $cat_title : $defaults[ $title_key ];
			}
			if ( $is_tab_form || array_key_exists( $desc_key, $input ) ) {
				$current[ $desc_key ] = isset( $input[ $desc_key ] ) && is_scalar( $input[ $desc_key ] ) ? sanitize_textarea_field( (string) $input[ $desc_key ] ) : $current[ $desc_key ];
			}
		}

		return $current;
	}

	/**
	 * Sanitize Script Blocker settings section.
	 *
	 * @param array $input       Raw input.
	 * @param array $current     Existing settings.
	 * @param bool  $is_tab_form True for HTML form submissions.
	 * @return array
	 */
	private static function sanitize_scripts_section( array $input, array $current, $is_tab_form ) {
		if ( $is_tab_form || array_key_exists( 'script_blocking_enabled', $input ) ) {
			$current['script_blocking_enabled'] = ! empty( $input['script_blocking_enabled'] );
		}
		if ( $is_tab_form || array_key_exists( 'output_buffer_blocking', $input ) ) {
			$current['output_buffer_blocking'] = ! empty( $input['output_buffer_blocking'] );
		}

		if ( $is_tab_form || array_key_exists( 'script_rules', $input ) ) {
			$sanitized_rules = array();

			if ( ! empty( $input['script_rules'] ) && is_array( $input['script_rules'] ) ) {
				$allowed_types      = array( 'src_or_inline', 'handle', 'iframe', 'pixel' );
				$allowed_categories = array( 'preferences', 'analytics', 'marketing' );
				$seen_ids           = array();

				foreach ( $input['script_rules'] as $index => $rule ) {
					if ( ! is_array( $rule ) ) {
						continue;
					}
					$name    = isset( $rule['name'] ) && is_scalar( $rule['name'] ) ? sanitize_text_field( (string) $rule['name'] ) : '';
					$pattern = isset( $rule['pattern'] ) && is_scalar( $rule['pattern'] ) ? trim( sanitize_text_field( (string) $rule['pattern'] ) ) : '';
					if ( '' === $pattern ) {
						continue;
					}
					$rule_id = ! empty( $rule['id'] ) && is_scalar( $rule['id'] ) ? sanitize_key( (string) $rule['id'] ) : 'rule-' . absint( $index ) . '-' . wp_rand( 100, 999 );
					if ( '' === $rule_id || isset( $seen_ids[ $rule_id ] ) ) {
						$suffix = 1;
						$base   = '' !== $rule_id ? $rule_id : 'rule-' . absint( $index );
						while ( isset( $seen_ids[ $base . '-' . $suffix ] ) ) {
							++$suffix;
						}
						$rule_id = $base . '-' . $suffix;
					}
					$seen_ids[ $rule_id ] = true;
					$raw_match_type       = isset( $rule['match_type'] ) && is_scalar( $rule['match_type'] ) ? (string) $rule['match_type'] : 'src_or_inline';
					$raw_category         = isset( $rule['category'] ) && is_scalar( $rule['category'] ) ? (string) $rule['category'] : 'analytics';
					$match_type           = in_array( $raw_match_type, $allowed_types, true ) ? $raw_match_type : 'src_or_inline';
					$category             = in_array( $raw_category, $allowed_categories, true ) ? $raw_category : 'analytics';
					$sanitized_rules[]    = array(
						'id'         => $rule_id,
						'name'       => $name ? $name : $pattern,
						'pattern'    => $pattern,
						'match_type' => $match_type,
						'category'   => $category,
						'enabled'    => ! empty( $rule['enabled'] ),
					);
				}
			}

			$current['script_rules'] = $sanitized_rules;
		}

		return $current;
	}

	/**
	 * Sanitize Integrations & Audit Log settings section.
	 *
	 * @param array $input       Raw input.
	 * @param array $current     Existing settings.
	 * @param bool  $is_tab_form True for HTML form submissions.
	 * @return array
	 */
	private static function sanitize_integrations_section( array $input, array $current, $is_tab_form ) {
		$bool_keys = array(
			'gcm_enabled',
			'gcm_ads_data_redaction',
			'gcm_url_passthrough',
			'gcm_push_datalayer_event',
			'wp_consent_api_enabled',
			'audit_log_enabled',
		);
		foreach ( $bool_keys as $key ) {
			if ( $is_tab_form || array_key_exists( $key, $input ) ) {
				$current[ $key ] = ! empty( $input[ $key ] );
			}
		}

		if ( $is_tab_form || array_key_exists( 'gcm_wait_for_update', $input ) ) {
			$current['gcm_wait_for_update'] = max( 0, min( 5000, absint( $input['gcm_wait_for_update'] ?? 500 ) ) );
		}

		if ( $is_tab_form || array_key_exists( 'audit_log_retention_days', $input ) ) {
			$current['audit_log_retention_days'] = max( 7, min( 3650, absint( $input['audit_log_retention_days'] ?? 365 ) ) );
		}

		if ( $is_tab_form || array_key_exists( 'trusted_proxy_header', $input ) ) {
			$allowed_headers                 = array( '', 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' );
			$raw_header                      = isset( $input['trusted_proxy_header'] ) && is_scalar( $input['trusted_proxy_header'] ) ? strtoupper( trim( (string) $input['trusted_proxy_header'] ) ) : '';
			$current['trusted_proxy_header'] = in_array( $raw_header, $allowed_headers, true ) ? $raw_header : '';
		}

		if ( $is_tab_form || array_key_exists( 'trusted_proxy_ips', $input ) ) {
			$raw_ips     = isset( $input['trusted_proxy_ips'] ) && is_scalar( $input['trusted_proxy_ips'] ) ? (string) $input['trusted_proxy_ips'] : '';
			$tokens      = preg_split( '/[\s,]+/', trim( $raw_ips ) );
			$valid_cidrs = array();
			if ( is_array( $tokens ) ) {
				foreach ( $tokens as $tok ) {
					$tok = trim( $tok );
					if ( '' === $tok ) {
						continue;
					}
					if ( false !== strpos( $tok, '/' ) ) {
						list( $subnet, $prefix ) = explode( '/', $tok, 2 );
						$is_v4                   = false !== filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
						$is_v6                   = false !== filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
						if ( ctype_digit( $prefix ) && ( ( $is_v4 && (int) $prefix <= 32 ) || ( $is_v6 && (int) $prefix <= 128 ) ) ) {
							$valid_cidrs[] = $subnet . '/' . (int) $prefix;
						}
					} elseif ( filter_var( $tok, FILTER_VALIDATE_IP ) ) {
						$valid_cidrs[] = $tok;
					}
				}
			}
			$current['trusted_proxy_ips'] = implode( ', ', array_values( array_unique( $valid_cidrs ) ) );
		}

		return $current;
	}

	/**
	 * Sanitize hex color value with fallback.
	 *
	 * @param string $color    Raw color.
	 * @param string $fallback Default hex color.
	 * @return string
	 */
	public static function sanitize_hex( $color, $fallback ) {
		if ( ! is_string( $color ) ) {
			return $fallback;
		}
		$sanitized = sanitize_hex_color( $color );
		return $sanitized ? $sanitized : $fallback;
	}
}
