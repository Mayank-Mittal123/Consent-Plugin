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
	 * Per-request cached merged settings.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Clear the in-memory settings cache.
	 *
	 * @return void
	 */
	public static function clear_cache() {
		self::$cache = null;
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
				'id'         => 'youtube-embeds',
				'name'       => 'YouTube Embedded Videos',
				'pattern'    => 'youtube.com/embed, youtube-nocookie.com/embed',
				'match_type' => 'iframe',
				'category'   => 'marketing',
				'enabled'    => false,
			),
		);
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
			'reload_on_revoke'         => false,
			'show_reopen_button'       => false,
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
			'cat_analytics_desc'       => __( 'Helps us understand how visitors interact with our website by collecting and reporting anonymized usage insights.', 'consent-guard' ),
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

			// Audit Log.
			'audit_log_enabled'        => true,
			'audit_log_retention_days' => 365,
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
	}

	/**
	 * Retrieve all settings merged with defaults.
	 *
	 * @return array
	 */
	public static function get_all() {
		if ( null !== self::$cache ) {
			return self::$cache;
		}

		$saved    = get_option( self::OPTION_NAME, array() );
		$defaults = self::get_defaults();

		if ( ! is_array( $saved ) ) {
			$saved = array();
		}

		self::$cache = wp_parse_args( $saved, $defaults );
		return self::$cache;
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
	 * @return array
	 */
	public static function get_default_consent_state() {
		$mode = self::get( 'compliance_mode', 'both' );

		if ( 'ccpa' === $mode ) {
			return array(
				'necessary'   => true,
				'preferences' => true,
				'analytics'   => true,
				'marketing'   => true,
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
	 * Read and decode the visitor's consent cookie, if present and matching the current version.
	 *
	 * @return array|null Associative array with categories/version/id, or null if absent/outdated.
	 */
	public static function get_visitor_consent_cookie() {
		$cookie_name = self::sanitize_cookie_name( self::get( 'cookie_name', 'consent_guard_consent' ) );

		if ( empty( $_COOKIE[ $cookie_name ] ) || ! is_string( $_COOKIE[ $cookie_name ] ) ) {
			return null;
		}

		$raw     = wp_unslash( $_COOKIE[ $cookie_name ] );
		$decoded = json_decode( rawurldecode( $raw ), true );

		if ( ! is_array( $decoded ) || empty( $decoded['categories'] ) || ! is_array( $decoded['categories'] ) ) {
			return null;
		}

		$current_version = (string) self::get( 'consent_version', '1.0' );
		if ( empty( $decoded['version'] ) || (string) $decoded['version'] !== $current_version ) {
			return null;
		}

		$categories = array(
			'necessary'   => true,
			'preferences' => ! empty( $decoded['categories']['preferences'] ),
			'analytics'   => ! empty( $decoded['categories']['analytics'] ),
			'marketing'   => ! empty( $decoded['categories']['marketing'] ),
		);

		return array(
			'id'         => isset( $decoded['id'] ) ? sanitize_text_field( $decoded['id'] ) : '',
			'version'    => $current_version,
			'categories' => $categories,
			'timestamp'  => isset( $decoded['timestamp'] ) ? absint( $decoded['timestamp'] ) : 0,
		);
	}

	/**
	 * Determine whether a visitor currently has consent for a specific category.
	 *
	 * @param string $category Category slug.
	 * @return bool
	 */
	public static function visitor_has_consent( $category ) {
		if ( 'necessary' === $category ) {
			return true;
		}

		$cookie = self::get_visitor_consent_cookie();
		if ( null !== $cookie ) {
			return ! empty( $cookie['categories'][ $category ] );
		}

		$defaults = self::get_default_consent_state();
		return ! empty( $defaults[ $category ] );
	}

	/**
	 * Sanitize settings submitted from the WordPress Settings API.
	 *
	 * Merges with existing saved settings so saving one tab never wipes another tab's options.
	 *
	 * @param array $input Raw submitted form values.
	 * @return array Sanitized settings array.
	 */
	public static function sanitize( $input ) {
		$current = self::get_all();

		if ( ! is_array( $input ) ) {
			return $current;
		}

		$defaults = self::get_defaults();
		$tab      = isset( $input['_active_tab'] ) && is_scalar( $input['_active_tab'] ) ? sanitize_key( (string) $input['_active_tab'] ) : 'general';

		if ( 'general' === $tab ) {
			$compliance_mode                     = isset( $input['compliance_mode'] ) && is_scalar( $input['compliance_mode'] ) ? (string) $input['compliance_mode'] : 'both';
			$reopen_position                     = isset( $input['reopen_button_position'] ) && is_scalar( $input['reopen_button_position'] ) ? (string) $input['reopen_button_position'] : 'bottom-left';
			$current['enabled']                  = ! empty( $input['enabled'] );
			$current['compliance_mode']          = in_array( $compliance_mode, array( 'gdpr', 'ccpa', 'both' ), true ) ? $compliance_mode : 'both';
			$current['respect_dnt_gpc']          = ! empty( $input['respect_dnt_gpc'] );
			$version                             = ! empty( $input['consent_version'] ) && is_scalar( $input['consent_version'] ) ? substr( sanitize_text_field( (string) $input['consent_version'] ), 0, 32 ) : '1.0';
			$current['consent_version']          = '' !== $version ? $version : '1.0';
			$current['cookie_name']              = self::sanitize_cookie_name( $input['cookie_name'] ?? 'consent_guard_consent' );
			$current['cookie_expiry_days']       = max( 1, min( 730, absint( $input['cookie_expiry_days'] ?? 180 ) ) );
			$current['reload_on_revoke']         = ! empty( $input['reload_on_revoke'] );
			$current['show_reopen_button']       = ! empty( $input['show_reopen_button'] );
			$current['reopen_button_position']   = in_array( $reopen_position, array( 'bottom-left', 'bottom-right' ), true ) ? $reopen_position : 'bottom-left';
			$reopen_label                        = isset( $input['reopen_button_label'] ) && is_scalar( $input['reopen_button_label'] ) ? sanitize_text_field( (string) $input['reopen_button_label'] ) : $current['reopen_button_label'];
			$current['reopen_button_label']      = '' !== $reopen_label ? $reopen_label : $defaults['reopen_button_label'];
			$current['privacy_policy_url']       = isset( $input['privacy_policy_url'] ) && is_string( $input['privacy_policy_url'] ) ? esc_url_raw( $input['privacy_policy_url'] ) : '';
			$privacy_label                       = isset( $input['privacy_policy_label'] ) && is_scalar( $input['privacy_policy_label'] ) ? sanitize_text_field( (string) $input['privacy_policy_label'] ) : $current['privacy_policy_label'];
			$current['privacy_policy_label']     = '' !== $privacy_label ? $privacy_label : $defaults['privacy_policy_label'];
			$current['delete_data_on_uninstall'] = ! empty( $input['delete_data_on_uninstall'] );
		} elseif ( 'appearance' === $tab ) {
			$positions                           = array( 'bottom-bar', 'top-bar', 'bottom-left', 'bottom-right', 'center-modal' );
			$banner_position                     = isset( $input['banner_position'] ) && is_scalar( $input['banner_position'] ) ? (string) $input['banner_position'] : 'bottom-bar';
			$current['banner_position']          = in_array( $banner_position, $positions, true ) ? $banner_position : 'bottom-bar';
			$current['banner_title']             = isset( $input['banner_title'] ) && is_scalar( $input['banner_title'] ) ? sanitize_text_field( (string) $input['banner_title'] ) : '';
			$current['banner_message']           = isset( $input['banner_message'] ) && is_string( $input['banner_message'] ) ? wp_kses_post( $input['banner_message'] ) : '';
			$accept_label                        = isset( $input['accept_all_label'] ) && is_scalar( $input['accept_all_label'] ) ? sanitize_text_field( (string) $input['accept_all_label'] ) : $current['accept_all_label'];
			$reject_label                        = isset( $input['reject_all_label'] ) && is_scalar( $input['reject_all_label'] ) ? sanitize_text_field( (string) $input['reject_all_label'] ) : $current['reject_all_label'];
			$customize_label                     = isset( $input['customize_label'] ) && is_scalar( $input['customize_label'] ) ? sanitize_text_field( (string) $input['customize_label'] ) : $current['customize_label'];
			$save_label                          = isset( $input['save_preferences_label'] ) && is_scalar( $input['save_preferences_label'] ) ? sanitize_text_field( (string) $input['save_preferences_label'] ) : $current['save_preferences_label'];
			$dns_label                           = isset( $input['do_not_sell_label'] ) && is_scalar( $input['do_not_sell_label'] ) ? sanitize_text_field( (string) $input['do_not_sell_label'] ) : $current['do_not_sell_label'];
			$current['accept_all_label']         = '' !== $accept_label ? $accept_label : $defaults['accept_all_label'];
			$current['reject_all_label']         = '' !== $reject_label ? $reject_label : $defaults['reject_all_label'];
			$current['customize_label']          = '' !== $customize_label ? $customize_label : $defaults['customize_label'];
			$current['save_preferences_label']   = '' !== $save_label ? $save_label : $defaults['save_preferences_label'];
			$current['do_not_sell_label']        = '' !== $dns_label ? $dns_label : $defaults['do_not_sell_label'];
			$current['bg_color']                 = self::sanitize_hex( $input['bg_color'] ?? '', '#ffffff' );
			$current['text_color']               = self::sanitize_hex( $input['text_color'] ?? '', '#1e293b' );
			$current['accent_color']             = self::sanitize_hex( $input['accent_color'] ?? '', '#2563eb' );
			$current['primary_btn_bg']           = self::sanitize_hex( $input['primary_btn_bg'] ?? '', '#2563eb' );
			$current['primary_btn_text']         = self::sanitize_hex( $input['primary_btn_text'] ?? '', '#ffffff' );
			$current['secondary_btn_bg']         = self::sanitize_hex( $input['secondary_btn_bg'] ?? '', '#f1f5f9' );
			$current['secondary_btn_text']       = self::sanitize_hex( $input['secondary_btn_text'] ?? '', '#0f172a' );
			$current['border_radius']            = max( 0, min( 32, absint( $input['border_radius'] ?? 12 ) ) );

			foreach ( self::get_categories() as $cat ) {
				$cat_title                     = isset( $input[ "cat_{$cat}_title" ] ) && is_scalar( $input[ "cat_{$cat}_title" ] ) ? sanitize_text_field( (string) $input[ "cat_{$cat}_title" ] ) : $current[ "cat_{$cat}_title" ];
				$current[ "cat_{$cat}_title" ] = '' !== $cat_title ? $cat_title : $defaults[ "cat_{$cat}_title" ];
				$current[ "cat_{$cat}_desc" ]  = isset( $input[ "cat_{$cat}_desc" ] ) && is_scalar( $input[ "cat_{$cat}_desc" ] ) ? sanitize_textarea_field( (string) $input[ "cat_{$cat}_desc" ] ) : $current[ "cat_{$cat}_desc" ];
			}
		} elseif ( 'scripts' === $tab ) {
			$current['script_blocking_enabled'] = ! empty( $input['script_blocking_enabled'] );
			$current['output_buffer_blocking']  = ! empty( $input['output_buffer_blocking'] );
			$sanitized_rules                    = array();

			if ( ! empty( $input['script_rules'] ) && is_array( $input['script_rules'] ) ) {
				$allowed_types      = array( 'src_or_inline', 'handle', 'iframe' );
				$allowed_categories = array( 'preferences', 'analytics', 'marketing' );

				foreach ( $input['script_rules'] as $index => $rule ) {
					if ( ! is_array( $rule ) ) {
						continue;
					}
					$name    = isset( $rule['name'] ) && is_scalar( $rule['name'] ) ? sanitize_text_field( (string) $rule['name'] ) : '';
					$pattern = isset( $rule['pattern'] ) && is_scalar( $rule['pattern'] ) ? sanitize_text_field( (string) $rule['pattern'] ) : '';
					if ( '' === $name && '' === $pattern ) {
						continue;
					}
					$rule_id           = ! empty( $rule['id'] ) && is_scalar( $rule['id'] ) ? sanitize_key( (string) $rule['id'] ) : 'rule-' . absint( $index ) . '-' . wp_rand( 100, 999 );
					$raw_match_type    = isset( $rule['match_type'] ) && is_scalar( $rule['match_type'] ) ? (string) $rule['match_type'] : 'src_or_inline';
					$raw_category      = isset( $rule['category'] ) && is_scalar( $rule['category'] ) ? (string) $rule['category'] : 'analytics';
					$match_type        = in_array( $raw_match_type, $allowed_types, true ) ? $raw_match_type : 'src_or_inline';
					$category          = in_array( $raw_category, $allowed_categories, true ) ? $raw_category : 'analytics';
					$sanitized_rules[] = array(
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
		} elseif ( 'integrations' === $tab ) {
			$current['gcm_enabled']              = ! empty( $input['gcm_enabled'] );
			$current['gcm_wait_for_update']      = max( 0, min( 5000, absint( $input['gcm_wait_for_update'] ?? 500 ) ) );
			$current['gcm_ads_data_redaction']   = ! empty( $input['gcm_ads_data_redaction'] );
			$current['gcm_url_passthrough']      = ! empty( $input['gcm_url_passthrough'] );
			$current['gcm_push_datalayer_event'] = ! empty( $input['gcm_push_datalayer_event'] );
			$current['wp_consent_api_enabled']   = ! empty( $input['wp_consent_api_enabled'] );
			$current['audit_log_enabled']        = ! empty( $input['audit_log_enabled'] );
			$current['audit_log_retention_days'] = max( 7, min( 3650, absint( $input['audit_log_retention_days'] ?? 365 ) ) );
		}

		self::clear_cache();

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
