<?php
/**
 * Main plugin orchestrator class.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard {

	/**
	 * Singleton instance.
	 *
	 * @var Consent_Guard|null
	 */
	private static $instance = null;

	/**
	 * Module instances.
	 *
	 * @var Consent_Guard_REST_API
	 */
	public $rest_api;

	/**
	 * @var Consent_Guard_Script_Blocker
	 */
	public $script_blocker;

	/**
	 * @var Consent_Guard_Integrations
	 */
	public $integrations;

	/**
	 * @var Consent_Guard_Frontend
	 */
	public $frontend;

	/**
	 * @var Consent_Guard_Admin
	 */
	public $admin;

	/**
	 * Retrieve singleton instance.
	 *
	 * @return Consent_Guard
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Constructor.
	 */
	private function __construct() {
		add_action( 'init', array( $this, 'load_textdomain' ), 1 );
		add_action( 'init', array( $this, 'init_modules' ), 5 );
		add_action( 'consent_guard_purge_old_logs', array( 'Consent_Guard_Database', 'purge_old_logs' ) );
		add_action( 'consent_guard_purge_old_logs', array( 'Consent_Guard_Database', 'cleanup_stale_rate_limit_buckets' ) );
		add_action( 'consent_guard_cleanup_rate_limits', array( 'Consent_Guard_Database', 'cleanup_stale_rate_limit_buckets' ) );

		// Declare WP Consent API registration early without triggering early textdomain loading.
		add_filter( 'wp_consent_api_registered_' . CONSENT_GUARD_BASENAME, array( $this, 'filter_wp_consent_api_registered' ) );

		// Clear cached settings and rules whenever the option changes or Multisite blog switches.
		add_action( 'update_option_' . Consent_Guard_Settings::OPTION_NAME, array( $this, 'on_settings_changed' ) );
		add_action( 'add_option_' . Consent_Guard_Settings::OPTION_NAME, array( $this, 'on_settings_changed' ) );
		add_action( 'delete_option_' . Consent_Guard_Settings::OPTION_NAME, array( $this, 'on_settings_changed' ) );
		add_action( 'switch_blog', array( $this, 'on_switch_blog' ) );

		$this->rest_api       = new Consent_Guard_REST_API();
		$this->script_blocker = new Consent_Guard_Script_Blocker();
		$this->integrations   = new Consent_Guard_Integrations();
		$this->frontend       = new Consent_Guard_Frontend();
		$this->admin          = new Consent_Guard_Admin();
	}

	/**
	 * Clear in-memory caches when plugin settings change.
	 *
	 * @return void
	 */
	public function on_settings_changed() {
		Consent_Guard_Settings::clear_cache();
		if ( $this->script_blocker ) {
			$this->script_blocker->clear_rules_cache();
		}
	}

	/**
	 * Clear cached rules when switching blogs in a Multisite network.
	 *
	 * @return void
	 */
	public function on_switch_blog() {
		if ( $this->script_blocker ) {
			$this->script_blocker->clear_rules_cache();
		}
	}

	/**
	 * Initialize plugin modules on `init` (after textdomain is loaded).
	 *
	 * @return void
	 */
	public function init_modules() {
		Consent_Guard_Database::maybe_upgrade();

		$this->rest_api->init();
		$this->integrations->init();

		// Register Personal Data Exporter & Eraser unconditionally so WP-CLI and cron jobs also discover them.
		$this->admin->register_privacy_hooks();

		if ( is_admin() ) {
			$this->admin->init();
		} else {
			$this->script_blocker->init();
			$this->frontend->init();
		}
	}

	/**
	 * Return the site-scoped user meta key used to link Consent IDs to WordPress users.
	 *
	 * Matches the blog-prefixed key used by `get_user_option()` / `update_user_option()`
	 * so Multisite subsites remain strictly isolated in the shared `wp_usermeta` table.
	 *
	 * @return string
	 */
	public static function get_user_consent_ids_meta_key() {
		global $wpdb;
		$prefix = ( isset( $wpdb ) && is_object( $wpdb ) && method_exists( $wpdb, 'get_blog_prefix' ) )
			? (string) $wpdb->get_blog_prefix()
			: ( isset( $wpdb->prefix ) ? (string) $wpdb->prefix : '' );
		return $prefix . '_consent_guard_consent_ids';
	}

	/**
	 * Record a Consent ID made while actively logged in to the user's site-scoped profile meta
	 * (capped at 20 IDs per site) so WordPress Personal Data Export & Erasure can locate
	 * their own consent choices without mixing Multisite subsites or linking another person's
	 * cookie on a shared browser.
	 *
	 * @param int    $user_id    Authenticated WordPress user ID.
	 * @param string $consent_id Validated Consent ID from the active consent save.
	 * @return void
	 */
	public static function link_user_consent_id( $user_id, $consent_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! is_string( $consent_id ) || ! preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $consent_id ) ) {
			return;
		}
		if ( ! function_exists( 'get_user_meta' ) ) {
			return;
		}

		$meta_key = self::get_user_consent_ids_meta_key();
		$existing = get_user_meta( $user_id, $meta_key, true );
		if ( ! is_array( $existing ) ) {
			$existing = array();
			// On single-site installs, transparently migrate pre-v1.1.7 unprefixed meta on first write.
			if ( ! function_exists( 'is_multisite' ) || ! is_multisite() ) {
				$legacy = get_user_meta( $user_id, '_consent_guard_consent_ids', true );
				if ( is_array( $legacy ) ) {
					$existing = $legacy;
				}
			}
		}

		if ( in_array( $consent_id, $existing, true ) ) {
			return;
		}
		$existing[] = $consent_id;
		if ( count( $existing ) > 20 ) {
			$existing = array_slice( $existing, -20 );
		}

		if ( function_exists( 'update_user_option' ) ) {
			update_user_option( $user_id, '_consent_guard_consent_ids', array_values( $existing ), false );
		} elseif ( function_exists( 'update_user_meta' ) ) {
			update_user_meta( $user_id, $meta_key, array_values( $existing ) );
		}

		if ( ( ! function_exists( 'is_multisite' ) || ! is_multisite() ) && function_exists( 'delete_user_meta' ) ) {
			delete_user_meta( $user_id, '_consent_guard_consent_ids' );
		}
	}

	/**
	 * Declare compatibility with WP Consent API only when plugin and integration are enabled.
	 *
	 * Reads raw saved option directly to avoid triggering translation loading before `init`.
	 *
	 * @return bool
	 */
	public function filter_wp_consent_api_registered() {
		$saved = get_option( Consent_Guard_Settings::OPTION_NAME, array() );
		if ( ! is_array( $saved ) ) {
			$saved = array();
		}
		$enabled     = array_key_exists( 'enabled', $saved ) ? ! empty( $saved['enabled'] ) : true;
		$api_enabled = array_key_exists( 'wp_consent_api_enabled', $saved ) ? ! empty( $saved['wp_consent_api_enabled'] ) : true;
		return $enabled && $api_enabled;
	}

	/**
	 * Load plugin translations.
	 *
	 * @return void
	 */
	public function load_textdomain() {
		load_plugin_textdomain(
			'consent-guard',
			false,
			dirname( CONSENT_GUARD_BASENAME ) . '/languages'
		);
	}
}
