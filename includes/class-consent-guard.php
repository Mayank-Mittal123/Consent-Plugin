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

		add_action( 'wp_login', array( $this, 'on_user_login' ), 10, 2 );
		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) {
			$this->link_logged_in_user_consent_id( get_current_user_id() );
		}

		$this->rest_api->init();
		$this->integrations->init();

		if ( is_admin() ) {
			$this->admin->init();
		} else {
			$this->script_blocker->init();
			$this->frontend->init();
		}
	}

	/**
	 * Link visitor's consent cookie ID to their WordPress user account on login.
	 *
	 * @param string  $user_login Username.
	 * @param WP_User $user       Authenticated user object.
	 * @return void
	 */
	public function on_user_login( $user_login, $user ) {
		if ( is_object( $user ) && ! empty( $user->ID ) ) {
			$this->link_logged_in_user_consent_id( (int) $user->ID );
		}
	}

	/**
	 * Store the current visitor's validated Consent ID in user meta (capped at 20 IDs)
	 * so WordPress's built-in Personal Data Export and Erasure tools can locate their
	 * audit log entries without requiring custom site filters.
	 *
	 * @param int $user_id WordPress user ID.
	 * @return void
	 */
	public function link_logged_in_user_consent_id( $user_id ) {
		$user_id = (int) $user_id;
		if ( $user_id <= 0 || ! function_exists( 'get_user_meta' ) || ! function_exists( 'update_user_meta' ) ) {
			return;
		}
		$cookie = Consent_Guard_Settings::get_visitor_consent_cookie();
		if ( ! is_array( $cookie ) || empty( $cookie['id'] ) ) {
			return;
		}
		$cid      = (string) $cookie['id'];
		$existing = get_user_meta( $user_id, '_consent_guard_consent_ids', true );
		if ( ! is_array( $existing ) ) {
			$existing = array();
		}
		if ( in_array( $cid, $existing, true ) ) {
			return;
		}
		$existing[] = $cid;
		if ( count( $existing ) > 20 ) {
			$existing = array_slice( $existing, -20 );
		}
		update_user_meta( $user_id, '_consent_guard_consent_ids', array_values( $existing ) );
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
