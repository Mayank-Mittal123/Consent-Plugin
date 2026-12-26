<?php
/**
 * Plugin Name:       ConsentGuard — GDPR & CCPA Cookie Consent
 * Plugin URI:        https://example.com/consent-guard
 * Description:       Full GDPR & CCPA cookie consent management with granular categories, prior script blocking, Google Consent Mode v2, WP Consent API compatibility, and an anonymized consent audit log.
 * Version:           1.0.5
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            ConsentGuard
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       consent-guard
 * Domain Path:       /languages
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

define( 'CONSENT_GUARD_VERSION', '1.0.5' );
define( 'CONSENT_GUARD_FILE', __FILE__ );
define( 'CONSENT_GUARD_PATH', plugin_dir_path( __FILE__ ) );
define( 'CONSENT_GUARD_URL', plugin_dir_url( __FILE__ ) );
define( 'CONSENT_GUARD_BASENAME', plugin_basename( __FILE__ ) );
define( 'CONSENT_GUARD_DB_VERSION', '1.0.0' );

require_once CONSENT_GUARD_PATH . 'includes/class-settings.php';
require_once CONSENT_GUARD_PATH . 'includes/class-database.php';
require_once CONSENT_GUARD_PATH . 'includes/class-rest-api.php';
require_once CONSENT_GUARD_PATH . 'includes/class-script-blocker.php';
require_once CONSENT_GUARD_PATH . 'includes/class-integrations.php';
require_once CONSENT_GUARD_PATH . 'includes/class-frontend.php';
require_once CONSENT_GUARD_PATH . 'includes/class-admin.php';
require_once CONSENT_GUARD_PATH . 'includes/class-consent-guard.php';

/**
 * Run single-site activation routine.
 *
 * @return void
 */
function consent_guard_activate_single_site() {
	Consent_Guard_Settings::seed_defaults();
	Consent_Guard_Database::create_table();

	if ( ! wp_next_scheduled( 'consent_guard_purge_old_logs' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'consent_guard_purge_old_logs' );
	}
}

/**
 * Plugin activation routine (supports single-site and Multisite network activation).
 *
 * @param bool $network_wide Whether activated network-wide on Multisite.
 * @return void
 */
function consent_guard_activate( $network_wide = false ) {
	if ( is_multisite() && $network_wide ) {
		$site_ids = get_sites( array( 'fields' => 'ids' ) );
		foreach ( $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			consent_guard_activate_single_site();
			restore_current_blog();
		}
		return;
	}

	consent_guard_activate_single_site();
}
register_activation_hook( __FILE__, 'consent_guard_activate' );

/**
 * Run single-site deactivation routine.
 *
 * @return void
 */
function consent_guard_deactivate_single_site() {
	$timestamp = wp_next_scheduled( 'consent_guard_purge_old_logs' );
	if ( $timestamp ) {
		wp_unschedule_event( $timestamp, 'consent_guard_purge_old_logs' );
	}
}

/**
 * Plugin deactivation routine (supports single-site and Multisite network deactivation).
 *
 * @param bool $network_wide Whether deactivated network-wide on Multisite.
 * @return void
 */
function consent_guard_deactivate( $network_wide = false ) {
	if ( is_multisite() && $network_wide ) {
		$site_ids = get_sites( array( 'fields' => 'ids' ) );
		foreach ( $site_ids as $site_id ) {
			switch_to_blog( (int) $site_id );
			consent_guard_deactivate_single_site();
			restore_current_blog();
		}
		return;
	}

	consent_guard_deactivate_single_site();
}
register_deactivation_hook( __FILE__, 'consent_guard_deactivate' );

/**
 * Initialize the plugin after all plugins are loaded.
 *
 * @return void
 */
function consent_guard_init() {
	Consent_Guard::instance();
}
add_action( 'plugins_loaded', 'consent_guard_init' );
