<?php
/**
 * Plugin Name:       ConsentGuard — GDPR & CCPA Cookie Consent
 * Description:       GDPR & CCPA cookie consent banner with prior script blocking, Google Consent Mode v2, WP Consent API support, and a pseudonymized audit log.
 * Version:           1.1.7
 * Requires at least: 6.0
 * Requires PHP:      8.1
 * Author:            9heaven
 * Author URI:        https://www.9heaven.in/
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

define( 'CONSENT_GUARD_VERSION', '1.1.7' );
define( 'CONSENT_GUARD_MIN_PHP', '8.1' );
define( 'CONSENT_GUARD_FILE', __FILE__ );
define( 'CONSENT_GUARD_PATH', plugin_dir_path( __FILE__ ) );
define( 'CONSENT_GUARD_URL', plugin_dir_url( __FILE__ ) );
define( 'CONSENT_GUARD_BASENAME', plugin_basename( __FILE__ ) );
define( 'CONSENT_GUARD_DB_VERSION', '1.1.7' );

/**
 * Display an admin notice when the server PHP version is below the minimum requirement.
 *
 * @return void
 */
function consent_guard_php_version_notice() {
	if ( ! current_user_can( 'activate_plugins' ) ) {
		return;
	}
	printf(
		'<div class="notice notice-error"><p>%s</p></div>',
		esc_html(
			sprintf(
				/* translators: 1: Required PHP version, 2: Current PHP version. */
				__( 'ConsentGuard requires PHP %1$s or higher. Your server is currently running PHP %2$s.', 'consent-guard' ),
				CONSENT_GUARD_MIN_PHP,
				PHP_VERSION
			)
		)
	);
}

if ( version_compare( PHP_VERSION, CONSENT_GUARD_MIN_PHP, '<' ) ) {
	add_action( 'admin_notices', 'consent_guard_php_version_notice' );
	add_action( 'network_admin_notices', 'consent_guard_php_version_notice' );
	return;
}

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
	Consent_Guard_Settings::merge_missing_default_rules( array( 'gtm', 'gtm-noscript', 'tracking-pixels', 'bing-uet', 'pinterest-tag', 'snap-pixel', 'x-pixel', 'reddit-pixel' ) );
	Consent_Guard_Database::create_table();

	if ( ! wp_next_scheduled( 'consent_guard_purge_old_logs' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'consent_guard_purge_old_logs' );
	}
	if ( ! wp_next_scheduled( 'consent_guard_cleanup_rate_limits' ) ) {
		wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'consent_guard_cleanup_rate_limits' );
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
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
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
 * Provision ConsentGuard defaults and database table for newly created Multisite sites
 * when the plugin is network-activated.
 *
 * @param WP_Site $new_site Newly initialized site object.
 * @return void
 */
function consent_guard_on_initialize_site( $new_site ) {
	if ( ! is_object( $new_site ) || empty( $new_site->blog_id ) ) {
		return;
	}
	if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}
	if ( function_exists( 'is_plugin_active_for_network' ) && is_plugin_active_for_network( CONSENT_GUARD_BASENAME ) ) {
		switch_to_blog( (int) $new_site->blog_id );
		consent_guard_activate_single_site();
		restore_current_blog();
	}
}
add_action( 'wp_initialize_site', 'consent_guard_on_initialize_site', 20 );

/**
 * Run single-site deactivation routine.
 *
 * @return void
 */
function consent_guard_deactivate_single_site() {
	wp_clear_scheduled_hook( 'consent_guard_purge_old_logs' );
	wp_clear_scheduled_hook( 'consent_guard_cleanup_rate_limits' );
}

/**
 * Plugin deactivation routine (supports single-site and Multisite network deactivation).
 *
 * @param bool $network_wide Whether deactivated network-wide on Multisite.
 * @return void
 */
function consent_guard_deactivate( $network_wide = false ) {
	if ( is_multisite() && $network_wide ) {
		$site_ids = get_sites(
			array(
				'fields' => 'ids',
				'number' => 0,
			)
		);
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
