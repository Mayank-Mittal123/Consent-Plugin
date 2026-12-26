<?php
/**
 * Uninstall routine for ConsentGuard.
 *
 * Runs only when the plugin is deleted from WordPress Admin.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Clean up ConsentGuard data for the current site if opted in.
 *
 * @return void
 */
function consent_guard_uninstall_single_site() {
	$options = get_option( 'consent_guard_settings', array() );

	if ( ! empty( $options['delete_data_on_uninstall'] ) ) {
		global $wpdb;

		$table_name = $wpdb->prefix . 'cg_consent_logs';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( "DROP TABLE IF EXISTS `{$table_name}`" );

		delete_option( 'consent_guard_settings' );
		delete_option( 'consent_guard_db_version' );
		delete_option( 'consent_guard_salt' );
		delete_option( 'consent_guard_known_versions' );
		delete_option( 'consent_guard_merged_default_rules' );
		delete_option( 'cg_rl_gc_last' );
		delete_option( 'cg_rl_gc_cursor' );
		delete_option( 'consent_guard_schema_failed' );
		delete_transient( 'consent_guard_unsanitized_url_count' );
		delete_transient( 'consent_guard_upgrade_backoff' );
		if ( function_exists( 'delete_metadata' ) ) {
			delete_metadata( 'user', 0, '_consent_guard_consent_ids', '', true );
		}
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( "DELETE FROM {$wpdb->options} WHERE option_name LIKE 'cg\_rlb\_%' OR option_name LIKE '\_transient\_cg\_rlf\_%' OR option_name LIKE '\_transient\_timeout\_cg\_rlf\_%'" );
		wp_clear_scheduled_hook( 'consent_guard_purge_old_logs' );
	}
}

if ( is_multisite() ) {
	$site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $site_ids as $site_id ) {
		switch_to_blog( (int) $site_id );
		consent_guard_uninstall_single_site();
		restore_current_blog();
	}
} else {
	consent_guard_uninstall_single_site();
}
