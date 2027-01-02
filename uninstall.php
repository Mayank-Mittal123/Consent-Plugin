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
 * @return bool True if data deletion ran for this site, false if opted out.
 */
function consent_guard_uninstall_single_site() {
	$options = get_option( 'consent_guard_settings', array() );

	if ( ! empty( $options['delete_data_on_uninstall'] ) ) {
		global $wpdb;

		$table_name       = $wpdb->prefix . 'cg_consent_logs';
		$rate_limit_table = $wpdb->prefix . 'cg_rate_limits';
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( "DROP TABLE IF EXISTS `{$table_name}`" );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query( "DROP TABLE IF EXISTS `{$rate_limit_table}`" );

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
			$blog_prefix = method_exists( $wpdb, 'get_blog_prefix' ) ? (string) $wpdb->get_blog_prefix() : (string) $wpdb->prefix;
			delete_metadata( 'user', 0, $blog_prefix . '_consent_guard_consent_ids', '', true );
		}

		// Portable MySQL/SQLite cleanup of any legacy wp_options rate-limit buckets and fallback transients.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$wpdb->query(
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s ESCAPE '!' OR option_name LIKE %s ESCAPE '!' OR option_name LIKE %s ESCAPE '!'",
				'cg!_rlb!_%',
				'!_transient!_cg!_rlf!_%',
				'!_transient!_timeout!_cg!_rlf!_%'
			)
		);
		wp_clear_scheduled_hook( 'consent_guard_purge_old_logs' );
		wp_clear_scheduled_hook( 'consent_guard_cleanup_rate_limits' );
		return true;
	}

	return false;
}

if ( is_multisite() ) {
	$site_ids          = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	$all_sites_deleted = ! empty( $site_ids );
	foreach ( $site_ids as $site_id ) {
		switch_to_blog( (int) $site_id );
		if ( ! consent_guard_uninstall_single_site() ) {
			$all_sites_deleted = false;
		}
		restore_current_blog();
	}
	// Remove legacy pre-v1.1.7 unprefixed user meta only if every site on the network opted into data deletion.
	if ( $all_sites_deleted && function_exists( 'delete_metadata' ) ) {
		delete_metadata( 'user', 0, '_consent_guard_consent_ids', '', true );
	}
} else {
	if ( consent_guard_uninstall_single_site() && function_exists( 'delete_metadata' ) ) {
		delete_metadata( 'user', 0, '_consent_guard_consent_ids', '', true );
	}
}
