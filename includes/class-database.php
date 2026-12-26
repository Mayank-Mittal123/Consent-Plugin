<?php
/**
 * Database layer for ConsentGuard consent audit logs.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Database {

	/**
	 * Get full prefixed table name.
	 *
	 * @return string
	 */
	public static function get_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'cg_consent_logs';
	}

	/**
	 * Create or update the consent audit log table.
	 *
	 * @return void
	 */
	public static function create_table() {
		global $wpdb;

		$table_name      = self::get_table_name();
		$charset_collate = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table_name} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			consent_id varchar(64) NOT NULL,
			consent_version varchar(32) NOT NULL DEFAULT '1.0',
			ip_hash char(64) NOT NULL,
			user_agent_hash char(64) NOT NULL DEFAULT '',
			compliance_mode varchar(16) NOT NULL DEFAULT 'both',
			action varchar(32) NOT NULL,
			categories text NOT NULL,
			page_url varchar(500) NOT NULL DEFAULT '',
			created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY  (id),
			KEY idx_consent_id (consent_id),
			KEY idx_created_at (created_at),
			KEY idx_action (action)
		) {$charset_collate};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );

		$table_exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table_name ) );
		if ( $table_exists === $table_name ) {
			update_option( 'consent_guard_db_version', CONSENT_GUARD_DB_VERSION );
		}
	}

	/**
	 * Ensure table schema is up to date.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		$installed = get_option( 'consent_guard_db_version', '' );
		if ( CONSENT_GUARD_DB_VERSION !== $installed ) {
			self::create_table();
		}
	}

	/**
	 * Retrieve or generate site-specific anonymization salt.
	 *
	 * @return string
	 */
	public static function get_salt() {
		$salt = get_option( 'consent_guard_salt', '' );
		if ( empty( $salt ) ) {
			$salt = wp_generate_password( 64, true, true );
			update_option( 'consent_guard_salt', $salt, false );
		}
		return $salt;
	}

	/**
	 * Compute salted SHA-256 hash of a value (e.g., IP address or User-Agent).
	 *
	 * @param string $value Raw value.
	 * @return string 64-char hex digest.
	 */
	public static function anonymize_hash( $value ) {
		return hash_hmac( 'sha256', (string) $value, self::get_salt() );
	}

	/**
	 * Best-effort visitor IP resolution (used ONLY for hashing, never stored raw).
	 *
	 * Defaults to REMOTE_ADDR to prevent client-header spoofing (e.g. forged
	 * X-Forwarded-For / CF-Connecting-IP headers bypassing rate limits). Sites
	 * behind a trusted reverse proxy or CDN may opt in via the
	 * `consent_guard_trusted_proxy_headers` filter.
	 *
	 * @return string
	 */
	public static function get_client_ip() {
		/**
		 * Filter the list of trusted proxy headers checked before REMOTE_ADDR.
		 *
		 * Example: add_filter( 'consent_guard_trusted_proxy_headers', fn() => array( 'HTTP_CF_CONNECTING_IP' ) );
		 *
		 * @param string[] $headers Ordered list of $_SERVER keys to trust.
		 */
		$proxy_headers = apply_filters( 'consent_guard_trusted_proxy_headers', array() );
		$candidates    = is_array( $proxy_headers ) ? $proxy_headers : array();
		$candidates[]  = 'REMOTE_ADDR';

		foreach ( $candidates as $header ) {
			if ( ! is_string( $header ) || empty( $_SERVER[ $header ] ) ) {
				continue;
			}
			$raw = sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) );
			if ( false !== strpos( $raw, ',' ) ) {
				$parts = explode( ',', $raw );
				$raw   = trim( $parts[0] );
			}
			if ( filter_var( $raw, FILTER_VALIDATE_IP ) ) {
				/**
				 * Filter the resolved client IP before it is hashed.
				 *
				 * @param string $raw Validated IP address.
				 */
				return (string) apply_filters( 'consent_guard_client_ip', $raw );
			}
		}

		return '0.0.0.0';
	}

	/**
	 * Insert a new consent audit log record.
	 *
	 * @param array $data Log fields.
	 * @return int|false Inserted row ID or false on failure.
	 */
	public static function insert_log( array $data ) {
		global $wpdb;

		if ( ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return false;
		}

		$consent_id = isset( $data['consent_id'] ) && is_scalar( $data['consent_id'] ) ? substr( sanitize_text_field( (string) $data['consent_id'] ), 0, 64 ) : '';
		if ( '' === $consent_id ) {
			return false;
		}

		$ip         = self::get_client_ip();
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		$categories = isset( $data['categories'] ) && is_array( $data['categories'] ) ? $data['categories'] : array();
		$normalized = array(
			'necessary'   => true,
			'preferences' => ! empty( $categories['preferences'] ),
			'analytics'   => ! empty( $categories['analytics'] ),
			'marketing'   => ! empty( $categories['marketing'] ),
		);

		$encoded_categories = wp_json_encode( $normalized );
		if ( false === $encoded_categories ) {
			$encoded_categories = '{}';
		}

		$raw_version = isset( $data['consent_version'] ) && is_scalar( $data['consent_version'] ) ? (string) $data['consent_version'] : (string) Consent_Guard_Settings::get( 'consent_version', '1.0' );
		$raw_mode    = isset( $data['compliance_mode'] ) && is_scalar( $data['compliance_mode'] ) ? (string) $data['compliance_mode'] : (string) Consent_Guard_Settings::get( 'compliance_mode', 'both' );
		$raw_action  = isset( $data['action'] ) && is_scalar( $data['action'] ) ? (string) $data['action'] : 'custom';
		$raw_url     = isset( $data['page_url'] ) && is_string( $data['page_url'] ) ? $data['page_url'] : '';

		$inserted = $wpdb->insert(
			self::get_table_name(),
			array(
				'consent_id'      => $consent_id,
				'consent_version' => substr( sanitize_text_field( $raw_version ), 0, 32 ),
				'ip_hash'         => self::anonymize_hash( $ip ),
				'user_agent_hash' => $user_agent ? self::anonymize_hash( $user_agent ) : '',
				'compliance_mode' => substr( sanitize_key( $raw_mode ), 0, 16 ),
				'action'          => substr( sanitize_key( $raw_action ), 0, 32 ),
				'categories'      => $encoded_categories,
				'page_url'        => substr( esc_url_raw( $raw_url ), 0, 500 ),
				'created_at'      => current_time( 'mysql', true ),
			),
			array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' )
		);

		return $inserted ? (int) $wpdb->insert_id : false;
	}

	/**
	 * Query consent audit logs with pagination and filters.
	 *
	 * @param array $args Query arguments.
	 * @return array{items: array, total: int}
	 */
	public static function get_logs( array $args = array() ) {
		global $wpdb;

		$defaults = array(
			'search'   => '',
			'action'   => '',
			'page'     => 1,
			'per_page' => 25,
		);
		$args     = wp_parse_args( $args, $defaults );

		$table  = self::get_table_name();
		$where  = array( '1=1' );
		$params = array();

		if ( ! empty( $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(consent_id LIKE %s OR ip_hash LIKE %s OR page_url LIKE %s)';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}

		if ( ! empty( $args['action'] ) ) {
			$where[]  = 'action = %s';
			$params[] = sanitize_key( $args['action'] );
		}

		$where_sql = implode( ' AND ', $where );
		$page      = max( 1, absint( $args['page'] ) );
		$per_page  = max( 1, min( 500, absint( $args['per_page'] ) ) );
		$offset    = ( $page - 1 ) * $per_page;

		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}";
		if ( ! empty( $params ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$total = (int) $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) );
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$total = (int) $wpdb->get_var( $count_sql );
		}

		$query_sql     = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT %d OFFSET %d";
		$query_params  = array_merge( $params, array( $per_page, $offset ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$items = $wpdb->get_results( $wpdb->prepare( $query_sql, $query_params ), ARRAY_A );

		return array(
			'items' => is_array( $items ) ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Fetch aggregate statistics for the admin dashboard cards.
	 *
	 * @return array
	 */
	public static function get_summary_stats() {
		global $wpdb;

		$table = self::get_table_name();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$rows = $wpdb->get_results( "SELECT action, COUNT(*) AS cnt FROM {$table} GROUP BY action", ARRAY_A );

		$stats = array(
			'total'       => 0,
			'accept_all'  => 0,
			'reject_all'  => 0,
			'custom'      => 0,
			'do_not_sell' => 0,
			'gpc_opt_out' => 0,
			'withdraw'    => 0,
		);

		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				$count           = (int) $row['cnt'];
				$stats['total'] += $count;
				$act             = $row['action'];
				if ( isset( $stats[ $act ] ) ) {
					$stats[ $act ] = $count;
				}
			}
		}

		return $stats;
	}

	/**
	 * Delete audit records older than the configured retention period.
	 *
	 * @param int|null $retention_days Override retention days.
	 * @return int Number of rows deleted.
	 */
	public static function purge_old_logs( $retention_days = null ) {
		global $wpdb;

		if ( null === $retention_days ) {
			$retention_days = absint( Consent_Guard_Settings::get( 'audit_log_retention_days', 365 ) );
		}
		$retention_days = max( 1, $retention_days );

		$cutoff = gmdate( 'Y-m-d H:i:s', time() - ( $retention_days * DAY_IN_SECONDS ) );
		$table  = self::get_table_name();

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE created_at < %s", $cutoff ) );
		return is_numeric( $deleted ) ? (int) $deleted : 0;
	}

	/**
	 * Truncate all consent logs (manual admin action).
	 *
	 * @return void
	 */
	public static function delete_all_logs() {
		global $wpdb;
		$table = self::get_table_name();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$result = $wpdb->query( "TRUNCATE TABLE {$table}" );
		if ( false === $result ) {
			// Fallback for MySQL accounts without DROP privilege required by TRUNCATE.
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$wpdb->query( "DELETE FROM {$table}" );
		}
	}

	/**
	 * Escape a CSV cell to prevent spreadsheet formula injection.
	 *
	 * @param string $value Cell value.
	 * @return string
	 */
	public static function escape_csv_cell( $value ) {
		$value = (string) $value;
		if ( '' !== $value && preg_match( '/^(?:[\t\r\n]|[\s]*[=+\-@])/', $value ) ) {
			return "'" . $value;
		}
		return $value;
	}

	/**
	 * Stream filtered logs as a downloadable CSV file.
	 *
	 * @param array $args Filter arguments.
	 * @return void
	 */
	public static function stream_csv( array $args = array() ) {
		$filename = 'consent-guard-audit-log-' . gmdate( 'Y-m-d' ) . '.csv';

		if ( ! headers_sent() ) {
			while ( ob_get_level() > 0 ) {
				ob_end_clean();
			}
			nocache_headers();
			header( 'Content-Type: text/csv; charset=utf-8' );
			header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
			header( 'X-Content-Type-Options: nosniff' );
		}

		$output = fopen( 'php://output', 'w' );
		if ( ! $output ) {
			exit;
		}

		// UTF-8 BOM for Excel compatibility.
		fwrite( $output, "\xEF\xBB\xBF" );

		fputcsv(
			$output,
			array(
				'ID',
				'Consent ID',
				'Version',
				'Action',
				'Compliance Mode',
				'Necessary',
				'Preferences',
				'Analytics',
				'Marketing',
				'IP Hash (SHA-256)',
				'Page URL',
				'Timestamp (UTC)',
			),
			',',
			'"',
			'\\'
		);

		$page     = 1;
		$per_page = 250;

		do {
			$result = self::get_logs(
				array(
					'search'   => $args['search'] ?? '',
					'action'   => $args['action'] ?? '',
					'page'     => $page,
					'per_page' => $per_page,
				)
			);

			foreach ( $result['items'] as $row ) {
				$cats = json_decode( $row['categories'], true );
				if ( ! is_array( $cats ) ) {
					$cats = array();
				}

				fputcsv(
					$output,
					array(
						$row['id'],
						self::escape_csv_cell( $row['consent_id'] ),
						self::escape_csv_cell( $row['consent_version'] ),
						self::escape_csv_cell( $row['action'] ),
						self::escape_csv_cell( $row['compliance_mode'] ),
						! empty( $cats['necessary'] ) ? 'allow' : 'deny',
						! empty( $cats['preferences'] ) ? 'allow' : 'deny',
						! empty( $cats['analytics'] ) ? 'allow' : 'deny',
						! empty( $cats['marketing'] ) ? 'allow' : 'deny',
						self::escape_csv_cell( $row['ip_hash'] ),
						self::escape_csv_cell( $row['page_url'] ),
						self::escape_csv_cell( $row['created_at'] ),
					),
					',',
					'"',
					'\\'
				);
			}

			++$page;
		} while ( ! empty( $result['items'] ) && count( $result['items'] ) === $per_page );

		fclose( $output );
		exit;
	}
}
