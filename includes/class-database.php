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
	 * Expected schema columns for verification on install/upgrade.
	 *
	 * @var string[]
	 */
	const EXPECTED_COLUMNS = array(
		'id',
		'event_id',
		'consent_id',
		'consent_version',
		'ip_hash',
		'user_agent_hash',
		'compliance_mode',
		'action',
		'categories',
		'page_url',
		'created_at',
	);

	/**
	 * Expected secondary indexes for verification on install/upgrade.
	 *
	 * @var string[]
	 */
	const EXPECTED_INDEXES = array(
		'uniq_event_id',
		'idx_consent_id',
		'idx_created_at',
		'idx_action',
	);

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
	 * Verify that the consent log table exists with all expected columns and indexes.
	 *
	 * Supports both MySQL/MariaDB (`SHOW COLUMNS` / `SHOW INDEX`) and SQLite
	 * (`PRAGMA table_info` / `PRAGMA index_list`).
	 *
	 * @return bool
	 */
	public static function verify_schema() {
		global $wpdb;

		$table_name   = self::get_table_name();
		$table_exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table_name ) );
		if ( $table_exists !== $table_name ) {
			return false;
		}

		// Verify all expected columns exist.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$col_rows = $wpdb->get_results( "SHOW COLUMNS FROM `{$table_name}`", ARRAY_A );
		$columns  = array();
		if ( is_array( $col_rows ) && ! empty( $col_rows ) ) {
			foreach ( $col_rows as $row ) {
				if ( isset( $row['Field'] ) ) {
					$columns[] = strtolower( (string) $row['Field'] );
				} elseif ( isset( $row['name'] ) ) {
					$columns[] = strtolower( (string) $row['name'] );
				}
			}
		} else {
			// Fallback for SQLite environments where SHOW COLUMNS may not be translated.
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$pragma_cols = $wpdb->get_results( "PRAGMA table_info(`{$table_name}`)", ARRAY_A );
			if ( is_array( $pragma_cols ) ) {
				foreach ( $pragma_cols as $row ) {
					if ( isset( $row['name'] ) ) {
						$columns[] = strtolower( (string) $row['name'] );
					}
				}
			}
		}

		foreach ( self::EXPECTED_COLUMNS as $expected_col ) {
			if ( ! in_array( $expected_col, $columns, true ) ) {
				return false;
			}
		}

		// Verify secondary indexes exist.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$idx_rows = $wpdb->get_results( "SHOW INDEX FROM `{$table_name}`", ARRAY_A );
		$indexes  = array();
		if ( is_array( $idx_rows ) && ! empty( $idx_rows ) ) {
			foreach ( $idx_rows as $row ) {
				if ( isset( $row['Key_name'] ) ) {
					$indexes[] = strtolower( (string) $row['Key_name'] );
				} elseif ( isset( $row['name'] ) ) {
					$indexes[] = strtolower( (string) $row['name'] );
				}
			}
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$pragma_idx = $wpdb->get_results( "PRAGMA index_list(`{$table_name}`)", ARRAY_A );
			if ( is_array( $pragma_idx ) ) {
				foreach ( $pragma_idx as $row ) {
					if ( isset( $row['name'] ) ) {
						$indexes[] = strtolower( (string) $row['name'] );
					}
				}
			}
		}

		foreach ( self::EXPECTED_INDEXES as $expected_idx ) {
			$found = false;
			foreach ( $indexes as $idx_name ) {
				if ( $idx_name === $expected_idx || false !== strpos( $idx_name, $expected_idx ) ) {
					$found = true;
					break;
				}
			}
			if ( ! $found ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Create or update the consent audit log table and verify its schema.
	 *
	 * @return bool True if table, columns, and indexes are verified present.
	 */
	public static function create_table() {
		global $wpdb;

		$table_name      = self::get_table_name();
		$charset_collate = $wpdb->get_charset_collate();

		$sql = "CREATE TABLE {$table_name} (
			id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
			event_id varchar(64) DEFAULT NULL,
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
			UNIQUE KEY uniq_event_id (event_id),
			KEY idx_consent_id (consent_id),
			KEY idx_created_at (created_at),
			KEY idx_action (action)
		) {$charset_collate};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );

		$verified = self::verify_schema();
		if ( $verified ) {
			update_option( 'consent_guard_db_version', CONSENT_GUARD_DB_VERSION );
		}

		return $verified;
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
	 * Strip query strings, fragments, and userinfo from a page URL before audit storage.
	 *
	 * Prevents personal data, session tokens, or tracking parameters in query/hash
	 * segments from being persisted in consent audit logs.
	 *
	 * @param string $url Raw page URL.
	 * @return string Privacy-minimized URL (`scheme://host[:port][path]`) or empty string.
	 */
	public static function sanitize_audit_url( $url ) {
		if ( ! is_string( $url ) ) {
			return '';
		}

		$trimmed = trim( $url );
		if ( '' === $trimmed ) {
			return '';
		}

		$parts = wp_parse_url( $trimmed );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}

		$scheme = strtolower( (string) $parts['scheme'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return '';
		}

		$host = strtolower( (string) $parts['host'] );
		$port = isset( $parts['port'] ) ? ':' . (int) $parts['port'] : '';
		$path = isset( $parts['path'] ) ? (string) $parts['path'] : '/';

		// Strip any residual '?' or '#' if malformed input bypassed parsing.
		$path = preg_replace( '/[?#].*$/', '', $path );
		if ( ! is_string( $path ) || '' === $path ) {
			$path = '/';
		}

		$rebuilt = $scheme . '://' . $host . $port . $path;
		return substr( esc_url_raw( $rebuilt, array( 'http', 'https' ) ), 0, 500 );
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
	 * Insert a consent audit log record with optional `event_id` retry idempotency.
	 *
	 * When a non-empty `event_id` matches an already-committed row, returns the
	 * existing row ID with `deduplicated => true` instead of inserting a duplicate.
	 *
	 * @param array $data Log fields.
	 * @return array{id: int|false, deduplicated: bool}
	 */
	public static function insert_log_idempotent( array $data ) {
		global $wpdb;

		if ( ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return array(
				'id'           => false,
				'deduplicated' => false,
			);
		}

		$consent_id = isset( $data['consent_id'] ) && is_scalar( $data['consent_id'] ) ? substr( sanitize_text_field( (string) $data['consent_id'] ), 0, 64 ) : '';
		if ( '' === $consent_id ) {
			return array(
				'id'           => false,
				'deduplicated' => false,
			);
		}

		$event_id = '';
		if ( isset( $data['event_id'] ) && is_scalar( $data['event_id'] ) ) {
			$candidate = trim( (string) $data['event_id'] );
			if ( preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $candidate ) ) {
				$event_id = $candidate;
			}
		}

		$table = self::get_table_name();

		if ( '' !== $event_id ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$existing_id = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE event_id = %s LIMIT 1", $event_id ) );
			if ( is_numeric( $existing_id ) && (int) $existing_id > 0 ) {
				return array(
					'id'           => (int) $existing_id,
					'deduplicated' => true,
				);
			}
		}

		$ip         = self::get_client_ip();
		$user_agent = isset( $_SERVER['HTTP_USER_AGENT'] ) && is_string( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

		$categories = isset( $data['categories'] ) && is_array( $data['categories'] ) ? $data['categories'] : array();
		$normalized = array(
			'necessary'   => true,
			'preferences' => isset( $categories['preferences'] ) && true === $categories['preferences'],
			'analytics'   => isset( $categories['analytics'] ) && true === $categories['analytics'],
			'marketing'   => isset( $categories['marketing'] ) && true === $categories['marketing'],
		);

		$encoded_categories = wp_json_encode( $normalized );
		if ( false === $encoded_categories ) {
			$encoded_categories = '{}';
		}

		$raw_version = isset( $data['consent_version'] ) && is_scalar( $data['consent_version'] ) ? (string) $data['consent_version'] : (string) Consent_Guard_Settings::get( 'consent_version', '1.0' );
		$raw_mode    = isset( $data['compliance_mode'] ) && is_scalar( $data['compliance_mode'] ) ? (string) $data['compliance_mode'] : (string) Consent_Guard_Settings::get( 'compliance_mode', 'both' );
		$raw_action  = isset( $data['action'] ) && is_scalar( $data['action'] ) ? (string) $data['action'] : 'custom';
		$raw_url     = isset( $data['page_url'] ) && is_string( $data['page_url'] ) ? $data['page_url'] : '';

		$row_data = array(
			'consent_id'      => $consent_id,
			'consent_version' => substr( sanitize_text_field( $raw_version ), 0, 32 ),
			'ip_hash'         => self::anonymize_hash( $ip ),
			'user_agent_hash' => $user_agent ? self::anonymize_hash( $user_agent ) : '',
			'compliance_mode' => substr( sanitize_key( $raw_mode ), 0, 16 ),
			'action'          => substr( sanitize_key( $raw_action ), 0, 32 ),
			'categories'      => $encoded_categories,
			'page_url'        => self::sanitize_audit_url( $raw_url ),
			'created_at'      => current_time( 'mysql', true ),
		);
		$formats  = array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' );

		if ( '' !== $event_id ) {
			$row_data = array_merge( array( 'event_id' => $event_id ), $row_data );
			array_unshift( $formats, '%s' );
		}

		$inserted = $wpdb->insert( $table, $row_data, $formats );
		if ( $inserted ) {
			return array(
				'id'           => (int) $wpdb->insert_id,
				'deduplicated' => false,
			);
		}

		// Handle concurrent duplicate-key race gracefully when event_id was committed simultaneously.
		if ( '' !== $event_id ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$existing_id = $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} WHERE event_id = %s LIMIT 1", $event_id ) );
			if ( is_numeric( $existing_id ) && (int) $existing_id > 0 ) {
				return array(
					'id'           => (int) $existing_id,
					'deduplicated' => true,
				);
			}
		}

		return array(
			'id'           => false,
			'deduplicated' => false,
		);
	}

	/**
	 * Insert a new consent audit log record.
	 *
	 * @param array $data Log fields.
	 * @return int|false Inserted row ID or false on failure.
	 */
	public static function insert_log( array $data ) {
		$res = self::insert_log_idempotent( $data );
		return $res['id'];
	}

	/**
	 * Count legacy audit log rows whose stored page_url still contains query strings,
	 * fragments, or embedded credentials (`?`, `#`, or `@`).
	 *
	 * @return int
	 */
	public static function count_unsanitized_log_urls() {
		global $wpdb;
		$table = self::get_table_name();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$count = $wpdb->get_var( "SELECT COUNT(*) FROM {$table} WHERE page_url LIKE '%?%' OR page_url LIKE '%#%' OR page_url LIKE '%@%'" );
		return is_numeric( $count ) ? (int) $count : 0;
	}

	/**
	 * Sanitize historical audit log rows in batches so legacy query strings, fragments,
	 * and credentials are removed from `page_url`.
	 *
	 * @return int|false Number of rows updated, or false on database error.
	 */
	public static function sanitize_historical_log_urls() {
		global $wpdb;
		$table      = self::get_table_name();
		$updated    = 0;
		$last_id    = 0;
		$batch_size = 250;

		do {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT id, page_url FROM {$table} WHERE id > %d AND (page_url LIKE %s OR page_url LIKE %s OR page_url LIKE %s) ORDER BY id ASC LIMIT %d",
					$last_id,
					'%?%',
					'%#%',
					'%@%',
					$batch_size
				),
				ARRAY_A
			);

			if ( ! is_array( $rows ) ) {
				return false;
			}

			foreach ( $rows as $row ) {
				$row_id  = (int) $row['id'];
				$last_id = $row_id;
				$clean   = self::sanitize_audit_url( (string) $row['page_url'] );

				if ( $clean !== (string) $row['page_url'] ) {
					$res = $wpdb->update(
						$table,
						array( 'page_url' => $clean ),
						array( 'id' => $row_id ),
						array( '%s' ),
						array( '%d' )
					);
					if ( false === $res ) {
						return false;
					}
					++$updated;
				}
			}
		} while ( count( $rows ) === $batch_size );

		return $updated;
	}

	/**
	 * Build WHERE clause and parameters for log queries.
	 *
	 * @param array $args Filter arguments (`search`, `action`).
	 * @return array{where_sql: string, params: array}
	 */
	private static function build_log_where( array $args ) {
		global $wpdb;

		$where  = array( '1=1' );
		$params = array();

		if ( ! empty( $args['search'] ) && is_string( $args['search'] ) ) {
			$like     = '%' . $wpdb->esc_like( $args['search'] ) . '%';
			$where[]  = '(consent_id LIKE %s OR ip_hash LIKE %s OR page_url LIKE %s)';
			$params[] = $like;
			$params[] = $like;
			$params[] = $like;
		}

		if ( ! empty( $args['action'] ) && is_string( $args['action'] ) ) {
			$where[]  = 'action = %s';
			$params[] = sanitize_key( $args['action'] );
		}

		return array(
			'where_sql' => implode( ' AND ', $where ),
			'params'    => $params,
		);
	}

	/**
	 * Query consent audit logs with pagination and filters (for admin table view).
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

		$table     = self::get_table_name();
		$built     = self::build_log_where( $args );
		$where_sql = $built['where_sql'];
		$params    = $built['params'];

		$page     = max( 1, absint( $args['page'] ) );
		$per_page = max( 1, min( 500, absint( $args['per_page'] ) ) );
		$offset   = ( $page - 1 ) * $per_page;

		$count_sql = "SELECT COUNT(*) FROM {$table} WHERE {$where_sql}";
		if ( ! empty( $params ) ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$total = (int) $wpdb->get_var( $wpdb->prepare( $count_sql, $params ) );
		} else {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$total = (int) $wpdb->get_var( $count_sql );
		}

		$query_sql    = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT %d OFFSET %d";
		$query_params = array_merge( $params, array( $per_page, $offset ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$items = $wpdb->get_results( $wpdb->prepare( $query_sql, $query_params ), ARRAY_A );

		return array(
			'items' => is_array( $items ) ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Fetch a batch of consent logs using keyset pagination (`id < $last_id`).
	 *
	 * Avoids `OFFSET` scans and repeated `COUNT(*)` queries during large CSV exports.
	 *
	 * @param array    $args    Filter arguments (`search`, `action`).
	 * @param int|null $last_id Last seen row ID (null for first batch).
	 * @param int      $limit   Batch size.
	 * @return array
	 */
	public static function get_logs_batch_before_id( array $args = array(), $last_id = null, $limit = 500 ) {
		global $wpdb;

		$table     = self::get_table_name();
		$built     = self::build_log_where( $args );
		$where_sql = $built['where_sql'];
		$params    = $built['params'];
		$limit     = max( 1, min( 1000, absint( $limit ) ) );

		if ( null !== $last_id && (int) $last_id > 0 ) {
			$where_sql .= ' AND id < %d';
			$params[]   = (int) $last_id;
		}

		$query_sql    = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY id DESC LIMIT %d";
		$query_params = array_merge( $params, array( $limit ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$items = $wpdb->get_results( $wpdb->prepare( $query_sql, $query_params ), ARRAY_A );

		return is_array( $items ) ? $items : array();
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
	 * @return int|false Number of rows deleted, or false on database error.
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
		if ( false === $deleted ) {
			return false;
		}
		return (int) $deleted;
	}

	/**
	 * Delete all consent logs (manual admin action).
	 *
	 * @return bool True on confirmed success, false on database error.
	 */
	public static function delete_all_logs() {
		global $wpdb;
		$table = self::get_table_name();
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$result = $wpdb->query( "TRUNCATE TABLE {$table}" );
		if ( false !== $result ) {
			return true;
		}
		// Fallback for MySQL accounts without DROP privilege or SQLite without TRUNCATE.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$fallback = $wpdb->query( "DELETE FROM {$table}" );
		return false !== $fallback;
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
	 * Stream filtered logs as a downloadable CSV file using keyset pagination.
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

		$last_id    = null;
		$batch_size = 500;
		$filters    = array(
			'search' => $args['search'] ?? '',
			'action' => $args['action'] ?? '',
		);

		do {
			$rows = self::get_logs_batch_before_id( $filters, $last_id, $batch_size );

			foreach ( $rows as $row ) {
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

				$last_id = (int) $row['id'];
			}

			fflush( $output );
		} while ( ! empty( $rows ) && count( $rows ) === $batch_size );

		fclose( $output );
		exit;
	}
}
