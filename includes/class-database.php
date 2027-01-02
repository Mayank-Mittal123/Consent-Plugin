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
		'occurred_at',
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
		'idx_consent_occurred',
		'idx_occurred_created_id',
		'idx_created_at',
		'idx_action',
	);

	/**
	 * Expected columns for the dedicated rate-limit table.
	 *
	 * @var string[]
	 */
	const EXPECTED_RATE_LIMIT_COLUMNS = array(
		'bucket_key',
		'hit_count',
		'expires_at',
	);

	/**
	 * Expected secondary indexes for the dedicated rate-limit table.
	 *
	 * @var string[]
	 */
	const EXPECTED_RATE_LIMIT_INDEXES = array(
		'idx_expires_at',
	);

	/**
	 * Get full prefixed consent audit log table name.
	 *
	 * @return string
	 */
	public static function get_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'cg_consent_logs';
	}

	/**
	 * Get full prefixed rate-limit table name.
	 *
	 * @return string
	 */
	public static function get_rate_limit_table_name() {
		global $wpdb;
		return $wpdb->prefix . 'cg_rate_limits';
	}

	/**
	 * Verify that a table exists with all expected columns and secondary indexes.
	 *
	 * Supports both MySQL/MariaDB (`SHOW COLUMNS` / `SHOW INDEX`) and SQLite
	 * (`PRAGMA table_info` / `PRAGMA index_list`).
	 *
	 * @param string   $table_name       Full prefixed table name.
	 * @param string[] $expected_columns Required column names (lowercase).
	 * @param string[] $expected_indexes Required secondary index names (lowercase).
	 * @return bool
	 */
	private static function verify_table_schema( $table_name, array $expected_columns, array $expected_indexes ) {
		global $wpdb;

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

		foreach ( $expected_columns as $expected_col ) {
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

		foreach ( $expected_indexes as $expected_idx ) {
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
	 * Verify that both the consent log table and rate-limit table exist with all
	 * expected columns and indexes.
	 *
	 * @return bool
	 */
	public static function verify_schema() {
		return self::verify_table_schema( self::get_table_name(), self::EXPECTED_COLUMNS, self::EXPECTED_INDEXES )
			&& self::verify_table_schema( self::get_rate_limit_table_name(), self::EXPECTED_RATE_LIMIT_COLUMNS, self::EXPECTED_RATE_LIMIT_INDEXES );
	}

	/**
	 * Create or update the consent audit log and rate-limit tables and verify their schemas.
	 *
	 * @return bool True if tables, columns, and indexes are verified present.
	 */
	public static function create_table() {
		global $wpdb;

		$table_name       = self::get_table_name();
		$rate_limit_table = self::get_rate_limit_table_name();
		$charset_collate  = $wpdb->get_charset_collate();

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
			occurred_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
			created_at datetime NOT NULL DEFAULT CURRENT_TIMESTAMP,
			PRIMARY KEY  (id),
			UNIQUE KEY uniq_event_id (event_id),
			KEY idx_consent_id (consent_id),
			KEY idx_consent_occurred (consent_id, occurred_at),
			KEY idx_occurred_created_id (occurred_at, created_at, id),
			KEY idx_created_at (created_at),
			KEY idx_action (action)
		) {$charset_collate};";

		$rate_limit_sql = "CREATE TABLE {$rate_limit_table} (
			bucket_key varchar(64) NOT NULL,
			hit_count int(11) unsigned NOT NULL DEFAULT 0,
			expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
			PRIMARY KEY  (bucket_key),
			KEY idx_expires_at (expires_at)
		) {$charset_collate};";

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta( $sql );
		dbDelta( $rate_limit_sql );

		$verified = self::verify_schema();
		if ( $verified ) {
			update_option( 'consent_guard_db_version', CONSENT_GUARD_DB_VERSION );
		}

		return $verified;
	}

	/**
	 * Ensure table schema, scheduled rate-limit cleanup, and historical policy version
	 * registry are up to date.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		$installed = get_option( 'consent_guard_db_version', '' );
		if ( CONSENT_GUARD_DB_VERSION !== $installed ) {
			if ( false !== get_transient( 'consent_guard_upgrade_backoff' ) ) {
				return;
			}

			global $wpdb;

			// Preserve pre-upgrade consent_version in the historical policy registry before any changes.
			Consent_Guard_Settings::record_known_consent_version( (string) Consent_Guard_Settings::get( 'consent_version', '1.0' ) );

			// Backfill legacy NULL/zero occurred_at rows BEFORE dbDelta() alters the column to NOT NULL
			// using CAST(... AS CHAR) so MySQL 8.0+ strict mode (NO_ZERO_DATE) never throws Error 1525.
			$table  = self::get_table_name();
			$exists = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $table ) );
			if ( $exists === $table ) {
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$has_occurred = $wpdb->get_var( $wpdb->prepare( "SHOW COLUMNS FROM `{$table}` LIKE %s", 'occurred_at' ) );
				if ( $has_occurred ) {
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					$wpdb->query( "UPDATE {$table} SET occurred_at = created_at WHERE occurred_at IS NULL OR CAST(occurred_at AS CHAR) = '0000-00-00 00:00:00'" );
				}
			}

			$upgraded = self::create_table();
			if ( $upgraded ) {
				delete_transient( 'consent_guard_upgrade_backoff' );
				delete_option( 'consent_guard_schema_failed' );
				// Safety backfill in case occurred_at was newly added during this upgrade.
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$wpdb->query( "UPDATE {$table} SET occurred_at = created_at WHERE occurred_at IS NULL OR CAST(occurred_at AS CHAR) = '0000-00-00 00:00:00'" );
				delete_transient( 'consent_guard_unsanitized_url_count' );

				if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'consent_guard_cleanup_rate_limits' ) ) {
					wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'consent_guard_cleanup_rate_limits' );
				}
			} else {
				// Avoid re-running dbDelta() on every page load if schema verification keeps failing.
				set_transient( 'consent_guard_upgrade_backoff', 1, 10 * MINUTE_IN_SECONDS );
				update_option( 'consent_guard_schema_failed', time(), false );
			}
			if ( $upgraded && '' !== $installed ) {
				// Non-destructively merge newly added default rules once without overwriting custom rules.
				Consent_Guard_Settings::merge_missing_default_rules( array( 'gtm', 'gtm-noscript', 'tracking-pixels', 'bing-uet', 'pinterest-tag', 'snap-pixel', 'x-pixel', 'reddit-pixel' ) );

				// Best-effort cache invalidation so cached legacy frontend assets refresh cleanly after upgrade.
				if ( function_exists( 'rocket_clean_domain' ) ) {
					rocket_clean_domain();
				}
				if ( has_action( 'litespeed_purge_all' ) ) {
					do_action( 'litespeed_purge_all', 'ConsentGuard upgrade' );
				}
				if ( function_exists( 'w3tc_flush_all' ) ) {
					w3tc_flush_all();
				}
				do_action( 'consent_guard_upgraded', $installed, CONSENT_GUARD_DB_VERSION );
			}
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
	 * Convert a binary IPv4-mapped IPv6 address (`::ffff:0:0/96`) into its 4-byte IPv4 representation.
	 *
	 * @param string $ip_bin Packed binary IP from `inet_pton()`.
	 * @return string|null 4-byte IPv4 binary string if IPv4-mapped IPv6, otherwise null.
	 */
	private static function unwrap_ipv4_mapped_ipv6_bin( $ip_bin ) {
		if ( 16 === strlen( $ip_bin ) && "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff" === substr( $ip_bin, 0, 12 ) ) {
			return substr( $ip_bin, 12, 4 );
		}
		return null;
	}

	/**
	 * Normalize an IPv4-mapped IPv6 string (e.g. `::ffff:173.245.48.1`) to plain IPv4 (`173.245.48.1`).
	 *
	 * @param string $ip Validated IP string.
	 * @return string Normalized IP string.
	 */
	private static function normalize_mapped_ipv4( $ip ) {
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			return $ip;
		}
		$bin = inet_pton( $ip );
		if ( false === $bin ) {
			return $ip;
		}
		$v4_bin = self::unwrap_ipv4_mapped_ipv6_bin( $bin );
		if ( null !== $v4_bin ) {
			$v4 = inet_ntop( $v4_bin );
			if ( false !== $v4 ) {
				return $v4;
			}
		}
		return $ip;
	}

	/**
	 * Check whether an IPv4 or IPv6 address (including dual-stack IPv4-mapped IPv6)
	 * falls within a CIDR range (or exact IP).
	 *
	 * @param string $ip   Validated IP address.
	 * @param string $cidr IP address or CIDR notation (e.g. `10.0.0.0/8`, `2001:db8::/32`).
	 * @return bool
	 */
	private static function ip_in_cidr( $ip, $cidr ) {
		$ip   = trim( (string) $ip );
		$cidr = trim( (string) $cidr );
		if ( '' === $ip || '' === $cidr || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$ip_bin = inet_pton( $ip );
		if ( false === $ip_bin ) {
			return false;
		}

		if ( false === strpos( $cidr, '/' ) ) {
			if ( false === filter_var( $cidr, FILTER_VALIDATE_IP ) ) {
				return false;
			}
			$cidr_bin = inet_pton( $cidr );
			if ( false === $cidr_bin ) {
				return false;
			}
			if ( $ip_bin === $cidr_bin ) {
				return true;
			}
			$ip_v4   = self::unwrap_ipv4_mapped_ipv6_bin( $ip_bin ) ?? $ip_bin;
			$cidr_v4 = self::unwrap_ipv4_mapped_ipv6_bin( $cidr_bin ) ?? $cidr_bin;
			return strlen( $ip_v4 ) === strlen( $cidr_v4 ) && $ip_v4 === $cidr_v4;
		}

		list( $subnet, $prefix_str ) = explode( '/', $cidr, 2 );
		$subnet                      = trim( $subnet );
		if ( ! ctype_digit( $prefix_str ) || false === filter_var( $subnet, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$subnet_bin = inet_pton( $subnet );
		if ( false === $subnet_bin ) {
			return false;
		}

		if ( strlen( $ip_bin ) !== strlen( $subnet_bin ) ) {
			// Dual-stack support: match ::ffff:a.b.c.d against IPv4 CIDRs.
			if ( 16 === strlen( $ip_bin ) && 4 === strlen( $subnet_bin ) ) {
				$unwrapped = self::unwrap_ipv4_mapped_ipv6_bin( $ip_bin );
				if ( null === $unwrapped ) {
					return false;
				}
				$ip_bin = $unwrapped;
			} else {
				return false;
			}
		}

		$max_bits = strlen( $ip_bin ) * 8;
		$prefix   = (int) $prefix_str;
		if ( $prefix < 0 || $prefix > $max_bits ) {
			return false;
		}

		$full_bytes = intdiv( $prefix, 8 );
		$rem_bits   = $prefix % 8;

		if ( $full_bytes > 0 && substr( $ip_bin, 0, $full_bytes ) !== substr( $subnet_bin, 0, $full_bytes ) ) {
			return false;
		}
		if ( $rem_bits > 0 ) {
			$mask = ( 0xFF << ( 8 - $rem_bits ) ) & 0xFF;
			if ( ( ord( $ip_bin[ $full_bytes ] ) & $mask ) !== ( ord( $subnet_bin[ $full_bytes ] ) & $mask ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Determine whether an IP belongs to the configured trusted proxy list
	 * (or private/reserved ranges when no explicit proxy list is supplied).
	 *
	 * @param string   $ip             Validated IP address.
	 * @param string[] $trusted_cidrs  Explicit trusted proxy IPs/CIDRs.
	 * @return bool
	 */
	private static function is_trusted_proxy_ip( $ip, array $trusted_cidrs ) {
		if ( ! empty( $trusted_cidrs ) ) {
			foreach ( $trusted_cidrs as $cidr ) {
				if ( self::ip_in_cidr( $ip, $cidr ) ) {
					return true;
				}
			}
			return false;
		}

		// When no explicit proxy CIDRs are configured, treat private/reserved IPs (including ::ffff: mapped IPv4) as proxy hops.
		$normalized_ip = self::normalize_mapped_ipv4( $ip );
		return false === filter_var( $normalized_ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
	}

	/**
	 * Best-effort visitor IP resolution (used ONLY for hashing, never stored raw).
	 *
	 * Defaults to REMOTE_ADDR to prevent client-header spoofing. When a trusted
	 * proxy header is configured (via settings or `consent_guard_trusted_proxy_headers`):
	 * - If `trusted_proxy_ips` is configured, proxy headers are only honored when
	 *   `REMOTE_ADDR` matches a trusted proxy IP/CIDR.
	 * - Comma-separated headers (`X-Forwarded-For`) are walked RIGHT-TO-LEFT,
	 *   skipping trusted proxy hops so client-injected leftmost entries cannot
	 *   spoof the visitor IP or bypass rate limits.
	 *
	 * @return string
	 */
	public static function get_client_ip() {
		$remote_addr = '';
		if ( ! empty( $_SERVER['REMOTE_ADDR'] ) && is_string( $_SERVER['REMOTE_ADDR'] ) ) {
			$candidate_remote = trim( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) );
			if ( filter_var( $candidate_remote, FILTER_VALIDATE_IP ) ) {
				$remote_addr = $candidate_remote;
			}
		}

		$default_headers   = array();
		$configured_header = (string) Consent_Guard_Settings::get( 'trusted_proxy_header', '' );
		if ( in_array( $configured_header, array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_FORWARDED_FOR', 'HTTP_X_REAL_IP' ), true ) ) {
			$default_headers[] = $configured_header;
		}

		/**
		 * Filter the list of trusted proxy headers checked before REMOTE_ADDR.
		 *
		 * Example: add_filter( 'consent_guard_trusted_proxy_headers', fn() => array( 'HTTP_CF_CONNECTING_IP' ) );
		 *
		 * @param string[] $headers Ordered list of $_SERVER keys to trust.
		 */
		$proxy_headers = apply_filters( 'consent_guard_trusted_proxy_headers', $default_headers );
		$proxy_headers = is_array( $proxy_headers ) ? $proxy_headers : array();

		$raw_trusted_ips = (string) Consent_Guard_Settings::get( 'trusted_proxy_ips', '' );
		$trusted_cidrs   = '' !== trim( $raw_trusted_ips ) ? preg_split( '/[\s,]+/', trim( $raw_trusted_ips ) ) : array();
		if ( ! is_array( $trusted_cidrs ) ) {
			$trusted_cidrs = array();
		}
		/**
		 * Filter the list of trusted proxy IPs or CIDR ranges.
		 *
		 * @param string[] $trusted_cidrs List of trusted proxy IPs/CIDRs.
		 */
		$trusted_cidrs = apply_filters( 'consent_guard_trusted_proxy_ips', $trusted_cidrs );
		$trusted_cidrs = is_array( $trusted_cidrs ) ? array_values( array_filter( array_map( 'trim', $trusted_cidrs ) ) ) : array();

		// Honor proxy headers only from a listed proxy or, with no list, from a private/reserved REMOTE_ADDR.
		$can_trust_headers = '' !== $remote_addr && self::is_trusted_proxy_ip( $remote_addr, $trusted_cidrs );

		if ( $can_trust_headers ) {
			foreach ( $proxy_headers as $header ) {
				if ( ! is_string( $header ) || 'REMOTE_ADDR' === $header || empty( $_SERVER[ $header ] ) || ! is_string( $_SERVER[ $header ] ) ) {
					continue;
				}
				$raw = sanitize_text_field( wp_unslash( $_SERVER[ $header ] ) );
				if ( false !== strpos( $raw, ',' ) ) {
					// Walk X-Forwarded-For right-to-left, skipping trusted proxy hops so spoofed leftmost entries are ignored.
					$parts     = array_map( 'trim', explode( ',', $raw ) );
					$valid_ips = array();
					foreach ( $parts as $p ) {
						if ( filter_var( $p, FILTER_VALIDATE_IP ) ) {
							$valid_ips[] = $p;
						}
					}
					if ( ! empty( $valid_ips ) ) {
						for ( $idx = count( $valid_ips ) - 1; $idx >= 0; --$idx ) {
							if ( ! self::is_trusted_proxy_ip( $valid_ips[ $idx ], $trusted_cidrs ) ) {
								return (string) apply_filters( 'consent_guard_client_ip', $valid_ips[ $idx ] );
							}
						}
						// All hops were trusted/private; use the rightmost valid IP rather than client-spoofable leftmost.
						return (string) apply_filters( 'consent_guard_client_ip', $valid_ips[ count( $valid_ips ) - 1 ] );
					}
				} elseif ( filter_var( $raw, FILTER_VALIDATE_IP ) ) {
					/**
					 * Filter the resolved client IP before it is hashed.
					 *
					 * @param string $raw Validated IP address.
					 */
					return (string) apply_filters( 'consent_guard_client_ip', $raw );
				}
			}
		}

		if ( '' !== $remote_addr ) {
			return (string) apply_filters( 'consent_guard_client_ip', $remote_addr );
		}

		return '0.0.0.0';
	}

	/**
	 * Compare an existing committed audit row against incoming canonical event fields
	 * to distinguish genuine retries from conflicting event_id reuse.
	 *
	 * @param array $existing Existing DB row (`consent_id`, `consent_version`, `action`, `categories`, `page_url`, `occurred_at`).
	 * @param array $incoming Canonical incoming fields.
	 * @return bool True when canonical content is identical.
	 */
	private static function events_match_canonically( array $existing, array $incoming ) {
		if ( (string) ( $existing['consent_id'] ?? '' ) !== (string) $incoming['consent_id'] ) {
			return false;
		}
		if ( (string) ( $existing['consent_version'] ?? '' ) !== (string) $incoming['consent_version'] ) {
			return false;
		}
		if ( (string) ( $existing['action'] ?? '' ) !== (string) $incoming['action'] ) {
			return false;
		}
		if ( (string) ( $existing['page_url'] ?? '' ) !== (string) $incoming['page_url'] ) {
			return false;
		}

		// When the caller explicitly supplied occurred_at, verify it matches the committed event time.
		if ( ! empty( $incoming['occurred_at_supplied'] ) ) {
			$existing_occurred = (string) ( $existing['occurred_at'] ?? '' );
			if ( '' !== $existing_occurred && $existing_occurred !== (string) $incoming['occurred_at'] ) {
				return false;
			}
		}

		$existing_cats = json_decode( (string) ( $existing['categories'] ?? '{}' ), true );
		$incoming_cats = json_decode( (string) $incoming['categories'], true );
		if ( ! is_array( $existing_cats ) || ! is_array( $incoming_cats ) ) {
			return false;
		}

		foreach ( Consent_Guard_Settings::get_categories() as $cat ) {
			if ( ( ! empty( $existing_cats[ $cat ] ) ) !== ( ! empty( $incoming_cats[ $cat ] ) ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Insert a consent audit log record with `event_id` retry idempotency and conflict detection.
	 *
	 * - When `event_id` matches an already-committed row with identical canonical content,
	 *   returns `{ id, deduplicated: true, conflict: false }`.
	 * - When `event_id` matches an existing row with DIFFERENT content (including changed
	 *   supplied `occurred_at`), returns `{ id: false, deduplicated: false, conflict: true }`
	 *   so callers can emit HTTP 409.
	 *
	 * @param array $data Log fields.
	 * @return array{id: int|false, deduplicated: bool, conflict: bool}
	 */
	public static function insert_log_idempotent( array $data ) {
		global $wpdb;

		if ( ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return array(
				'id'           => false,
				'deduplicated' => false,
				'conflict'     => false,
			);
		}

		$consent_id = isset( $data['consent_id'] ) && is_scalar( $data['consent_id'] ) ? substr( sanitize_text_field( (string) $data['consent_id'] ), 0, 64 ) : '';
		if ( '' === $consent_id ) {
			return array(
				'id'           => false,
				'deduplicated' => false,
				'conflict'     => false,
			);
		}

		$event_id = '';
		if ( isset( $data['event_id'] ) && is_scalar( $data['event_id'] ) ) {
			$candidate = trim( (string) $data['event_id'] );
			if ( preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $candidate ) ) {
				$event_id = $candidate;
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
		$received_at = current_time( 'mysql', true );

		$occurred_at          = $received_at;
		$occurred_at_supplied = ! empty( $data['occurred_at_supplied'] );
		if ( isset( $data['occurred_at'] ) ) {
			if ( is_int( $data['occurred_at'] ) && $data['occurred_at'] > 0 ) {
				$occurred_at          = gmdate( 'Y-m-d H:i:s', $data['occurred_at'] );
				$occurred_at_supplied = array_key_exists( 'occurred_at_supplied', $data ) ? ! empty( $data['occurred_at_supplied'] ) : true;
			} elseif ( is_string( $data['occurred_at'] ) && preg_match( '/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}$/', $data['occurred_at'] ) ) {
				$occurred_at          = $data['occurred_at'];
				$occurred_at_supplied = array_key_exists( 'occurred_at_supplied', $data ) ? ! empty( $data['occurred_at_supplied'] ) : true;
			}
		}

		$canonical = array(
			'consent_id'           => $consent_id,
			'consent_version'      => substr( sanitize_text_field( $raw_version ), 0, 32 ),
			'action'               => substr( sanitize_key( $raw_action ), 0, 32 ),
			'categories'           => $encoded_categories,
			'page_url'             => self::sanitize_audit_url( $raw_url ),
			'occurred_at'          => $occurred_at,
			'occurred_at_supplied' => $occurred_at_supplied,
		);

		$table = self::get_table_name();

		if ( '' !== $event_id ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$existing = $wpdb->get_row( $wpdb->prepare( "SELECT id, consent_id, consent_version, action, categories, page_url, occurred_at FROM {$table} WHERE event_id = %s LIMIT 1", $event_id ), ARRAY_A );
			if ( is_array( $existing ) && ! empty( $existing['id'] ) ) {
				if ( self::events_match_canonically( $existing, $canonical ) ) {
					return array(
						'id'           => (int) $existing['id'],
						'deduplicated' => true,
						'conflict'     => false,
					);
				}
				return array(
					'id'           => false,
					'deduplicated' => false,
					'conflict'     => true,
				);
			}
		}

		$row_data = array(
			'consent_id'      => $canonical['consent_id'],
			'consent_version' => $canonical['consent_version'],
			'ip_hash'         => self::anonymize_hash( $ip ),
			'user_agent_hash' => $user_agent ? self::anonymize_hash( $user_agent ) : '',
			'compliance_mode' => substr( sanitize_key( $raw_mode ), 0, 16 ),
			'action'          => $canonical['action'],
			'categories'      => $canonical['categories'],
			'page_url'        => $canonical['page_url'],
			'occurred_at'     => $occurred_at,
			'created_at'      => $received_at,
		);
		$formats  = array( '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s', '%s' );

		if ( '' !== $event_id ) {
			$row_data = array_merge( array( 'event_id' => $event_id ), $row_data );
			array_unshift( $formats, '%s' );
		}

		$inserted = $wpdb->insert( $table, $row_data, $formats );
		if ( $inserted ) {
			return array(
				'id'           => (int) $wpdb->insert_id,
				'deduplicated' => false,
				'conflict'     => false,
			);
		}

		// Handle concurrent duplicate-key race gracefully when event_id was committed simultaneously.
		if ( '' !== $event_id ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$existing = $wpdb->get_row( $wpdb->prepare( "SELECT id, consent_id, consent_version, action, categories, page_url, occurred_at FROM {$table} WHERE event_id = %s LIMIT 1", $event_id ), ARRAY_A );
			if ( is_array( $existing ) && ! empty( $existing['id'] ) ) {
				if ( self::events_match_canonically( $existing, $canonical ) ) {
					return array(
						'id'           => (int) $existing['id'],
						'deduplicated' => true,
						'conflict'     => false,
					);
				}
				return array(
					'id'           => false,
					'deduplicated' => false,
					'conflict'     => true,
				);
			}
		}

		return array(
			'id'           => false,
			'deduplicated' => false,
			'conflict'     => false,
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
	 * Determine whether a stored URL actually requires sanitization (contains query,
	 * fragment, or authority credentials rather than a legitimate `@` in the path).
	 *
	 * @param string $url Stored page URL.
	 * @return bool
	 */
	public static function url_needs_sanitization( $url ) {
		if ( ! is_string( $url ) || '' === $url ) {
			return false;
		}
		return $url !== self::sanitize_audit_url( $url );
	}

	/**
	 * Count legacy audit log rows whose stored page_url actually differs from its
	 * sanitized representation (avoids false positives on legitimate `@` in paths).
	 *
	 * Results are cached in a short-lived transient to avoid full-table scans on
	 * every admin page load.
	 *
	 * @param bool $force_refresh Bypass cached count when true.
	 * @return int
	 */
	public static function count_unsanitized_log_urls( $force_refresh = false ) {
		if ( ! $force_refresh ) {
			$cached = get_transient( 'consent_guard_unsanitized_url_count' );
			if ( false !== $cached && is_numeric( $cached ) ) {
				return (int) $cached;
			}
		}

		global $wpdb;
		$table      = self::get_table_name();
		$count      = 0;
		$last_id    = 0;
		$batch_size = 500;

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

			if ( ! is_array( $rows ) || empty( $rows ) ) {
				break;
			}

			foreach ( $rows as $row ) {
				$last_id = (int) $row['id'];
				if ( self::url_needs_sanitization( (string) $row['page_url'] ) ) {
					++$count;
				}
			}
		} while ( count( $rows ) === $batch_size );

		set_transient( 'consent_guard_unsanitized_url_count', $count, HOUR_IN_SECONDS );

		return $count;
	}

	/**
	 * Delete expired rows from the dedicated rate-limit table (`cg_rate_limits`) in
	 * portable bulk batches (MySQL/MariaDB & SQLite), and sweep any leftover pre-v1.1.7
	 * `cg_rlb_*` rows from `$wpdb->options`.
	 *
	 * Intended to run asynchronously via WP-Cron rather than inside visitor REST requests.
	 *
	 * @param int $window_seconds Window length in seconds (retained for backward compatibility).
	 * @param int $max_deletes    Maximum rows to delete per sweep.
	 * @return int Total number of stale rate-limit rows deleted.
	 */
	public static function cleanup_stale_rate_limit_buckets( $window_seconds = 60, $max_deletes = 2000 ) {
		global $wpdb;

		if ( ! isset( $wpdb ) || ! is_object( $wpdb ) ) {
			return 0;
		}

		$now           = time();
		$delete_budget = max( 1, min( 10000, absint( $max_deletes ) ) );
		$batch_size    = min( 500, $delete_budget );
		$deleted       = 0;

		// 1. Bulk-delete expired rows from the dedicated cg_rate_limits table via PK batches.
		$rl_table = self::get_rate_limit_table_name();
		$exists   = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $rl_table ) );
		if ( $exists === $rl_table ) {
			while ( $deleted < $delete_budget ) {
				$remaining = min( $batch_size, $delete_budget - $deleted );
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$keys = $wpdb->get_col(
					$wpdb->prepare(
						"SELECT bucket_key FROM {$rl_table} WHERE expires_at < %d ORDER BY expires_at ASC LIMIT %d",
						$now,
						$remaining
					)
				);

				if ( ! is_array( $keys ) || empty( $keys ) ) {
					break;
				}

				$placeholders = implode( ', ', array_fill( 0, count( $keys ), '%s' ) );
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
				$removed = $wpdb->query( $wpdb->prepare( "DELETE FROM {$rl_table} WHERE bucket_key IN ({$placeholders})", $keys ) );
				if ( false === $removed || 0 === (int) $removed ) {
					break;
				}

				$deleted += (int) $removed;
				if ( count( $keys ) < $remaining ) {
					break;
				}
			}
		}

		// 2. One-time/rolling cleanup of any legacy pre-v1.1.7 `cg_rlb_*` wp_options rows
		// using portable SQLite/MySQL `ESCAPE '!'` and single-query bulk DELETE by option_id.
		if ( ! empty( $wpdb->options ) && $deleted < $delete_budget ) {
			$legacy_remaining = min( $batch_size, $delete_budget - $deleted );
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$legacy_rows = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT option_id, option_name FROM {$wpdb->options} WHERE option_name LIKE %s ESCAPE '!' ORDER BY option_id ASC LIMIT %d",
					'cg!_rlb!_%',
					$legacy_remaining
				),
				ARRAY_A
			);

			if ( is_array( $legacy_rows ) && ! empty( $legacy_rows ) ) {
				$ids_to_delete = array();
				foreach ( $legacy_rows as $row ) {
					$oid = isset( $row['option_id'] ) ? (int) $row['option_id'] : 0;
					if ( $oid > 0 ) {
						$ids_to_delete[] = $oid;
					}
				}
				if ( ! empty( $ids_to_delete ) ) {
					$id_placeholders = implode( ', ', array_fill( 0, count( $ids_to_delete ), '%d' ) );
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
					$legacy_deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_id IN ({$id_placeholders})", $ids_to_delete ) );
					if ( false !== $legacy_deleted ) {
						$deleted += (int) $legacy_deleted;
					}
				}
			} else {
				delete_option( 'cg_rl_gc_cursor' );
				delete_option( 'cg_rl_gc_last' );
			}
		}

		return $deleted;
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

		delete_transient( 'consent_guard_unsanitized_url_count' );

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

		$query_sql    = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY occurred_at DESC, created_at DESC, id DESC LIMIT %d OFFSET %d";
		$query_params = array_merge( $params, array( $per_page, $offset ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$items = $wpdb->get_results( $wpdb->prepare( $query_sql, $query_params ), ARRAY_A );

		return array(
			'items' => is_array( $items ) ? $items : array(),
			'total' => $total,
		);
	}

	/**
	 * Fetch a batch of consent logs using composite chronological keyset pagination
	 * `(occurred_at, created_at, id)` matching the admin table's occurrence order.
	 *
	 * @param array      $args   Filter arguments (`search`, `action`).
	 * @param array|null $cursor Last seen cursor `{ occurred_at, created_at, id }`, or null for first batch.
	 * @param int        $limit  Batch size.
	 * @return array
	 */
	public static function get_logs_batch_before_cursor( array $args = array(), $cursor = null, $limit = 500 ) {
		global $wpdb;

		$table     = self::get_table_name();
		$built     = self::build_log_where( $args );
		$where_sql = $built['where_sql'];
		$params    = $built['params'];
		$limit     = max( 1, min( 1000, absint( $limit ) ) );

		if ( is_array( $cursor ) && isset( $cursor['occurred_at'], $cursor['created_at'], $cursor['id'] ) ) {
			$where_sql .= ' AND (occurred_at < %s OR (occurred_at = %s AND created_at < %s) OR (occurred_at = %s AND created_at = %s AND id < %d))';
			$params[]   = (string) $cursor['occurred_at'];
			$params[]   = (string) $cursor['occurred_at'];
			$params[]   = (string) $cursor['created_at'];
			$params[]   = (string) $cursor['occurred_at'];
			$params[]   = (string) $cursor['created_at'];
			$params[]   = (int) $cursor['id'];
		}

		$query_sql    = "SELECT * FROM {$table} WHERE {$where_sql} ORDER BY occurred_at DESC, created_at DESC, id DESC LIMIT %d";
		$query_params = array_merge( $params, array( $limit ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$items = $wpdb->get_results( $wpdb->prepare( $query_sql, $query_params ), ARRAY_A );

		return is_array( $items ) ? $items : array();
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
		if ( (int) $deleted > 0 ) {
			delete_transient( 'consent_guard_unsanitized_url_count' );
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
			delete_transient( 'consent_guard_unsanitized_url_count' );
			return true;
		}
		// Fallback for MySQL accounts without DROP privilege or SQLite without TRUNCATE.
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
		$fallback = $wpdb->query( "DELETE FROM {$table}" );
		if ( false !== $fallback ) {
			delete_transient( 'consent_guard_unsanitized_url_count' );
			return true;
		}
		return false;
	}

	/**
	 * Fetch audit log records matching one or more visitor Consent IDs (for WP Personal Data Exporter).
	 *
	 * @param string[] $consent_ids Consent IDs to query.
	 * @param int      $page        1-based page number.
	 * @param int      $per_page    Max records per page.
	 * @return array
	 */
	public static function get_logs_by_consent_ids( array $consent_ids, $page = 1, $per_page = 100 ) {
		global $wpdb;

		$clean_ids = array();
		foreach ( $consent_ids as $cid ) {
			if ( is_string( $cid ) && preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $cid ) ) {
				$clean_ids[] = $cid;
			}
		}
		$clean_ids = array_values( array_unique( $clean_ids ) );
		if ( empty( $clean_ids ) ) {
			return array();
		}

		$table        = self::get_table_name();
		$placeholders = implode( ', ', array_fill( 0, count( $clean_ids ), '%s' ) );
		$per_page     = max( 1, min( 500, absint( $per_page ) ) );
		$offset       = ( max( 1, absint( $page ) ) - 1 ) * $per_page;
		$params       = array_merge( $clean_ids, array( $per_page, $offset ) );

		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE consent_id IN ({$placeholders}) ORDER BY occurred_at DESC, id DESC LIMIT %d OFFSET %d", $params ), ARRAY_A );
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Delete audit log records matching one or more visitor Consent IDs (for WP Personal Data Eraser).
	 *
	 * @param string[] $consent_ids Consent IDs to delete.
	 * @return int|false Number of deleted rows, or false on DB error.
	 */
	public static function delete_logs_by_consent_ids( array $consent_ids ) {
		global $wpdb;

		$clean_ids = array();
		foreach ( $consent_ids as $cid ) {
			if ( is_string( $cid ) && preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $cid ) ) {
				$clean_ids[] = $cid;
			}
		}
		$clean_ids = array_values( array_unique( $clean_ids ) );
		if ( empty( $clean_ids ) ) {
			return 0;
		}

		$table        = self::get_table_name();
		$placeholders = implode( ', ', array_fill( 0, count( $clean_ids ), '%s' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare
		$deleted = $wpdb->query( $wpdb->prepare( "DELETE FROM {$table} WHERE consent_id IN ({$placeholders})", $clean_ids ) );
		if ( false === $deleted ) {
			return false;
		}
		if ( (int) $deleted > 0 ) {
			delete_transient( 'consent_guard_unsanitized_url_count' );
		}
		return (int) $deleted;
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
				'Event ID',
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
				'Occurred At (UTC)',
				'Received At (UTC)',
			),
			',',
			'"',
			''
		);

		$cursor     = null;
		$batch_size = 500;
		$filters    = array(
			'search' => $args['search'] ?? '',
			'action' => $args['action'] ?? '',
		);

		do {
			$rows = self::get_logs_batch_before_cursor( $filters, $cursor, $batch_size );

			foreach ( $rows as $row ) {
				$cats = json_decode( $row['categories'], true );
				if ( ! is_array( $cats ) ) {
					$cats = array();
				}

				$occurred_val = ! empty( $row['occurred_at'] ) ? (string) $row['occurred_at'] : (string) $row['created_at'];

				fputcsv(
					$output,
					array(
						$row['id'],
						self::escape_csv_cell( $row['event_id'] ?? '' ),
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
						self::escape_csv_cell( $occurred_val ),
						self::escape_csv_cell( $row['created_at'] ),
					),
					',',
					'"',
					''
				);

				$cursor = array(
					'occurred_at' => $occurred_val,
					'created_at'  => (string) $row['created_at'],
					'id'          => (int) $row['id'],
				);
			}

			fflush( $output );
		} while ( ! empty( $rows ) && count( $rows ) === $batch_size );

		fclose( $output );
		exit;
	}
}
