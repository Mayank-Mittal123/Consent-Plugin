<?php
/**
 * REST API endpoints for recording visitor consent audit entries.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_REST_API {

	/**
	 * REST namespace.
	 */
	const REST_NAMESPACE = 'consent-guard/v1';

	/**
	 * Maximum accepted request payload size in bytes.
	 */
	const MAX_BODY_BYTES = 4096;

	/**
	 * Per-IP-hash rate limit per minute.
	 */
	const RATE_LIMIT_IP_PER_MINUTE = 120;

	/**
	 * Per-consent-ID rate limit per minute.
	 */
	const RATE_LIMIT_CONSENT_ID_PER_MINUTE = 10;

	/**
	 * Allowed consent actions.
	 *
	 * @var string[]
	 */
	const ALLOWED_ACTIONS = array(
		'accept_all',
		'reject_all',
		'custom',
		'do_not_sell',
		'gpc_opt_out',
		'withdraw',
	);

	/**
	 * Register WordPress hooks.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );
	}

	/**
	 * Register plugin REST routes.
	 *
	 * @return void
	 */
	public function register_routes() {
		register_rest_route(
			self::REST_NAMESPACE,
			'/log',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'handle_log_consent' ),
				'permission_callback' => array( $this, 'permission_check_public_log' ),
			)
		);
	}

	/**
	 * Strictly validate the `categories` REST parameter.
	 *
	 * Accepts only known category keys with strict boolean values, and requires
	 * `necessary` (when supplied) to be strictly `true`.
	 *
	 * @param mixed $param Raw parameter value.
	 * @return bool
	 */
	public function validate_categories_param( $param ) {
		if ( ! is_array( $param ) || empty( $param ) ) {
			return false;
		}

		$allowed_keys = Consent_Guard_Settings::get_categories();

		foreach ( $param as $key => $value ) {
			if ( ! is_string( $key ) || ! in_array( $key, $allowed_keys, true ) ) {
				return false;
			}
			if ( ! is_bool( $value ) ) {
				return false;
			}
		}

		if ( array_key_exists( 'necessary', $param ) && true !== $param['necessary'] ) {
			return false;
		}

		return true;
	}

	/**
	 * Parse a URL or Origin header into a normalized `(scheme, host, port)` tuple.
	 *
	 * @param string $value          Raw URL or Origin value.
	 * @param bool   $strict_origin  When true, reject path/query/fragment/userinfo (for Origin header).
	 * @return array{scheme: string, host: string, port: int}|null
	 */
	public function parse_normalized_origin( $value, $strict_origin = false ) {
		if ( ! is_string( $value ) ) {
			return null;
		}

		$trimmed = trim( $value );
		if ( '' === $trimmed || 'null' === strtolower( $trimmed ) || preg_match( '/\s/', $trimmed ) ) {
			return null;
		}

		$parts = wp_parse_url( $trimmed );
		if ( ! is_array( $parts ) || empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return null;
		}

		$scheme = strtolower( (string) $parts['scheme'] );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return null;
		}

		if ( $strict_origin ) {
			if ( isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['query'] ) || isset( $parts['fragment'] ) ) {
				return null;
			}
			if ( isset( $parts['path'] ) && '' !== $parts['path'] ) {
				return null;
			}
		}

		$host = strtolower( trim( (string) $parts['host'] ) );
		if ( '' === $host ) {
			return null;
		}

		if ( isset( $parts['port'] ) ) {
			$port = (int) $parts['port'];
			if ( $port < 1 || $port > 65535 ) {
				return null;
			}
		} else {
			$port = ( 'https' === $scheme ) ? 443 : 80;
		}

		return array(
			'scheme' => $scheme,
			'host'   => $host,
			'port'   => $port,
		);
	}

	/**
	 * Compare two normalized origin tuples for exact equality.
	 *
	 * @param array|null $a First origin.
	 * @param array|null $b Second origin.
	 * @return bool
	 */
	private function origins_match( $a, $b ) {
		if ( ! is_array( $a ) || ! is_array( $b ) ) {
			return false;
		}
		return $a['scheme'] === $b['scheme'] && $a['host'] === $b['host'] && $a['port'] === $b['port'];
	}

	/**
	 * Validate action/category consistency and server-side GPC policy.
	 *
	 * @param string $action     Consent action.
	 * @param array  $categories Normalized boolean categories map.
	 * @return true|WP_Error
	 */
	public function validate_action_consistency( $action, array $categories ) {
		$prefs     = ! empty( $categories['preferences'] );
		$analytics = ! empty( $categories['analytics'] );
		$marketing = ! empty( $categories['marketing'] );

		if ( empty( $categories['necessary'] ) ) {
			return new WP_Error(
				'consent_guard_invalid_categories',
				__( 'Necessary cookies must remain enabled.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		// Enforce the same effective GPC policy on REST audit validation as on server/client runtime.
		if ( Consent_Guard_Settings::is_gpc_active() && ( $marketing || 'accept_all' === $action ) ) {
			return new WP_Error(
				'consent_guard_gpc_conflict',
				__( 'Marketing consent cannot be enabled while Global Privacy Control (GPC) is active.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		if ( 'accept_all' === $action && ( ! $prefs || ! $analytics || ! $marketing ) ) {
			return new WP_Error(
				'consent_guard_conflicting_payload',
				__( 'The accept_all action requires all optional categories to be true.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		if ( 'reject_all' === $action && ( $prefs || $analytics || $marketing ) ) {
			return new WP_Error(
				'consent_guard_conflicting_payload',
				__( 'The reject_all action requires all optional categories to be false.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		if ( in_array( $action, array( 'do_not_sell', 'gpc_opt_out' ), true ) && $marketing ) {
			return new WP_Error(
				'consent_guard_conflicting_payload',
				__( 'Opt-out actions require marketing consent to be false.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		if ( 'withdraw' === $action && ( $prefs && $analytics && $marketing ) ) {
			return new WP_Error(
				'consent_guard_conflicting_payload',
				__( 'The withdraw action requires at least one optional category to be false.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		return true;
	}

	/**
	 * Increment and check a fixed-window rate limit counter atomically.
	 *
	 * Uses atomic object-cache increments when an external object cache is active,
	 * and otherwise uses an atomic row-level counter on the dedicated `cg_rate_limits`
	 * table (compatible with both MySQL/MariaDB and SQLite) without writing to `wp_options`
	 * or running synchronous GC inside visitor REST requests.
	 *
	 * @param string $key            Rate-limit bucket key.
	 * @param int    $limit          Maximum allowed requests in window.
	 * @param int    $window_seconds Window size in seconds.
	 * @return bool True if allowed, false if rate-limited.
	 */
	private function check_rate_limit( $key, $limit, $window_seconds ) {
		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() && function_exists( 'wp_cache_add' ) ) {
			$group = 'consent_guard_rl';
			if ( wp_cache_add( $key, 1, $group, $window_seconds ) ) {
				return true;
			}
			$count = wp_cache_incr( $key, 1, $group );
			if ( false !== $count ) {
				return (int) $count <= $limit;
			}

			// External object cache failed both add and incr: emit signal and obey unified fail policy or fall through to SQL.
			do_action( 'consent_guard_rate_limit_cache_error', $key );
			if ( apply_filters( 'consent_guard_rate_limit_fail_closed', false, $key ) ) {
				return false;
			}
		}

		global $wpdb;
		if ( isset( $wpdb ) && is_object( $wpdb ) && ! empty( $wpdb->prefix ) ) {
			$rl_table    = Consent_Guard_Database::get_rate_limit_table_name();
			$win_sec     = max( 1, (int) $window_seconds );
			$window_id   = (int) floor( time() / $win_sec );
			$expires_at  = ( $window_id + 2 ) * $win_sec;
			$bucket_key  = substr( preg_replace( '/[^a-zA-Z0-9_]/', '', $key ), 0, 48 ) . '_' . $window_id;
			$db_failed   = false;
			$raw_current = null;

			// Fast path: atomic increment if bucket row already exists.
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$updated = $wpdb->query( $wpdb->prepare( "UPDATE {$rl_table} SET hit_count = hit_count + 1 WHERE bucket_key = %s", $bucket_key ) );

			if ( false === $updated ) {
				$db_failed = true;
			} elseif ( 0 === (int) $updated ) {
				// Row does not exist yet: insert with initial count 1 (race-safe via INSERT IGNORE).
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$inserted = $wpdb->query(
					$wpdb->prepare(
						"INSERT IGNORE INTO {$rl_table} (bucket_key, hit_count, expires_at) VALUES (%s, 1, %d)",
						$bucket_key,
						$expires_at
					)
				);
				if ( false === $inserted ) {
					$db_failed = true;
				} elseif ( (int) $inserted > 0 ) {
					$raw_current = 1;
				} else {
					// Another concurrent request created the row first: increment and read back.
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
					$retry_updated = $wpdb->query( $wpdb->prepare( "UPDATE {$rl_table} SET hit_count = hit_count + 1 WHERE bucket_key = %s", $bucket_key ) );
					if ( false === $retry_updated ) {
						$db_failed = true;
					} else {
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
						$raw_current = $wpdb->get_var( $wpdb->prepare( "SELECT hit_count FROM {$rl_table} WHERE bucket_key = %s", $bucket_key ) );
					}
				}
			} else {
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared
				$raw_current = $wpdb->get_var( $wpdb->prepare( "SELECT hit_count FROM {$rl_table} WHERE bucket_key = %s", $bucket_key ) );
			}

			if ( $db_failed || null === $raw_current || false === $raw_current || ! is_numeric( $raw_current ) ) {
				do_action( 'consent_guard_rate_limit_db_error', $key, isset( $wpdb->last_error ) ? (string) $wpdb->last_error : '' );
				if ( apply_filters( 'consent_guard_rate_limit_fail_closed', false, $key ) ) {
					return false;
				}
				return $this->check_bounded_fallback_rate_limit( $key, min( $limit, 10 ), $window_seconds );
			}

			return (int) $raw_current <= $limit;
		}

		return $this->check_bounded_fallback_rate_limit( $key, $limit, $window_seconds );
	}

	/**
	 * Verified transient fallback rate limiter used when SQL counter updates fail
	 * or `$wpdb->options` is unavailable.
	 *
	 * Never lets a stale transient read lower the in-process count, and fails closed
	 * if `set_transient()` cannot durably persist the updated counter.
	 *
	 * @param string $key            Rate-limit bucket key.
	 * @param int    $limit          Maximum allowed requests in window.
	 * @param int    $window_seconds Window size in seconds.
	 * @return bool
	 */
	private function check_bounded_fallback_rate_limit( $key, $limit, $window_seconds ) {
		static $mem_buckets = array();

		$now        = time();
		$t_bucket   = get_transient( 'cg_rlf_' . $key );
		$m_bucket   = $mem_buckets[ $key ] ?? null;
		$t_valid    = is_array( $t_bucket ) && ! empty( $t_bucket['reset'] ) && (int) $t_bucket['reset'] > $now;
		$m_valid    = is_array( $m_bucket ) && ! empty( $m_bucket['reset'] ) && (int) $m_bucket['reset'] > $now;
		$t_count    = $t_valid ? (int) ( $t_bucket['count'] ?? 0 ) : 0;
		$m_count    = $m_valid ? (int) ( $m_bucket['count'] ?? 0 ) : 0;
		$base_count = max( $t_count, $m_count );
		$reset      = $m_valid ? (int) $m_bucket['reset'] : ( $t_valid ? (int) $t_bucket['reset'] : ( $now + $window_seconds ) );

		if ( $base_count >= $limit ) {
			return false;
		}

		$next_bucket = array(
			'count' => $base_count + 1,
			'reset' => $reset,
		);
		$mem_buckets[ $key ] = $next_bucket;

		$persisted = set_transient( 'cg_rlf_' . $key, $next_bucket, max( 1, $reset - $now ) );
		if ( false === $persisted ) {
			do_action( 'consent_guard_rate_limit_persistence_error', $key );
			if ( ! apply_filters( 'consent_guard_rate_limit_allow_unverified_fallback', false, $key ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Verify that the incoming request declares an `application/json` content type.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return bool
	 */
	private function is_json_content_type( WP_REST_Request $request ) {
		$content_type = $request->get_header( 'content_type' );
		if ( ! is_string( $content_type ) || '' === trim( $content_type ) ) {
			return false;
		}
		$media_type = strtolower( trim( explode( ';', $content_type )[0] ) );
		return 'application/json' === $media_type;
	}

	/**
	 * Validate public consent logging requests with JSON contract, full origin check,
	 * payload cap, and atomic rate limiting.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return true|WP_Error
	 */
	public function permission_check_public_log( WP_REST_Request $request ) {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) || ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return new WP_Error( 'consent_guard_logging_disabled', __( 'Consent audit logging is disabled.', 'consent-guard' ), array( 'status' => 403 ) );
		}

		// Enforce strict JSON Content-Type contract (rejects query-string or form-encoded logging).
		if ( ! $this->is_json_content_type( $request ) ) {
			return new WP_Error( 'consent_guard_unsupported_media_type', __( 'Consent log requests must use Content-Type: application/json.', 'consent-guard' ), array( 'status' => 415 ) );
		}

		// Enforce maximum payload size to prevent oversized body abuse.
		$raw_body = $request->get_body();
		if ( is_string( $raw_body ) && strlen( $raw_body ) > self::MAX_BODY_BYTES ) {
			return new WP_Error( 'consent_guard_payload_too_large', __( 'Consent log payload exceeds maximum size.', 'consent-guard' ), array( 'status' => 413 ) );
		}

		// Require same-origin Origin or Referer header on browser POSTs (opt-in filter for headless testing).
		$site_origin = $this->parse_normalized_origin( home_url(), false );
		$origin      = $request->get_header( 'origin' );
		$referer     = $request->get_header( 'referer' );
		$has_origin  = null !== $origin && '' !== trim( (string) $origin );
		$has_referer = null !== $referer && '' !== trim( (string) $referer );

		if ( $has_origin ) {
			$parsed_origin = $this->parse_normalized_origin( (string) $origin, true );
			if ( ! $this->origins_match( $parsed_origin, $site_origin ) ) {
				return new WP_Error( 'consent_guard_invalid_origin', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		} elseif ( $has_referer ) {
			$parsed_referer = $this->parse_normalized_origin( (string) $referer, false );
			if ( ! $this->origins_match( $parsed_referer, $site_origin ) ) {
				return new WP_Error( 'consent_guard_invalid_referer', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		} elseif ( ! apply_filters( 'consent_guard_allow_missing_origin', false, $request ) ) {
			return new WP_Error( 'consent_guard_missing_origin', __( 'Missing Origin or Referer header.', 'consent-guard' ), array( 'status' => 403 ) );
		}

		// Reject cross-site and cross-subdomain browser fetches via Fetch Metadata header.
		$sec_fetch_site = $request->get_header( 'sec_fetch_site' );
		if ( is_string( $sec_fetch_site ) && '' !== trim( $sec_fetch_site ) ) {
			$fetch_site = strtolower( trim( $sec_fetch_site ) );
			if ( in_array( $fetch_site, array( 'cross-site', 'same-site' ), true ) ) {
				return new WP_Error( 'consent_guard_cross_site', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		}

		// Per-IP-hash atomic rate limit.
		$ip_hash = Consent_Guard_Database::anonymize_hash( Consent_Guard_Database::get_client_ip() );
		$ip_key  = 'ip_' . substr( $ip_hash, 0, 20 );
		/**
		 * Filter the per-IP audit log requests allowed per minute.
		 *
		 * @param int $limit Requests per minute.
		 */
		$ip_limit = max( 1, (int) apply_filters( 'consent_guard_ip_rate_limit', self::RATE_LIMIT_IP_PER_MINUTE ) );
		if ( ! $this->check_rate_limit( $ip_key, $ip_limit, MINUTE_IN_SECONDS ) ) {
			do_action( 'consent_guard_rate_limit_exceeded', 'ip', $ip_hash, $request );
			return new WP_Error( 'consent_guard_rate_limited', __( 'Too many consent updates. Please try again shortly.', 'consent-guard' ), array( 'status' => 429 ) );
		}

		// Secondary per-consent-ID burst rate limit (only for valid consent_id format so malformed payloads do not create buckets).
		$json_params = $request->get_json_params();
		$consent_id  = ( is_array( $json_params ) && isset( $json_params['consent_id'] ) && is_string( $json_params['consent_id'] ) ) ? $json_params['consent_id'] : '';
		if ( '' !== $consent_id && preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $consent_id ) ) {
			$cid_hash = substr( Consent_Guard_Database::anonymize_hash( $consent_id ), 0, 20 );
			$cid_key  = 'cid_' . $cid_hash;
			if ( ! $this->check_rate_limit( $cid_key, self::RATE_LIMIT_CONSENT_ID_PER_MINUTE, MINUTE_IN_SECONDS ) ) {
				do_action( 'consent_guard_rate_limit_exceeded', 'consent_id', $cid_hash, $request );
				return new WP_Error( 'consent_guard_rate_limited', __( 'Too many consent updates. Please try again shortly.', 'consent-guard' ), array( 'status' => 429 ) );
			}
		}

		return true;
	}

	/**
	 * Handle POST /consent-guard/v1/log.
	 *
	 * Reads strictly from the validated JSON request body, validates policy version,
	 * categories, action/GPC consistency, and enforces `event_id` idempotency.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function handle_log_consent( WP_REST_Request $request ) {
		if ( ! $this->is_json_content_type( $request ) ) {
			return new WP_Error( 'consent_guard_unsupported_media_type', __( 'Consent log requests must use Content-Type: application/json.', 'consent-guard' ), array( 'status' => 415 ) );
		}

		$payload = $request->get_json_params();
		if ( ! is_array( $payload ) || empty( $payload ) ) {
			return new WP_Error( 'consent_guard_invalid_json', __( 'Request body must be a valid JSON object.', 'consent-guard' ), array( 'status' => 400 ) );
		}

		// Validate consent_id.
		$consent_id = $payload['consent_id'] ?? null;
		if ( ! is_string( $consent_id ) || ! preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $consent_id ) ) {
			return new WP_Error( 'consent_guard_invalid_consent_id', __( 'Invalid consent_id parameter.', 'consent-guard' ), array( 'status' => 400 ) );
		}

		// Require unique event_id for idempotent retry handling (optional opt-in migration filter for cached legacy clients).
		$event_id = $payload['event_id'] ?? null;
		if ( ! is_string( $event_id ) || ! preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $event_id ) ) {
			if ( null === $event_id && apply_filters( 'consent_guard_allow_legacy_missing_event_id', false, $request ) ) {
				do_action( 'consent_guard_legacy_missing_event_id_used', $request );
				$event_id = '';
			} else {
				return new WP_Error( 'consent_guard_missing_event_id', __( 'A valid event_id parameter is required.', 'consent-guard' ), array( 'status' => 400 ) );
			}
		}

		// Validate optional occurred_at Unix timestamp (seconds); defaults to current server time.
		$occurred_at          = time();
		$occurred_at_supplied = false;
		if ( array_key_exists( 'occurred_at', $payload ) && null !== $payload['occurred_at'] ) {
			if ( ! is_int( $payload['occurred_at'] ) || $payload['occurred_at'] <= 0 ) {
				return new WP_Error( 'consent_guard_invalid_occurred_at', __( 'Invalid occurred_at timestamp.', 'consent-guard' ), array( 'status' => 400 ) );
			}
			$now         = time();
			$expiry_days = max( 1, absint( Consent_Guard_Settings::get( 'cookie_expiry_days', 180 ) ) );
			$max_age     = $expiry_days * DAY_IN_SECONDS;
			// A wrong device clock must not lose the audit record: outside the
			// permitted window, keep the server time and treat it as not supplied.
			if ( $payload['occurred_at'] <= ( $now + 300 ) && ( $now - $payload['occurred_at'] ) <= $max_age ) {
				$occurred_at          = $payload['occurred_at'];
				$occurred_at_supplied = true;
			}
		}

		// Validate action.
		$action = $payload['action'] ?? null;
		if ( ! is_string( $action ) || ! in_array( $action, self::ALLOWED_ACTIONS, true ) ) {
			return new WP_Error( 'consent_guard_invalid_action', __( 'Invalid consent action parameter.', 'consent-guard' ), array( 'status' => 400 ) );
		}

		// Validate consent_version against permitted current and historical versions.
		$consent_version = array_key_exists( 'consent_version', $payload )
			? $payload['consent_version']
			: (string) Consent_Guard_Settings::get( 'consent_version', '1.0' );

		if ( ! is_string( $consent_version ) || '' === trim( $consent_version ) || strlen( $consent_version ) > 32 ) {
			return new WP_Error( 'consent_guard_invalid_version', __( 'Invalid consent_version parameter.', 'consent-guard' ), array( 'status' => 400 ) );
		}
		$consent_version  = sanitize_text_field( $consent_version );
		$allowed_versions = Consent_Guard_Settings::get_allowed_consent_versions();
		if ( ! in_array( $consent_version, $allowed_versions, true ) ) {
			return new WP_Error( 'consent_guard_unknown_version', __( 'Unrecognized consent policy version.', 'consent-guard' ), array( 'status' => 400 ) );
		}

		// Validate categories strictly.
		$raw_categories = $payload['categories'] ?? null;
		if ( ! $this->validate_categories_param( $raw_categories ) ) {
			return new WP_Error(
				'consent_guard_invalid_categories',
				__( 'Invalid consent categories payload.', 'consent-guard' ),
				array( 'status' => 400 )
			);
		}

		$normalized = array(
			'necessary'   => true,
			'preferences' => array_key_exists( 'preferences', $raw_categories ) ? ( true === $raw_categories['preferences'] ) : false,
			'analytics'   => array_key_exists( 'analytics', $raw_categories ) ? ( true === $raw_categories['analytics'] ) : false,
			'marketing'   => array_key_exists( 'marketing', $raw_categories ) ? ( true === $raw_categories['marketing'] ) : false,
		);

		$consistency = $this->validate_action_consistency( $action, $normalized );
		if ( is_wp_error( $consistency ) ) {
			return $consistency;
		}

		// Validate & sanitize optional page_url (strips query strings/fragments and enforces same-origin).
		$page_url = '';
		if ( array_key_exists( 'page_url', $payload ) && '' !== $payload['page_url'] && null !== $payload['page_url'] ) {
			if ( ! is_string( $payload['page_url'] ) || strlen( $payload['page_url'] ) > 2000 ) {
				return new WP_Error( 'consent_guard_invalid_url', __( 'Invalid page_url parameter.', 'consent-guard' ), array( 'status' => 400 ) );
			}
			$sanitized_url = Consent_Guard_Database::sanitize_audit_url( $payload['page_url'] );
			if ( '' === $sanitized_url ) {
				return new WP_Error( 'consent_guard_invalid_url', __( 'Invalid page_url parameter.', 'consent-guard' ), array( 'status' => 400 ) );
			}
			$allow_external = (bool) apply_filters( 'consent_guard_allow_external_audit_page_url', false, $sanitized_url, $request );
			if ( ! $allow_external ) {
				$site_origin = $this->parse_normalized_origin( home_url(), false );
				$url_origin  = $this->parse_normalized_origin( $sanitized_url, false );
				if ( ! $this->origins_match( $url_origin, $site_origin ) ) {
					return new WP_Error( 'consent_guard_invalid_url', __( 'Audit page_url must match this site origin.', 'consent-guard' ), array( 'status' => 400 ) );
				}
			}
			$page_url = $sanitized_url;
		}

		$result = Consent_Guard_Database::insert_log_idempotent(
			array(
				'event_id'             => $event_id,
				'consent_id'           => $consent_id,
				'consent_version'      => $consent_version,
				'compliance_mode'      => Consent_Guard_Settings::get( 'compliance_mode', 'both' ),
				'action'               => $action,
				'categories'           => $normalized,
				'page_url'             => $page_url,
				'occurred_at'          => $occurred_at,
				'occurred_at_supplied' => $occurred_at_supplied,
			)
		);

		if ( ! empty( $result['conflict'] ) ) {
			return new WP_Error(
				'consent_guard_event_id_conflict',
				__( 'This event_id was already used with different consent event content.', 'consent-guard' ),
				array( 'status' => 409 )
			);
		}

		if ( empty( $result['id'] ) ) {
			return new WP_Error(
				'consent_guard_log_failed',
				__( 'Unable to record consent log entry.', 'consent-guard' ),
				array( 'status' => 500 )
			);
		}

		// Link Consent ID only when the choice is actively recorded by an authenticated logged-in user.
		if ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() && function_exists( 'get_current_user_id' ) && class_exists( 'Consent_Guard' ) ) {
			$uid = (int) get_current_user_id();
			if ( $uid > 0 ) {
				Consent_Guard::link_user_consent_id( $uid, $consent_id );
			}
		}

		$deduplicated = ! empty( $result['deduplicated'] );

		$response = new WP_REST_Response(
			array(
				'logged'       => true,
				'id'           => (int) $result['id'],
				'deduplicated' => $deduplicated,
				'server_time'  => time(),
			),
			$deduplicated ? 200 : 201
		);
		if ( method_exists( $response, 'header' ) ) {
			$response->header( 'X-ConsentGuard-API-Version', defined( 'CONSENT_GUARD_VERSION' ) ? CONSENT_GUARD_VERSION : '1.1.7' );
		}

		return $response;
	}
}
