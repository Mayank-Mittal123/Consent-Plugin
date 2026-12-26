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
	const RATE_LIMIT_IP_PER_MINUTE = 30;

	/**
	 * Per-consent-ID rate limit per minute.
	 */
	const RATE_LIMIT_CONSENT_ID_PER_MINUTE = 10;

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
				'args'                => array(
					'consent_id'      => array(
						'required'          => true,
						'type'              => 'string',
						'validate_callback' => function ( $param ) {
							return is_string( $param ) && (bool) preg_match( '/^[a-zA-Z0-9_-]{8,64}$/', $param );
						},
					),
					'action'          => array(
						'required' => true,
						'type'     => 'string',
						'enum'     => array( 'accept_all', 'reject_all', 'custom', 'do_not_sell', 'gpc_opt_out', 'withdraw' ),
					),
					'categories'      => array(
						'required'          => true,
						'type'              => 'object',
						'validate_callback' => array( $this, 'validate_categories_param' ),
					),
					'consent_version' => array(
						'required'          => false,
						'type'              => 'string',
						'default'           => '1.0',
						'validate_callback' => function ( $param ) {
							return is_string( $param ) && '' !== trim( $param ) && strlen( $param ) <= 32;
						},
						'sanitize_callback' => 'sanitize_text_field',
					),
					'page_url'        => array(
						'required'          => false,
						'type'              => 'string',
						'default'           => '',
						'validate_callback' => function ( $param ) {
							if ( '' === $param ) {
								return true;
							}
							if ( ! is_string( $param ) || strlen( $param ) > 2000 ) {
								return false;
							}
							$scheme = wp_parse_url( $param, PHP_URL_SCHEME );
							$host   = wp_parse_url( $param, PHP_URL_HOST );
							return ! empty( $host ) && in_array( strtolower( (string) $scheme ), array( 'http', 'https' ), true );
						},
						'sanitize_callback' => array( 'Consent_Guard_Database', 'sanitize_audit_url' ),
					),
				),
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
	 * Validate action/category consistency so contradictory audit records are rejected.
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
	 * Increment and check a fixed-window rate limit counter.
	 *
	 * Uses atomic object-cache increments when an external object cache is available,
	 * falling back to fixed-window transients otherwise.
	 *
	 * @param string $key            Cache/transient key.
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
			if ( false === $count ) {
				return true;
			}
			return (int) $count <= $limit;
		}

		$now    = time();
		$bucket = get_transient( $key );

		if ( ! is_array( $bucket ) || empty( $bucket['reset'] ) || (int) $bucket['reset'] <= $now ) {
			$bucket = array(
				'count' => 0,
				'reset' => $now + $window_seconds,
			);
		}

		if ( (int) $bucket['count'] >= $limit ) {
			return false;
		}

		$bucket['count'] = (int) $bucket['count'] + 1;
		$ttl             = max( 1, (int) $bucket['reset'] - $now );
		set_transient( $key, $bucket, $ttl );

		return true;
	}

	/**
	 * Validate public consent logging requests with full origin check, payload cap & rate limiting.
	 *
	 * Avoids hard nonce failures on heavily page-cached WordPress sites while protecting
	 * against cross-site abuse, log pollution, and spam.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return true|WP_Error
	 */
	public function permission_check_public_log( WP_REST_Request $request ) {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) || ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return new WP_Error( 'consent_guard_logging_disabled', __( 'Consent audit logging is disabled.', 'consent-guard' ), array( 'status' => 403 ) );
		}

		// Enforce maximum payload size to prevent oversized body abuse.
		$raw_body = $request->get_body();
		if ( is_string( $raw_body ) && strlen( $raw_body ) > self::MAX_BODY_BYTES ) {
			return new WP_Error( 'consent_guard_payload_too_large', __( 'Consent log payload exceeds maximum size.', 'consent-guard' ), array( 'status' => 413 ) );
		}

		// Verify full Origin (scheme + host + effective port) or Referer matches this site when provided.
		$site_origin = $this->parse_normalized_origin( home_url(), false );
		$origin      = $request->get_header( 'origin' );
		$referer     = $request->get_header( 'referer' );

		if ( null !== $origin && '' !== trim( (string) $origin ) ) {
			$parsed_origin = $this->parse_normalized_origin( (string) $origin, true );
			if ( ! $this->origins_match( $parsed_origin, $site_origin ) ) {
				return new WP_Error( 'consent_guard_invalid_origin', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		} elseif ( null !== $referer && '' !== trim( (string) $referer ) ) {
			$parsed_referer = $this->parse_normalized_origin( (string) $referer, false );
			if ( ! $this->origins_match( $parsed_referer, $site_origin ) ) {
				return new WP_Error( 'consent_guard_invalid_referer', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		}

		// Reject cross-site and cross-subdomain browser fetches via Fetch Metadata header.
		$sec_fetch_site = $request->get_header( 'sec_fetch_site' );
		if ( is_string( $sec_fetch_site ) && '' !== trim( $sec_fetch_site ) ) {
			$fetch_site = strtolower( trim( $sec_fetch_site ) );
			if ( in_array( $fetch_site, array( 'cross-site', 'same-site' ), true ) ) {
				return new WP_Error( 'consent_guard_cross_site', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		}

		// Per-IP-hash rate limit.
		$ip_hash = Consent_Guard_Database::anonymize_hash( Consent_Guard_Database::get_client_ip() );
		$ip_key  = 'cg_rl_ip_' . substr( $ip_hash, 0, 20 );
		if ( ! $this->check_rate_limit( $ip_key, self::RATE_LIMIT_IP_PER_MINUTE, MINUTE_IN_SECONDS ) ) {
			do_action( 'consent_guard_rate_limit_exceeded', 'ip', $ip_hash, $request );
			return new WP_Error( 'consent_guard_rate_limited', __( 'Too many consent updates. Please try again shortly.', 'consent-guard' ), array( 'status' => 429 ) );
		}

		// Secondary per-consent-ID burst rate limit.
		$consent_id = $request->get_param( 'consent_id' );
		if ( is_string( $consent_id ) && '' !== $consent_id ) {
			$cid_hash = substr( Consent_Guard_Database::anonymize_hash( $consent_id ), 0, 20 );
			$cid_key  = 'cg_rl_cid_' . $cid_hash;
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
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function handle_log_consent( WP_REST_Request $request ) {
		$raw_categories = $request->get_param( 'categories' );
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

		$action      = (string) $request->get_param( 'action' );
		$consistency = $this->validate_action_consistency( $action, $normalized );
		if ( is_wp_error( $consistency ) ) {
			return $consistency;
		}

		$row_id = Consent_Guard_Database::insert_log(
			array(
				'consent_id'      => $request->get_param( 'consent_id' ),
				'consent_version' => $request->get_param( 'consent_version' ),
				'compliance_mode' => Consent_Guard_Settings::get( 'compliance_mode', 'both' ),
				'action'          => $action,
				'categories'      => $normalized,
				'page_url'        => $request->get_param( 'page_url' ),
			)
		);

		if ( ! $row_id ) {
			return new WP_Error(
				'consent_guard_log_failed',
				__( 'Unable to record consent log entry.', 'consent-guard' ),
				array( 'status' => 500 )
			);
		}

		return new WP_REST_Response(
			array(
				'logged' => true,
				'id'     => $row_id,
			),
			201
		);
	}
}
