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
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'accept_all', 'reject_all', 'custom', 'do_not_sell', 'gpc_opt_out', 'withdraw' ),
					),
					'categories'      => array(
						'required'          => true,
						'type'              => 'object',
						'validate_callback' => function ( $param ) {
							if ( ! is_array( $param ) ) {
								return false;
							}
							$allowed_keys = Consent_Guard_Settings::get_categories();
							foreach ( $param as $key => $value ) {
								if ( ! in_array( $key, $allowed_keys, true ) ) {
									return false;
								}
								if ( ! is_bool( $value ) && ! is_numeric( $value ) ) {
									return false;
								}
							}
							return true;
						},
					),
					'consent_version' => array(
						'required'          => false,
						'type'              => 'string',
						'default'           => '1.0',
						'validate_callback' => function ( $param ) {
							return is_string( $param ) && strlen( $param ) <= 32;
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
							if ( ! is_string( $param ) || strlen( $param ) > 500 ) {
								return false;
							}
							$scheme = wp_parse_url( $param, PHP_URL_SCHEME );
							return in_array( strtolower( (string) $scheme ), array( 'http', 'https' ), true );
						},
						'sanitize_callback' => 'esc_url_raw',
					),
				),
			)
		);
	}

	/**
	 * Validate public consent logging requests with same-origin check & rate limiting.
	 *
	 * Avoids hard nonce failures on heavily page-cached WordPress sites while protecting
	 * against cross-site abuse and spam.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return true|WP_Error
	 */
	public function permission_check_public_log( WP_REST_Request $request ) {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) || ! Consent_Guard_Settings::get( 'audit_log_enabled', true ) ) {
			return new WP_Error( 'consent_guard_logging_disabled', __( 'Consent audit logging is disabled.', 'consent-guard' ), array( 'status' => 403 ) );
		}

		// Verify Origin or Referer matches this site host when provided.
		// Reject malformed or "null" Origin/Referer headers rather than silently passing.
		$site_host = wp_parse_url( home_url(), PHP_URL_HOST );
		$origin    = $request->get_header( 'origin' );
		$referer   = $request->get_header( 'referer' );

		if ( null !== $origin && '' !== trim( (string) $origin ) ) {
			$origin_host = wp_parse_url( trim( (string) $origin ), PHP_URL_HOST );
			if ( empty( $origin_host ) || empty( $site_host ) || strtolower( $origin_host ) !== strtolower( $site_host ) ) {
				return new WP_Error( 'consent_guard_invalid_origin', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		} elseif ( null !== $referer && '' !== trim( (string) $referer ) ) {
			$ref_host = wp_parse_url( trim( (string) $referer ), PHP_URL_HOST );
			if ( empty( $ref_host ) || empty( $site_host ) || strtolower( $ref_host ) !== strtolower( $site_host ) ) {
				return new WP_Error( 'consent_guard_invalid_referer', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
			}
		}

		// Reject explicit cross-site browser fetches via Fetch Metadata header.
		$sec_fetch_site = $request->get_header( 'sec_fetch_site' );
		if ( is_string( $sec_fetch_site ) && 'cross-site' === strtolower( trim( $sec_fetch_site ) ) ) {
			return new WP_Error( 'consent_guard_cross_site', __( 'Cross-origin consent log rejected.', 'consent-guard' ), array( 'status' => 403 ) );
		}

		// Fixed-window per-IP-hash rate limit (30 writes per minute).
		$ip_hash       = Consent_Guard_Database::anonymize_hash( Consent_Guard_Database::get_client_ip() );
		$transient_key = 'cg_rl_' . substr( $ip_hash, 0, 20 );
		$now           = time();
		$bucket        = get_transient( $transient_key );

		if ( ! is_array( $bucket ) || empty( $bucket['reset'] ) || (int) $bucket['reset'] <= $now ) {
			$bucket = array(
				'count' => 0,
				'reset' => $now + MINUTE_IN_SECONDS,
			);
		}

		if ( (int) $bucket['count'] >= 30 ) {
			return new WP_Error( 'consent_guard_rate_limited', __( 'Too many consent updates. Please try again shortly.', 'consent-guard' ), array( 'status' => 429 ) );
		}

		$bucket['count'] = (int) $bucket['count'] + 1;
		$ttl             = max( 1, (int) $bucket['reset'] - $now );
		set_transient( $transient_key, $bucket, $ttl );

		return true;
	}

	/**
	 * Handle POST /consent-guard/v1/log.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function handle_log_consent( WP_REST_Request $request ) {
		$categories = $request->get_param( 'categories' );
		if ( ! is_array( $categories ) ) {
			$categories = array();
		}

		$row_id = Consent_Guard_Database::insert_log(
			array(
				'consent_id'      => $request->get_param( 'consent_id' ),
				'consent_version' => $request->get_param( 'consent_version' ),
				'compliance_mode' => Consent_Guard_Settings::get( 'compliance_mode', 'both' ),
				'action'          => $request->get_param( 'action' ),
				'categories'      => $categories,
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
