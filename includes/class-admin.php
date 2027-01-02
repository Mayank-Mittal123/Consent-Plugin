<?php
/**
 * WordPress Admin UI for ConsentGuard.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Admin {

	/**
	 * Admin page slug.
	 */
	const PAGE_SLUG = 'consent-guard';

	/**
	 * Register admin hooks.
	 *
	 * @return void
	 */
	public function init() {
		add_action( 'admin_menu', array( $this, 'register_menu' ) );
		add_action( 'admin_init', array( $this, 'register_settings' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter( 'plugin_action_links_' . CONSENT_GUARD_BASENAME, array( $this, 'add_plugin_action_links' ) );

		// Admin utility actions.
		add_action( 'admin_post_consent_guard_export_csv', array( $this, 'handle_export_csv' ) );
		add_action( 'admin_post_consent_guard_purge_logs', array( $this, 'handle_purge_logs' ) );
		add_action( 'admin_post_consent_guard_clear_logs', array( $this, 'handle_clear_logs' ) );
		add_action( 'admin_post_consent_guard_reset_rules', array( $this, 'handle_reset_rules' ) );
		add_action( 'admin_post_consent_guard_sanitize_legacy_urls', array( $this, 'handle_sanitize_legacy_urls' ) );

		// WordPress Privacy Tools Policy Guide (admin-only).
		add_action( 'admin_init', array( $this, 'add_privacy_policy_content' ) );
		add_action( 'admin_init', array( $this, 'ensure_rate_limit_cron_scheduled' ) );
	}

	/**
	 * Register WordPress Personal Data Exporter and Eraser filters unconditionally
	 * so WP-CLI and WP-Cron privacy automation discover them outside `is_admin()`.
	 *
	 * @return void
	 */
	public function register_privacy_hooks() {
		add_filter( 'wp_privacy_personal_data_exporters', array( $this, 'register_personal_data_exporters' ) );
		add_filter( 'wp_privacy_personal_data_erasers', array( $this, 'register_personal_data_erasers' ) );
	}

	/**
	 * Ensure the hourly rate-limit cleanup cron event remains scheduled.
	 *
	 * @return void
	 */
	public function ensure_rate_limit_cron_scheduled() {
		if ( function_exists( 'wp_next_scheduled' ) && function_exists( 'wp_schedule_event' ) && ! wp_next_scheduled( 'consent_guard_cleanup_rate_limits' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'consent_guard_cleanup_rate_limits' );
		}
	}

	/**
	 * Provide suggested Privacy Policy Guide text for WordPress Settings > Privacy.
	 *
	 * @return void
	 */
	public function add_privacy_policy_content() {
		if ( ! function_exists( 'wp_add_privacy_policy_content' ) ) {
			return;
		}

		$cookie_name = Consent_Guard_Settings::sanitize_cookie_name( Consent_Guard_Settings::get( 'cookie_name', 'consent_guard_consent' ) );
		$retention   = absint( Consent_Guard_Settings::get( 'audit_log_retention_days', 365 ) );

		$content = '<p>' . sprintf(
			/* translators: %s: Consent cookie name */
			esc_html__( 'This website uses ConsentGuard to record and enforce your cookie consent preferences. A strictly necessary first-party cookie (%s) stores your chosen consent categories, consent policy version, timestamp, and a randomly generated Consent ID.', 'consent-guard' ),
			'<code>' . esc_html( $cookie_name ) . '</code>'
		) . '</p>';

		$content .= '<p>' . sprintf(
			/* translators: %d: Audit log retention period in days */
			esc_html__( 'When consent audit logging is enabled, we store a consent record containing your Consent ID, selected categories, action, policy version, page path (without query parameters), UTC timestamps, and a salted SHA-256 pseudonymized hash of your IP address and browser user agent. Audit records are automatically purged after %d days.', 'consent-guard' ),
			$retention
		) . '</p>';

		wp_add_privacy_policy_content( 'ConsentGuard', wp_kses_post( $content ) );
	}

	/**
	 * Register ConsentGuard with the WordPress Personal Data Exporter.
	 *
	 * @param array $exporters Registered exporters.
	 * @return array
	 */
	public function register_personal_data_exporters( $exporters ) {
		$exporters['consent-guard'] = array(
			'exporter_friendly_name' => __( 'ConsentGuard Consent Audit Log', 'consent-guard' ),
			'callback'               => array( $this, 'export_personal_data' ),
		);
		return $exporters;
	}

	/**
	 * Resolve Consent IDs associated with an email address via linked WP user meta
	 * and the `consent_guard_privacy_lookup_consent_ids` filter.
	 *
	 * @param string $email_address Requester email address.
	 * @return array{consent_ids: string[], user_id: int}
	 */
	private function resolve_privacy_consent_ids( $email_address ) {
		$user_cids = array();
		$user_id   = 0;

		if ( function_exists( 'get_user_by' ) && function_exists( 'get_user_meta' ) ) {
			$user = get_user_by( 'email', $email_address );
			if ( $user && ! empty( $user->ID ) ) {
				$user_id  = (int) $user->ID;
				$meta_key = class_exists( 'Consent_Guard' ) ? Consent_Guard::get_user_consent_ids_meta_key() : '_consent_guard_consent_ids';
				$stored   = get_user_meta( $user_id, $meta_key, true );
				if ( is_array( $stored ) ) {
					$user_cids = $stored;
				}
				// Read-only fallback to legacy unprefixed pre-v1.1.7 meta (queries still target only this site's log table).
				if ( '_consent_guard_consent_ids' !== $meta_key ) {
					$legacy = get_user_meta( $user_id, '_consent_guard_consent_ids', true );
					if ( is_array( $legacy ) && ! empty( $legacy ) ) {
						$user_cids = array_merge( $user_cids, $legacy );
					}
				}
			}
		}

		/**
		 * Filter the list of ConsentGuard Consent IDs linked to a user email address.
		 *
		 * @param string[] $consent_ids   Matching Consent IDs (pre-populated for logged-in WP users).
		 * @param string   $email_address Requester email address.
		 */
		$consent_ids = apply_filters( 'consent_guard_privacy_lookup_consent_ids', $user_cids, $email_address );
		$consent_ids = is_array( $consent_ids ) ? array_values( array_unique( array_filter( $consent_ids, 'is_string' ) ) ) : array();

		return array(
			'consent_ids' => $consent_ids,
			'user_id'     => $user_id,
		);
	}

	/**
	 * Export ConsentGuard audit records associated with an email address.
	 *
	 * @param string $email_address Requester email address.
	 * @param int    $page          Pagination page.
	 * @return array{data: array, done: bool}
	 */
	public function export_personal_data( $email_address, $page = 1 ) {
		$resolved    = $this->resolve_privacy_consent_ids( $email_address );
		$consent_ids = $resolved['consent_ids'];
		if ( empty( $consent_ids ) ) {
			return array(
				'data' => array(),
				'done' => true,
			);
		}

		$per_page     = 100;
		$rows         = Consent_Guard_Database::get_logs_by_consent_ids( $consent_ids, (int) $page, $per_page );
		$export_items = array();

		foreach ( $rows as $row ) {
			$export_items[] = array(
				'group_id'    => 'consent-guard-logs',
				'group_label' => __( 'ConsentGuard Audit Records', 'consent-guard' ),
				'item_id'     => 'cg-log-' . (int) $row['id'],
				'data'        => array(
					array(
						'name'  => __( 'Consent ID', 'consent-guard' ),
						'value' => (string) $row['consent_id'],
					),
					array(
						'name'  => __( 'Action', 'consent-guard' ),
						'value' => (string) $row['action'],
					),
					array(
						'name'  => __( 'Policy Version', 'consent-guard' ),
						'value' => (string) $row['consent_version'],
					),
					array(
						'name'  => __( 'Categories', 'consent-guard' ),
						'value' => (string) $row['categories'],
					),
					array(
						'name'  => __( 'Page URL', 'consent-guard' ),
						'value' => (string) $row['page_url'],
					),
					array(
						'name'  => __( 'Occurred At (UTC)', 'consent-guard' ),
						'value' => (string) ( $row['occurred_at'] ?: $row['created_at'] ),
					),
				),
			);
		}

		return array(
			'data' => $export_items,
			'done' => count( $rows ) < $per_page,
		);
	}

	/**
	 * Register ConsentGuard with the WordPress Personal Data Eraser.
	 *
	 * @param array $erasers Registered erasers.
	 * @return array
	 */
	public function register_personal_data_erasers( $erasers ) {
		$erasers['consent-guard'] = array(
			'eraser_friendly_name' => __( 'ConsentGuard Consent Audit Log', 'consent-guard' ),
			'callback'             => array( $this, 'erase_personal_data' ),
		);
		return $erasers;
	}

	/**
	 * Erase ConsentGuard audit records associated with an email address.
	 *
	 * @param string $email_address Requester email address.
	 * @param int    $page          Pagination page.
	 * @return array{items_removed: bool, items_retained: bool, messages: string[], done: bool}
	 */
	public function erase_personal_data( $email_address, $page = 1 ) {
		$resolved    = $this->resolve_privacy_consent_ids( $email_address );
		$consent_ids = $resolved['consent_ids'];
		if ( empty( $consent_ids ) ) {
			return array(
				'items_removed'  => false,
				'items_retained' => false,
				'messages'       => array(
					__( 'No ConsentGuard audit records were linked to this email address.', 'consent-guard' ),
				),
				'done'           => true,
			);
		}

		$deleted = Consent_Guard_Database::delete_logs_by_consent_ids( $consent_ids );
		if ( false === $deleted ) {
			return array(
				'items_removed'  => false,
				'items_retained' => true,
				'messages'       => array(
					__( 'Unable to erase ConsentGuard audit records due to a database error.', 'consent-guard' ),
				),
				'done'           => true,
			);
		}

		if ( $resolved['user_id'] > 0 ) {
			if ( function_exists( 'delete_user_option' ) ) {
				delete_user_option( $resolved['user_id'], '_consent_guard_consent_ids', false );
			} elseif ( function_exists( 'delete_user_meta' ) && class_exists( 'Consent_Guard' ) ) {
				delete_user_meta( $resolved['user_id'], Consent_Guard::get_user_consent_ids_meta_key() );
			}
			// On single-site installs only, also remove any legacy pre-v1.1.7 unprefixed meta key.
			if ( ( ! function_exists( 'is_multisite' ) || ! is_multisite() ) && function_exists( 'delete_user_meta' ) ) {
				delete_user_meta( $resolved['user_id'], '_consent_guard_consent_ids' );
			}
		}

		return array(
			'items_removed'  => $deleted > 0,
			'items_retained' => false,
			'messages'       => array(),
			'done'           => true,
		);
	}

	/**
	 * Register top-level admin menu.
	 *
	 * @return void
	 */
	public function register_menu() {
		add_menu_page(
			__( 'ConsentGuard', 'consent-guard' ),
			__( 'ConsentGuard', 'consent-guard' ),
			'manage_options',
			self::PAGE_SLUG,
			array( $this, 'render_page' ),
			'dashicons-shield-alt',
			81
		);
	}

	/**
	 * Register plugin settings with WP Settings API.
	 *
	 * @return void
	 */
	public function register_settings() {
		register_setting(
			'consent_guard_settings_group',
			Consent_Guard_Settings::OPTION_NAME,
			array(
				'type'              => 'array',
				'sanitize_callback' => array( 'Consent_Guard_Settings', 'sanitize' ),
				'default'           => Consent_Guard_Settings::get_defaults(),
			)
		);
	}

	/**
	 * Add quick Settings link on the Plugins screen.
	 *
	 * @param array $links Existing action links.
	 * @return array
	 */
	public function add_plugin_action_links( $links ) {
		$settings_link = sprintf(
			'<a href="%1$s">%2$s</a>',
			esc_url( admin_url( 'admin.php?page=' . self::PAGE_SLUG ) ),
			esc_html__( 'Settings', 'consent-guard' )
		);
		array_unshift( $links, $settings_link );
		return $links;
	}

	/**
	 * Enqueue admin CSS and JS on the ConsentGuard page only.
	 *
	 * @param string $hook Current admin hook suffix.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( 'toplevel_page_' . self::PAGE_SLUG !== $hook ) {
			return;
		}

		wp_enqueue_style( 'wp-color-picker' );
		wp_enqueue_style(
			'consent-guard-admin',
			CONSENT_GUARD_URL . 'assets/css/admin.css',
			array( 'wp-color-picker' ),
			CONSENT_GUARD_VERSION
		);

		wp_enqueue_script(
			'consent-guard-admin',
			CONSENT_GUARD_URL . 'assets/js/admin.js',
			array( 'jquery', 'wp-color-picker' ),
			CONSENT_GUARD_VERSION,
			true
		);

		wp_localize_script(
			'consent-guard-admin',
			'consentGuardAdmin',
			array(
				'i18n' => array(
					'namePlaceholder'    => __( 'e.g. Intercom', 'consent-guard' ),
					'patternPlaceholder' => __( 'widget.intercom.io', 'consent-guard' ),
					'typeSrcOrInline'    => __( 'Script URL / Inline', 'consent-guard' ),
					'typeHandle'         => __( 'WP Script Handle', 'consent-guard' ),
					'typeIframe'         => __( 'Iframe Embed URL', 'consent-guard' ),
					'typePixel'          => __( 'Image Tracking Pixel', 'consent-guard' ),
					'catPreferences'     => __( 'Preferences', 'consent-guard' ),
					'catAnalytics'       => __( 'Analytics', 'consent-guard' ),
					'catMarketing'       => __( 'Marketing', 'consent-guard' ),
					'delete'             => __( 'Delete', 'consent-guard' ),
				),
			)
		);
	}

	/**
	 * Handle CSV export action.
	 *
	 * @return void
	 */
	public function handle_export_csv() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'consent-guard' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( 'consent_guard_export_csv' );

		Consent_Guard_Database::stream_csv(
			array(
				'search' => isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '',
				'action' => isset( $_GET['filter_action'] ) ? sanitize_key( wp_unslash( $_GET['filter_action'] ) ) : '',
			)
		);
	}

	/**
	 * Handle manual purge of expired audit logs.
	 *
	 * @return void
	 */
	public function handle_purge_logs() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'consent-guard' ), '', array( 'response' => 403 ) );
		}
		if ( 'POST' !== strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Invalid request method.', 'consent-guard' ), '', array( 'response' => 405 ) );
		}
		check_admin_referer( 'consent_guard_purge_logs' );

		$deleted = Consent_Guard_Database::purge_old_logs();

		if ( false === $deleted ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::PAGE_SLUG,
						'tab'       => 'logs',
						'cg_notice' => 'purge_failed',
					),
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'       => self::PAGE_SLUG,
					'tab'        => 'logs',
					'cg_notice'  => 'purged',
					'cg_deleted' => $deleted,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle clearing all audit logs.
	 *
	 * @return void
	 */
	public function handle_clear_logs() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'consent-guard' ), '', array( 'response' => 403 ) );
		}
		if ( 'POST' !== strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Invalid request method.', 'consent-guard' ), '', array( 'response' => 405 ) );
		}
		check_admin_referer( 'consent_guard_clear_logs' );

		$cleared = Consent_Guard_Database::delete_all_logs();

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'      => self::PAGE_SLUG,
					'tab'       => 'logs',
					'cg_notice' => $cleared ? 'cleared' : 'clear_failed',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle restoring default script blocking rules.
	 *
	 * @return void
	 */
	public function handle_reset_rules() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'consent-guard' ), '', array( 'response' => 403 ) );
		}
		if ( 'POST' !== strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Invalid request method.', 'consent-guard' ), '', array( 'response' => 405 ) );
		}
		check_admin_referer( 'consent_guard_reset_rules' );

		$settings                 = Consent_Guard_Settings::get_all();
		$settings['script_rules'] = Consent_Guard_Settings::get_default_script_rules();
		update_option( Consent_Guard_Settings::OPTION_NAME, $settings );

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'      => self::PAGE_SLUG,
					'tab'       => 'scripts',
					'cg_notice' => 'rules_reset',
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Handle manual sanitization of legacy audit log URLs containing query strings or fragments.
	 *
	 * @return void
	 */
	public function handle_sanitize_legacy_urls() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Unauthorized access.', 'consent-guard' ), '', array( 'response' => 403 ) );
		}
		if ( 'POST' !== strtoupper( (string) ( $_SERVER['REQUEST_METHOD'] ?? '' ) ) ) {
			wp_die( esc_html__( 'Invalid request method.', 'consent-guard' ), '', array( 'response' => 405 ) );
		}
		check_admin_referer( 'consent_guard_sanitize_legacy_urls' );

		$sanitized = Consent_Guard_Database::sanitize_historical_log_urls();

		if ( false === $sanitized ) {
			wp_safe_redirect(
				add_query_arg(
					array(
						'page'      => self::PAGE_SLUG,
						'tab'       => 'logs',
						'cg_notice' => 'urls_sanitize_failed',
					),
					admin_url( 'admin.php' )
				)
			);
			exit;
		}

		wp_safe_redirect(
			add_query_arg(
				array(
					'page'         => self::PAGE_SLUG,
					'tab'          => 'logs',
					'cg_notice'    => 'urls_sanitized',
					'cg_sanitized' => $sanitized,
				),
				admin_url( 'admin.php' )
			)
		);
		exit;
	}

	/**
	 * Render main tabbed settings page.
	 *
	 * @return void
	 */
	public function render_page() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$tabs = array(
			'general'      => __( 'General & Compliance', 'consent-guard' ),
			'appearance'   => __( 'Appearance & Text', 'consent-guard' ),
			'scripts'      => __( 'Script Blocking', 'consent-guard' ),
			'integrations' => __( 'Integrations & Audit', 'consent-guard' ),
			'logs'         => __( 'Consent Log', 'consent-guard' ),
		);

		$active_tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'general';
		if ( ! isset( $tabs[ $active_tab ] ) ) {
			$active_tab = 'general';
		}

		$settings = Consent_Guard_Settings::get_all();
		$opt_name = Consent_Guard_Settings::OPTION_NAME;
		?>
		<div class="wrap cg-admin-wrap">
			<div class="cg-admin-header">
				<h1>
					<span class="dashicons dashicons-shield-alt"></span>
					<?php esc_html_e( 'ConsentGuard', 'consent-guard' ); ?>
					<span class="cg-version-pill">v<?php echo esc_html( CONSENT_GUARD_VERSION ); ?></span>
				</h1>
				<p class="cg-admin-subtitle">
					<?php esc_html_e( 'GDPR & CCPA cookie consent management, prior script blocking, Google Consent Mode v2, WP Consent API, and pseudonymized audit logging.', 'consent-guard' ); ?>
				</p>
			</div>

			<?php $this->render_admin_notices(); ?>

			<nav class="nav-tab-wrapper cg-tabs" aria-label="<?php esc_attr_e( 'ConsentGuard settings tabs', 'consent-guard' ); ?>">
				<?php foreach ( $tabs as $slug => $label ) : ?>
					<a
						href="<?php echo esc_url( add_query_arg( array( 'page' => self::PAGE_SLUG, 'tab' => $slug ), admin_url( 'admin.php' ) ) ); ?>"
						class="nav-tab <?php echo ( $active_tab === $slug ) ? 'nav-tab-active' : ''; ?>"
					>
						<?php echo esc_html( $label ); ?>
					</a>
				<?php endforeach; ?>
			</nav>

			<div class="cg-tab-content">
				<?php
				if ( 'logs' === $active_tab ) {
					$this->render_logs_tab();
				} else {
					?>
					<form method="post" action="<?php echo esc_url( admin_url( 'options.php' ) ); ?>">
						<?php settings_fields( 'consent_guard_settings_group' ); ?>
						<input type="hidden" name="<?php echo esc_attr( $opt_name ); ?>[_active_tab]" value="<?php echo esc_attr( $active_tab ); ?>" />

						<?php
						if ( 'general' === $active_tab ) {
							$this->render_general_tab( $settings, $opt_name );
						} elseif ( 'appearance' === $active_tab ) {
							$this->render_appearance_tab( $settings, $opt_name );
						} elseif ( 'scripts' === $active_tab ) {
							$this->render_scripts_tab( $settings, $opt_name );
						} elseif ( 'integrations' === $active_tab ) {
							$this->render_integrations_tab( $settings, $opt_name );
						}

						submit_button( __( 'Save Changes', 'consent-guard' ) );
						?>
					</form>
					<?php if ( 'scripts' === $active_tab ) : ?>
						<form id="cg-reset-rules-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" onsubmit="return confirm('<?php echo esc_js( __( 'Restore default blocking rules? Custom rules will be replaced.', 'consent-guard' ) ); ?>');">
							<input type="hidden" name="action" value="consent_guard_reset_rules" />
							<?php wp_nonce_field( 'consent_guard_reset_rules' ); ?>
						</form>
					<?php endif; ?>
					<?php
				}
				?>
			</div>
		</div>
		<?php
	}

	/**
	 * Display admin feedback notices and upgrade/configuration checklist.
	 *
	 * @return void
	 */
	private function render_admin_notices() {
		settings_errors();

		if ( ! empty( $_GET['cg_notice'] ) ) {
			$notice = sanitize_key( wp_unslash( $_GET['cg_notice'] ) );
			if ( 'purged' === $notice ) {
				$deleted = isset( $_GET['cg_deleted'] ) ? absint( $_GET['cg_deleted'] ) : 0;
				printf(
					'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
					esc_html( sprintf( __( 'Expired consent logs purged (%d records removed).', 'consent-guard' ), $deleted ) )
				);
			} elseif ( 'purge_failed' === $notice ) {
				echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'Failed to purge expired consent logs due to a database error. Check database permissions and error logs.', 'consent-guard' ) . '</p></div>';
			} elseif ( 'cleared' === $notice ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'All consent audit logs have been cleared.', 'consent-guard' ) . '</p></div>';
			} elseif ( 'clear_failed' === $notice ) {
				echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'Failed to clear consent audit logs due to a database error. Check database permissions and error logs.', 'consent-guard' ) . '</p></div>';
			} elseif ( 'rules_reset' === $notice ) {
				echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Default script blocking rules have been restored.', 'consent-guard' ) . '</p></div>';
			} elseif ( 'urls_sanitized' === $notice ) {
				$sanitized = isset( $_GET['cg_sanitized'] ) ? absint( $_GET['cg_sanitized'] ) : 0;
				printf(
					'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
					esc_html( sprintf( __( 'Historical audit log URLs sanitized (%d records updated).', 'consent-guard' ), $sanitized ) )
				);
			} elseif ( 'urls_sanitize_failed' === $notice ) {
				echo '<div class="notice notice-error is-dismissible"><p>' . esc_html__( 'Failed to sanitize historical audit log URLs due to a database error.', 'consent-guard' ) . '</p></div>';
			}
		}

		if ( get_option( 'consent_guard_schema_failed' ) ) {
			echo '<div class="notice notice-error"><p><strong>' . esc_html__( 'ConsentGuard Database Schema Warning:', 'consent-guard' ) . '</strong> ' . esc_html__( 'The consent audit log table schema could not be verified after the latest upgrade. Check database permissions (ALTER/INDEX privileges) and error logs; ConsentGuard will automatically retry verification periodically.', 'consent-guard' ) . '</p></div>';
		}

		// Surface non-destructive configuration & upgrade checklist without overriding admin choices.
		$settings          = Consent_Guard_Settings::get_all();
		$checklist_items   = array();
		$unsanitized_count = Consent_Guard_Database::count_unsanitized_log_urls();

		if ( empty( $settings['show_reopen_button'] ) ) {
			$checklist_items[] = __( 'Floating Cookie Settings button is currently disabled. Ensure visitors have a visible [consent_guard_settings] link in your footer or enable the reopen button in General & Compliance.', 'consent-guard' );
		}
		if ( empty( $settings['reload_on_revoke'] ) ) {
			$checklist_items[] = __( 'Reload on consent withdrawal is currently disabled. Enabling it ensures already-loaded third-party tracking runtimes stop completely when consent is revoked.', 'consent-guard' );
		}

		if ( ! empty( $settings['trusted_proxy_header'] ) && empty( $settings['trusted_proxy_ips'] ) && ! has_filter( 'consent_guard_trusted_proxy_ips' ) ) {
			$checklist_items[] = __( 'Trusted Proxy IPs / CIDRs is empty, so the proxy header is only used when the proxy connects from a private address. For Cloudflare or another public proxy, add its IP ranges in Integrations & Audit.', 'consent-guard' );
		}

		$has_proxy_signal = ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) || ! empty( $_SERVER['HTTP_X_FORWARDED_FOR'] ) || ! empty( $_SERVER['HTTP_X_REAL_IP'] );
		if ( $has_proxy_signal && empty( $settings['trusted_proxy_header'] ) && ! has_filter( 'consent_guard_trusted_proxy_headers' ) ) {
			$checklist_items[] = __( 'A CDN or reverse-proxy header (CF-Connecting-IP / X-Forwarded-For / X-Real-IP) was detected, but Trusted Proxy / CDN IP Header is set to Direct Connection (REMOTE_ADDR). Configure your proxy header (and Trusted Proxy IPs/CIDRs when behind multiple proxies) in Integrations & Audit so visitors do not share the per-IP audit rate limit.', 'consent-guard' );
		}

		if ( ! empty( $settings['script_rules'] ) && is_array( $settings['script_rules'] ) ) {
			foreach ( $settings['script_rules'] as $rule ) {
				if ( ! is_array( $rule ) || empty( $rule['enabled'] ) ) {
					continue;
				}
				$rid = (string) ( $rule['id'] ?? '' );
				if ( in_array( $rid, array( 'gtm', 'gtm-noscript' ), true ) && 'analytics' === (string) ( $rule['category'] ?? '' ) ) {
					$checklist_items[] = __( 'Google Tag Manager is currently assigned to the Analytics category. If your GTM container loads Marketing/Ads tags without GTM Consent Mode triggers, change its category to Marketing in Script Blocking.', 'consent-guard' );
					break;
				}
			}
		}

		if ( ! empty( $checklist_items ) || $unsanitized_count > 0 ) {
			echo '<div class="notice notice-warning"><p><strong>' . esc_html__( 'ConsentGuard Configuration & Upgrade Checklist:', 'consent-guard' ) . '</strong></p><ul style="list-style:disc;margin-left:20px;">';
			foreach ( $checklist_items as $item ) {
				echo '<li>' . esc_html( $item ) . '</li>';
			}
			if ( $unsanitized_count > 0 ) {
				echo '<li>' . esc_html( sprintf( __( '%d historical audit log record(s) still contain URL query strings, fragments, or credentials from an earlier version.', 'consent-guard' ), $unsanitized_count ) );
				echo ' <form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline;margin-left:8px;">';
				echo '<input type="hidden" name="action" value="consent_guard_sanitize_legacy_urls" />';
				wp_nonce_field( 'consent_guard_sanitize_legacy_urls' );
				echo '<button type="submit" class="button button-small">' . esc_html__( 'Sanitize Historical URLs Now', 'consent-guard' ) . '</button></form></li>';
			}
			echo '</ul></div>';
		}
	}

	/**
	 * Tab 1: General & Compliance.
	 *
	 * @param array  $s        Current settings.
	 * @param string $opt_name Option name.
	 * @return void
	 */
	private function render_general_tab( array $s, $opt_name ) {
		$detected_privacy = get_privacy_policy_url();
		?>
		<div class="cg-card">
			<h2><?php esc_html_e( 'Compliance & Banner Behavior', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable ConsentGuard', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[enabled]" value="1" <?php checked( ! empty( $s['enabled'] ) ); ?> />
							<?php esc_html_e( 'Show consent banner, enforce script blocking, and activate integrations on the frontend.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-compliance-mode"><?php esc_html_e( 'Compliance Framework', 'consent-guard' ); ?></label></th>
					<td>
						<select id="cg-compliance-mode" name="<?php echo esc_attr( $opt_name ); ?>[compliance_mode]">
							<option value="both" <?php selected( $s['compliance_mode'], 'both' ); ?>>
								<?php esc_html_e( 'GDPR + CCPA (Dual Mode — Opt-in + Do Not Sell)', 'consent-guard' ); ?>
							</option>
							<option value="gdpr" <?php selected( $s['compliance_mode'], 'gdpr' ); ?>>
								<?php esc_html_e( 'GDPR / ePrivacy (Strict Opt-in)', 'consent-guard' ); ?>
							</option>
							<option value="ccpa" <?php selected( $s['compliance_mode'], 'ccpa' ); ?>>
								<?php esc_html_e( 'CCPA / CPRA (Opt-out / Do Not Sell or Share)', 'consent-guard' ); ?>
							</option>
						</select>
						<p class="description">
							<?php esc_html_e( 'In GDPR and Dual modes, non-essential categories default to denied until the visitor opts in. Dual mode also displays the CCPA "Do Not Sell or Share" control.', 'consent-guard' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Global Privacy Control (GPC)', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[respect_dnt_gpc]" value="1" <?php checked( ! empty( $s['respect_dnt_gpc'] ) ); ?> />
							<?php esc_html_e( 'Automatically honor browser Global Privacy Control (navigator.globalPrivacyControl) signals for Marketing opt-out (CPRA).', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-consent-version"><?php esc_html_e( 'Consent Policy Version', 'consent-guard' ); ?></label></th>
					<td>
						<input type="text" id="cg-consent-version" class="small-text" name="<?php echo esc_attr( $opt_name ); ?>[consent_version]" value="<?php echo esc_attr( $s['consent_version'] ); ?>" />
						<p class="description">
							<?php esc_html_e( 'Increment this value (e.g. 1.0 → 1.1) whenever your privacy policy changes to re-prompt existing visitors for fresh consent.', 'consent-guard' ); ?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-cookie-name"><?php esc_html_e( 'Consent Cookie Name', 'consent-guard' ); ?></label></th>
					<td>
						<input type="text" id="cg-cookie-name" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[cookie_name]" value="<?php echo esc_attr( $s['cookie_name'] ); ?>" />
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-cookie-expiry"><?php esc_html_e( 'Consent Expiry (Days)', 'consent-guard' ); ?></label></th>
					<td>
						<input type="number" id="cg-cookie-expiry" class="small-text" min="1" max="730" name="<?php echo esc_attr( $opt_name ); ?>[cookie_expiry_days]" value="<?php echo esc_attr( $s['cookie_expiry_days'] ); ?>" />
						<p class="description"><?php esc_html_e( 'Recommended: 180 to 365 days.', 'consent-guard' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Reload on Consent Revocation', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[reload_on_revoke]" value="1" <?php checked( ! empty( $s['reload_on_revoke'] ) ); ?> />
							<?php esc_html_e( 'Reload the page when a visitor revokes a previously granted category so already-loaded third-party scripts stop running.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Floating Reopen Button', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[show_reopen_button]" value="1" <?php checked( ! empty( $s['show_reopen_button'] ) ); ?> />
							<?php esc_html_e( 'Display a persistent floating button after consent is saved so visitors can reopen preferences at any time.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-reopen-pos"><?php esc_html_e( 'Reopen Button Position', 'consent-guard' ); ?></label></th>
					<td>
						<select id="cg-reopen-pos" name="<?php echo esc_attr( $opt_name ); ?>[reopen_button_position]">
							<option value="bottom-left" <?php selected( $s['reopen_button_position'], 'bottom-left' ); ?>><?php esc_html_e( 'Bottom Left', 'consent-guard' ); ?></option>
							<option value="bottom-right" <?php selected( $s['reopen_button_position'], 'bottom-right' ); ?>><?php esc_html_e( 'Bottom Right', 'consent-guard' ); ?></option>
						</select>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-reopen-label"><?php esc_html_e( 'Reopen Button Label', 'consent-guard' ); ?></label></th>
					<td>
						<input type="text" id="cg-reopen-label" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[reopen_button_label]" value="<?php echo esc_attr( $s['reopen_button_label'] ); ?>" />
					</td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Privacy Policy & Cleanup', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="cg-privacy-url"><?php esc_html_e( 'Privacy Policy URL', 'consent-guard' ); ?></label></th>
					<td>
						<input type="url" id="cg-privacy-url" class="regular-text" placeholder="<?php echo esc_attr( $detected_privacy ? $detected_privacy : 'https://example.com/privacy-policy' ); ?>" name="<?php echo esc_attr( $opt_name ); ?>[privacy_policy_url]" value="<?php echo esc_attr( $s['privacy_policy_url'] ); ?>" />
						<p class="description">
							<?php
							if ( $detected_privacy ) {
								printf(
									/* translators: %s: Detected WordPress Privacy Policy URL */
									esc_html__( 'Leave empty to use WordPress Privacy Policy page: %s', 'consent-guard' ),
									'<code>' . esc_html( $detected_privacy ) . '</code>'
								);
							} else {
								esc_html_e( 'Leave empty to auto-detect from Settings > Privacy.', 'consent-guard' );
							}
							?>
						</p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-privacy-label"><?php esc_html_e( 'Privacy Policy Link Text', 'consent-guard' ); ?></label></th>
					<td>
						<input type="text" id="cg-privacy-label" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[privacy_policy_label]" value="<?php echo esc_attr( $s['privacy_policy_label'] ); ?>" />
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Uninstall Cleanup', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[delete_data_on_uninstall]" value="1" <?php checked( ! empty( $s['delete_data_on_uninstall'] ) ); ?> />
							<?php esc_html_e( 'Delete all plugin settings and the consent audit log database table when the plugin is uninstalled.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Available Shortcodes', 'consent-guard' ); ?></h2>
			<ul class="cg-shortcode-list">
				<li><code>[consent_guard_settings label="Cookie Settings"]</code> — <?php esc_html_e( 'Opens the cookie preferences modal from any footer, page, or widget.', 'consent-guard' ); ?></li>
				<li><code>[consent_guard_do_not_sell label="Do Not Sell or Share My Personal Information"]</code> — <?php esc_html_e( 'CCPA opt-out button that disables marketing tracking immediately.', 'consent-guard' ); ?></li>
				<li><code>[consent_guard_status]</code> — <?php esc_html_e( 'Displays the visitor’s current Consent ID and category states (great for Privacy Policy pages).', 'consent-guard' ); ?></li>
			</ul>
		</div>
		<?php
	}

	/**
	 * Tab 2: Appearance & Copy.
	 *
	 * @param array  $s        Current settings.
	 * @param string $opt_name Option name.
	 * @return void
	 */
	private function render_appearance_tab( array $s, $opt_name ) {
		$prev_bg             = Consent_Guard_Settings::sanitize_hex( $s['bg_color'] ?? '', '#ffffff' );
		$prev_text           = Consent_Guard_Settings::sanitize_hex( $s['text_color'] ?? '', '#1e293b' );
		$prev_accent         = Consent_Guard_Settings::sanitize_hex( $s['accent_color'] ?? '', '#2563eb' );
		$prev_primary_bg     = Consent_Guard_Settings::sanitize_hex( $s['primary_btn_bg'] ?? '', '#2563eb' );
		$prev_primary_text   = Consent_Guard_Settings::sanitize_hex( $s['primary_btn_text'] ?? '', '#ffffff' );
		$prev_secondary_bg   = Consent_Guard_Settings::sanitize_hex( $s['secondary_btn_bg'] ?? '', '#f1f5f9' );
		$prev_secondary_text = Consent_Guard_Settings::sanitize_hex( $s['secondary_btn_text'] ?? '', '#0f172a' );
		$prev_position       = sanitize_html_class( (string) ( $s['banner_position'] ?? 'bottom-bar' ) );
		?>
		<div class="cg-card">
			<h2><?php esc_html_e( 'Live Banner Preview', 'consent-guard' ); ?></h2>
			<div id="cg-preview-stage" class="cg-preview-stage cg-stage-<?php echo esc_attr( $prev_position ); ?>">
				<div
					id="cg-live-preview"
					class="cg-preview-banner"
					style="background:<?php echo esc_attr( $prev_bg ); ?>;color:<?php echo esc_attr( $prev_text ); ?>;border-radius:<?php echo absint( $s['border_radius'] ); ?>px;"
				>
					<div class="cg-preview-content">
						<strong id="cg-prev-title"><?php echo esc_html( $s['banner_title'] ); ?></strong>
						<p id="cg-prev-message"><?php echo esc_html( wp_strip_all_tags( $s['banner_message'] ) ); ?></p>
						<span id="cg-prev-link" class="cg-prev-link" style="color:<?php echo esc_attr( $prev_accent ); ?>;"><?php echo esc_html( $s['privacy_policy_label'] ); ?></span>
					</div>
					<div class="cg-preview-actions">
						<span id="cg-prev-customize" class="cg-prev-btn" style="background:<?php echo esc_attr( $prev_secondary_bg ); ?>;color:<?php echo esc_attr( $prev_secondary_text ); ?>;">
							<?php echo esc_html( $s['customize_label'] ); ?>
						</span>
						<span id="cg-prev-reject" class="cg-prev-btn" style="background:<?php echo esc_attr( $prev_primary_bg ); ?>;color:<?php echo esc_attr( $prev_primary_text ); ?>;">
							<?php echo esc_html( $s['reject_all_label'] ); ?>
						</span>
						<span id="cg-prev-accept" class="cg-prev-btn" style="background:<?php echo esc_attr( $prev_primary_bg ); ?>;color:<?php echo esc_attr( $prev_primary_text ); ?>;">
							<?php echo esc_html( $s['accept_all_label'] ); ?>
						</span>
					</div>
				</div>
			</div>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Layout & Colors', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="cg-banner-pos"><?php esc_html_e( 'Banner Position', 'consent-guard' ); ?></label></th>
					<td>
						<select id="cg-banner-pos" name="<?php echo esc_attr( $opt_name ); ?>[banner_position]">
							<option value="bottom-bar" <?php selected( $s['banner_position'], 'bottom-bar' ); ?>><?php esc_html_e( 'Bottom Full-Width Bar', 'consent-guard' ); ?></option>
							<option value="top-bar" <?php selected( $s['banner_position'], 'top-bar' ); ?>><?php esc_html_e( 'Top Full-Width Bar', 'consent-guard' ); ?></option>
							<option value="bottom-left" <?php selected( $s['banner_position'], 'bottom-left' ); ?>><?php esc_html_e( 'Bottom-Left Floating Card', 'consent-guard' ); ?></option>
							<option value="bottom-right" <?php selected( $s['banner_position'], 'bottom-right' ); ?>><?php esc_html_e( 'Bottom-Right Floating Card', 'consent-guard' ); ?></option>
							<option value="center-modal" <?php selected( $s['banner_position'], 'center-modal' ); ?>><?php esc_html_e( 'Centered Modal Overlay', 'consent-guard' ); ?></option>
						</select>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Theme Colors', 'consent-guard' ); ?></th>
					<td>
						<div class="cg-color-grid">
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Background', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="bg" name="<?php echo esc_attr( $opt_name ); ?>[bg_color]" value="<?php echo esc_attr( $prev_bg ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Text', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="text" name="<?php echo esc_attr( $opt_name ); ?>[text_color]" value="<?php echo esc_attr( $prev_text ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Accent / Link', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="accent" name="<?php echo esc_attr( $opt_name ); ?>[accent_color]" value="<?php echo esc_attr( $prev_accent ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Primary Button Bg', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="primary-bg" name="<?php echo esc_attr( $opt_name ); ?>[primary_btn_bg]" value="<?php echo esc_attr( $prev_primary_bg ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Primary Button Text', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="primary-text" name="<?php echo esc_attr( $opt_name ); ?>[primary_btn_text]" value="<?php echo esc_attr( $prev_primary_text ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Secondary Button Bg', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="secondary-bg" name="<?php echo esc_attr( $opt_name ); ?>[secondary_btn_bg]" value="<?php echo esc_attr( $prev_secondary_bg ); ?>" />
							</div>
							<div class="cg-color-item">
								<span class="cg-color-label"><?php esc_html_e( 'Secondary Button Text', 'consent-guard' ); ?></span>
								<input type="text" class="cg-color-field" data-preview="secondary-text" name="<?php echo esc_attr( $opt_name ); ?>[secondary_btn_text]" value="<?php echo esc_attr( $prev_secondary_text ); ?>" />
							</div>
						</div>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-radius"><?php esc_html_e( 'Border Radius (px)', 'consent-guard' ); ?></label></th>
					<td>
						<input type="number" id="cg-radius" class="small-text" min="0" max="32" data-preview="radius" name="<?php echo esc_attr( $opt_name ); ?>[border_radius]" value="<?php echo esc_attr( $s['border_radius'] ); ?>" />
					</td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Banner Copy & Buttons', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><label for="cg-banner-title"><?php esc_html_e( 'Banner Title', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-banner-title" class="regular-text" data-preview-text="cg-prev-title" name="<?php echo esc_attr( $opt_name ); ?>[banner_title]" value="<?php echo esc_attr( $s['banner_title'] ); ?>" /></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-banner-msg"><?php esc_html_e( 'Banner Message', 'consent-guard' ); ?></label></th>
					<td><textarea id="cg-banner-msg" class="large-text" rows="3" data-preview-text="cg-prev-message" name="<?php echo esc_attr( $opt_name ); ?>[banner_message]"><?php echo esc_textarea( $s['banner_message'] ); ?></textarea></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-lbl-accept"><?php esc_html_e( 'Accept All Button', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-lbl-accept" class="regular-text" data-preview-text="cg-prev-accept" name="<?php echo esc_attr( $opt_name ); ?>[accept_all_label]" value="<?php echo esc_attr( $s['accept_all_label'] ); ?>" /></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-lbl-reject"><?php esc_html_e( 'Reject All Button', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-lbl-reject" class="regular-text" data-preview-text="cg-prev-reject" name="<?php echo esc_attr( $opt_name ); ?>[reject_all_label]" value="<?php echo esc_attr( $s['reject_all_label'] ); ?>" /></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-lbl-customize"><?php esc_html_e( 'Customize Button', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-lbl-customize" class="regular-text" data-preview-text="cg-prev-customize" name="<?php echo esc_attr( $opt_name ); ?>[customize_label]" value="<?php echo esc_attr( $s['customize_label'] ); ?>" /></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-lbl-save"><?php esc_html_e( 'Save Preferences Button', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-lbl-save" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[save_preferences_label]" value="<?php echo esc_attr( $s['save_preferences_label'] ); ?>" /></td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-lbl-dns"><?php esc_html_e( 'CCPA Opt-Out Link Text', 'consent-guard' ); ?></label></th>
					<td><input type="text" id="cg-lbl-dns" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[do_not_sell_label]" value="<?php echo esc_attr( $s['do_not_sell_label'] ); ?>" /></td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Consent Category Descriptions', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<?php foreach ( Consent_Guard_Settings::get_categories() as $cat ) : ?>
					<tr>
						<th scope="row"><?php echo esc_html( ucfirst( $cat ) ); ?></th>
						<td>
							<input type="text" class="regular-text" name="<?php echo esc_attr( $opt_name ); ?>[cat_<?php echo esc_attr( $cat ); ?>_title]" value="<?php echo esc_attr( $s[ "cat_{$cat}_title" ] ); ?>" /><br />
							<textarea class="large-text" rows="2" style="margin-top:6px;" name="<?php echo esc_attr( $opt_name ); ?>[cat_<?php echo esc_attr( $cat ); ?>_desc]"><?php echo esc_textarea( $s[ "cat_{$cat}_desc" ] ); ?></textarea>
						</td>
					</tr>
				<?php endforeach; ?>
			</table>
		</div>
		<?php
	}

	/**
	 * Tab 3: Script Blocking.
	 *
	 * @param array  $s        Current settings.
	 * @param string $opt_name Option name.
	 * @return void
	 */
	private function render_scripts_tab( array $s, $opt_name ) {
		$rules = is_array( $s['script_rules'] ) ? $s['script_rules'] : array();
		?>
		<div class="cg-card">
			<h2><?php esc_html_e( 'Prior Script & Iframe Blocking', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Script Blocking', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[script_blocking_enabled]" value="1" <?php checked( ! empty( $s['script_blocking_enabled'] ) ); ?> />
							<?php esc_html_e( 'Block matching third-party scripts and iframes until the visitor grants consent for their category.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Scan Inline & Hardcoded HTML', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[output_buffer_blocking]" value="1" <?php checked( ! empty( $s['output_buffer_blocking'] ) ); ?> />
							<?php esc_html_e( 'Use an output buffer to detect and block hardcoded <script> and <iframe> snippets added by themes or header/footer plugins (compatible with full-page caching).', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<div class="cg-card-head">
				<h2><?php esc_html_e( 'Blocking Rules', 'consent-guard' ); ?></h2>
				<div>
					<button type="button" id="cg-add-rule-btn" class="button button-secondary">
						+ <?php esc_html_e( 'Add Custom Rule', 'consent-guard' ); ?>
					</button>
					<button type="submit" form="cg-reset-rules-form" class="button button-link">
						<?php esc_html_e( 'Restore Defaults', 'consent-guard' ); ?>
					</button>
				</div>
			</div>

			<p class="description" style="margin-bottom:12px;">
				<?php esc_html_e( 'Enter comma-separated URL fragments, inline snippets, or WordPress script handles. Tip: Google Tag Manager (gtm.js) and GA4 are blocked by default so third-party tags inside GTM cannot fire before consent. If you configure native Consent Mode v2 triggers for all tags inside GTM, you may disable the GTM / GA4 rules while keeping Google Consent Mode v2 enabled in Integrations.', 'consent-guard' ); ?>
			</p>

			<table class="widefat striped cg-rules-table">
				<thead>
					<tr>
						<th style="width:55px;"><?php esc_html_e( 'Active', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Service / Label', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Match Patterns (comma-separated)', 'consent-guard' ); ?></th>
						<th style="width:165px;"><?php esc_html_e( 'Target Type', 'consent-guard' ); ?></th>
						<th style="width:140px;"><?php esc_html_e( 'Category', 'consent-guard' ); ?></th>
						<th style="width:70px;"><?php esc_html_e( 'Remove', 'consent-guard' ); ?></th>
					</tr>
				</thead>
				<tbody id="cg-rules-tbody" data-opt-name="<?php echo esc_attr( $opt_name ); ?>">
					<?php foreach ( $rules as $idx => $rule ) : ?>
						<tr>
							<td>
								<input type="hidden" name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][id]" value="<?php echo esc_attr( $rule['id'] ?? '' ); ?>" />
								<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][enabled]" value="1" <?php checked( ! empty( $rule['enabled'] ) ); ?> />
							</td>
							<td>
								<input type="text" class="regular-text" style="width:100%;" name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][name]" value="<?php echo esc_attr( $rule['name'] ?? '' ); ?>" />
							</td>
							<td>
								<input type="text" class="regular-text code" style="width:100%;" name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][pattern]" value="<?php echo esc_attr( $rule['pattern'] ?? '' ); ?>" />
							</td>
							<td>
								<select name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][match_type]" style="width:100%;">
									<option value="src_or_inline" <?php selected( $rule['match_type'] ?? 'src_or_inline', 'src_or_inline' ); ?>><?php esc_html_e( 'Script URL / Inline', 'consent-guard' ); ?></option>
									<option value="handle" <?php selected( $rule['match_type'] ?? '', 'handle' ); ?>><?php esc_html_e( 'WP Script Handle', 'consent-guard' ); ?></option>
									<option value="iframe" <?php selected( $rule['match_type'] ?? '', 'iframe' ); ?>><?php esc_html_e( 'Iframe Embed URL', 'consent-guard' ); ?></option>
									<option value="pixel" <?php selected( $rule['match_type'] ?? '', 'pixel' ); ?>><?php esc_html_e( 'Image Tracking Pixel', 'consent-guard' ); ?></option>
								</select>
							</td>
							<td>
								<select name="<?php echo esc_attr( $opt_name ); ?>[script_rules][<?php echo absint( $idx ); ?>][category]" style="width:100%;">
									<option value="preferences" <?php selected( $rule['category'] ?? '', 'preferences' ); ?>><?php esc_html_e( 'Preferences', 'consent-guard' ); ?></option>
									<option value="analytics" <?php selected( $rule['category'] ?? 'analytics', 'analytics' ); ?>><?php esc_html_e( 'Analytics', 'consent-guard' ); ?></option>
									<option value="marketing" <?php selected( $rule['category'] ?? '', 'marketing' ); ?>><?php esc_html_e( 'Marketing', 'consent-guard' ); ?></option>
								</select>
							</td>
							<td>
								<button type="button" class="button button-link-delete cg-remove-rule"><?php esc_html_e( 'Delete', 'consent-guard' ); ?></button>
							</td>
						</tr>
					<?php endforeach; ?>
				</tbody>
			</table>

			<div class="cg-dev-box">
				<strong><?php esc_html_e( 'Developer Markup:', 'consent-guard' ); ?></strong>
				<?php esc_html_e( 'You can also manually gate any custom script without a rule by writing:', 'consent-guard' ); ?>
				<code>&lt;script type="text/plain" data-consent-category="analytics" data-consent-src="https://example.com/tracker.js"&gt;&lt;/script&gt;</code>
			</div>
		</div>
		<?php
	}

	/**
	 * Tab 4: Integrations & Audit Log settings.
	 *
	 * @param array  $s        Current settings.
	 * @param string $opt_name Option name.
	 * @return void
	 */
	private function render_integrations_tab( array $s, $opt_name ) {
		$wp_consent_api_active = function_exists( 'wp_has_consent' );
		?>
		<div class="cg-card">
			<h2><?php esc_html_e( 'Google Consent Mode v2', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Consent Mode v2', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[gcm_enabled]" value="1" <?php checked( ! empty( $s['gcm_enabled'] ) ); ?> />
							<?php esc_html_e( 'Emit default gtag consent signals in <head> (priority 1) and send live gtag("consent", "update", ...) calls when visitors update preferences.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-gcm-wait"><?php esc_html_e( 'Wait for Update (ms)', 'consent-guard' ); ?></label></th>
					<td>
						<input type="number" id="cg-gcm-wait" class="small-text" min="0" max="5000" name="<?php echo esc_attr( $opt_name ); ?>[gcm_wait_for_update]" value="<?php echo esc_attr( $s['gcm_wait_for_update'] ); ?>" />
						<p class="description"><?php esc_html_e( 'Milliseconds Google tags wait for consent signals before firing (default: 500ms).', 'consent-guard' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'Ads Data Redaction', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[gcm_ads_data_redaction]" value="1" <?php checked( ! empty( $s['gcm_ads_data_redaction'] ) ); ?> />
							<?php esc_html_e( 'Enable ads_data_redaction when Marketing consent is denied.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'URL Passthrough', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[gcm_url_passthrough]" value="1" <?php checked( ! empty( $s['gcm_url_passthrough'] ) ); ?> />
							<?php esc_html_e( 'Pass ad click identifiers (gclid/dclid) through internal page URLs when ad_storage is denied.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><?php esc_html_e( 'DataLayer Event', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[gcm_push_datalayer_event]" value="1" <?php checked( ! empty( $s['gcm_push_datalayer_event'] ) ); ?> />
							<?php esc_html_e( 'Push a "consent_guard_update" event into window.dataLayer for Google Tag Manager triggers.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
			</table>

			<p class="description">
				<strong><?php esc_html_e( 'Category Mapping:', 'consent-guard' ); ?></strong>
				<code>Necessary</code> → <code>security_storage</code> |
				<code>Preferences</code> → <code>functionality_storage, personalization_storage</code> |
				<code>Analytics</code> → <code>analytics_storage</code> |
				<code>Marketing</code> → <code>ad_storage, ad_user_data, ad_personalization</code>
			</p>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'WP Consent API Compatibility', 'consent-guard' ); ?></h2>
			<p>
				<?php if ( $wp_consent_api_active ) : ?>
					<span class="cg-status-badge cg-status-ok"><?php esc_html_e( 'WP Consent API plugin detected & connected', 'consent-guard' ); ?></span>
				<?php else : ?>
					<span class="cg-status-badge cg-status-muted"><?php esc_html_e( 'WP Consent API plugin not active (bridge will activate automatically once installed)', 'consent-guard' ); ?></span>
				<?php endif; ?>
			</p>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Sync WP Consent API', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[wp_consent_api_enabled]" value="1" <?php checked( ! empty( $s['wp_consent_api_enabled'] ) ); ?> />
							<?php esc_html_e( 'Automatically broadcast consent choices to WooCommerce, Site Kit, and other WP Consent API-compatible plugins.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
			</table>
		</div>

		<div class="cg-card">
			<h2><?php esc_html_e( 'Consent Audit Log Settings', 'consent-guard' ); ?></h2>
			<table class="form-table" role="presentation">
				<tr>
					<th scope="row"><?php esc_html_e( 'Enable Audit Logging', 'consent-guard' ); ?></th>
					<td>
						<label>
							<input type="checkbox" name="<?php echo esc_attr( $opt_name ); ?>[audit_log_enabled]" value="1" <?php checked( ! empty( $s['audit_log_enabled'] ) ); ?> />
							<?php esc_html_e( 'Store pseudonymized consent records (salted SHA-256 IP hash, consent UUID, version, categories, UTC timestamp) in the local database.', 'consent-guard' ); ?>
						</label>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-retention"><?php esc_html_e( 'Log Retention (Days)', 'consent-guard' ); ?></label></th>
					<td>
						<input type="number" id="cg-retention" class="small-text" min="7" max="3650" name="<?php echo esc_attr( $opt_name ); ?>[audit_log_retention_days]" value="<?php echo esc_attr( $s['audit_log_retention_days'] ); ?>" />
						<p class="description"><?php esc_html_e( 'Records older than this threshold are automatically purged daily via WP-Cron.', 'consent-guard' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-trusted-proxy"><?php esc_html_e( 'Trusted Proxy / CDN IP Header', 'consent-guard' ); ?></label></th>
					<td>
						<?php $proxy_header = isset( $s['trusted_proxy_header'] ) ? (string) $s['trusted_proxy_header'] : ''; ?>
						<select id="cg-trusted-proxy" name="<?php echo esc_attr( $opt_name ); ?>[trusted_proxy_header]">
							<option value="" <?php selected( $proxy_header, '' ); ?>><?php esc_html_e( 'Direct Connection (REMOTE_ADDR — default)', 'consent-guard' ); ?></option>
							<option value="HTTP_CF_CONNECTING_IP" <?php selected( $proxy_header, 'HTTP_CF_CONNECTING_IP' ); ?>><?php esc_html_e( 'Cloudflare (CF-Connecting-IP)', 'consent-guard' ); ?></option>
							<option value="HTTP_X_FORWARDED_FOR" <?php selected( $proxy_header, 'HTTP_X_FORWARDED_FOR' ); ?>><?php esc_html_e( 'Reverse Proxy / Load Balancer (X-Forwarded-For)', 'consent-guard' ); ?></option>
							<option value="HTTP_X_REAL_IP" <?php selected( $proxy_header, 'HTTP_X_REAL_IP' ); ?>><?php esc_html_e( 'Nginx Proxy (X-Real-IP)', 'consent-guard' ); ?></option>
						</select>
						<p class="description"><?php esc_html_e( 'Select your CDN or reverse-proxy header only if your web server sits behind that trusted proxy, so visitors do not share the per-IP audit rate limit. X-Forwarded-For is parsed right-to-left skipping trusted proxy hops. Raw IPs are never stored — only salted SHA-256 hashes.', 'consent-guard' ); ?></p>
					</td>
				</tr>
				<tr>
					<th scope="row"><label for="cg-trusted-proxy-ips"><?php esc_html_e( 'Trusted Proxy IPs / CIDRs', 'consent-guard' ); ?></label></th>
					<td>
						<input type="text" id="cg-trusted-proxy-ips" class="large-text code" placeholder="10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.1" name="<?php echo esc_attr( $opt_name ); ?>[trusted_proxy_ips]" value="<?php echo esc_attr( $s['trusted_proxy_ips'] ?? '' ); ?>" />
						<p class="description"><?php esc_html_e( 'Comma-separated proxy IPs or CIDR ranges. Required for public proxies such as Cloudflare. When set, proxy headers are only honored when REMOTE_ADDR belongs to this list, and matching proxy hops are skipped from right to left in X-Forwarded-For.', 'consent-guard' ); ?></p>
					</td>
				</tr>
			</table>
		</div>
		<?php
	}

	/**
	 * Tab 5: Consent Audit Log Viewer.
	 *
	 * @return void
	 */
	private function render_logs_tab() {
		$search        = isset( $_GET['s'] ) ? sanitize_text_field( wp_unslash( $_GET['s'] ) ) : '';
		$filter_action = isset( $_GET['filter_action'] ) ? sanitize_key( wp_unslash( $_GET['filter_action'] ) ) : '';
		$paged         = isset( $_GET['paged'] ) ? max( 1, absint( $_GET['paged'] ) ) : 1;
		$per_page      = 25;

		$stats  = Consent_Guard_Database::get_summary_stats();
		$result = Consent_Guard_Database::get_logs(
			array(
				'search'   => $search,
				'action'   => $filter_action,
				'page'     => $paged,
				'per_page' => $per_page,
			)
		);

		$total_pages = max( 1, (int) ceil( $result['total'] / $per_page ) );
		$accept_pct  = $stats['total'] > 0 ? round( ( $stats['accept_all'] / $stats['total'] ) * 100, 1 ) : 0;
		$reject_pct  = $stats['total'] > 0 ? round( ( $stats['reject_all'] / $stats['total'] ) * 100, 1 ) : 0;

		$export_url = wp_nonce_url(
			add_query_arg(
				array(
					'action'        => 'consent_guard_export_csv',
					's'             => $search,
					'filter_action' => $filter_action,
				),
				admin_url( 'admin-post.php' )
			),
			'consent_guard_export_csv'
		);

		$other_actions_count = $stats['custom'] + $stats['do_not_sell'] + $stats['gpc_opt_out'] + $stats['withdraw'];
		?>
		<div class="cg-kpi-grid">
			<div class="cg-kpi-card">
				<span class="cg-kpi-label"><?php esc_html_e( 'Total Consent Records', 'consent-guard' ); ?></span>
				<strong class="cg-kpi-value"><?php echo esc_html( number_format_i18n( $stats['total'] ) ); ?></strong>
			</div>
			<div class="cg-kpi-card">
				<span class="cg-kpi-label"><?php esc_html_e( 'Accept All', 'consent-guard' ); ?></span>
				<strong class="cg-kpi-value"><?php echo esc_html( number_format_i18n( $stats['accept_all'] ) ); ?> <small>(<?php echo esc_html( $accept_pct ); ?>%)</small></strong>
			</div>
			<div class="cg-kpi-card">
				<span class="cg-kpi-label"><?php esc_html_e( 'Reject All', 'consent-guard' ); ?></span>
				<strong class="cg-kpi-value"><?php echo esc_html( number_format_i18n( $stats['reject_all'] ) ); ?> <small>(<?php echo esc_html( $reject_pct ); ?>%)</small></strong>
			</div>
			<div class="cg-kpi-card">
				<span class="cg-kpi-label"><?php esc_html_e( 'Custom / Opt-Out', 'consent-guard' ); ?></span>
				<strong class="cg-kpi-value"><?php echo esc_html( number_format_i18n( $other_actions_count ) ); ?></strong>
			</div>
		</div>

		<div class="cg-card">
			<div class="cg-log-toolbar">
				<form method="get" action="<?php echo esc_url( admin_url( 'admin.php' ) ); ?>" class="cg-log-filter-form">
					<input type="hidden" name="page" value="<?php echo esc_attr( self::PAGE_SLUG ); ?>" />
					<input type="hidden" name="tab" value="logs" />
					<input type="search" name="s" value="<?php echo esc_attr( $search ); ?>" placeholder="<?php esc_attr_e( 'Search Consent ID, IP hash, URL…', 'consent-guard' ); ?>" />
					<select name="filter_action">
						<option value=""><?php esc_html_e( 'All Actions', 'consent-guard' ); ?></option>
						<option value="accept_all" <?php selected( $filter_action, 'accept_all' ); ?>><?php esc_html_e( 'Accept All', 'consent-guard' ); ?></option>
						<option value="reject_all" <?php selected( $filter_action, 'reject_all' ); ?>><?php esc_html_e( 'Reject All', 'consent-guard' ); ?></option>
						<option value="custom" <?php selected( $filter_action, 'custom' ); ?>><?php esc_html_e( 'Custom Preferences', 'consent-guard' ); ?></option>
						<option value="do_not_sell" <?php selected( $filter_action, 'do_not_sell' ); ?>><?php esc_html_e( 'Do Not Sell (CCPA)', 'consent-guard' ); ?></option>
						<option value="gpc_opt_out" <?php selected( $filter_action, 'gpc_opt_out' ); ?>><?php esc_html_e( 'GPC Auto Opt-Out', 'consent-guard' ); ?></option>
						<option value="withdraw" <?php selected( $filter_action, 'withdraw' ); ?>><?php esc_html_e( 'Withdraw', 'consent-guard' ); ?></option>
					</select>
					<button type="submit" class="button"><?php esc_html_e( 'Filter', 'consent-guard' ); ?></button>
				</form>

				<div class="cg-log-actions">
					<a href="<?php echo esc_url( $export_url ); ?>" class="button button-primary"><?php esc_html_e( 'Export CSV', 'consent-guard' ); ?></a>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="cg-inline-form">
						<input type="hidden" name="action" value="consent_guard_purge_logs" />
						<?php wp_nonce_field( 'consent_guard_purge_logs' ); ?>
						<button type="submit" class="button"><?php esc_html_e( 'Purge Expired', 'consent-guard' ); ?></button>
					</form>
					<form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>" class="cg-inline-form" onsubmit="return confirm('<?php echo esc_js( __( 'Permanently delete ALL consent audit log records?', 'consent-guard' ) ); ?>');">
						<input type="hidden" name="action" value="consent_guard_clear_logs" />
						<?php wp_nonce_field( 'consent_guard_clear_logs' ); ?>
						<button type="submit" class="button button-link-delete"><?php esc_html_e( 'Clear All', 'consent-guard' ); ?></button>
					</form>
				</div>
			</div>

			<table class="widefat striped cg-logs-table">
				<thead>
					<tr>
						<th><?php esc_html_e( 'Occurred (UTC)', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Received (UTC)', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Consent ID', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Action', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Version', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Categories', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Pseudonymized IP Hash', 'consent-guard' ); ?></th>
						<th><?php esc_html_e( 'Page URL', 'consent-guard' ); ?></th>
					</tr>
				</thead>
				<tbody>
					<?php if ( empty( $result['items'] ) ) : ?>
						<tr>
							<td colspan="8" style="text-align:center;padding:24px;">
								<?php esc_html_e( 'No consent records found yet.', 'consent-guard' ); ?>
							</td>
						</tr>
					<?php else : ?>
						<?php foreach ( $result['items'] as $row ) : ?>
							<?php
							$cats = json_decode( $row['categories'], true );
							if ( ! is_array( $cats ) ) {
								$cats = array();
							}
							$occurred_display = ! empty( $row['occurred_at'] ) ? $row['occurred_at'] : $row['created_at'];
							?>
							<tr>
								<td><?php echo esc_html( $occurred_display ); ?></td>
								<td><?php echo esc_html( $row['created_at'] ); ?></td>
								<td><code><?php echo esc_html( $row['consent_id'] ); ?></code></td>
								<td><span class="cg-action-pill cg-act-<?php echo esc_attr( $row['action'] ); ?>"><?php echo esc_html( str_replace( '_', ' ', $row['action'] ) ); ?></span></td>
								<td><?php echo esc_html( $row['consent_version'] ); ?></td>
								<td>
									<?php foreach ( Consent_Guard_Settings::get_categories() as $cat ) : ?>
										<?php $allowed = ! empty( $cats[ $cat ] ); ?>
										<span class="cg-cat-pill <?php echo $allowed ? 'cg-cat-allow' : 'cg-cat-deny'; ?>">
											<?php echo esc_html( ucfirst( $cat ) ); ?>
										</span>
									<?php endforeach; ?>
								</td>
								<td><code title="<?php echo esc_attr( $row['ip_hash'] ); ?>"><?php echo esc_html( substr( $row['ip_hash'], 0, 14 ) ); ?>…</code></td>
								<td class="cg-url-cell">
									<?php if ( ! empty( $row['page_url'] ) ) : ?>
										<span title="<?php echo esc_attr( $row['page_url'] ); ?>"><?php echo esc_html( $row['page_url'] ); ?></span>
									<?php else : ?>
										—
									<?php endif; ?>
								</td>
							</tr>
						<?php endforeach; ?>
					<?php endif; ?>
				</tbody>
			</table>

			<?php if ( $total_pages > 1 ) : ?>
				<div class="tablenav bottom">
					<div class="tablenav-pages">
						<span class="displaying-num">
							<?php
							printf(
								/* translators: %s: total items */
								esc_html__( '%s items', 'consent-guard' ),
								esc_html( number_format_i18n( $result['total'] ) )
							);
							?>
						</span>
						<?php
						$pagination_base = add_query_arg(
							'paged',
							'%#%',
							remove_query_arg( array( 'cg_notice', 'cg_deleted', 'cg_sanitized', 'paged' ) )
						);
						echo wp_kses_post(
							paginate_links(
								array(
									'base'      => $pagination_base,
									'format'    => '',
									'prev_text' => '&laquo;',
									'next_text' => '&raquo;',
									'total'     => $total_pages,
									'current'   => $paged,
								)
							)
						);
						?>
					</div>
				</div>
			<?php endif; ?>
		</div>
		<?php
	}
}
