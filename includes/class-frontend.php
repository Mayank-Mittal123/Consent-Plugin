<?php
/**
 * Frontend banner, preferences modal, shortcodes, and asset loader.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Frontend {

	/**
	 * Register frontend hooks and shortcodes.
	 *
	 * @return void
	 */
	public function init() {
		add_shortcode( 'consent_guard_settings', array( $this, 'shortcode_settings_button' ) );
		add_shortcode( 'consent_guard_do_not_sell', array( $this, 'shortcode_do_not_sell' ) );
		add_shortcode( 'consent_guard_status', array( $this, 'shortcode_consent_status' ) );

		if ( ! Consent_Guard_Settings::get( 'enabled', true ) ) {
			return;
		}

		add_action( 'wp_enqueue_scripts', array( $this, 'enqueue_assets' ), 20 );
		add_action( 'wp_footer', array( $this, 'render_consent_ui' ), 100 );
	}

	/**
	 * Enqueue frontend stylesheet and JavaScript engine.
	 *
	 * @return void
	 */
	public function enqueue_assets() {
		$settings = Consent_Guard_Settings::get_all();

		wp_enqueue_style(
			'consent-guard-frontend',
			CONSENT_GUARD_URL . 'assets/css/frontend.css',
			array(),
			CONSENT_GUARD_VERSION
		);

		$custom_css = sprintf(
			':root,#cg-root{--cg-bg:%1$s;--cg-text:%2$s;--cg-accent:%3$s;--cg-primary-bg:%4$s;--cg-primary-text:%5$s;--cg-secondary-bg:%6$s;--cg-secondary-text:%7$s;--cg-radius:%8$dpx;}',
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['bg_color'], '#ffffff' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['text_color'], '#1e293b' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['accent_color'], '#2563eb' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['primary_btn_bg'], '#2563eb' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['primary_btn_text'], '#ffffff' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['secondary_btn_bg'], '#f1f5f9' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['secondary_btn_text'], '#0f172a' ) ),
			absint( $settings['border_radius'] )
		);
		wp_add_inline_style( 'consent-guard-frontend', $custom_css );

		$deps = array();
		if ( ! empty( $settings['wp_consent_api_enabled'] ) && wp_script_is( 'wp-consent-api', 'registered' ) ) {
			$deps[] = 'wp-consent-api';
		}

		wp_enqueue_script(
			'consent-guard-frontend',
			CONSENT_GUARD_URL . 'assets/js/frontend.js',
			$deps,
			CONSENT_GUARD_VERSION,
			true
		);

		$cookie_path = wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		if ( ! is_string( $cookie_path ) || '' === $cookie_path ) {
			$cookie_path = '/';
		}
		if ( '/' !== $cookie_path[0] ) {
			$cookie_path = '/' . $cookie_path;
		}

		wp_localize_script(
			'consent-guard-frontend',
			'consentGuardConfig',
			array(
				'cookieName'         => Consent_Guard_Settings::sanitize_cookie_name( $settings['cookie_name'] ),
				'cookiePath'         => $cookie_path,
				'cookieExpiryDays'   => absint( $settings['cookie_expiry_days'] ),
				'clockSkewSeconds'   => Consent_Guard_Settings::get_cookie_clock_skew_seconds(),
				'consentVersion'     => (string) $settings['consent_version'],
				'complianceMode'     => (string) $settings['compliance_mode'],
				'respectGpc'         => ! empty( $settings['respect_dnt_gpc'] ),
				'reloadOnRevoke'     => ! empty( $settings['reload_on_revoke'] ),
				'defaults'           => Consent_Guard_Settings::get_default_consent_state( false ),
				'gcmEnabled'         => ! empty( $settings['gcm_enabled'] ),
				'gcmAdsRedaction'    => ! empty( $settings['gcm_ads_data_redaction'] ),
				'gcmPushEvent'       => ! empty( $settings['gcm_push_datalayer_event'] ),
				'wpConsentApi'       => ! empty( $settings['wp_consent_api_enabled'] ),
				'auditLogEnabled'    => ! empty( $settings['audit_log_enabled'] ),
				'restLogUrl'         => esc_url_raw( rest_url( Consent_Guard_REST_API::REST_NAMESPACE . '/log' ) ),
				'restNonce'          => ( function_exists( 'is_user_logged_in' ) && is_user_logged_in() ) ? wp_create_nonce( 'wp_rest' ) : '',
				'categoryLabels'     => array(
					'necessary'   => $settings['cat_necessary_title'],
					'preferences' => $settings['cat_preferences_title'],
					'analytics'   => $settings['cat_analytics_title'],
					'marketing'   => $settings['cat_marketing_title'],
				),
				'i18n'               => array(
					'allowed'            => __( 'Allowed', 'consent-guard' ),
					'denied'             => __( 'Denied', 'consent-guard' ),
					'alwaysActive'       => __( 'Always Active', 'consent-guard' ),
					'consentId'          => __( 'Consent ID', 'consent-guard' ),
					'lastUpdated'        => __( 'Last Updated', 'consent-guard' ),
					'noConsentRecorded'  => __( 'No explicit consent choice recorded yet.', 'consent-guard' ),
					'changePreferences'  => __( 'Change Cookie Preferences', 'consent-guard' ),
					'blockedNotice'      => __( 'This embedded content is blocked until you accept %s cookies.', 'consent-guard' ),
					'enableCategoryBtn'  => __( 'Accept %s Cookies & Load Content', 'consent-guard' ),
					'doNotSellConfirmed' => __( 'Your opt-out preference ("Do Not Sell or Share") has been saved.', 'consent-guard' ),
					'gpcEnforcedNotice'  => __( 'Global Privacy Control (GPC) is active in your browser; marketing cookies remain disabled.', 'consent-guard' ),
				),
			)
		);
	}

	/**
	 * Render banner, preferences modal, and optional reopen button in wp_footer.
	 *
	 * @return void
	 */
	public function render_consent_ui() {
		$settings    = Consent_Guard_Settings::get_all();
		$mode        = $settings['compliance_mode'];
		$position    = sanitize_html_class( $settings['banner_position'] );
		$privacy_url = Consent_Guard_Settings::get_privacy_policy_url();
		$show_ccpa   = in_array( $mode, array( 'ccpa', 'both' ), true );
		$show_reject = in_array( $mode, array( 'gdpr', 'both' ), true );
		$is_modal    = ( 'center-modal' === $position );

		$categories = array(
			'necessary'   => array(
				'title'    => $settings['cat_necessary_title'],
				'desc'     => $settings['cat_necessary_desc'],
				'required' => true,
			),
			'preferences' => array(
				'title'    => $settings['cat_preferences_title'],
				'desc'     => $settings['cat_preferences_desc'],
				'required' => false,
			),
			'analytics'   => array(
				'title'    => $settings['cat_analytics_title'],
				'desc'     => $settings['cat_analytics_desc'],
				'required' => false,
			),
			'marketing'   => array(
				'title'    => $settings['cat_marketing_title'],
				'desc'     => $settings['cat_marketing_desc'],
				'required' => false,
			),
		);
		$root_style = sprintf(
			'--cg-bg:%1$s;--cg-text:%2$s;--cg-accent:%3$s;--cg-primary-bg:%4$s;--cg-primary-text:%5$s;--cg-secondary-bg:%6$s;--cg-secondary-text:%7$s;--cg-radius:%8$dpx;',
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['bg_color'], '#ffffff' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['text_color'], '#1e293b' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['accent_color'], '#2563eb' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['primary_btn_bg'], '#2563eb' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['primary_btn_text'], '#ffffff' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['secondary_btn_bg'], '#f1f5f9' ) ),
			esc_attr( Consent_Guard_Settings::sanitize_hex( $settings['secondary_btn_text'], '#0f172a' ) ),
			absint( $settings['border_radius'] )
		);
		?>
		<div id="cg-root" class="cg-root" data-cg-mode="<?php echo esc_attr( $mode ); ?>" style="<?php echo esc_attr( $root_style ); ?>">
			<?php if ( $is_modal ) : ?>
				<div id="cg-banner-backdrop" class="cg-backdrop" hidden></div>
			<?php endif; ?>

			<!-- Consent Banner -->
			<div
				id="cg-banner"
				class="cg-banner cg-pos-<?php echo esc_attr( $position ); ?>"
				role="dialog"
				aria-modal="<?php echo $is_modal ? 'true' : 'false'; ?>"
				<?php if ( ! empty( $settings['banner_title'] ) ) : ?>
					aria-labelledby="cg-banner-title"
				<?php else : ?>
					aria-label="<?php esc_attr_e( 'Cookie Consent Banner', 'consent-guard' ); ?>"
				<?php endif; ?>
				aria-describedby="cg-banner-desc"
				hidden
			>
				<div class="cg-banner-inner">
					<div class="cg-banner-content">
						<?php if ( ! empty( $settings['banner_title'] ) ) : ?>
							<h2 id="cg-banner-title" class="cg-banner-title">
								<?php echo esc_html( $settings['banner_title'] ); ?>
							</h2>
						<?php endif; ?>

						<div id="cg-banner-desc" class="cg-banner-text">
							<?php echo wp_kses_post( wpautop( $settings['banner_message'] ) ); ?>
						</div>

						<div class="cg-banner-links">
							<?php if ( $privacy_url ) : ?>
								<a class="cg-link" href="<?php echo esc_url( $privacy_url ); ?>" target="_blank" rel="noopener noreferrer">
									<?php echo esc_html( $settings['privacy_policy_label'] ); ?>
								</a>
							<?php endif; ?>

							<?php if ( $show_ccpa ) : ?>
								<button type="button" class="cg-link cg-link-btn" data-cg-do-not-sell>
									<?php echo esc_html( $settings['do_not_sell_label'] ); ?>
								</button>
							<?php endif; ?>
						</div>
					</div>

					<div class="cg-banner-actions">
						<button type="button" class="cg-btn cg-btn-secondary" data-cg-open-modal>
							<?php echo esc_html( $settings['customize_label'] ); ?>
						</button>

						<?php if ( $show_reject ) : ?>
							<button type="button" class="cg-btn cg-btn-primary" data-cg-reject-all>
								<?php echo esc_html( $settings['reject_all_label'] ); ?>
							</button>
						<?php endif; ?>

						<button type="button" class="cg-btn cg-btn-primary" data-cg-accept-all>
							<?php echo esc_html( $settings['accept_all_label'] ); ?>
						</button>
					</div>
				</div>
			</div>

			<!-- Preferences Modal -->
			<div id="cg-modal-backdrop" class="cg-backdrop" hidden></div>
			<div
				id="cg-modal"
				class="cg-modal"
				role="dialog"
				aria-modal="true"
				aria-labelledby="cg-modal-title"
				hidden
			>
				<div class="cg-modal-header">
					<h2 id="cg-modal-title" class="cg-modal-title">
						<?php esc_html_e( 'Cookie & Privacy Preferences', 'consent-guard' ); ?>
					</h2>
					<button
						type="button"
						class="cg-modal-close"
						data-cg-close-modal
						aria-label="<?php esc_attr_e( 'Close preferences', 'consent-guard' ); ?>"
					>&times;</button>
				</div>

				<div class="cg-modal-body">
					<p class="cg-modal-intro">
						<?php esc_html_e( 'Manage your consent preferences for each cookie category below. Necessary cookies remain enabled to keep the site secure and functional.', 'consent-guard' ); ?>
					</p>

					<div class="cg-categories">
						<?php foreach ( $categories as $slug => $cat ) : ?>
							<div class="cg-category-item">
								<div class="cg-category-header">
									<label class="cg-category-label" for="cg-toggle-<?php echo esc_attr( $slug ); ?>">
										<span class="cg-category-name"><?php echo esc_html( $cat['title'] ); ?></span>
										<?php if ( $cat['required'] ) : ?>
											<span class="cg-badge cg-badge-required"><?php esc_html_e( 'Always Active', 'consent-guard' ); ?></span>
										<?php endif; ?>
									</label>

									<span class="cg-switch">
										<input
											type="checkbox"
											id="cg-toggle-<?php echo esc_attr( $slug ); ?>"
											data-cg-category="<?php echo esc_attr( $slug ); ?>"
											aria-describedby="cg-desc-<?php echo esc_attr( $slug ); ?>"
											<?php echo $cat['required'] ? 'checked disabled' : ''; ?>
										/>
										<span class="cg-slider" aria-hidden="true"></span>
									</span>
								</div>
								<p id="cg-desc-<?php echo esc_attr( $slug ); ?>" class="cg-category-desc"><?php echo esc_html( $cat['desc'] ); ?></p>
							</div>
						<?php endforeach; ?>
					</div>

					<div id="cg-modal-meta" class="cg-modal-meta" hidden></div>
				</div>

				<div class="cg-modal-footer">
					<div class="cg-modal-footer-left">
						<?php if ( $show_ccpa ) : ?>
							<button type="button" class="cg-link cg-link-btn" data-cg-do-not-sell>
								<?php echo esc_html( $settings['do_not_sell_label'] ); ?>
							</button>
						<?php endif; ?>
					</div>
					<div class="cg-modal-footer-actions">
						<button type="button" class="cg-btn cg-btn-secondary" data-cg-save-prefs>
							<?php echo esc_html( $settings['save_preferences_label'] ); ?>
						</button>
						<button type="button" class="cg-btn cg-btn-primary" data-cg-reject-all>
							<?php echo esc_html( $settings['reject_all_label'] ); ?>
						</button>
						<button type="button" class="cg-btn cg-btn-primary" data-cg-accept-all>
							<?php echo esc_html( $settings['accept_all_label'] ); ?>
						</button>
					</div>
				</div>
			</div>

			<?php if ( ! empty( $settings['show_reopen_button'] ) ) : ?>
				<?php $reopen_pos = in_array( $settings['reopen_button_position'], array( 'bottom-left', 'bottom-right' ), true ) ? $settings['reopen_button_position'] : 'bottom-left'; ?>
				<button
					type="button"
					id="cg-reopen-btn"
					class="cg-reopen-btn cg-reopen-<?php echo esc_attr( $reopen_pos ); ?>"
					data-cg-open-modal
					hidden
				>
					<?php echo esc_html( $settings['reopen_button_label'] ); ?>
				</button>
			<?php endif; ?>

			<!-- Live toast announcement -->
			<div id="cg-toast" class="cg-toast" role="status" aria-live="polite" hidden></div>
		</div>
		<?php
	}

	/**
	 * Shortcode: [consent_guard_settings label="Cookie Settings"]
	 *
	 * @param array $atts Shortcode attributes.
	 * @return string
	 */
	public function shortcode_settings_button( $atts ) {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) ) {
			return '';
		}

		$atts = shortcode_atts(
			array(
				'label' => Consent_Guard_Settings::get( 'reopen_button_label', __( 'Cookie Settings', 'consent-guard' ) ),
				'class' => 'cg-shortcode-btn',
			),
			$atts,
			'consent_guard_settings'
		);

		return sprintf(
			'<button type="button" class="%1$s" data-cg-open-modal>%2$s</button>',
			esc_attr( $atts['class'] ),
			esc_html( $atts['label'] )
		);
	}

	/**
	 * Shortcode: [consent_guard_do_not_sell label="Do Not Sell or Share My Personal Information"]
	 *
	 * @param array $atts Shortcode attributes.
	 * @return string
	 */
	public function shortcode_do_not_sell( $atts ) {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) ) {
			return '';
		}

		$atts = shortcode_atts(
			array(
				'label' => Consent_Guard_Settings::get( 'do_not_sell_label', __( 'Do Not Sell or Share My Personal Information', 'consent-guard' ) ),
				'class' => 'cg-shortcode-btn cg-shortcode-dns',
			),
			$atts,
			'consent_guard_do_not_sell'
		);

		return sprintf(
			'<button type="button" class="%1$s" data-cg-do-not-sell>%2$s</button>',
			esc_attr( $atts['class'] ),
			esc_html( $atts['label'] )
		);
	}

	/**
	 * Shortcode: [consent_guard_status]
	 *
	 * @return string
	 */
	public function shortcode_consent_status() {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) ) {
			return '';
		}

		return '<div class="cg-status-widget" data-cg-status-widget></div>';
	}
}
