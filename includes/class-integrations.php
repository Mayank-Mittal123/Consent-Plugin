<?php
/**
 * Third-party & WordPress integrations:
 * - Google Consent Mode v2 (gtag / dataLayer)
 * - WP Consent API compatibility
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Integrations {

	/**
	 * Register integration hooks.
	 *
	 * @return void
	 */
	public function init() {
		if ( ! Consent_Guard_Settings::get( 'enabled', true ) ) {
			return;
		}

		// WP Consent API hooks.
		if ( Consent_Guard_Settings::get( 'wp_consent_api_enabled', true ) ) {
			add_filter( 'wp_get_consent_type', array( $this, 'filter_wp_consent_type' ) );
		}

		// Google Consent Mode v2 early head script (priority 1, before any tracking tags).
		if ( ! is_admin() && Consent_Guard_Settings::get( 'gcm_enabled', true ) ) {
			add_action( 'wp_head', array( $this, 'output_google_consent_mode_default' ), 1 );
		}
	}

	/**
	 * Inform WP Consent API whether the site operates in opt-in (GDPR/Dual) or opt-out (CCPA) mode.
	 *
	 * @param string $type Existing consent type.
	 * @return string
	 */
	public function filter_wp_consent_type( $type ) {
		$mode = Consent_Guard_Settings::get( 'compliance_mode', 'both' );
		return ( 'ccpa' === $mode ) ? 'optout' : 'optin';
	}

	/**
	 * Output Google Consent Mode v2 default state in <head> before Google tags load.
	 *
	 * Synchronously checks any existing ConsentGuard cookie or Global Privacy Control
	 * signal so returning visitors have their saved consent applied immediately without
	 * race conditions against GTM or GA4.
	 *
	 * @return void
	 */
	public function output_google_consent_mode_default() {
		$settings        = Consent_Guard_Settings::get_all();
		$defaults        = Consent_Guard_Settings::get_default_consent_state();
		$cookie_name     = Consent_Guard_Settings::sanitize_cookie_name( $settings['cookie_name'] );
		$consent_version = (string) $settings['consent_version'];
		$wait_for_update = absint( $settings['gcm_wait_for_update'] );
		$ads_redaction   = ! empty( $settings['gcm_ads_data_redaction'] );
		$url_passthrough = ! empty( $settings['gcm_url_passthrough'] );
		$respect_gpc     = ! empty( $settings['respect_dnt_gpc'] );

		$config = array(
			'cookieName'     => $cookie_name,
			'consentVersion' => $consent_version,
			'waitForUpdate'  => $wait_for_update,
			'adsRedaction'   => $ads_redaction,
			'urlPassthrough' => $url_passthrough,
			'respectGpc'     => $respect_gpc,
			'defaults'       => $defaults,
		);
		?>
<script id="consent-guard-gcm-default" data-consent-ignore="true">
(function() {
	var cfg = <?php echo wp_json_encode( $config, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT ); ?>;
	window.dataLayer = window.dataLayer || [];
	if (typeof window.gtag !== 'function') {
		window.gtag = function() { window.dataLayer.push(arguments); };
	}

	function readConsentCookie(name) {
		var prefix = name + '=';
		var parts = document.cookie ? document.cookie.split(';') : [];
		for (var i = 0; i < parts.length; i++) {
			var part = parts[i].trim();
			if (part.indexOf(prefix) === 0) {
				try {
					return JSON.parse(decodeURIComponent(part.substring(prefix.length)));
				} catch (e) {
					return null;
				}
			}
		}
		return null;
	}

	var state = {
		necessary: true,
		preferences: !!cfg.defaults.preferences,
		analytics: !!cfg.defaults.analytics,
		marketing: !!cfg.defaults.marketing
	};

	// Honor Global Privacy Control (CPRA) for advertising/marketing by default.
	if (cfg.respectGpc && navigator.globalPrivacyControl === true) {
		state.marketing = false;
	}

	var saved = readConsentCookie(cfg.cookieName);
	if (saved && saved.version === cfg.consentVersion && saved.categories) {
		state.preferences = !!saved.categories.preferences;
		state.analytics = !!saved.categories.analytics;
		state.marketing = !!saved.categories.marketing;
	}

	var gcmPayload = {
		ad_storage: state.marketing ? 'granted' : 'denied',
		ad_user_data: state.marketing ? 'granted' : 'denied',
		ad_personalization: state.marketing ? 'granted' : 'denied',
		analytics_storage: state.analytics ? 'granted' : 'denied',
		functionality_storage: state.preferences ? 'granted' : 'denied',
		personalization_storage: state.preferences ? 'granted' : 'denied',
		security_storage: 'granted'
	};

	if (cfg.waitForUpdate > 0) {
		gcmPayload.wait_for_update = cfg.waitForUpdate;
	}

	window.gtag('consent', 'default', gcmPayload);

	if (cfg.adsRedaction) {
		window.gtag('set', 'ads_data_redaction', !state.marketing);
	}
	if (cfg.urlPassthrough) {
		window.gtag('set', 'url_passthrough', true);
	}
})();
</script>
		<?php
	}
}
