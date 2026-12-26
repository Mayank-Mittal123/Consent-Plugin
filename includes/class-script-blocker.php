<?php
/**
 * Prior script and iframe blocker for ConsentGuard.
 *
 * Rewrites matching scripts/iframes to non-executable placeholders until
 * client-side consent is verified or granted. This approach is fully compatible
 * with page caching plugins and CDNs.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Script_Blocker {

	/**
	 * Cached active blocking rules.
	 *
	 * @var array|null
	 */
	private $active_rules = null;

	/**
	 * Initialize frontend blocking hooks.
	 *
	 * @return void
	 */
	public function init() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() ) {
			return;
		}

		if ( ! Consent_Guard_Settings::get( 'enabled', true ) || ! Consent_Guard_Settings::get( 'script_blocking_enabled', true ) ) {
			return;
		}

		if ( empty( $this->get_active_rules() ) ) {
			return;
		}

		add_filter( 'script_loader_tag', array( $this, 'filter_script_loader_tag' ), 999, 3 );

		if ( Consent_Guard_Settings::get( 'output_buffer_blocking', true ) ) {
			add_action( 'template_redirect', array( $this, 'start_output_buffer' ), 1 );
		}
	}

	/**
	 * Determine if blocking should run on this request (called after query is parsed).
	 *
	 * @return bool
	 */
	private function should_block() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || is_feed() || is_preview() || is_customize_preview() ) {
			return false;
		}

		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}

		return ! empty( $this->get_active_rules() );
	}

	/**
	 * Retrieve enabled script/iframe rules with pre-parsed pattern tokens.
	 *
	 * @return array
	 */
	private function get_active_rules() {
		if ( null !== $this->active_rules ) {
			return $this->active_rules;
		}

		$rules  = Consent_Guard_Settings::get( 'script_rules', array() );
		$active = array();

		if ( is_array( $rules ) ) {
			foreach ( $rules as $rule ) {
				if ( empty( $rule['enabled'] ) || empty( $rule['pattern'] ) || empty( $rule['category'] ) ) {
					continue;
				}

				$tokens = array_filter(
					array_map( 'trim', explode( ',', (string) $rule['pattern'] ) ),
					function ( $token ) {
						return '' !== $token;
					}
				);

				if ( empty( $tokens ) ) {
					continue;
				}

				$rule['tokens'] = $tokens;
				$active[]       = $rule;
			}
		}

		$this->active_rules = $active;
		return $this->active_rules;
	}

	/**
	 * Filter WordPress enqueued <script> tags.
	 *
	 * @param string $tag    HTML script tag.
	 * @param string $handle Registered script handle.
	 * @param string $src    Script source URL.
	 * @return string
	 */
	public function filter_script_loader_tag( $tag, $handle, $src ) {
		if ( ! $this->should_block() || $this->is_exempt_script( $tag, $handle ) ) {
			return $tag;
		}

		$matched_rule = $this->match_script_rule( $handle, $src . ' ' . $tag );
		if ( ! $matched_rule ) {
			return $tag;
		}

		return $this->rewrite_script_tag( $tag, $matched_rule );
	}

	/**
	 * Start output buffering to catch hardcoded/inline <script> and <iframe> tags.
	 *
	 * @return void
	 */
	public function start_output_buffer() {
		if ( ! $this->should_block() || is_robots() || is_trackback() ) {
			return;
		}
		ob_start( array( $this, 'process_html_output' ) );
	}

	/**
	 * Output buffer callback: scans HTML and blocks matching scripts and iframes.
	 *
	 * @param string $html Full HTML output.
	 * @return string
	 */
	public function process_html_output( $html ) {
		if ( ! is_string( $html ) || '' === $html || false === stripos( $html, '<html' ) ) {
			return $html;
		}

		// Block matching <script> tags (guard against null PCRE backtrack failures).
		$replaced = preg_replace_callback(
			'/<script\b([^>]*)>([\s\S]*?)<\/script>/i',
			array( $this, 'callback_script_tag' ),
			$html
		);
		if ( is_string( $replaced ) ) {
			$html = $replaced;
		}

		// Block matching <iframe> tags.
		$has_iframe_rules = false;
		foreach ( $this->get_active_rules() as $rule ) {
			if ( 'iframe' === ( $rule['match_type'] ?? '' ) ) {
				$has_iframe_rules = true;
				break;
			}
		}

		if ( $has_iframe_rules ) {
			$replaced_iframes = preg_replace_callback(
				'/<iframe\b([^>]*)>([\s\S]*?)<\/iframe>/i',
				array( $this, 'callback_iframe_tag' ),
				$html
			);
			if ( is_string( $replaced_iframes ) ) {
				$html = $replaced_iframes;
			}
		}

		return $html;
	}

	/**
	 * Regex callback for <script> tags in buffered HTML.
	 *
	 * @param array $matches Regex matches.
	 * @return string
	 */
	private function callback_script_tag( $matches ) {
		$full_tag = $matches[0];
		$attrs    = $matches[1];
		$content  = $matches[2];

		if ( $this->is_exempt_script( $full_tag ) ) {
			return $full_tag;
		}

		// Ignore non-executable data scripts such as JSON-LD, templates, import maps, or speculation rules (quoted or unquoted).
		if ( preg_match( '/(?<=[\s])type\s*=\s*(?:["\']\s*(application\/(?:ld\+)?json|text\/plain|text\/html|text\/template|importmap|speculationrules)\s*["\']|(application\/(?:ld\+)?json|text\/plain|text\/html|text\/template|importmap|speculationrules)(?=[\s>]|$))/i', $attrs ) ) {
			return $full_tag;
		}

		$matched_rule = $this->match_script_rule( '', $attrs . "\n" . $content );
		if ( ! $matched_rule ) {
			return $full_tag;
		}

		return $this->rewrite_script_tag( $full_tag, $matched_rule );
	}

	/**
	 * Regex callback for <iframe> tags in buffered HTML.
	 *
	 * @param array $matches Regex matches.
	 * @return string
	 */
	private function callback_iframe_tag( $matches ) {
		$full_tag = $matches[0];
		$attrs    = $matches[1];

		if ( false !== stripos( $attrs, 'data-consent-category' ) || false !== stripos( $attrs, 'data-consent-ignore' ) ) {
			return $full_tag;
		}

		$matched_rule = null;
		foreach ( $this->get_active_rules() as $rule ) {
			if ( 'iframe' !== ( $rule['match_type'] ?? '' ) ) {
				continue;
			}
			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $attrs, $token ) ) {
					$matched_rule = $rule;
					break 2;
				}
			}
		}

		if ( ! $matched_rule ) {
			return $full_tag;
		}

		$category = esc_attr( $matched_rule['category'] );
		$rule_id  = esc_attr( $matched_rule['id'] );

		// Replace src attribute inside the opening <iframe> tag only (supports quoted and unquoted src, avoids data-src).
		$rewritten_attrs = preg_replace_callback(
			'/(?<=[\s])src\s*=\s*(?:(["\'])([^"\']*)\1|([^\s"\'<>`]+))/i',
			function ( $src_match ) use ( $category, $rule_id ) {
				$raw_src = '' !== $src_match[1] ? $src_match[2] : $src_match[3];
				return 'src="about:blank" data-consent-src="' . esc_attr( $raw_src ) . '" data-consent-category="' . $category . '" data-consent-rule="' . $rule_id . '"';
			},
			$attrs,
			1
		);

		if ( ! is_string( $rewritten_attrs ) || $rewritten_attrs === $attrs ) {
			return $full_tag;
		}

		return '<iframe' . $rewritten_attrs . '>' . $matches[2] . '</iframe>';
	}

	/**
	 * Check whether a script tag or handle must never be blocked.
	 *
	 * @param string $tag    HTML script tag.
	 * @param string $handle Optional WP script handle.
	 * @return bool
	 */
	private function is_exempt_script( $tag, $handle = '' ) {
		$exempt_handles = array(
			'consent-guard-frontend',
			'wp-consent-api',
		);

		if ( $handle && in_array( $handle, $exempt_handles, true ) ) {
			return true;
		}

		if ( false !== stripos( $tag, 'data-consent-ignore' ) ||
			false !== stripos( $tag, 'data-consent-category' ) ||
			false !== stripos( $tag, 'consent-guard-gcm-default' ) ||
			false !== stripos( $tag, 'consent-guard-frontend' ) ) {
			return true;
		}

		return false;
	}

	/**
	 * Match a handle or script content/attributes against active rules.
	 *
	 * @param string $handle  Script handle.
	 * @param string $haystack Tag + inline content.
	 * @return array|null
	 */
	private function match_script_rule( $handle, $haystack ) {
		foreach ( $this->get_active_rules() as $rule ) {
			$type = $rule['match_type'] ?? 'src_or_inline';

			if ( 'iframe' === $type ) {
				continue;
			}

			if ( 'handle' === $type ) {
				if ( '' === $handle ) {
					continue;
				}
				foreach ( $rule['tokens'] as $token ) {
					if ( 0 === strcasecmp( $handle, $token ) || false !== stripos( $handle, $token ) ) {
						return $rule;
					}
				}
				continue;
			}

			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $haystack, $token ) ) {
					return $rule;
				}
			}
		}

		return null;
	}

	/**
	 * Rewrite an executable <script> tag into a consent-gated text/plain tag.
	 *
	 * @param string $tag  Original script tag.
	 * @param array  $rule Matched rule.
	 * @return string
	 */
	private function rewrite_script_tag( $tag, array $rule ) {
		$category = esc_attr( $rule['category'] );
		$rule_id  = esc_attr( $rule['id'] );

		$rewritten = preg_replace_callback(
			'/<script\b([^>]*)>/i',
			function ( $open_match ) use ( $category, $rule_id ) {
				$attrs = $open_match[1];

				// Skip individual script tags that are already gated, exempt, or non-executable data blocks.
				if ( false !== stripos( $attrs, 'data-consent-ignore' ) ||
					false !== stripos( $attrs, 'data-consent-category' ) ||
					preg_match( '/(?<=[\s])type\s*=\s*(?:["\']\s*(application\/(?:ld\+)?json|text\/plain|text\/html|text\/template|importmap|speculationrules)\s*["\']|(application\/(?:ld\+)?json|text\/plain|text\/html|text\/template|importmap|speculationrules)(?=[\s>]|$))/i', $attrs ) ) {
					return $open_match[0];
				}

				// Preserve original type if it was a module (supports quoted and unquoted type; avoids data-type).
				$original_type = '';
				if ( preg_match( '/(?<=[\s])type\s*=\s*(?:(["\'])([^"\']*)\1|([^\s"\'=<>`]+))/i', $attrs, $type_match ) ) {
					$original_type = trim( '' !== $type_match[1] ? $type_match[2] : $type_match[3] );
					$attrs_no_type = preg_replace( '/(?<=[\s])type\s*=\s*(?:(["\'])[^"\']*\1|[^\s"\'=<>`]+)/i', '', $attrs );
					if ( is_string( $attrs_no_type ) ) {
						$attrs = $attrs_no_type;
					}
				}

				// Rename src -> data-consent-src so the browser does not prefetch/execute it (supports quoted and unquoted src; avoids data-src).
				$attrs_no_src = preg_replace_callback(
					'/(?<=[\s])src\s*=\s*(?:(["\'])([^"\']*)\1|([^\s"\'<>`]+))/i',
					function ( $src_match ) {
						$raw_src = '' !== $src_match[1] ? $src_match[2] : $src_match[3];
						return 'data-consent-src="' . esc_attr( $raw_src ) . '"';
					},
					$attrs,
					1
				);
				if ( is_string( $attrs_no_src ) ) {
					$attrs = $attrs_no_src;
				}

				$extra = ' type="text/plain" data-consent-category="' . $category . '" data-consent-rule="' . $rule_id . '"';
				if ( 'module' === strtolower( $original_type ) ) {
					$extra .= ' data-consent-original-type="module"';
				}

				return '<script' . $extra . $attrs . '>';
			},
			$tag
		);

		return is_string( $rewritten ) ? $rewritten : $tag;
	}
}
