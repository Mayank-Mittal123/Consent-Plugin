<?php
/**
 * Prior script and iframe blocker for ConsentGuard.
 *
 * Uses an HTML-aware, linear-time tokenizer to rewrite matching <script> and
 * <iframe> elements into non-executable placeholders until client-side consent
 * is verified or granted. Preserves comments, <textarea>, <style>, <title>,
 * <noscript>, <xmp>, and <template> blocks verbatim, and handles quoted `>`
 * characters inside attributes safely.
 *
 * @package ConsentGuard
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class Consent_Guard_Script_Blocker {

	/**
	 * Executable HTML5 JavaScript script MIME types (plus ES module).
	 *
	 * Any `<script>` with a non-empty `type` outside this allowlist (such as
	 * `text/x-handlebars-template`, `application/json`, `application/ld+json`,
	 * `text/template`, `importmap`, `speculationrules`, `text/plain`, etc.) is
	 * non-executable and must never be blocked or rewritten.
	 *
	 * @var string[]
	 */
	const EXECUTABLE_SCRIPT_TYPES = array(
		'module',
		'application/ecmascript',
		'application/javascript',
		'application/x-ecmascript',
		'application/x-javascript',
		'text/ecmascript',
		'text/javascript',
		'text/javascript1.0',
		'text/javascript1.1',
		'text/javascript1.2',
		'text/javascript1.3',
		'text/javascript1.4',
		'text/javascript1.5',
		'text/jscript',
		'text/livescript',
		'text/x-ecmascript',
		'text/x-javascript',
	);

	/**
	 * HTML elements whose inner content must be skipped verbatim.
	 *
	 * Note: `<noscript>` is intentionally NOT skipped so tracking `<iframe>`
	 * embeds inside `<noscript>` (e.g. GTM `ns.html`) are gated for visitors
	 * with JavaScript disabled.
	 *
	 * @var string[]
	 */
	const SKIP_RAW_ELEMENTS = array(
		'textarea',
		'style',
		'title',
		'xmp',
		'template',
	);

	/**
	 * Generic multi-purpose hosts that must not be host-matched for `preconnect` /
	 * `dns-prefetch` hints when derived only from a path-qualified rule token
	 * (e.g., `google.com/maps` must not block `<link rel="preconnect" href="https://www.google.com">`).
	 *
	 * @var string[]
	 */
	const GENERIC_MULTI_PURPOSE_HOSTS = array(
		'google.com',
		'www.google.com',
		'gstatic.com',
		'googleapis.com',
		'cloudflare.com',
		'amazonaws.com',
		'cloudfront.net',
		'jsdelivr.net',
		'unpkg.com',
		'cdnjs.cloudflare.com',
		'wp.com',
		'wordpress.org',
		'wordpress.com',
	);

	/**
	 * File extensions that indicate a filename token (e.g., `tracker.js`) rather than
	 * a domain hostname when extracting host portions from rule tokens.
	 *
	 * @var string[]
	 */
	const NON_HOST_FILE_EXTENSIONS = array(
		'js',
		'mjs',
		'cjs',
		'css',
		'html',
		'htm',
		'php',
		'json',
		'xml',
		'gif',
		'png',
		'jpg',
		'jpeg',
		'svg',
		'webp',
		'ico',
		'woff',
		'woff2',
		'map',
		'txt',
	);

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
	 * Clear cached active rules (useful after settings updates or in tests).
	 *
	 * @return void
	 */
	public function clear_rules_cache() {
		$this->active_rules = null;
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
	 * Determine whether the current HTTP response is HTML based on sent headers.
	 *
	 * @return bool
	 */
	private function is_html_response() {
		if ( ! function_exists( 'headers_list' ) ) {
			return true;
		}

		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'Content-Type:' ) ) {
				$value = strtolower( trim( substr( $header, 13 ) ) );
				if ( false !== strpos( $value, ';' ) ) {
					$value = trim( substr( $value, 0, strpos( $value, ';' ) ) );
				}
				return in_array( $value, array( 'text/html', 'application/xhtml+xml' ), true );
			}
		}

		return true;
	}

	/**
	 * Filter WordPress enqueued <script> tags (supports multi-tag outputs).
	 *
	 * @param string $tag    HTML script tag(s).
	 * @param string $handle Registered script handle.
	 * @param string $src    Script source URL.
	 * @return string
	 */
	public function filter_script_loader_tag( $tag, $handle, $src ) {
		if ( ! is_string( $tag ) || '' === $tag || ! $this->should_block() ) {
			return $tag;
		}

		if ( $this->is_exempt_handle( $handle ) ) {
			return $tag;
		}

		return $this->scan_html( $tag, $handle, (string) $src, false );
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
		if ( ! is_string( $html ) || '' === $html ) {
			return $html;
		}

		if ( ! $this->is_html_response() ) {
			return $html;
		}

		// Exclude obvious JSON or XML payloads when no Content-Type header was sent.
		$trimmed = ltrim( $html );
		if ( '' === $trimmed || '{' === $trimmed[0] || '[' === $trimmed[0] || 0 === stripos( $trimmed, '<?xml' ) ) {
			return $html;
		}

		$has_script = false !== stripos( $html, '<script' );
		$has_iframe = false !== stripos( $html, '<iframe' );
		$has_img    = false !== stripos( $html, '<img' );
		$has_source = false !== stripos( $html, '<source' );
		$has_link   = false !== stripos( $html, '<link' );

		if ( ! $has_script && ! $has_iframe && ! $has_img && ! $has_source && ! $has_link ) {
			return $html;
		}

		$has_iframe_rules = false;
		$has_pixel_rules  = false;
		foreach ( $this->get_active_rules() as $rule ) {
			$mt = $rule['match_type'] ?? '';
			if ( 'iframe' === $mt ) {
				$has_iframe_rules = true;
			} elseif ( 'pixel' === $mt ) {
				$has_pixel_rules = true;
			}
		}

		return $this->scan_html( $html, '', '', $has_iframe && $has_iframe_rules, ( $has_img || $has_source ) && $has_pixel_rules, $has_link );
	}

	/**
	 * Linear-time HTML-aware scanner that preserves comments and non-executable
	 * containers verbatim while rewriting matching <script>, <iframe>, <img>, and <link> elements.
	 *
	 * @param string $html             HTML string to scan.
	 * @param string $handle           Optional WordPress script handle (for script_loader_tag).
	 * @param string $enqueued_src     Optional WordPress enqueued src URL.
	 * @param bool   $process_iframes  Whether to scan and block <iframe> tags.
	 * @param bool   $process_pixels   Whether to scan and block tracking <img> pixels.
	 * @param bool   $process_links    Whether to scan and block third-party <link> resource hints.
	 * @return string
	 */
	private function scan_html( $html, $handle, $enqueued_src, $process_iframes, $process_pixels = false, $process_links = false ) {
		$len    = strlen( $html );
		$pos    = 0;
		$output = '';

		while ( $pos < $len ) {
			$lt = strpos( $html, '<', $pos );
			if ( false === $lt ) {
				$output .= substr( $html, $pos );
				break;
			}

			// Copy text before '<'.
			if ( $lt > $pos ) {
				$output .= substr( $html, $pos, $lt - $pos );
			}

			// 1. HTML comment: <!-- ... -->
			if ( 0 === substr_compare( $html, '<!--', $lt, 4 ) ) {
				$end_comment = strpos( $html, '-->', $lt + 4 );
				if ( false === $end_comment ) {
					$output .= substr( $html, $lt );
					break;
				}
				$output .= substr( $html, $lt, ( $end_comment + 3 ) - $lt );
				$pos     = $end_comment + 3;
				continue;
			}

			// 2. CDATA section: <![CDATA[ ... ]]>
			if ( 0 === substr_compare( $html, '<![CDATA[', $lt, 9, true ) ) {
				$end_cdata = strpos( $html, ']]>', $lt + 9 );
				if ( false === $end_cdata ) {
					$output .= substr( $html, $lt );
					break;
				}
				$output .= substr( $html, $lt, ( $end_cdata + 3 ) - $lt );
				$pos     = $end_cdata + 3;
				continue;
			}

			// 3. Processing instruction / HTML5 bogus comment (`<? ... >`): terminates at the next `>` per HTML5 spec.
			if ( $lt + 1 < $len && '?' === $html[ $lt + 1 ] ) {
				$end_pi = strpos( $html, '>', $lt + 2 );
				if ( false === $end_pi ) {
					$output .= substr( $html, $lt );
					break;
				}
				$output .= substr( $html, $lt, ( $end_pi + 1 ) - $lt );
				$pos     = $end_pi + 1;
				continue;
			}

			// 4. Declarations (<!DOCTYPE ...>): skip to '>'.
			if ( $lt + 1 < $len && '!' === $html[ $lt + 1 ] ) {
				$end_decl = strpos( $html, '>', $lt + 2 );
				if ( false === $end_decl ) {
					$output .= substr( $html, $lt );
					break;
				}
				$output .= substr( $html, $lt, ( $end_decl + 1 ) - $lt );
				$pos     = $end_decl + 1;
				continue;
			}

			// Read tag name if this looks like an opening tag.
			if ( ! preg_match( '/\G<([a-zA-Z][a-zA-Z0-9:-]*)(?=[\s\/>]|$)/', $html, $name_match, 0, $lt ) ) {
				$output .= '<';
				$pos     = $lt + 1;
				continue;
			}

			$tag_name = strtolower( $name_match[1] );

			// 5. Non-executable raw/inert containers: copy entire element verbatim.
			if ( in_array( $tag_name, self::SKIP_RAW_ELEMENTS, true ) ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, strlen( $name_match[1] ) );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open = $open_parsed['end_pos'];
				if ( $open_parsed['self_closing'] ) {
					$output .= substr( $html, $lt, $after_open - $lt );
					$pos     = $after_open;
					continue;
				}

				$close_pos = ( 'template' === $tag_name )
					? $this->find_matching_template_close( $html, $after_open )
					: $this->find_closing_tag( $html, $tag_name, $after_open );
				if ( null === $close_pos ) {
					$output .= substr( $html, $lt );
					break;
				}

				$output .= substr( $html, $lt, $close_pos['end_pos'] - $lt );
				$pos     = $close_pos['end_pos'];
				continue;
			}

			// 6. <script> element.
			if ( 'script' === $tag_name ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, 6 );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open = $open_parsed['end_pos'];
				$close_pos  = $this->find_closing_tag( $html, 'script', $after_open );
				if ( null === $close_pos ) {
					// Malformed unclosed <script> tag; preserve untouched.
					$output .= substr( $html, $lt, $after_open - $lt );
					$pos     = $after_open;
					continue;
				}

				$full_element = substr( $html, $lt, $close_pos['end_pos'] - $lt );
				$inner_body   = substr( $html, $after_open, $close_pos['start_pos'] - $after_open );
				$close_raw    = substr( $html, $close_pos['start_pos'], $close_pos['end_pos'] - $close_pos['start_pos'] );

				$output .= $this->process_script_element(
					$full_element,
					$open_parsed,
					$inner_body,
					$close_raw,
					$handle,
					$enqueued_src
				);
				$pos     = $close_pos['end_pos'];
				continue;
			}

			// 7. <iframe> element.
			if ( $process_iframes && 'iframe' === $tag_name ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, 6 );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open = $open_parsed['end_pos'];
				if ( $open_parsed['self_closing'] ) {
					$full_element = substr( $html, $lt, $after_open - $lt );
					$output      .= $this->process_iframe_element( $full_element, $open_parsed, '', '' );
					$pos          = $after_open;
					continue;
				}

				$close_pos = $this->find_closing_tag( $html, 'iframe', $after_open );
				if ( null === $close_pos ) {
					$full_element = substr( $html, $lt, $after_open - $lt );
					$output      .= $this->process_iframe_element( $full_element, $open_parsed, '', '' );
					$pos          = $after_open;
					continue;
				}

				$full_element = substr( $html, $lt, $close_pos['end_pos'] - $lt );
				$inner_body   = substr( $html, $after_open, $close_pos['start_pos'] - $after_open );
				$close_raw    = substr( $html, $close_pos['start_pos'], $close_pos['end_pos'] - $close_pos['start_pos'] );

				$output .= $this->process_iframe_element( $full_element, $open_parsed, $inner_body, $close_raw );
				$pos     = $close_pos['end_pos'];
				continue;
			}

			// 8. <img> tracking pixel element.
			if ( $process_pixels && 'img' === $tag_name ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, 3 );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open   = $open_parsed['end_pos'];
				$full_element = substr( $html, $lt, $after_open - $lt );
				$output      .= $this->process_img_element( $full_element, $open_parsed );
				$pos          = $after_open;
				continue;
			}

			// 8b. <source> element inside <picture> (srcset / data-srcset tracking pixels).
			if ( $process_pixels && 'source' === $tag_name ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, 6 );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open   = $open_parsed['end_pos'];
				$full_element = substr( $html, $lt, $after_open - $lt );
				$output      .= $this->process_source_element( $full_element, $open_parsed );
				$pos          = $after_open;
				continue;
			}

			// 9. <link rel="preload|prefetch|preconnect|dns-prefetch|modulepreload"> resource hint.
			if ( $process_links && 'link' === $tag_name ) {
				$open_parsed = $this->parse_opening_tag( $html, $lt, 4 );
				if ( null === $open_parsed ) {
					$output .= substr( $html, $lt );
					break;
				}
				$after_open   = $open_parsed['end_pos'];
				$full_element = substr( $html, $lt, $after_open - $lt );
				$output      .= $this->process_link_element( $full_element, $open_parsed );
				$pos          = $after_open;
				continue;
			}

			// Any other opening tag: advance past its entire opening tag so quoted attributes
			// containing literal `<script>` or `<iframe>` text are never misinterpreted as markup.
			$other_open = $this->parse_opening_tag( $html, $lt, strlen( $name_match[1] ) );
			if ( null !== $other_open ) {
				$output .= substr( $html, $lt, $other_open['end_pos'] - $lt );
				$pos     = $other_open['end_pos'];
				continue;
			}

			// Malformed unclosed opening tag: emit '<' and continue safely.
			$output .= '<';
			$pos     = $lt + 1;
		}

		return $output;
	}

	/**
	 * Quote-aware parser for an HTML opening tag starting at $start_pos (`<`).
	 *
	 * Handles double-quoted, single-quoted, unquoted, and boolean attributes,
	 * including `>` characters inside quoted attribute values.
	 *
	 * @param string $html         Full HTML string.
	 * @param int    $start_pos    Offset of `<`.
	 * @param int    $tag_name_len Length of tag name.
	 * @return array|null Parsed tag metadata or null if unclosed.
	 */
	private function parse_opening_tag( $html, $start_pos, $tag_name_len ) {
		$len          = strlen( $html );
		$cursor       = $start_pos + 1 + $tag_name_len;
		$attrs        = array();
		$attrs_by_key = array();
		$self_closing = false;

		while ( $cursor < $len ) {
			// Skip whitespace.
			while ( $cursor < $len && ctype_space( $html[ $cursor ] ) ) {
				++$cursor;
			}

			if ( $cursor >= $len ) {
				return null;
			}

			if ( '>' === $html[ $cursor ] ) {
				return array(
					'attrs'        => $attrs,
					'attrs_by_key' => $attrs_by_key,
					'end_pos'      => $cursor + 1,
					'self_closing' => $self_closing,
					'raw_open'     => substr( $html, $start_pos, ( $cursor + 1 ) - $start_pos ),
				);
			}

			if ( '/' === $html[ $cursor ] ) {
				if ( $cursor + 1 < $len && '>' === $html[ $cursor + 1 ] ) {
					$self_closing = true;
					return array(
						'attrs'        => $attrs,
						'attrs_by_key' => $attrs_by_key,
						'end_pos'      => $cursor + 2,
						'self_closing' => true,
						'raw_open'     => substr( $html, $start_pos, ( $cursor + 2 ) - $start_pos ),
					);
				}
				++$cursor;
				continue;
			}

			// Parse attribute name.
			$name_start = $cursor;
			while ( $cursor < $len && ! ctype_space( $html[ $cursor ] ) && '=' !== $html[ $cursor ] && '>' !== $html[ $cursor ] && '/' !== $html[ $cursor ] ) {
				++$cursor;
			}

			$raw_name = substr( $html, $name_start, $cursor - $name_start );
			if ( '' === $raw_name ) {
				++$cursor;
				continue;
			}
			$name_lower = strtolower( $raw_name );

			// Skip whitespace after attribute name.
			$ws_pos = $cursor;
			while ( $ws_pos < $len && ctype_space( $html[ $ws_pos ] ) ) {
				++$ws_pos;
			}

			$has_value = false;
			$value     = '';
			$quote     = '';

			if ( $ws_pos < $len && '=' === $html[ $ws_pos ] ) {
				$has_value = true;
				$cursor    = $ws_pos + 1;

				while ( $cursor < $len && ctype_space( $html[ $cursor ] ) ) {
					++$cursor;
				}

				if ( $cursor >= $len ) {
					return null;
				}

				if ( '"' === $html[ $cursor ] || "'" === $html[ $cursor ] ) {
					$quote     = $html[ $cursor ];
					$val_start = $cursor + 1;
					$close_q   = strpos( $html, $quote, $val_start );
					if ( false === $close_q ) {
						return null;
					}
					$value  = substr( $html, $val_start, $close_q - $val_start );
					$cursor = $close_q + 1;
				} else {
					$val_start = $cursor;
					while ( $cursor < $len && ! ctype_space( $html[ $cursor ] ) && '>' !== $html[ $cursor ] ) {
						++$cursor;
					}
					$value = substr( $html, $val_start, $cursor - $val_start );
				}
			} else {
				$cursor = $ws_pos;
			}

			$entry = array(
				'raw_name'  => $raw_name,
				'name'      => $name_lower,
				'has_value' => $has_value,
				'value'     => $value,
				'quote'     => $quote,
			);

			$attrs[] = $entry;
			if ( ! array_key_exists( $name_lower, $attrs_by_key ) ) {
				$attrs_by_key[ $name_lower ] = $entry;
			}
		}

		return null;
	}

	/**
	 * Find the matching closing tag (e.g. `</script>`, `</script foo="bar">`, `</script/bar>`)
	 * starting from $offset, aligned with tolerant HTML5 browser parsing.
	 *
	 * @param string $html     Full HTML string.
	 * @param string $tag_name Lowercase tag name.
	 * @param int    $offset   Starting search offset.
	 * @return array|null Array with start_pos and end_pos, or null if not found.
	 */
	private function find_closing_tag( $html, $tag_name, $offset ) {
		if ( preg_match( '/<\/' . preg_quote( $tag_name, '/' ) . '(?=[\s\/>])[^>]*>/i', $html, $match, PREG_OFFSET_CAPTURE, $offset ) ) {
			return array(
				'start_pos' => $match[0][1],
				'end_pos'   => $match[0][1] + strlen( $match[0][0] ),
			);
		}
		return null;
	}

	/**
	 * Find the matching closing `</template>` tag accounting for nested `<template>`
	 * elements and HTML comments.
	 *
	 * @param string $html   Full HTML string.
	 * @param int    $offset Search start offset (immediately after outer `<template>`).
	 * @return array|null Array with start_pos and end_pos, or null if unclosed.
	 */
	private function find_matching_template_close( $html, $offset ) {
		$len   = strlen( $html );
		$pos   = $offset;
		$depth = 1;

		while ( $pos < $len && $depth > 0 ) {
			$lt = strpos( $html, '<', $pos );
			if ( false === $lt ) {
				return null;
			}

			// Skip HTML comments inside template content.
			if ( 0 === substr_compare( $html, '<!--', $lt, 4 ) ) {
				$end_comment = strpos( $html, '-->', $lt + 4 );
				if ( false === $end_comment ) {
					return null;
				}
				$pos = $end_comment + 3;
				continue;
			}

			// Nested opening <template ...>.
			if ( preg_match( '/\G<template(?=[\s\/>]|$)/i', $html, $m, 0, $lt ) ) {
				$nested_open = $this->parse_opening_tag( $html, $lt, 8 );
				if ( null === $nested_open ) {
					return null;
				}
				if ( ! $nested_open['self_closing'] ) {
					++$depth;
				}
				$pos = $nested_open['end_pos'];
				continue;
			}

			// Closing </template ...>.
			if ( preg_match( '/\G<\/template(?=[\s\/>])[^>]*>/i', $html, $m, 0, $lt ) ) {
				--$depth;
				$end_pos = $lt + strlen( $m[0] );
				if ( 0 === $depth ) {
					return array(
						'start_pos' => $lt,
						'end_pos'   => $end_pos,
					);
				}
				$pos = $end_pos;
				continue;
			}

			$pos = $lt + 1;
		}

		return null;
	}

	/**
	 * Convert a Unicode code point into its UTF-8 string representation.
	 *
	 * @param int $code Unicode scalar value.
	 * @return string|null
	 */
	private function codepoint_to_utf8( $code ) {
		if ( $code <= 0 || $code > 0x10FFFF || ( $code >= 0xD800 && $code <= 0xDFFF ) ) {
			return null;
		}
		if ( $code < 0x80 ) {
			return chr( $code );
		}
		if ( function_exists( 'mb_chr' ) ) {
			$ch = mb_chr( $code, 'UTF-8' );
			return is_string( $ch ) ? $ch : null;
		}
		return html_entity_decode( '&#' . $code . ';', ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	}

	/**
	 * Decode HTML character references in an attribute value, including HTML5
	 * semicolon-less numeric character references (`&#98`, `&#13`, `&#x62`).
	 *
	 * @param string $value Raw HTML attribute value.
	 * @return string Decoded value.
	 */
	private function decode_attribute_value( $value ) {
		if ( ! is_string( $value ) || '' === $value ) {
			return '';
		}
		if ( false === strpos( $value, '&' ) ) {
			return $value;
		}

		// Decode numeric character references (decimal and hex, with or without trailing semicolon).
		$decoded = preg_replace_callback(
			'/&#(?:x([0-9a-fA-F]{1,6})|([0-9]{1,7}));?/i',
			function ( $m ) {
				$code = '' !== $m[1] ? hexdec( $m[1] ) : (int) $m[2];
				$utf8 = $this->codepoint_to_utf8( $code );
				return null !== $utf8 ? $utf8 : $m[0];
			},
			$value
		);
		if ( ! is_string( $decoded ) ) {
			$decoded = $value;
		}

		return html_entity_decode( $decoded, ENT_QUOTES | ENT_HTML5, 'UTF-8' );
	}

	/**
	 * Normalize a URL attribute value to browser-equivalent WHATWG/UTS#46 form for
	 * rule matching: decode HTML character references (including &#13;/&#9;/&#10;),
	 * strip ASCII tab/CR/LF, normalize authority backslashes, percent-decode host
	 * characters, normalize Unicode dot separators (U+3002, U+FF0E, U+FF61) to `.`,
	 * and lowercase the host.
	 *
	 * @param string $value Raw URL attribute value.
	 * @return string Browser-equivalent normalized URL for matching.
	 */
	private function normalize_url_for_matching( $value ) {
		$decoded = $this->decode_attribute_value( $value );
		$no_tabs = str_replace( array( "\t", "\r", "\n" ), '', $decoded );
		// WHATWG URL Standard strips all leading and trailing C0 controls (U+0000..U+001F) and space (U+0020).
		$trimmed = preg_replace( '/^[\x00-\x20]+|[\x00-\x20]+$/', '', $no_tabs );
		if ( ! is_string( $trimmed ) || '' === $trimmed ) {
			return '';
		}

		// Normalize special-scheme authority: http:/+, https:/+, or scheme-relative //{2,} (with / or \).
		if ( preg_match( '/^(https?:)[\/\\\\]+([^\/\\\\?#]+)(.*)$/i', $trimmed, $m ) || preg_match( '/^()[\/\\\\]{2,}([^\/\\\\?#]+)(.*)$/', $trimmed, $m ) ) {
			$scheme_prefix = strtolower( $m[1] );
			$authority     = $m[2];
			$rest          = $m[3];

			$userinfo = '';
			$hostport = $authority;
			$at_pos   = strrpos( $authority, '@' );
			if ( false !== $at_pos ) {
				$userinfo = substr( $authority, 0, $at_pos + 1 );
				$hostport = substr( $authority, $at_pos + 1 );
			}

			$host = $hostport;
			$port = '';
			if ( '' !== $hostport && '[' !== $hostport[0] && false !== strpos( $hostport, ':' ) ) {
				$colon_pos = strrpos( $hostport, ':' );
				$host      = substr( $hostport, 0, $colon_pos );
				$port      = substr( $hostport, $colon_pos );
			}

			// Percent-decode host characters and normalize UTS#46 Unicode dot separators to ASCII '.'.
			$norm_host = rawurldecode( $host );
			$norm_host = str_replace( array( "\xE3\x80\x82", "\xEF\xBC\x8E", "\xEF\xBD\xA1" ), '.', $norm_host );
			$norm_host = strtolower( $norm_host );

			if ( function_exists( 'idn_to_ascii' ) && preg_match( '/[^\x20-\x7E]/', $norm_host ) ) {
				$ascii = defined( 'INTL_IDNA_VARIANT_UTS46' )
					? @idn_to_ascii( $norm_host, 0, INTL_IDNA_VARIANT_UTS46 )
					: @idn_to_ascii( $norm_host );
				if ( is_string( $ascii ) && '' !== $ascii ) {
					$norm_host = strtolower( $ascii );
				}
			}

			return $scheme_prefix . '//' . $userinfo . $norm_host . $port . $rest;
		}

		return $trimmed;
	}

	/**
	 * Serialize a parsed attribute list back into an HTML attribute string.
	 *
	 * @param array $attrs Parsed attributes.
	 * @return string
	 */
	private function serialize_attributes( array $attrs ) {
		$out = '';
		foreach ( $attrs as $attr ) {
			if ( ! $attr['has_value'] ) {
				$out .= ' ' . $attr['raw_name'];
			} else {
				$q   = ( "'" === $attr['quote'] ) ? "'" : '"';
				$val = $attr['value'];
				if ( '' === $attr['quote'] ) {
					$val = esc_attr( $val );
				} elseif ( '"' === $q && false !== strpos( $val, '"' ) ) {
					$val = str_replace( '"', '&quot;', $val );
				} elseif ( "'" === $q && false !== strpos( $val, "'" ) ) {
					$val = str_replace( "'", '&#039;', $val );
				}
				$out .= ' ' . $attr['raw_name'] . '=' . $q . $val . $q;
			}
		}
		return $out;
	}

	/**
	 * Determine whether a `<script>` `type` attribute value is executable JavaScript
	 * or an ES module per the HTML5 specification.
	 *
	 * @param string $type_value Decoded `type` attribute value.
	 * @return bool
	 */
	private function is_executable_script_type( $type_value ) {
		$trimmed = strtolower( trim( (string) $type_value ) );
		if ( '' === $trimmed ) {
			return true;
		}
		if ( false !== strpos( $trimmed, ';' ) ) {
			$trimmed = trim( substr( $trimmed, 0, strpos( $trimmed, ';' ) ) );
		}
		return in_array( $trimmed, self::EXECUTABLE_SCRIPT_TYPES, true );
	}

	/**
	 * Process a single parsed <script> element.
	 *
	 * Matches against the original script body (without heuristic JS comment stripping)
	 * so regular expression literals containing `/*` or `//` can never hide a tracker.
	 * Inline scripts that legitimately mention a tracked domain in prose/comments can
	 * opt out explicitly with `data-consent-ignore="true"`.
	 *
	 * @param string $full_element Original full <script>...</script> string.
	 * @param array  $open_parsed  Parsed opening tag.
	 * @param string $inner_body   Script body content.
	 * @param string $close_raw    Original closing tag.
	 * @param string $handle       Optional WP script handle.
	 * @param string $enqueued_src Optional WP enqueued src.
	 * @return string
	 */
	private function process_script_element( $full_element, array $open_parsed, $inner_body, $close_raw, $handle, $enqueued_src ) {
		$attrs_by_key = $open_parsed['attrs_by_key'];

		if ( $this->is_exempt_script_attrs( $attrs_by_key ) ) {
			return $full_element;
		}

		// Ignore all non-executable script types (templates, JSON-LD, Handlebars, import maps, etc.).
		$original_type = '';
		if ( isset( $attrs_by_key['type'] ) ) {
			$original_type = strtolower( trim( $this->decode_attribute_value( $attrs_by_key['type']['value'] ) ) );
			if ( ! $this->is_executable_script_type( $original_type ) ) {
				return $full_element;
			}
		}

		$raw_src        = isset( $attrs_by_key['src'] ) ? $attrs_by_key['src']['value'] : '';
		$normalized_src = $this->normalize_url_for_matching( $raw_src );
		$decoded_open   = $this->decode_attribute_value( $open_parsed['raw_open'] );
		$match_source   = $enqueued_src . ' ' . $raw_src . ' ' . $normalized_src . ' ' . $decoded_open . "\n" . $inner_body;
		$matched_rule   = $this->match_script_rule( $handle, $match_source );

		if ( ! $matched_rule ) {
			return $full_element;
		}

		$new_attrs = array();
		$has_async = false;

		foreach ( $open_parsed['attrs'] as $attr ) {
			if ( 'type' === $attr['name'] ) {
				continue;
			}
			if ( 'async' === $attr['name'] ) {
				$has_async = true;
				continue;
			}
			if ( 'defer' === $attr['name'] ) {
				continue;
			}
			if ( 'src' === $attr['name'] ) {
				$clean_src   = $this->normalize_url_for_matching( $attr['value'] );
				$new_attrs[] = array(
					'raw_name'  => 'data-consent-src',
					'name'      => 'data-consent-src',
					'has_value' => true,
					'value'     => esc_attr( $clean_src ),
					'quote'     => '"',
				);
				continue;
			}
			$new_attrs[] = $attr;
		}

		$prefix_attrs = array(
			array(
				'raw_name'  => 'type',
				'name'      => 'type',
				'has_value' => true,
				'value'     => 'text/plain',
				'quote'     => '"',
			),
			array(
				'raw_name'  => 'data-consent-category',
				'name'      => 'data-consent-category',
				'has_value' => true,
				'value'     => esc_attr( $matched_rule['category'] ),
				'quote'     => '"',
			),
			array(
				'raw_name'  => 'data-consent-rule',
				'name'      => 'data-consent-rule',
				'has_value' => true,
				'value'     => esc_attr( $matched_rule['id'] ),
				'quote'     => '"',
			),
		);

		if ( 'module' === $original_type ) {
			$prefix_attrs[] = array(
				'raw_name'  => 'data-consent-original-type',
				'name'      => 'data-consent-original-type',
				'has_value' => true,
				'value'     => 'module',
				'quote'     => '"',
			);
		}
		if ( $has_async ) {
			$prefix_attrs[] = array(
				'raw_name'  => 'data-consent-async',
				'name'      => 'data-consent-async',
				'has_value' => true,
				'value'     => 'true',
				'quote'     => '"',
			);
		}

		return '<script' . $this->serialize_attributes( array_merge( $prefix_attrs, $new_attrs ) ) . '>' . $inner_body . $close_raw;
	}

	/**
	 * Process a single parsed <iframe> element, gating `src`, `srcdoc`, and common
	 * lazy-load attributes (`data-src`, `data-lazy-src`, `data-litespeed-src`, `data-orig-src`).
	 *
	 * @param string $full_element Original full <iframe>...</iframe> string.
	 * @param array  $open_parsed  Parsed opening tag.
	 * @param string $inner_body   Inner fallback HTML.
	 * @param string $close_raw    Original closing tag.
	 * @return string
	 */
	private function process_iframe_element( $full_element, array $open_parsed, $inner_body, $close_raw ) {
		$attrs_by_key = $open_parsed['attrs_by_key'];

		// Exempt only via actual opening-tag attributes.
		if ( isset( $attrs_by_key['data-consent-category'] ) || $this->has_ignore_attribute( $attrs_by_key ) ) {
			return $full_element;
		}

		$lazy_attr_names = array( 'data-src', 'data-lazy-src', 'data-litespeed-src', 'data-orig-src' );
		$src_val         = isset( $attrs_by_key['src'] ) ? $attrs_by_key['src']['value'] : '';
		$srcdoc_val      = isset( $attrs_by_key['srcdoc'] ) ? $attrs_by_key['srcdoc']['value'] : '';
		$normalized_src  = $this->normalize_url_for_matching( $src_val );
		$decoded_srcdoc  = $this->decode_attribute_value( $srcdoc_val );

		$lazy_raw_url   = '';
		$match_haystack = $src_val . "\n" . $normalized_src . "\n" . $srcdoc_val . "\n" . $decoded_srcdoc;
		foreach ( $lazy_attr_names as $lazy_attr ) {
			if ( isset( $attrs_by_key[ $lazy_attr ] ) && '' !== trim( (string) $attrs_by_key[ $lazy_attr ]['value'] ) ) {
				$lv              = (string) $attrs_by_key[ $lazy_attr ]['value'];
				$match_haystack .= "\n" . $lv . "\n" . $this->normalize_url_for_matching( $lv );
				if ( '' === $lazy_raw_url ) {
					$lazy_raw_url = $lv;
				}
			}
		}

		if ( '' === $src_val && '' === $srcdoc_val && '' === $lazy_raw_url ) {
			return $full_element;
		}

		$matched_rule = null;
		foreach ( $this->get_active_rules() as $rule ) {
			if ( 'iframe' !== ( $rule['match_type'] ?? '' ) ) {
				continue;
			}
			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $match_haystack, $token ) ) {
					$matched_rule = $rule;
					break 2;
				}
			}
		}

		if ( ! $matched_rule ) {
			return $full_element;
		}

		// Prefer a real non-blank src URL, otherwise use the lazy-loaded URL.
		$effective_src = ( '' !== $normalized_src && 'about:blank' !== strtolower( $normalized_src ) )
			? $normalized_src
			: ( '' !== $lazy_raw_url ? $this->normalize_url_for_matching( $lazy_raw_url ) : '' );

		$new_attrs         = array();
		$added_src         = false;
		$added_consent_src = false;

		foreach ( $open_parsed['attrs'] as $attr ) {
			if ( 'src' === $attr['name'] ) {
				$added_src   = true;
				$new_attrs[] = array(
					'raw_name'  => 'src',
					'name'      => 'src',
					'has_value' => true,
					'value'     => 'about:blank',
					'quote'     => '"',
				);
				if ( '' !== $effective_src && ! $added_consent_src ) {
					$added_consent_src = true;
					$new_attrs[]       = array(
						'raw_name'  => 'data-consent-src',
						'name'      => 'data-consent-src',
						'has_value' => true,
						'value'     => esc_attr( $effective_src ),
						'quote'     => '"',
					);
				}
				continue;
			}

			if ( in_array( $attr['name'], $lazy_attr_names, true ) ) {
				// Strip lazy-load source attributes so lazy-loaders cannot load the embed before consent.
				continue;
			}

			if ( 'srcdoc' === $attr['name'] ) {
				$new_attrs[] = array(
					'raw_name'  => 'data-consent-srcdoc',
					'name'      => 'data-consent-srcdoc',
					'has_value' => true,
					'value'     => $attr['value'],
					'quote'     => '"',
				);
				continue;
			}

			$new_attrs[] = $attr;
		}

		if ( ! $added_src ) {
			array_unshift(
				$new_attrs,
				array(
					'raw_name'  => 'src',
					'name'      => 'src',
					'has_value' => true,
					'value'     => 'about:blank',
					'quote'     => '"',
				)
			);
		}
		if ( '' !== $effective_src && ! $added_consent_src ) {
			$new_attrs[] = array(
				'raw_name'  => 'data-consent-src',
				'name'      => 'data-consent-src',
				'has_value' => true,
				'value'     => esc_attr( $effective_src ),
				'quote'     => '"',
			);
		}

		$new_attrs[] = array(
			'raw_name'  => 'data-consent-category',
			'name'      => 'data-consent-category',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['category'] ),
			'quote'     => '"',
		);
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-rule',
			'name'      => 'data-consent-rule',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['id'] ),
			'quote'     => '"',
		);

		$close_suffix = $open_parsed['self_closing'] ? ' />' : '>' . $inner_body . $close_raw;
		return '<iframe' . $this->serialize_attributes( $new_attrs ) . $close_suffix;
	}

	/**
	 * Normalize URLs inside an HTML5 `srcset` attribute value for rule matching,
	 * following the WHATWG srcset candidate parsing algorithm so commas inside
	 * URLs (e.g. Cloudinary transform paths) are never split erroneously.
	 *
	 * @param string $srcset Raw srcset attribute value.
	 * @return string
	 */
	private function normalize_srcset_for_matching( $srcset ) {
		if ( ! is_string( $srcset ) || '' === trim( $srcset ) ) {
			return '';
		}
		$decoded = $this->decode_attribute_value( $srcset );
		$len     = strlen( $decoded );
		$pos     = 0;
		$out     = array();

		while ( $pos < $len ) {
			// Skip leading ASCII whitespace and separating commas.
			while ( $pos < $len && ( ctype_space( $decoded[ $pos ] ) || ',' === $decoded[ $pos ] ) ) {
				++$pos;
			}
			if ( $pos >= $len ) {
				break;
			}

			// Collect URL up to ASCII whitespace (commas inside URLs are preserved).
			$url_start = $pos;
			while ( $pos < $len && ! ctype_space( $decoded[ $pos ] ) ) {
				++$pos;
			}
			$raw_url = substr( $decoded, $url_start, $pos - $url_start );
			$desc    = '';

			// Per WHATWG HTML5 srcset spec: if URL ends with ',', it terminates the candidate with no descriptor.
			if ( '' !== $raw_url && ',' === substr( $raw_url, -1 ) ) {
				$raw_url = rtrim( $raw_url, ',' );
			} else {
				// Skip whitespace before optional descriptor.
				while ( $pos < $len && ctype_space( $decoded[ $pos ] ) ) {
					++$pos;
				}
				// Collect descriptor until ',' outside parentheses or end-of-string.
				$desc_start = $pos;
				$in_parens  = 0;
				while ( $pos < $len ) {
					$ch = $decoded[ $pos ];
					if ( '(' === $ch ) {
						++$in_parens;
					} elseif ( ')' === $ch && $in_parens > 0 ) {
						--$in_parens;
					} elseif ( ',' === $ch && 0 === $in_parens ) {
						break;
					}
					++$pos;
				}
				$desc = trim( substr( $decoded, $desc_start, $pos - $desc_start ) );
				if ( $pos < $len && ',' === $decoded[ $pos ] ) {
					++$pos;
				}
			}

			$url_part = $this->normalize_url_for_matching( $raw_url );
			if ( '' !== $url_part ) {
				$out[] = '' !== $desc ? $url_part . ' ' . $desc : $url_part;
			}
		}

		return implode( ', ', $out );
	}

	/**
	 * Determine whether a normalized URL value is a lazy-loader placeholder
	 * (`""`, `data:...`, or `about:blank`).
	 *
	 * @param string $normalized_url Normalized URL string.
	 * @return bool
	 */
	private function is_placeholder_url( $normalized_url ) {
		return '' === $normalized_url
			|| 0 === stripos( $normalized_url, 'data:' )
			|| 'about:blank' === strtolower( $normalized_url );
	}

	/**
	 * Process a single parsed <img> element to gate matching tracking pixels
	 * across `src`, `srcset`, and common lazy-load attributes.
	 *
	 * @param string $full_element Original <img ...> tag.
	 * @param array  $open_parsed  Parsed opening tag.
	 * @return string
	 */
	private function process_img_element( $full_element, array $open_parsed ) {
		$attrs_by_key = $open_parsed['attrs_by_key'];

		if ( isset( $attrs_by_key['data-consent-category'] ) || $this->has_ignore_attribute( $attrs_by_key ) ) {
			return $full_element;
		}

		$lazy_src_attrs    = array( 'data-src', 'data-lazy-src', 'data-litespeed-src', 'data-orig-src' );
		$srcset_attr_names = array( 'srcset', 'data-srcset', 'data-lazy-srcset', 'data-litespeed-srcset' );

		$src_val        = isset( $attrs_by_key['src'] ) ? (string) $attrs_by_key['src']['value'] : '';
		$normalized_src = $this->normalize_url_for_matching( $src_val );
		$lazy_raw_url   = '';
		$raw_srcset     = '';
		$match_haystack = $src_val . "\n" . $normalized_src;

		foreach ( $lazy_src_attrs as $lazy_attr ) {
			if ( isset( $attrs_by_key[ $lazy_attr ] ) && '' !== trim( (string) $attrs_by_key[ $lazy_attr ]['value'] ) ) {
				$lv              = (string) $attrs_by_key[ $lazy_attr ]['value'];
				$match_haystack .= "\n" . $lv . "\n" . $this->normalize_url_for_matching( $lv );
				if ( '' === $lazy_raw_url ) {
					$lazy_raw_url = $lv;
				}
			}
		}

		foreach ( $srcset_attr_names as $ss_attr ) {
			if ( isset( $attrs_by_key[ $ss_attr ] ) && '' !== trim( (string) $attrs_by_key[ $ss_attr ]['value'] ) ) {
				$sv              = (string) $attrs_by_key[ $ss_attr ]['value'];
				$sv_norm         = $this->normalize_srcset_for_matching( $sv );
				$match_haystack .= "\n" . $sv . "\n" . $sv_norm;
				if ( '' === $raw_srcset && ! $this->is_placeholder_url( $sv_norm ) ) {
					$raw_srcset = $sv;
				}
			}
		}

		if ( '' === $src_val && '' === $lazy_raw_url && '' === $raw_srcset ) {
			return $full_element;
		}

		$matched_rule = null;
		foreach ( $this->get_active_rules() as $rule ) {
			if ( 'pixel' !== ( $rule['match_type'] ?? '' ) ) {
				continue;
			}
			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $match_haystack, $token ) ) {
					$matched_rule = $rule;
					break 2;
				}
			}
		}

		if ( ! $matched_rule ) {
			return $full_element;
		}

		$effective_src    = ! $this->is_placeholder_url( $normalized_src )
			? $normalized_src
			: ( '' !== $lazy_raw_url ? $this->normalize_url_for_matching( $lazy_raw_url ) : '' );
		$effective_srcset = '' !== $raw_srcset ? $this->normalize_srcset_for_matching( $raw_srcset ) : '';
		$blank_gif        = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
		$new_attrs        = array();
		$added_src        = false;

		foreach ( $open_parsed['attrs'] as $attr ) {
			if ( 'src' === $attr['name'] ) {
				$added_src   = true;
				$new_attrs[] = array(
					'raw_name'  => 'src',
					'name'      => 'src',
					'has_value' => true,
					'value'     => $blank_gif,
					'quote'     => '"',
				);
				continue;
			}
			if ( in_array( $attr['name'], $lazy_src_attrs, true ) || in_array( $attr['name'], $srcset_attr_names, true ) ) {
				continue;
			}
			$new_attrs[] = $attr;
		}

		if ( ! $added_src ) {
			array_unshift(
				$new_attrs,
				array(
					'raw_name'  => 'src',
					'name'      => 'src',
					'has_value' => true,
					'value'     => $blank_gif,
					'quote'     => '"',
				)
			);
		}

		if ( '' !== $effective_src ) {
			$new_attrs[] = array(
				'raw_name'  => 'data-consent-src',
				'name'      => 'data-consent-src',
				'has_value' => true,
				'value'     => esc_attr( $effective_src ),
				'quote'     => '"',
			);
		}
		if ( '' !== $effective_srcset ) {
			$new_attrs[] = array(
				'raw_name'  => 'data-consent-srcset',
				'name'      => 'data-consent-srcset',
				'has_value' => true,
				'value'     => esc_attr( $effective_srcset ),
				'quote'     => '"',
			);
		}
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-category',
			'name'      => 'data-consent-category',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['category'] ),
			'quote'     => '"',
		);
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-rule',
			'name'      => 'data-consent-rule',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['id'] ),
			'quote'     => '"',
		);

		$close_suffix = $open_parsed['self_closing'] ? ' />' : '>';
		return '<img' . $this->serialize_attributes( $new_attrs ) . $close_suffix;
	}

	/**
	 * Process a single parsed <source> element (e.g. inside <picture>) to gate
	 * matching tracking pixel `srcset` / `data-srcset` / `src` attributes.
	 *
	 * @param string $full_element Original <source ...> tag.
	 * @param array  $open_parsed  Parsed opening tag.
	 * @return string
	 */
	private function process_source_element( $full_element, array $open_parsed ) {
		$attrs_by_key = $open_parsed['attrs_by_key'];

		if ( isset( $attrs_by_key['data-consent-category'] ) || $this->has_ignore_attribute( $attrs_by_key ) ) {
			return $full_element;
		}

		$lazy_src_attrs    = array( 'data-src', 'data-lazy-src', 'data-litespeed-src', 'data-orig-src' );
		$srcset_attr_names = array( 'srcset', 'data-srcset', 'data-lazy-srcset', 'data-litespeed-srcset' );

		$src_val        = isset( $attrs_by_key['src'] ) ? (string) $attrs_by_key['src']['value'] : '';
		$normalized_src = $this->normalize_url_for_matching( $src_val );
		$lazy_raw_url   = '';
		$raw_srcset     = '';
		$match_haystack = $src_val . "\n" . $normalized_src;

		foreach ( $lazy_src_attrs as $lazy_attr ) {
			if ( isset( $attrs_by_key[ $lazy_attr ] ) && '' !== trim( (string) $attrs_by_key[ $lazy_attr ]['value'] ) ) {
				$lv              = (string) $attrs_by_key[ $lazy_attr ]['value'];
				$match_haystack .= "\n" . $lv . "\n" . $this->normalize_url_for_matching( $lv );
				if ( '' === $lazy_raw_url ) {
					$lazy_raw_url = $lv;
				}
			}
		}

		foreach ( $srcset_attr_names as $ss_attr ) {
			if ( isset( $attrs_by_key[ $ss_attr ] ) && '' !== trim( (string) $attrs_by_key[ $ss_attr ]['value'] ) ) {
				$sv              = (string) $attrs_by_key[ $ss_attr ]['value'];
				$sv_norm         = $this->normalize_srcset_for_matching( $sv );
				$match_haystack .= "\n" . $sv . "\n" . $sv_norm;
				if ( '' === $raw_srcset && ! $this->is_placeholder_url( $sv_norm ) ) {
					$raw_srcset = $sv;
				}
			}
		}

		if ( '' === $src_val && '' === $lazy_raw_url && '' === $raw_srcset ) {
			return $full_element;
		}

		$matched_rule = null;
		foreach ( $this->get_active_rules() as $rule ) {
			if ( 'pixel' !== ( $rule['match_type'] ?? '' ) ) {
				continue;
			}
			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $match_haystack, $token ) ) {
					$matched_rule = $rule;
					break 2;
				}
			}
		}

		if ( ! $matched_rule ) {
			return $full_element;
		}

		$effective_src    = ! $this->is_placeholder_url( $normalized_src )
			? $normalized_src
			: ( '' !== $lazy_raw_url ? $this->normalize_url_for_matching( $lazy_raw_url ) : '' );
		$effective_srcset = '' !== $raw_srcset ? $this->normalize_srcset_for_matching( $raw_srcset ) : '';
		$new_attrs        = array();

		foreach ( $open_parsed['attrs'] as $attr ) {
			if ( 'src' === $attr['name'] || in_array( $attr['name'], $lazy_src_attrs, true ) || in_array( $attr['name'], $srcset_attr_names, true ) ) {
				continue;
			}
			$new_attrs[] = $attr;
		}

		if ( '' !== $effective_src ) {
			$new_attrs[] = array(
				'raw_name'  => 'data-consent-src',
				'name'      => 'data-consent-src',
				'has_value' => true,
				'value'     => esc_attr( $effective_src ),
				'quote'     => '"',
			);
		}
		if ( '' !== $effective_srcset ) {
			$new_attrs[] = array(
				'raw_name'  => 'data-consent-srcset',
				'name'      => 'data-consent-srcset',
				'has_value' => true,
				'value'     => esc_attr( $effective_srcset ),
				'quote'     => '"',
			);
		}
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-category',
			'name'      => 'data-consent-category',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['category'] ),
			'quote'     => '"',
		);
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-rule',
			'name'      => 'data-consent-rule',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['id'] ),
			'quote'     => '"',
		);

		$close_suffix = $open_parsed['self_closing'] ? ' />' : '>';
		return '<source' . $this->serialize_attributes( $new_attrs ) . $close_suffix;
	}

	/**
	 * Extract the lowercase hostname from a normalized HTTP(S) or scheme-relative URL.
	 *
	 * @param string $normalized_url Normalized URL string.
	 * @return string Lowercase hostname or empty string.
	 */
	private function extract_host_from_url( $normalized_url ) {
		if ( ! is_string( $normalized_url ) || '' === $normalized_url ) {
			return '';
		}
		if ( preg_match( '/^(?:https?:)?\/\/(?:[^\/?#]*@)?(\[[^\]]+\]|[^\/?#:]+)/i', $normalized_url, $m ) ) {
			return strtolower( trim( $m[1], '.' ) );
		}
		return '';
	}

	/**
	 * Extract the hostname portion of a rule token (e.g. `googletagmanager.com/gtm.js`
	 * -> `googletagmanager.com`) for matching origin-only `preconnect`/`dns-prefetch` hints.
	 *
	 * Ignores non-host inline JS tokens (`fbq(`, `_hjSettings`) and bare script/asset
	 * filenames (`tracker.js`).
	 *
	 * @param string $token Raw rule pattern token.
	 * @return array{host: string, has_path: bool}
	 */
	private function extract_rule_token_host( $token ) {
		$clean = trim( (string) $token );
		if ( '' === $clean || false === strpos( $clean, '.' ) || preg_match( '/[\s\(\)\[\]{}\'"<>\\\\;]/', $clean ) ) {
			return array(
				'host'     => '',
				'has_path' => false,
			);
		}

		$without_scheme = preg_replace( '/^(?:https?:)?\/\//i', '', $clean );
		if ( ! is_string( $without_scheme ) || '' === $without_scheme ) {
			return array(
				'host'     => '',
				'has_path' => false,
			);
		}

		$has_path  = false !== strpbrk( $without_scheme, '/?#' );
		$parts     = preg_split( '/[\/?#]/', $without_scheme, 2 );
		$authority = isset( $parts[0] ) ? $parts[0] : '';

		$at_pos = strrpos( $authority, '@' );
		if ( false !== $at_pos ) {
			$authority = substr( $authority, $at_pos + 1 );
		}
		if ( '' !== $authority && '[' !== $authority[0] && false !== strpos( $authority, ':' ) ) {
			$authority = substr( $authority, 0, strrpos( $authority, ':' ) );
		}

		$host = strtolower( trim( $authority, '.' ) );
		if ( '' === $host || ! preg_match( '/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/', $host ) ) {
			return array(
				'host'     => '',
				'has_path' => false,
			);
		}

		$labels = explode( '.', $host );
		$tld    = $labels[ count( $labels ) - 1 ];
		if ( ( ! preg_match( '/^[a-z]{2,}$/', $tld ) && 0 !== strpos( $tld, 'xn--' ) ) || in_array( $tld, self::NON_HOST_FILE_EXTENSIONS, true ) ) {
			return array(
				'host'     => '',
				'has_path' => false,
			);
		}

		return array(
			'host'     => $host,
			'has_path' => $has_path,
		);
	}

	/**
	 * Process a single parsed <link> resource hint (`preload`, `prefetch`, `preconnect`,
	 * `dns-prefetch`, `modulepreload`) so third-party trackers are not contacted early.
	 *
	 * @param string $full_element Original <link ...> tag.
	 * @param array  $open_parsed  Parsed opening tag.
	 * @return string
	 */
	private function process_link_element( $full_element, array $open_parsed ) {
		$attrs_by_key = $open_parsed['attrs_by_key'];

		if ( isset( $attrs_by_key['data-consent-category'] ) || $this->has_ignore_attribute( $attrs_by_key ) ) {
			return $full_element;
		}

		if ( ! isset( $attrs_by_key['rel'], $attrs_by_key['href'] ) ) {
			return $full_element;
		}

		$rel_raw        = strtolower( trim( $this->decode_attribute_value( $attrs_by_key['rel']['value'] ) ) );
		$rel_tokens     = preg_split( '/\s+/', $rel_raw );
		$hint_rels      = array( 'preload', 'prefetch', 'preconnect', 'dns-prefetch', 'modulepreload' );
		$is_hint_rel    = false;
		$is_origin_hint = false;
		if ( is_array( $rel_tokens ) ) {
			foreach ( $rel_tokens as $rt ) {
				if ( in_array( $rt, $hint_rels, true ) ) {
					$is_hint_rel = true;
				}
				if ( 'preconnect' === $rt || 'dns-prefetch' === $rt ) {
					$is_origin_hint = true;
				}
			}
		}
		if ( ! $is_hint_rel ) {
			return $full_element;
		}

		$href_val        = (string) $attrs_by_key['href']['value'];
		$normalized_href = $this->normalize_url_for_matching( $href_val );
		if ( '' === $normalized_href ) {
			return $full_element;
		}

		$haystack     = $href_val . "\n" . $normalized_href;
		$matched_rule = null;
		foreach ( $this->get_active_rules() as $rule ) {
			$mt = $rule['match_type'] ?? 'src_or_inline';
			if ( 'handle' === $mt ) {
				continue;
			}
			foreach ( $rule['tokens'] as $token ) {
				if ( false !== stripos( $haystack, $token ) ) {
					$matched_rule = $rule;
					break 2;
				}
			}
		}

		// For origin-only `preconnect` and `dns-prefetch` hints, match the hint host
		// against the host extracted from path-qualified rule tokens (skipping generic hosts).
		if ( ! $matched_rule && $is_origin_hint ) {
			$link_host = $this->extract_host_from_url( $normalized_href );
			if ( '' !== $link_host ) {
				/**
				 * Filter generic multi-purpose hosts excluded from path-qualified
				 * `preconnect` / `dns-prefetch` host matching.
				 *
				 * @param string[] $hosts Lowercase generic hostnames.
				 */
				$generic_hosts = apply_filters( 'consent_guard_generic_preconnect_hosts', self::GENERIC_MULTI_PURPOSE_HOSTS );
				$generic_hosts = is_array( $generic_hosts ) ? array_map( 'strtolower', $generic_hosts ) : self::GENERIC_MULTI_PURPOSE_HOSTS;

				foreach ( $this->get_active_rules() as $rule ) {
					$mt = $rule['match_type'] ?? 'src_or_inline';
					if ( 'handle' === $mt ) {
						continue;
					}
					foreach ( $rule['tokens'] as $token ) {
						$parsed_tok = $this->extract_rule_token_host( $token );
						$tok_host   = $parsed_tok['host'];
						if ( '' === $tok_host ) {
							continue;
						}
						if ( $parsed_tok['has_path'] && in_array( $tok_host, $generic_hosts, true ) ) {
							continue;
						}
						if (
							$link_host === $tok_host
							|| ( strlen( $link_host ) > strlen( $tok_host ) && substr( $link_host, -strlen( $tok_host ) - 1 ) === '.' . $tok_host )
						) {
							$matched_rule = $rule;
							break 2;
						}
					}
				}
			}
		}

		if ( ! $matched_rule ) {
			return $full_element;
		}

		$new_attrs = array();
		foreach ( $open_parsed['attrs'] as $attr ) {
			if ( 'rel' === $attr['name'] ) {
				$new_attrs[] = array(
					'raw_name'  => 'data-consent-rel',
					'name'      => 'data-consent-rel',
					'has_value' => true,
					'value'     => esc_attr( $this->decode_attribute_value( $attr['value'] ) ),
					'quote'     => '"',
				);
				continue;
			}
			if ( 'href' === $attr['name'] ) {
				$new_attrs[] = array(
					'raw_name'  => 'data-consent-href',
					'name'      => 'data-consent-href',
					'has_value' => true,
					'value'     => esc_attr( $normalized_href ),
					'quote'     => '"',
				);
				continue;
			}
			$new_attrs[] = $attr;
		}

		$new_attrs[] = array(
			'raw_name'  => 'data-consent-category',
			'name'      => 'data-consent-category',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['category'] ),
			'quote'     => '"',
		);
		$new_attrs[] = array(
			'raw_name'  => 'data-consent-rule',
			'name'      => 'data-consent-rule',
			'has_value' => true,
			'value'     => esc_attr( $matched_rule['id'] ),
			'quote'     => '"',
		);

		$close_suffix = $open_parsed['self_closing'] ? ' />' : '>';
		return '<link' . $this->serialize_attributes( $new_attrs ) . $close_suffix;
	}

	/**
	 * Check if a WordPress script handle is exempt from blocking.
	 *
	 * @param string $handle Script handle.
	 * @return bool
	 */
	private function is_exempt_handle( $handle ) {
		if ( ! is_string( $handle ) || '' === $handle ) {
			return false;
		}
		return in_array( $handle, array( 'consent-guard-frontend', 'wp-consent-api' ), true );
	}

	/**
	 * Check whether an opening tag has an active `data-consent-ignore` attribute.
	 *
	 * @param array $attrs_by_key Parsed opening-tag attributes keyed by lowercase name.
	 * @return bool
	 */
	private function has_ignore_attribute( array $attrs_by_key ) {
		if ( ! isset( $attrs_by_key['data-consent-ignore'] ) ) {
			return false;
		}
		$attr = $attrs_by_key['data-consent-ignore'];
		if ( ! $attr['has_value'] ) {
			return true;
		}
		$val = strtolower( trim( $attr['value'] ) );
		return ! in_array( $val, array( 'false', '0', 'no' ), true );
	}

	/**
	 * Check whether a <script> opening tag's attributes mark it as exempt.
	 *
	 * Inspects opening-tag attributes ONLY (never script body text).
	 *
	 * @param array $attrs_by_key Parsed opening-tag attributes keyed by lowercase name.
	 * @return bool
	 */
	private function is_exempt_script_attrs( array $attrs_by_key ) {
		if ( $this->has_ignore_attribute( $attrs_by_key ) ) {
			return true;
		}

		if ( isset( $attrs_by_key['data-consent-category'] ) ) {
			return true;
		}

		if ( isset( $attrs_by_key['id'] ) ) {
			$id = strtolower( trim( $attrs_by_key['id']['value'] ) );
			if ( in_array( $id, array( 'consent-guard-gcm-default', 'consent-guard-frontend', 'consent-guard-frontend-js' ), true ) ) {
				return true;
			}
		}

		if ( isset( $attrs_by_key['src'] ) ) {
			$src = $attrs_by_key['src']['value'];
			if ( false !== stripos( $src, 'consent-guard/assets/js/frontend.js' ) ) {
				return true;
			}
			if ( defined( 'CONSENT_GUARD_URL' ) && false !== stripos( $src, CONSENT_GUARD_URL . 'assets/js/frontend.js' ) ) {
				return true;
			}
			if ( defined( 'CONSENT_GUARD_PATH' ) ) {
				$plugin_dir = basename( rtrim( CONSENT_GUARD_PATH, '/\\' ) );
				if ( '' !== $plugin_dir && false !== stripos( $src, $plugin_dir . '/assets/js/frontend.js' ) ) {
					return true;
				}
			}
		}

		return false;
	}

	/**
	 * Match a handle or script content/attributes against active rules.
	 *
	 * @param string $handle   Script handle.
	 * @param string $haystack Tag + inline content.
	 * @return array|null
	 */
	private function match_script_rule( $handle, $haystack ) {
		foreach ( $this->get_active_rules() as $rule ) {
			$type = $rule['match_type'] ?? 'src_or_inline';

			if ( 'iframe' === $type || 'pixel' === $type ) {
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
}
