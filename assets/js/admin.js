/**
 * ConsentGuard Admin UI interactions:
 * - WP Color Picker initialization + Live Banner Preview
 * - Dynamic Script Blocking rule row manager
 */
(function ($) {
	'use strict';

	function applyPreviewColor(role, color) {
		var $preview = $('#cg-live-preview');
		if (!$preview.length || !color) {
			return;
		}
		if (role === 'bg') {
			$preview.css('background-color', color);
		} else if (role === 'text') {
			$preview.css('color', color);
		} else if (role === 'accent') {
			$('#cg-prev-link').css('color', color);
		} else if (role === 'primary-bg') {
			$('#cg-prev-accept, #cg-prev-reject').css('background-color', color);
		} else if (role === 'primary-text') {
			$('#cg-prev-accept, #cg-prev-reject').css('color', color);
		} else if (role === 'secondary-bg') {
			$('#cg-prev-customize').css('background-color', color);
		} else if (role === 'secondary-text') {
			$('#cg-prev-customize').css('color', color);
		}
	}

	function applyPreviewPosition(position) {
		var $stage = $('#cg-preview-stage');
		if (!$stage.length || !position) {
			return;
		}
		$stage
			.removeClass('cg-stage-bottom-bar cg-stage-top-bar cg-stage-bottom-left cg-stage-bottom-right cg-stage-center-modal')
			.addClass('cg-stage-' + position);
	}

	$(function () {
		// Initialize color pickers with live preview binding.
		$('.cg-color-field').each(function () {
			var $input = $(this);
			var role = $input.data('preview');
			$input.wpColorPicker({
				change: function (event, ui) {
					applyPreviewColor(role, ui.color.toString());
				},
				clear: function () {
					applyPreviewColor(role, $input.val());
				}
			});
			$input.on('input change', function () {
				applyPreviewColor(role, $(this).val());
			});
		});

		// Live Banner Position preview update.
		var $posSelect = $('#cg-banner-pos');
		if ($posSelect.length) {
			applyPreviewPosition($posSelect.val());
			$posSelect.on('change input', function () {
				applyPreviewPosition($(this).val());
			});
		}

		// Live text updates for banner preview.
		$('[data-preview-text]').on('input', function () {
			var targetId = $(this).data('preview-text');
			$('#' + targetId).text($(this).val());
		});

		// Live border-radius update.
		$('[data-preview="radius"]').on('input', function () {
			var val = parseInt($(this).val(), 10);
			if (!isNaN(val)) {
				$('#cg-live-preview').css('border-radius', Math.max(0, Math.min(32, val)) + 'px');
			}
		});

		// Dynamic Script Rules table: add & delete rows safely via DOM builders.
		var $tbody = $('#cg-rules-tbody');
		var i18n = (window.consentGuardAdmin && window.consentGuardAdmin.i18n) || {};
		var ruleCounter = 0;

		$('#cg-add-rule-btn').on('click', function () {
			var optName = String($tbody.data('opt-name') || 'consent_guard_settings').replace(/[^a-zA-Z0-9_-]/g, '');
			var idx = String(Date.now()) + String(++ruleCounter);
			var prefix = optName + '[script_rules][' + idx + ']';

			var $tr = $('<tr>');

			var $tdActive = $('<td>').append(
				$('<input>', { type: 'hidden', name: prefix + '[id]', value: 'custom-' + idx }),
				$('<input>', { type: 'checkbox', name: prefix + '[enabled]', value: '1', checked: true })
			);

			var $tdName = $('<td>').append(
				$('<input>', {
					type: 'text',
					'class': 'regular-text',
					css: { width: '100%' },
					placeholder: i18n.namePlaceholder || 'e.g. Intercom',
					name: prefix + '[name]',
					value: ''
				})
			);

			var $tdPattern = $('<td>').append(
				$('<input>', {
					type: 'text',
					'class': 'regular-text code',
					css: { width: '100%' },
					placeholder: i18n.patternPlaceholder || 'widget.intercom.io',
					name: prefix + '[pattern]',
					value: ''
				})
			);

			var $typeSelect = $('<select>', { name: prefix + '[match_type]', css: { width: '100%' } }).append(
				$('<option>', { value: 'src_or_inline', text: i18n.typeSrcOrInline || 'Script URL / Inline' }),
				$('<option>', { value: 'handle', text: i18n.typeHandle || 'WP Script Handle' }),
				$('<option>', { value: 'iframe', text: i18n.typeIframe || 'Iframe Embed URL' }),
				$('<option>', { value: 'pixel', text: i18n.typePixel || 'Image Tracking Pixel' })
			);
			var $tdType = $('<td>').append($typeSelect);

			var $catSelect = $('<select>', { name: prefix + '[category]', css: { width: '100%' } }).append(
				$('<option>', { value: 'preferences', text: i18n.catPreferences || 'Preferences' }),
				$('<option>', { value: 'analytics', text: i18n.catAnalytics || 'Analytics', selected: true }),
				$('<option>', { value: 'marketing', text: i18n.catMarketing || 'Marketing' })
			);
			var $tdCat = $('<td>').append($catSelect);

			var $tdRemove = $('<td>').append(
				$('<button>', {
					type: 'button',
					'class': 'button button-link-delete cg-remove-rule',
					text: i18n.delete || 'Delete'
				})
			);

			$tr.append($tdActive, $tdName, $tdPattern, $tdType, $tdCat, $tdRemove);
			$tbody.append($tr);
		});

		$tbody.on('click', '.cg-remove-rule', function () {
			$(this).closest('tr').remove();
		});
	});
})(jQuery);
