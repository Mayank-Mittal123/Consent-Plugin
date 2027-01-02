/**
 * ConsentGuard Frontend Engine
 * - Manages GDPR / CCPA consent cookies & UI with strict state validation
 * - Enforces Global Privacy Control (GPC) consistently and persists/audits GPC opt-out transitions
 * - Centralizes ordered script execution queue with in-flight dependency tracking & revocation cancellation
 * - Synchronizes consent changes & withdrawals across open browser tabs (BroadcastChannel, storage, focus, visibility)
 * - Unblocks gated <script> (classic, module, async, defer, nomodule, CSP nonce) and <iframe> (src & srcdoc) elements
 * - Syncs Google Consent Mode v2 (gtag / dataLayer) and WP Consent API (wp_set_consent)
 * - Records privacy-minimized, idempotent consent choices to the REST audit log with bounded retries
 */
(function () {
	'use strict';

	var cfg = window.consentGuardConfig || {};
	var CATEGORIES = ['necessary', 'preferences', 'analytics', 'marketing'];
	var OPTIONAL_CATEGORIES = ['preferences', 'analytics', 'marketing'];
	var VALID_ACTIONS = ['accept_all', 'reject_all', 'custom', 'do_not_sell', 'gpc_opt_out', 'withdraw'];
	var CONSENT_ID_REGEX = /^[a-zA-Z0-9_-]{8,64}$/;
	var SYNC_STORAGE_KEY = 'consent_guard_sync_evt';
	var BLANK_PIXEL_GIF = 'data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7';
	var wpConsentTypeDefined = false;
	var wpConsentApiPendingSync = false;
	var wpConsentApiLateListenerBound = false;

	var state = {
		id: '',
		version: cfg.consentVersion || '1.0',
		categories: normalizeCategories(cfg.defaults || {}),
		timestamp: 0,
		action: '',
		hasExplicitConsent: false
	};

	// Centralized ordered script execution scheduler state.
	var orderedQueue = [];
	var pendingExternalJobs = [];
	var failedExternalJobs = [];
	var failedDependencyScopes = {};
	var schedulerRunning = false;

	// Track provider disable/revocation flags created by ConsentGuard so re-grant restores them.
	var pluginDisabledGaFlags = {};
	var externalProviderOptOuts = {};
	var pluginRevokedProviders = {
		clarity: false,
		fbq: false,
		ttq: false,
		pintrk: false,
		uetq: false,
		rdt: false
	};

	var sessionGrantedCategories = {};
	var lastFocusedElement = null;
	var bannerLastFocusedElement = null;
	var mutationObserver = null;
	var rescanScheduled = false;
	var syncChannel = null;
	var tabInstanceId = generateRandomId('tab');
	var consentCallbacks = [];

	function getSyncStorageKey() {
		return 'cg_sync_' + (cfg.cookieName || 'consent_guard_consent') + '_' + getCookiePath();
	}

	function hasOwn(obj, key) {
		return !!obj && Object.prototype.hasOwnProperty.call(obj, key);
	}

	function isValidCategory(cat) {
		return typeof cat === 'string' && CATEGORIES.indexOf(cat) !== -1;
	}

	function isGpcActive() {
		return !!(cfg.respectGpc && navigator && navigator.globalPrivacyControl === true);
	}

	function hasCategoryConsent(categories, cat) {
		if (!isValidCategory(cat) || !categories || typeof categories !== 'object') {
			return false;
		}
		if (cat === 'necessary') {
			return true;
		}
		if (cat === 'marketing' && isGpcActive()) {
			return false;
		}
		return hasOwn(categories, cat) && categories[cat] === true;
	}

	function normalizeCategories(input) {
		var src = (input && typeof input === 'object' && !Array.isArray(input)) ? input : {};
		var normalized = {
			necessary: true,
			preferences: hasOwn(src, 'preferences') && src.preferences === true,
			analytics: hasOwn(src, 'analytics') && src.analytics === true,
			marketing: hasOwn(src, 'marketing') && src.marketing === true
		};
		if (isGpcActive()) {
			normalized.marketing = false;
		}
		return normalized;
	}

	function categoriesEqual(a, b) {
		if (!a || !b) {
			return false;
		}
		return (
			a.necessary === b.necessary &&
			a.preferences === b.preferences &&
			a.analytics === b.analytics &&
			a.marketing === b.marketing
		);
	}

	function parseValidSavedConsent(saved) {
		if (!saved || typeof saved !== 'object' || Array.isArray(saved)) {
			return null;
		}
		if (typeof saved.id !== 'string' || !CONSENT_ID_REGEX.test(saved.id)) {
			return null;
		}
		var expectedVersion = typeof cfg.consentVersion === 'string' && cfg.consentVersion ? cfg.consentVersion : '1.0';
		if (typeof saved.version !== 'string' || saved.version !== expectedVersion) {
			return null;
		}
		if (
			typeof saved.timestamp !== 'number' ||
			!isFinite(saved.timestamp) ||
			Math.floor(saved.timestamp) !== saved.timestamp ||
			saved.timestamp <= 0
		) {
			return null;
		}
		var nowSec = Math.floor(Date.now() / 1000);
		var maxAgeSec = (cfg.cookieExpiryDays || 180) * 86400;
		var skewSec = (typeof cfg.clockSkewSeconds === 'number' && cfg.clockSkewSeconds >= 0) ? cfg.clockSkewSeconds : 86400;
		if (saved.timestamp > nowSec + skewSec || (nowSec - saved.timestamp) > maxAgeSec) {
			return null;
		}
		var cats = saved.categories;
		if (!cats || typeof cats !== 'object' || Array.isArray(cats)) {
			return null;
		}
		if (
			!hasOwn(cats, 'necessary') || cats.necessary !== true ||
			!hasOwn(cats, 'preferences') || typeof cats.preferences !== 'boolean' ||
			!hasOwn(cats, 'analytics') || typeof cats.analytics !== 'boolean' ||
			!hasOwn(cats, 'marketing') || typeof cats.marketing !== 'boolean'
		) {
			return null;
		}

		var action = (typeof saved.action === 'string' && VALID_ACTIONS.indexOf(saved.action) !== -1) ? saved.action : 'custom';

		return {
			id: saved.id,
			version: saved.version,
			action: action,
			timestamp: saved.timestamp,
			rawMarketing: cats.marketing,
			categories: normalizeCategories(cats)
		};
	}

	function resolveConsistentAction(requestedAction, normalizedCategories) {
		var action = VALID_ACTIONS.indexOf(requestedAction) !== -1 ? requestedAction : 'custom';

		if (action === 'accept_all') {
			if (!normalizedCategories.preferences || !normalizedCategories.analytics || !normalizedCategories.marketing) {
				return 'custom';
			}
		} else if (action === 'reject_all') {
			if (normalizedCategories.preferences || normalizedCategories.analytics || normalizedCategories.marketing) {
				return 'custom';
			}
		} else if (action === 'do_not_sell' || action === 'gpc_opt_out') {
			if (normalizedCategories.marketing) {
				return 'custom';
			}
		} else if (action === 'withdraw') {
			if (normalizedCategories.preferences && normalizedCategories.analytics && normalizedCategories.marketing) {
				return 'custom';
			}
		}

		return action;
	}

	function generateRandomId(prefix) {
		var rand = '';
		if (window.crypto && window.crypto.getRandomValues) {
			var arr = new Uint8Array(8);
			window.crypto.getRandomValues(arr);
			for (var i = 0; i < arr.length; i++) {
				rand += arr[i].toString(16).padStart(2, '0');
			}
		} else {
			rand = Math.random().toString(36).substring(2, 12) + Math.random().toString(36).substring(2, 8);
		}
		return prefix + '_' + Date.now().toString(36) + '_' + rand;
	}

	function generateConsentId() {
		return generateRandomId('cg');
	}

	function generateEventId() {
		return generateRandomId('evt');
	}

	function readCookie(name) {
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

	function getCookiePath() {
		if (typeof cfg.cookiePath === 'string' && cfg.cookiePath.length > 0 && cfg.cookiePath.charAt(0) === '/') {
			return cfg.cookiePath;
		}
		return '/';
	}

	function writeCookie(name, payload, days) {
		var expires = new Date(Date.now() + (days || 180) * 86400000).toUTCString();
		var value = encodeURIComponent(JSON.stringify(payload));
		var secure = window.location.protocol === 'https:' ? '; Secure' : '';
		document.cookie = name + '=' + value + '; expires=' + expires + '; path=' + getCookiePath() + '; SameSite=Lax' + secure;
	}

	function getSanitizedPageUrl() {
		try {
			var parsed = new URL(window.location.href);
			if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
				return '';
			}
			return (parsed.origin + parsed.pathname).slice(0, 500);
		} catch (e) {
			var href = (window.location && window.location.href) ? String(window.location.href) : '';
			return href.split('#')[0].split('?')[0].slice(0, 500);
		}
	}

	function expireCookieEverywhere(cookieName) {
		var paths = ['/'];
		var cookiePath = getCookiePath();
		if (cookiePath !== '/') {
			paths.push(cookiePath);
		}
		if (window.location && window.location.pathname && paths.indexOf(window.location.pathname) === -1) {
			paths.push(window.location.pathname);
		}

		var host = (window.location && window.location.hostname) ? window.location.hostname : '';
		var domains = [''];
		var isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.indexOf(':') !== -1;
		if (host && host !== 'localhost' && !isIp) {
			var hostParts = host.split('.');
			if (hostParts.length >= 2) {
				for (var h = 0; h <= hostParts.length - 2; h++) {
					var suffix = hostParts.slice(h).join('.');
					if (domains.indexOf(suffix) === -1) {
						domains.push(suffix);
					}
					var dotSuffix = '.' + suffix;
					if (domains.indexOf(dotSuffix) === -1) {
						domains.push(dotSuffix);
					}
				}
			}
		}

		for (var p = 0; p < paths.length; p++) {
			for (var d = 0; d < domains.length; d++) {
				var domainAttr = domains[d] ? '; domain=' + domains[d] : '';
				document.cookie = cookieName + '=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=' + paths[p] + domainAttr + '; SameSite=Lax';
			}
		}
	}

	function clearStorageKeysByPrefixes(storage, prefixes) {
		if (!storage || !prefixes.length) {
			return;
		}
		try {
			var toRemove = [];
			for (var i = 0; i < storage.length; i++) {
				var key = storage.key(i);
				if (!key) {
					continue;
				}
				for (var j = 0; j < prefixes.length; j++) {
					if (key === prefixes[j] || key.indexOf(prefixes[j]) === 0) {
						toRemove.push(key);
						break;
					}
				}
			}
			for (var r = 0; r < toRemove.length; r++) {
				storage.removeItem(toRemove[r]);
			}
		} catch (e) {
			// Ignore storage access errors in restricted contexts.
		}
	}

	function disableGaId(id) {
		if (!id) {
			return;
		}
		var flagName = 'ga-disable-' + id;
		// Never record or later overwrite a pre-existing opt-out flag that was already true before ConsentGuard acted.
		if (window[flagName] === true) {
			return;
		}
		if (!hasOwn(pluginDisabledGaFlags, id)) {
			pluginDisabledGaFlags[id] = {
				hadOwn: hasOwn(window, flagName),
				originalValue: window[flagName]
			};
		}
		window[flagName] = true;
	}

	function shouldRestoreProvider(provider, id) {
		var key = id ? (provider + ':' + id) : provider;
		if (hasOwn(externalProviderOptOuts, key) && externalProviderOptOuts[key] === true) {
			return false;
		}
		if (id && hasOwn(externalProviderOptOuts, id) && externalProviderOptOuts[id] === true) {
			return false;
		}
		try {
			var evt = new CustomEvent('consentGuardBeforeProviderRestore', {
				cancelable: true,
				detail: { provider: provider, id: id || '' }
			});
			var allowedDoc = document.dispatchEvent(evt);
			var allowedWin = window.dispatchEvent(evt);
			if (allowedDoc === false || allowedWin === false || evt.defaultPrevented) {
				return false;
			}
		} catch (e) {
			// Ignore CustomEvent issues in minimal environments.
		}
		return true;
	}

	function restoreGrantedTrackers(categories) {
		if (categories.analytics) {
			var ids = Object.keys(pluginDisabledGaFlags);
			for (var i = 0; i < ids.length; i++) {
				var id = ids[i];
				var entry = pluginDisabledGaFlags[id];
				var flagName = 'ga-disable-' + id;
				if (shouldRestoreProvider('ga', id)) {
					window[flagName] = entry && entry.hadOwn ? entry.originalValue : false;
				}
				delete pluginDisabledGaFlags[id];
			}

			if (pluginRevokedProviders.clarity) {
				pluginRevokedProviders.clarity = false;
				if (shouldRestoreProvider('clarity', '')) {
					try {
						if (typeof window.clarity === 'function') {
							window.clarity('consent', true);
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}
		}

		if (categories.marketing) {
			if (pluginRevokedProviders.fbq) {
				pluginRevokedProviders.fbq = false;
				if (shouldRestoreProvider('fbq', '')) {
					try {
						if (typeof window.fbq === 'function') {
							window.fbq('consent', 'grant');
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}

			if (pluginRevokedProviders.ttq) {
				pluginRevokedProviders.ttq = false;
				if (shouldRestoreProvider('ttq', '')) {
					try {
						if (window.ttq && typeof window.ttq.grantConsent === 'function') {
							window.ttq.grantConsent();
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}

			if (pluginRevokedProviders.pintrk) {
				pluginRevokedProviders.pintrk = false;
				if (shouldRestoreProvider('pintrk', '')) {
					try {
						if (typeof window.pintrk === 'function') {
							window.pintrk('setconsent', true);
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}

			if (pluginRevokedProviders.uetq) {
				pluginRevokedProviders.uetq = false;
				if (shouldRestoreProvider('uetq', '')) {
					try {
						if (window.uetq && typeof window.uetq.push === 'function') {
							window.uetq.push('consent', 'update', { ad_storage: 'granted' });
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}

			if (pluginRevokedProviders.rdt) {
				pluginRevokedProviders.rdt = false;
				if (shouldRestoreProvider('rdt', '')) {
					try {
						if (typeof window.rdt === 'function') {
							window.rdt('enableFirstPartyCookies');
						}
					} catch (e) {
						// Ignore provider error.
					}
				}
			}
		}
	}

	function cleanupRevokedTrackers(revokedCategories) {
		if (!revokedCategories || !revokedCategories.length) {
			return;
		}

		var ownCookieName = cfg.cookieName || 'consent_guard_consent';
		var cookiePrefixes = [];
		var storagePrefixes = [];

		if (revokedCategories.indexOf('analytics') !== -1) {
			cookiePrefixes = cookiePrefixes.concat(['_ga', '_gid', '_gat', '_hj', '_clck', '_clsk', '_pk_']);
			storagePrefixes = storagePrefixes.concat(['_hj', '_clck', '_clsk']);

			// Disable active Google Analytics measurement IDs from google_tag_data and dataLayer.
			try {
				if (window.google_tag_data && window.google_tag_data.tidr && window.google_tag_data.tidr.destination) {
					var ids = Object.keys(window.google_tag_data.tidr.destination);
					for (var k = 0; k < ids.length; k++) {
						disableGaId(ids[k]);
					}
				}
				if (Array.isArray(window.dataLayer)) {
					for (var dl = 0; dl < window.dataLayer.length; dl++) {
						var entry = window.dataLayer[dl];
						if (entry && entry[0] === 'config' && typeof entry[1] === 'string' && /^(G|GT|UA|AW)-/i.test(entry[1])) {
							disableGaId(entry[1]);
						}
					}
				}
			} catch (e) {
				// Best-effort cleanup.
			}

			// Microsoft Clarity explicit consent revocation.
			try {
				if (typeof window.clarity === 'function') {
					window.clarity('consent', false);
					pluginRevokedProviders.clarity = true;
				}
			} catch (e) {
				// Ignore provider error.
			}
		}

		if (revokedCategories.indexOf('marketing') !== -1) {
			cookiePrefixes = cookiePrefixes.concat([
				'_fbp', '_fbc', '_gcl_', '_ttp', '_tt_', 'li_fat_id', 'bcookie',
				'_uetsid', '_uetvid',
				'_pin_unauth', '_epik', '_derived_epik',
				'_scid', '_scid_r', '_sctr',
				'_twclid',
				'_rdt_uuid', '_rdt_em'
			]);
			storagePrefixes = storagePrefixes.concat([
				'_fbp', '_fbc', '_tt_',
				'_uetsid', '_uetvid',
				'_pin_unauth', '_epik', '_derived_epik',
				'_scid', '_scid_r', '_sctr',
				'_twclid',
				'_rdt_uuid', '_rdt_em'
			]);

			// Meta / Facebook Pixel explicit consent revocation.
			try {
				if (typeof window.fbq === 'function') {
					window.fbq('consent', 'revoke');
					pluginRevokedProviders.fbq = true;
				}
			} catch (e) {
				// Ignore provider error.
			}

			// TikTok Pixel explicit consent revocation.
			try {
				if (window.ttq && typeof window.ttq.revokeConsent === 'function') {
					window.ttq.revokeConsent();
					pluginRevokedProviders.ttq = true;
				}
			} catch (e) {
				// Ignore provider error.
			}

			// Pinterest Tag explicit consent revocation.
			try {
				if (typeof window.pintrk === 'function') {
					window.pintrk('setconsent', false);
					pluginRevokedProviders.pintrk = true;
				}
			} catch (e) {
				// Ignore provider error.
			}

			// Microsoft Advertising (Bing UET) explicit consent revocation.
			try {
				if (window.uetq && typeof window.uetq.push === 'function') {
					window.uetq.push('consent', 'update', { ad_storage: 'denied' });
					pluginRevokedProviders.uetq = true;
				}
			} catch (e) {
				// Ignore provider error.
			}

			// Reddit Pixel explicit consent revocation.
			try {
				if (typeof window.rdt === 'function') {
					window.rdt('disableFirstPartyCookies');
					pluginRevokedProviders.rdt = true;
				}
			} catch (e) {
				// Ignore provider error.
			}
		}

		if (cookiePrefixes.length && document.cookie) {
			var parts = document.cookie.split(';');
			for (var i = 0; i < parts.length; i++) {
				var eqIdx = parts[i].indexOf('=');
				if (eqIdx <= 0) {
					continue;
				}
				var name = parts[i].substring(0, eqIdx).trim();
				if (!name || name === ownCookieName) {
					continue;
				}
				for (var j = 0; j < cookiePrefixes.length; j++) {
					if (name === cookiePrefixes[j] || name.indexOf(cookiePrefixes[j]) === 0) {
						expireCookieEverywhere(name);
						break;
					}
				}
			}
		}

		if (storagePrefixes.length) {
			clearStorageKeysByPrefixes(window.localStorage, storagePrefixes);
			clearStorageKeysByPrefixes(window.sessionStorage, storagePrefixes);
		}

		try {
			var evt = new CustomEvent('consentGuardRevoked', {
				detail: {
					revokedCategories: revokedCategories.slice(),
					categories: normalizeCategories(state.categories)
				}
			});
			window.dispatchEvent(evt);
			document.dispatchEvent(evt);
		} catch (e) {
			// Ignore in legacy browsers.
		}
	}

	function syncGoogleConsentMode(categories, isUpdate) {
		if (!cfg.gcmEnabled) {
			return;
		}
		window.dataLayer = window.dataLayer || [];
		if (typeof window.gtag !== 'function') {
			window.gtag = function () {
				window.dataLayer.push(arguments);
			};
		}

		var payload = {
			ad_storage: categories.marketing ? 'granted' : 'denied',
			ad_user_data: categories.marketing ? 'granted' : 'denied',
			ad_personalization: categories.marketing ? 'granted' : 'denied',
			analytics_storage: categories.analytics ? 'granted' : 'denied',
			functionality_storage: categories.preferences ? 'granted' : 'denied',
			personalization_storage: categories.preferences ? 'granted' : 'denied',
			security_storage: 'granted'
		};

		window.gtag('consent', 'update', payload);

		if (cfg.gcmAdsRedaction) {
			window.gtag('set', 'ads_data_redaction', !categories.marketing);
		}

		if (isUpdate && cfg.gcmPushEvent) {
			window.dataLayer.push({
				event: 'consent_guard_update',
				consent_guard: {
					necessary: true,
					preferences: categories.preferences,
					analytics: categories.analytics,
					marketing: categories.marketing
				}
			});
		}
	}

	function scheduleLateWpConsentApiSync() {
		if (wpConsentApiLateListenerBound) {
			return;
		}
		wpConsentApiLateListenerBound = true;
		var retryLateSync = function () {
			if (wpConsentApiPendingSync && typeof window.wp_set_consent === 'function') {
				syncWpConsentApi(state.categories);
			}
		};
		if (document.readyState !== 'complete') {
			window.addEventListener('load', retryLateSync, { once: true });
		} else {
			setTimeout(retryLateSync, 100);
		}
	}

	function syncWpConsentApi(categories) {
		if (!cfg.wpConsentApi) {
			return;
		}
		var shouldDispatchTypeDefined = !wpConsentTypeDefined;
		if (!wpConsentTypeDefined) {
			window.wp_consent_type = cfg.complianceMode === 'ccpa' ? 'optout' : 'optin';
			wpConsentTypeDefined = true;
		}
		if (typeof window.wp_set_consent !== 'function') {
			wpConsentApiPendingSync = true;
			if (shouldDispatchTypeDefined) {
				try {
					document.dispatchEvent(new CustomEvent('wp_consent_type_defined'));
				} catch (e) {
					// Ignore in legacy browsers.
				}
			}
			scheduleLateWpConsentApiSync();
			return;
		}
		// If wp-consent-api loaded after our initial init(), re-emit wp_consent_type_defined so it registers our type.
		if (shouldDispatchTypeDefined || wpConsentApiPendingSync) {
			wpConsentApiPendingSync = false;
			try {
				document.dispatchEvent(new CustomEvent('wp_consent_type_defined'));
			} catch (e) {
				// Ignore in legacy browsers.
			}
		}
		window.wp_set_consent('functional', 'allow');
		window.wp_set_consent('preferences', categories.preferences ? 'allow' : 'deny');
		window.wp_set_consent('statistics', categories.analytics ? 'allow' : 'deny');
		window.wp_set_consent('statistics-anonymous', categories.analytics ? 'allow' : 'deny');
		window.wp_set_consent('marketing', categories.marketing ? 'allow' : 'deny');
	}

	function browserSupportsEsModules() {
		try {
			return 'noModule' in document.createElement('script');
		} catch (e) {
			return false;
		}
	}

	function buildLiveScript(placeholder) {
		var liveScript = document.createElement('script');
		var originalType = placeholder.getAttribute('data-consent-original-type');
		if (originalType) {
			liveScript.type = originalType;
		} else {
			liveScript.type = 'text/javascript';
		}

		var skipAttrs = {
			type: true,
			async: true,
			defer: true,
			'data-consent-src': true,
			'data-consent-category': true,
			'data-consent-rule': true,
			'data-consent-executed': true,
			'data-consent-queued': true,
			'data-consent-original-type': true,
			'data-consent-async': true,
			'data-consent-defer': true
		};

		for (var j = 0; j < placeholder.attributes.length; j++) {
			var attr = placeholder.attributes[j];
			if (hasOwn(skipAttrs, attr.name.toLowerCase())) {
				continue;
			}
			liveScript.setAttribute(attr.name, attr.value);
		}

		if (placeholder.nonce && !liveScript.nonce) {
			liveScript.nonce = placeholder.nonce;
		}

		liveScript.setAttribute('data-consent-loaded', 'true');
		return liveScript;
	}

	/**
	 * Prune revoked items from the centralized queue while keeping in-flight
	 * external dependencies tracked until their browser load/error outcome
	 * settles, so rapid withdraw + re-grant never runs dependent scripts early.
	 */
	function pruneRevokedQueueItems(categories) {
		var kept = [];
		for (var i = 0; i < orderedQueue.length; i++) {
			var item = orderedQueue[i];
			var cat = item.getAttribute('data-consent-category');
			if (hasCategoryConsent(categories, cat) && item.parentNode) {
				kept.push(item);
			} else {
				item.removeAttribute('data-consent-queued');
			}
		}
		orderedQueue = kept;

		for (var j = 0; j < pendingExternalJobs.length; j++) {
			var job = pendingExternalJobs[j];
			if (!hasCategoryConsent(categories, job.category)) {
				job.revoked = true;
			}
		}
	}

	function getDependencyScopes(el) {
		var scopes = [];
		var cat = el.getAttribute('data-consent-category');
		if (cat) {
			scopes.push('cat:' + cat);
		}
		var group = el.getAttribute('data-consent-group');
		if (group && group.trim()) {
			scopes.push('group:' + group.trim());
		}
		var dependsOn = el.getAttribute('data-consent-depends-on');
		if (dependsOn && dependsOn.trim()) {
			var parts = dependsOn.split(',');
			for (var i = 0; i < parts.length; i++) {
				var dep = parts[i].trim();
				if (dep) {
					scopes.push('group:' + dep);
					scopes.push('id:' + dep);
					if (isValidCategory(dep)) {
						scopes.push('cat:' + dep);
					}
				}
			}
		}
		return scopes;
	}

	function isBlockedByPendingOrFailedDependency(placeholder) {
		var scopes = getDependencyScopes(placeholder);
		for (var s = 0; s < scopes.length; s++) {
			var scope = scopes[s];
			if (hasOwn(failedDependencyScopes, scope)) {
				return true;
			}
			for (var i = 0; i < pendingExternalJobs.length; i++) {
				if (pendingExternalJobs[i].scopes.indexOf(scope) !== -1) {
					return true;
				}
			}
		}
		return false;
	}

	function dispatchDependencyFailure(job, status) {
		try {
			var evt = new CustomEvent('consentGuardScriptDependencyFailed', {
				detail: {
					category: job.category,
					group: job.group || '',
					status: status,
					src: job.src || ''
				}
			});
			window.dispatchEvent(evt);
			document.dispatchEvent(evt);
		} catch (e) {
			// Ignore in minimal environments.
		}
	}

	/**
	 * Centralized dependency-aware FIFO queue drainer.
	 * - Waits for in-flight external dependencies in the same category OR declared
	 *   cross-category dependency group (`data-consent-group` / `data-consent-depends-on`).
	 * - Distinguishes `load` (success) vs `error` vs `timeout`: never releases
	 *   unresolved dependents on timeout or error; resumes safely if a late `load`
	 *   arrives after timeout or when `ConsentGuard.retryCategory()` is called.
	 */
	function drainOrderedQueue() {
		if (schedulerRunning) {
			return;
		}
		schedulerRunning = true;

		var loadTimeoutMs = (typeof cfg.scriptLoadTimeoutMs === 'number' && cfg.scriptLoadTimeoutMs > 0) ? cfg.scriptLoadTimeoutMs : 15000;

		try {
			while (orderedQueue.length > 0) {
				var nextIdx = -1;
				for (var q = 0; q < orderedQueue.length; q++) {
					if (!isBlockedByPendingOrFailedDependency(orderedQueue[q])) {
						nextIdx = q;
						break;
					}
				}

				// All remaining queued items are waiting on pending or failed dependencies.
				if (nextIdx === -1) {
					break;
				}

				var placeholder = orderedQueue.splice(nextIdx, 1)[0];
				var cat = placeholder.getAttribute('data-consent-category');

				// Re-verify live consent state immediately before executing each queued script.
				if (!hasCategoryConsent(state.categories, cat) || placeholder.getAttribute('data-consent-executed') === 'true' || !placeholder.parentNode) {
					placeholder.removeAttribute('data-consent-queued');
					continue;
				}

				placeholder.removeAttribute('data-consent-queued');
				placeholder.setAttribute('data-consent-executed', 'true');

				var liveScript = buildLiveScript(placeholder);
				var src = placeholder.getAttribute('data-consent-src');
				var group = (placeholder.getAttribute('data-consent-group') || '').trim();
				var scriptId = (placeholder.getAttribute('id') || '').trim();

				if (src) {
					(function (jobCat, jobGroup, jobId, scriptEl, scriptSrc, ph) {
						var jobScopes = ['cat:' + jobCat];
						if (jobGroup) {
							jobScopes.push('group:' + jobGroup);
						}
						if (jobId) {
							jobScopes.push('id:' + jobId);
						}

						var savedAttrs = [];
						for (var ai = 0; ai < ph.attributes.length; ai++) {
							var aName = ph.attributes[ai].name;
							if (aName !== 'data-consent-executed' && aName !== 'data-consent-queued') {
								savedAttrs.push({ name: aName, value: ph.attributes[ai].value });
							}
						}

						var job = {
							category: jobCat,
							group: jobGroup,
							src: scriptSrc,
							scopes: jobScopes,
							scriptEl: scriptEl,
							savedAttrs: savedAttrs,
							nonce: ph.nonce || '',
							revoked: false,
							status: 'pending',
							timer: null
						};

						function removePending() {
							var idx = pendingExternalJobs.indexOf(job);
							if (idx !== -1) {
								pendingExternalJobs.splice(idx, 1);
							}
						}

						function removeFailed() {
							var idx = failedExternalJobs.indexOf(job);
							if (idx !== -1) {
								failedExternalJobs.splice(idx, 1);
							}
						}

						function scopeHasOtherFailedJob(scope) {
							for (var f = 0; f < failedExternalJobs.length; f++) {
								if (failedExternalJobs[f].scopes.indexOf(scope) !== -1) {
									return true;
								}
							}
							return false;
						}

						function onLoadSuccess() {
							if (job.status === 'loaded' || job.status === 'retried') {
								return;
							}
							job.status = 'loaded';
							if (job.timer) {
								clearTimeout(job.timer);
								job.timer = null;
							}
							removePending();
							removeFailed();
							// Clear any prior timeout/failure marker on these scopes (supports late load recovery).
							for (var s = 0; s < job.scopes.length; s++) {
								if (!scopeHasOtherFailedJob(job.scopes[s])) {
									delete failedDependencyScopes[job.scopes[s]];
								}
							}
							drainOrderedQueue();
						}

						function onLoadFailure(status) {
							if (job.status === 'loaded' || job.status === 'error' || job.status === 'retried') {
								return;
							}
							if (status === 'timeout' && job.status !== 'pending') {
								return;
							}
							job.status = status;
							if (job.timer) {
								clearTimeout(job.timer);
								job.timer = null;
							}
							removePending();
							if (failedExternalJobs.indexOf(job) === -1) {
								failedExternalJobs.push(job);
							}
							for (var s = 0; s < job.scopes.length; s++) {
								failedDependencyScopes[job.scopes[s]] = {
									status: status,
									src: job.src,
									timestamp: Date.now()
								};
							}
							dispatchDependencyFailure(job, status);
							// Drain any UNRELATED categories/groups without releasing this job's dependents.
							drainOrderedQueue();
						}

						pendingExternalJobs.push(job);
						job.timer = setTimeout(function () {
							onLoadFailure('timeout');
						}, loadTimeoutMs);
						scriptEl.async = false;
						scriptEl.addEventListener('load', onLoadSuccess);
						scriptEl.addEventListener('error', function () {
							onLoadFailure('error');
						});
						scriptEl.src = scriptSrc;

						// Replace placeholder cleanly to avoid duplicate script IDs in the DOM.
						ph.parentNode.replaceChild(scriptEl, ph);
					})(cat, group, scriptId, liveScript, src, placeholder);
					continue;
				}

				liveScript.textContent = placeholder.textContent;
				placeholder.parentNode.replaceChild(liveScript, placeholder);
			}
		} finally {
			schedulerRunning = false;
		}
	}

	function enqueueBlockedScripts(categories) {
		pruneRevokedQueueItems(categories);

		var scripts = document.querySelectorAll('script[type="text/plain"][data-consent-category]');
		var asyncScripts = [];
		var supportsModules = browserSupportsEsModules();

		for (var i = 0; i < scripts.length; i++) {
			var placeholder = scripts[i];
			var cat = placeholder.getAttribute('data-consent-category');

			if (
				!hasCategoryConsent(categories, cat) ||
				placeholder.getAttribute('data-consent-executed') === 'true' ||
				placeholder.getAttribute('data-consent-queued') === 'true'
			) {
				continue;
			}

			// Honor nomodule attribute on module-capable browsers (do not execute legacy fallback).
			if (placeholder.hasAttribute('nomodule') && supportsModules) {
				placeholder.setAttribute('data-consent-executed', 'true');
				continue;
			}

			var hasSrc = !!placeholder.getAttribute('data-consent-src');
			var isAsync = hasSrc && (placeholder.hasAttribute('async') || placeholder.getAttribute('data-consent-async') === 'true');
			var isModule = (placeholder.getAttribute('data-consent-original-type') || '').toLowerCase() === 'module';
			var hasExplicitDeps = !!((placeholder.getAttribute('data-consent-group') || '').trim() || (placeholder.getAttribute('data-consent-depends-on') || '').trim());

			if (isAsync && !isModule && !hasExplicitDeps) {
				asyncScripts.push(placeholder);
			} else {
				placeholder.setAttribute('data-consent-queued', 'true');
				orderedQueue.push(placeholder);
			}
		}

		// Launch explicitly async external scripts without blocking ordered dependencies.
		for (var a = 0; a < asyncScripts.length; a++) {
			var asyncPh = asyncScripts[a];
			var asyncCat = asyncPh.getAttribute('data-consent-category');
			if (!hasCategoryConsent(state.categories, asyncCat) || asyncPh.getAttribute('data-consent-executed') === 'true' || !asyncPh.parentNode) {
				continue;
			}
			asyncPh.setAttribute('data-consent-executed', 'true');
			var asyncLive = buildLiveScript(asyncPh);
			asyncLive.async = true;
			asyncLive.src = asyncPh.getAttribute('data-consent-src');
			asyncPh.parentNode.replaceChild(asyncLive, asyncPh);
		}

		drainOrderedQueue();
	}

	function syncIframes(categories) {
		var iframes = document.querySelectorAll('iframe[data-consent-category][data-consent-src], iframe[data-consent-category][data-consent-srcdoc]');
		for (var i = 0; i < iframes.length; i++) {
			var iframe = iframes[i];
			var cat = iframe.getAttribute('data-consent-category');
			var hasSrc = iframe.hasAttribute('data-consent-src');
			var src = iframe.getAttribute('data-consent-src');
			var hasSrcdoc = iframe.hasAttribute('data-consent-srcdoc');
			var srcdoc = iframe.getAttribute('data-consent-srcdoc');
			var placeholderId = iframe.getAttribute('data-cg-placeholder-id');
			var existingPlaceholder = placeholderId ? document.getElementById(placeholderId) : null;

			if (hasCategoryConsent(categories, cat)) {
				if (hasSrc && src && iframe.getAttribute('src') !== src) {
					iframe.setAttribute('src', src);
				} else if (!hasSrc && hasSrcdoc && iframe.getAttribute('src') === 'about:blank') {
					iframe.removeAttribute('src');
				}
				if (hasSrcdoc && iframe.getAttribute('srcdoc') !== srcdoc) {
					iframe.setAttribute('srcdoc', srcdoc);
				}
				iframe.style.display = '';
				if (existingPlaceholder && existingPlaceholder.parentNode) {
					existingPlaceholder.parentNode.removeChild(existingPlaceholder);
					iframe.removeAttribute('data-cg-placeholder-id');
				}
			} else {
				if (iframe.hasAttribute('srcdoc')) {
					iframe.removeAttribute('srcdoc');
				}
				if (iframe.getAttribute('src') !== 'about:blank') {
					iframe.setAttribute('src', 'about:blank');
				}
				iframe.style.display = 'none';

				if (!existingPlaceholder && iframe.parentNode && isValidCategory(cat)) {
					var pid = 'cg-iframe-ph-' + i + '-' + Math.random().toString(36).slice(2, 7);
					iframe.setAttribute('data-cg-placeholder-id', pid);

					var catLabel = (cfg.categoryLabels && hasOwn(cfg.categoryLabels, cat)) ? cfg.categoryLabels[cat] : cat;
					var noticeText = ((cfg.i18n && cfg.i18n.blockedNotice) || 'This content requires %s cookies.').replace('%s', catLabel);
					var btnText = ((cfg.i18n && cfg.i18n.enableCategoryBtn) || 'Accept %s Cookies').replace('%s', catLabel);

					var box = document.createElement('div');
					box.id = pid;
					box.className = 'cg-iframe-placeholder';

					var p = document.createElement('p');
					p.textContent = noticeText;

					var btn = document.createElement('button');
					btn.type = 'button';
					btn.className = 'cg-btn cg-btn-primary';
					btn.textContent = btnText;
					btn.setAttribute('data-cg-enable-category', cat);

					box.appendChild(p);
					box.appendChild(btn);
					iframe.parentNode.insertBefore(box, iframe);
				}
			}
		}
	}

	function syncPixelsAndLinks(categories) {
		var imgs = document.querySelectorAll('img[data-consent-category][data-consent-src], img[data-consent-category][data-consent-srcset]');
		for (var i = 0; i < imgs.length; i++) {
			var img = imgs[i];
			var cat = img.getAttribute('data-consent-category');
			if (hasCategoryConsent(categories, cat)) {
				var src = img.getAttribute('data-consent-src');
				var srcset = img.getAttribute('data-consent-srcset');
				if (srcset && img.getAttribute('srcset') !== srcset) {
					img.setAttribute('srcset', srcset);
				}
				if (src && img.getAttribute('src') !== src) {
					img.setAttribute('src', src);
				}
			} else {
				if (img.hasAttribute('srcset')) {
					img.removeAttribute('srcset');
				}
				if (img.getAttribute('src') !== BLANK_PIXEL_GIF) {
					img.setAttribute('src', BLANK_PIXEL_GIF);
				}
			}
		}

		var sources = document.querySelectorAll('source[data-consent-category][data-consent-srcset], source[data-consent-category][data-consent-src]');
		for (var s = 0; s < sources.length; s++) {
			var source = sources[s];
			var sCat = source.getAttribute('data-consent-category');
			if (hasCategoryConsent(categories, sCat)) {
				var sSrcset = source.getAttribute('data-consent-srcset');
				var sSrc = source.getAttribute('data-consent-src');
				if (sSrcset && source.getAttribute('srcset') !== sSrcset) {
					source.setAttribute('srcset', sSrcset);
				}
				if (sSrc && source.getAttribute('src') !== sSrc) {
					source.setAttribute('src', sSrc);
				}
			} else {
				if (source.hasAttribute('srcset')) {
					source.removeAttribute('srcset');
				}
				if (source.hasAttribute('src')) {
					source.removeAttribute('src');
				}
			}
		}

		var links = document.querySelectorAll('link[data-consent-category][data-consent-href][data-consent-rel]');
		for (var j = 0; j < links.length; j++) {
			var link = links[j];
			var lCat = link.getAttribute('data-consent-category');
			var href = link.getAttribute('data-consent-href');
			var rel = link.getAttribute('data-consent-rel');
			if (hasCategoryConsent(categories, lCat) && href && rel) {
				if (link.getAttribute('rel') !== rel) {
					link.setAttribute('rel', rel);
				}
				if (link.getAttribute('href') !== href) {
					link.setAttribute('href', href);
				}
			} else {
				if (link.hasAttribute('href')) {
					link.removeAttribute('href');
				}
				if (link.hasAttribute('rel')) {
					link.removeAttribute('rel');
				}
			}
		}
	}

	function runConsentCallbacks() {
		for (var i = 0; i < consentCallbacks.length; i++) {
			var entry = consentCallbacks[i];
			if (!entry.fired && hasCategoryConsent(state.categories, entry.category)) {
				entry.fired = true;
				try {
					entry.fn(normalizeCategories(state.categories));
				} catch (e) {
					// Isolate developer callback errors.
				}
			}
		}
	}

	function notifyAuditFailure(status, error, payload) {
		if (window.console && typeof window.console.warn === 'function') {
			window.console.warn('[ConsentGuard] Audit log request failed:', status, error);
		}
		try {
			var evt = new CustomEvent('consentGuardAuditLogFailed', {
				detail: {
					status: status,
					error: error ? String(error) : '',
					consentId: payload && payload.id ? payload.id : ''
				}
			});
			window.dispatchEvent(evt);
			document.dispatchEvent(evt);
		} catch (e) {
			// Ignore in legacy browsers.
		}
	}

	function sendAuditLog(payload, eventId) {
		if (!cfg.auditLogEnabled || !cfg.restLogUrl || typeof fetch !== 'function') {
			return Promise.resolve({ ok: false, skipped: true });
		}

		var reqBody = {
			event_id: eventId || generateEventId(),
			consent_id: payload.id,
			consent_version: payload.version,
			action: payload.action,
			categories: payload.categories,
			occurred_at: payload.timestamp || Math.floor(Date.now() / 1000),
			page_url: getSanitizedPageUrl()
		};
		var body = JSON.stringify(reqBody);
		var maxAttempts = 3;
		var useNonce = typeof cfg.restNonce === 'string' && cfg.restNonce.length > 0;

		function attempt(tryNum, withNonce) {
			var reqHeaders = {
				'Content-Type': 'application/json'
			};
			if (withNonce && cfg.restNonce) {
				reqHeaders['X-WP-Nonce'] = cfg.restNonce;
			}
			return fetch(cfg.restLogUrl, {
				method: 'POST',
				headers: reqHeaders,
				body: body,
				keepalive: true,
				credentials: 'same-origin'
			}).then(function (response) {
				if (response && response.ok) {
					return { ok: true, status: response.status };
				}
				var status = response ? response.status : 0;
				// If a stale nonce caused HTTP 403, retry immediately without X-WP-Nonce so logging never fails.
				if (status === 403 && withNonce) {
					return attempt(tryNum, false);
				}
				var retryable = status === 429 || status >= 500 || status === 0;
				if (retryable && tryNum < maxAttempts) {
					return new Promise(function (resolve) {
						setTimeout(resolve, tryNum * 400);
					}).then(function () {
						return attempt(tryNum + 1, withNonce);
					});
				}
				notifyAuditFailure(status, 'HTTP ' + status, payload);
				return { ok: false, status: status };
			}).catch(function (err) {
				if (tryNum < maxAttempts) {
					return new Promise(function (resolve) {
						setTimeout(resolve, tryNum * 400);
					}).then(function () {
						return attempt(tryNum + 1, withNonce);
					});
				}
				notifyAuditFailure(0, err && err.message ? err.message : 'Network error', payload);
				return { ok: false, status: 0 };
			});
		}

		return attempt(1, useNonce);
	}

	function clearSyncStorageSignal() {
		try {
			if (window.localStorage) {
				window.localStorage.removeItem(getSyncStorageKey());
				window.localStorage.removeItem(SYNC_STORAGE_KEY);
			}
		} catch (e) {
			// Ignore storage errors.
		}
	}

	function broadcastConsentSync() {
		// Send only a minimal non-identifying change signal; receivers re-read the shared cookie.
		var signal = {
			source: tabInstanceId,
			seq: Date.now()
		};

		if (syncChannel) {
			try {
				syncChannel.postMessage(signal);
			} catch (e) {
				// Ignore channel errors.
			}
		}

		try {
			if (window.localStorage) {
				var storageKey = getSyncStorageKey();
				window.localStorage.setItem(storageKey, JSON.stringify(signal));
				window.localStorage.removeItem(storageKey);
			}
		} catch (e) {
			// Ignore storage quota/private mode errors.
		}
	}

	function dispatchConsentEvent() {
		var detail = {
			id: state.id,
			version: state.version,
			action: state.action,
			categories: normalizeCategories(state.categories),
			timestamp: state.timestamp,
			gpcActive: isGpcActive()
		};

		try {
			var evt = new CustomEvent('consentGuardUpdated', { detail: detail });
			window.dispatchEvent(evt);
			document.dispatchEvent(evt);
		} catch (e) {
			// Fallback ignored for legacy environments.
		}
	}

	function applyConsent(categories, isUserAction, forceGcmSync, revokedCategories) {
		state.categories = normalizeCategories(categories);

		if (revokedCategories && revokedCategories.length > 0) {
			for (var r = 0; r < revokedCategories.length; r++) {
				delete sessionGrantedCategories[revokedCategories[r]];
			}
		}

		for (var i = 0; i < CATEGORIES.length; i++) {
			var cat = CATEGORIES[i];
			if (state.categories[cat]) {
				sessionGrantedCategories[cat] = true;
			}
		}

		restoreGrantedTrackers(state.categories);

		if (isUserAction || state.hasExplicitConsent || forceGcmSync) {
			syncGoogleConsentMode(state.categories, isUserAction);
		}
		syncWpConsentApi(state.categories);
		enqueueBlockedScripts(state.categories);
		syncIframes(state.categories);
		syncPixelsAndLinks(state.categories);
		runConsentCallbacks();
		syncModalCheckboxes();
		renderStatusWidgets();

		if (revokedCategories && revokedCategories.length > 0) {
			cleanupRevokedTrackers(revokedCategories);
		}

		dispatchConsentEvent();
	}

	function getRevokedCategories(nextCategories) {
		var revoked = [];
		for (var i = 0; i < OPTIONAL_CATEGORIES.length; i++) {
			var cat = OPTIONAL_CATEGORIES[i];
			if (sessionGrantedCategories[cat] && !nextCategories[cat]) {
				revoked.push(cat);
			}
		}
		return revoked;
	}

	function saveConsent(newCategories, requestedAction, options) {
		options = options || {};
		var gpcBlockedMarketing = isGpcActive() && newCategories && newCategories.marketing === true;
		var normalized = normalizeCategories(newCategories);
		var revokedCategories = getRevokedCategories(normalized);

		if (!state.id || !CONSENT_ID_REGEX.test(state.id)) {
			state.id = generateConsentId();
		}

		state.version = cfg.consentVersion || '1.0';
		state.timestamp = Math.floor(Date.now() / 1000);
		state.action = resolveConsistentAction(requestedAction, normalized);
		state.hasExplicitConsent = true;

		var cookiePayload = {
			id: state.id,
			version: state.version,
			action: state.action,
			categories: normalized,
			timestamp: state.timestamp
		};

		writeCookie(cfg.cookieName || 'consent_guard_consent', cookiePayload, cfg.cookieExpiryDays || 180);
		broadcastConsentSync();
		applyConsent(normalized, !options.silent, false, revokedCategories);

		hideBanner();
		closeModal();

		var eventId = generateEventId();
		var logPromise = sendAuditLog(cookiePayload, eventId);

		if (!options.silent) {
			if (gpcBlockedMarketing && cfg.i18n && cfg.i18n.gpcEnforcedNotice) {
				showToast(cfg.i18n.gpcEnforcedNotice);
			} else if (state.action === 'do_not_sell' && cfg.i18n && cfg.i18n.doNotSellConfirmed) {
				showToast(cfg.i18n.doNotSellConfirmed);
			}
		}

		if (revokedCategories.length > 0 && cfg.reloadOnRevoke && !options.skipReload) {
			var reloaded = false;
			var doReload = function () {
				if (!reloaded) {
					reloaded = true;
					window.location.reload();
				}
			};
			setTimeout(doReload, 1500);
			if (logPromise && typeof logPromise.then === 'function') {
				logPromise.then(doReload, doReload);
			} else {
				doReload();
			}
		}
	}

	/**
	 * Re-read the shared consent cookie to synchronize withdrawals or preference
	 * changes made in another browser tab (triggered on BroadcastChannel, storage,
	 * focus, or visibilitychange).
	 */
	function syncFromSharedCookie() {
		var rawSaved = readCookie(cfg.cookieName || 'consent_guard_consent');
		var saved = parseValidSavedConsent(rawSaved);

		if (saved) {
			// If GPC is active and the shared cookie still had marketing=true, persist & audit the GPC opt-out once.
			if (isGpcActive() && saved.rawMarketing === true) {
				state.id = saved.id;
				saveConsent(saved.categories, 'gpc_opt_out', { silent: true, skipReload: true });
				return;
			}

			var changed = (
				!state.hasExplicitConsent ||
				state.id !== saved.id ||
				state.timestamp !== saved.timestamp ||
				state.action !== saved.action ||
				!categoriesEqual(state.categories, saved.categories)
			);

			if (!changed) {
				return;
			}

			var revoked = getRevokedCategories(saved.categories);
			state.id = saved.id;
			state.version = saved.version;
			state.timestamp = saved.timestamp;
			state.action = saved.action;
			state.hasExplicitConsent = true;

			applyConsent(saved.categories, false, true, revoked);
			hideBanner();

			if (revoked.length > 0 && cfg.reloadOnRevoke) {
				window.location.reload();
			}
		} else if (state.hasExplicitConsent) {
			// Cookie was cleared, invalidated, or expired in another tab: revert to safe defaults
			// and force an explicit Google Consent Mode + WP Consent API update.
			var defaults = normalizeCategories(cfg.defaults || {});
			var revokedAll = getRevokedCategories(defaults);
			state.hasExplicitConsent = false;
			state.timestamp = 0;
			state.action = '';
			clearSyncStorageSignal();
			applyConsent(defaults, false, true, revokedAll);
			showBanner();

			if (revokedAll.length > 0 && cfg.reloadOnRevoke) {
				window.location.reload();
			}
		}
	}

	function setupCrossTabSync() {
		if (typeof BroadcastChannel === 'function') {
			try {
				syncChannel = new BroadcastChannel(getSyncStorageKey());
				syncChannel.addEventListener('message', function (e) {
					if (e && e.data && e.data.source === tabInstanceId) {
						return;
					}
					syncFromSharedCookie();
				});
			} catch (e) {
				syncChannel = null;
			}
		}

		window.addEventListener('storage', function (e) {
			if (!e || e.key === getSyncStorageKey()) {
				syncFromSharedCookie();
			}
		});

		window.addEventListener('focus', syncFromSharedCookie);
		document.addEventListener('visibilitychange', function () {
			if (document.visibilityState === 'visible') {
				syncFromSharedCookie();
			}
		});
	}

	/* --- UI Controllers & Accessibility --- */

	function getEl(id) {
		return document.getElementById(id);
	}

	function isElementVisible(el) {
		if (!el || !document.contains(el)) {
			return false;
		}
		if (el.hidden || (el.closest && el.closest('[hidden]'))) {
			return false;
		}
		return true;
	}

	function getFocusableElements(container) {
		if (!container) {
			return [];
		}
		var nodes = container.querySelectorAll('button:not([disabled]), input:not([disabled]), a[href], select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])');
		var visible = [];
		for (var i = 0; i < nodes.length; i++) {
			if (isElementVisible(nodes[i])) {
				visible.push(nodes[i]);
			}
		}
		return visible;
	}

	function getActiveDialog() {
		var modal = getEl('cg-modal');
		if (modal && !modal.hidden) {
			return { element: modal, isPreferencesModal: true };
		}
		var banner = getEl('cg-banner');
		if (banner && !banner.hidden && banner.getAttribute('aria-modal') === 'true') {
			return { element: banner, isPreferencesModal: false };
		}
		return null;
	}

	function showBanner() {
		var banner = getEl('cg-banner');
		var backdrop = getEl('cg-banner-backdrop');
		var reopenBtn = getEl('cg-reopen-btn');
		if (banner) {
			if (banner.getAttribute('aria-modal') === 'true') {
				bannerLastFocusedElement = document.activeElement;
			}
			banner.hidden = false;
			if (banner.getAttribute('aria-modal') === 'true') {
				var focusable = getFocusableElements(banner);
				if (focusable.length) {
					focusable[0].focus();
				}
			}
		}
		if (backdrop) {
			backdrop.hidden = false;
		}
		if (reopenBtn) {
			reopenBtn.hidden = true;
		}
	}

	function hideBanner() {
		var banner = getEl('cg-banner');
		var backdrop = getEl('cg-banner-backdrop');
		var reopenBtn = getEl('cg-reopen-btn');
		var wasModalBanner = banner && !banner.hidden && banner.getAttribute('aria-modal') === 'true';
		if (banner) {
			banner.hidden = true;
		}
		if (backdrop) {
			backdrop.hidden = true;
		}
		if (reopenBtn) {
			reopenBtn.hidden = false;
		}
		if (wasModalBanner && bannerLastFocusedElement && typeof bannerLastFocusedElement.focus === 'function' && isElementVisible(bannerLastFocusedElement)) {
			bannerLastFocusedElement.focus();
		}
		bannerLastFocusedElement = null;
	}

	function syncModalCheckboxes() {
		var gpc = isGpcActive();
		var inputs = document.querySelectorAll('#cg-modal input[data-cg-category]');
		for (var i = 0; i < inputs.length; i++) {
			var cat = inputs[i].getAttribute('data-cg-category');
			if (cat === 'necessary') {
				inputs[i].checked = true;
				inputs[i].disabled = true;
			} else if (cat === 'marketing' && gpc) {
				inputs[i].checked = false;
				inputs[i].disabled = true;
				inputs[i].setAttribute('aria-disabled', 'true');
			} else if (isValidCategory(cat)) {
				inputs[i].disabled = false;
				inputs[i].removeAttribute('aria-disabled');
				inputs[i].checked = hasCategoryConsent(state.categories, cat);
			}
		}

		var meta = getEl('cg-modal-meta');
		if (meta) {
			var parts = [];
			if (gpc && cfg.i18n && cfg.i18n.gpcEnforcedNotice) {
				parts.push(cfg.i18n.gpcEnforcedNotice);
			}
			if (state.hasExplicitConsent && state.id) {
				var dateStr = state.timestamp ? new Date(state.timestamp * 1000).toLocaleString() : '';
				parts.push(
					((cfg.i18n && cfg.i18n.consentId) || 'Consent ID') +
					': ' +
					state.id +
					(dateStr ? '  |  ' + ((cfg.i18n && cfg.i18n.lastUpdated) || 'Last Updated') + ': ' + dateStr : '')
				);
			}
			if (parts.length) {
				meta.textContent = parts.join('  |  ');
				meta.hidden = false;
			} else {
				meta.hidden = true;
			}
		}
	}

	function openModal() {
		lastFocusedElement = document.activeElement;
		syncModalCheckboxes();
		var modal = getEl('cg-modal');
		var backdrop = getEl('cg-modal-backdrop');
		if (backdrop) {
			backdrop.hidden = false;
		}
		if (modal) {
			modal.hidden = false;
			var closeBtn = modal.querySelector('[data-cg-close-modal]');
			if (closeBtn && isElementVisible(closeBtn)) {
				closeBtn.focus();
			} else {
				var focusable = getFocusableElements(modal);
				if (focusable.length) {
					focusable[0].focus();
				}
			}
		}
	}

	function closeModal() {
		var modal = getEl('cg-modal');
		var backdrop = getEl('cg-modal-backdrop');
		var wasOpen = modal && !modal.hidden;
		if (modal) {
			modal.hidden = true;
		}
		if (backdrop) {
			backdrop.hidden = true;
		}
		if (wasOpen) {
			if (lastFocusedElement && typeof lastFocusedElement.focus === 'function' && isElementVisible(lastFocusedElement)) {
				lastFocusedElement.focus();
			} else {
				var reopenBtn = getEl('cg-reopen-btn');
				if (reopenBtn && isElementVisible(reopenBtn)) {
					reopenBtn.focus();
				}
			}
		}
		lastFocusedElement = null;
	}

	var toastTimer = null;
	function showToast(message) {
		var toast = getEl('cg-toast');
		if (!toast) {
			return;
		}
		toast.textContent = message;
		toast.hidden = false;
		if (toastTimer) {
			clearTimeout(toastTimer);
		}
		toastTimer = setTimeout(function () {
			toast.hidden = true;
		}, 4000);
	}

	function renderStatusWidgets() {
		var widgets = document.querySelectorAll('[data-cg-status-widget]');
		if (!widgets.length) {
			return;
		}

		var i18n = cfg.i18n || {};
		var labels = cfg.categoryLabels || {};

		for (var i = 0; i < widgets.length; i++) {
			var el = widgets[i];
			el.innerHTML = '';

			var heading = document.createElement('p');
			heading.style.margin = '0 0 8px';
			heading.style.fontWeight = '600';

			if (state.hasExplicitConsent && state.id) {
				heading.textContent = (i18n.consentId || 'Consent ID') + ': ' + state.id;
			} else {
				heading.textContent = i18n.noConsentRecorded || 'No explicit consent choice recorded yet.';
			}
			el.appendChild(heading);

			var ul = document.createElement('ul');
			for (var c = 0; c < CATEGORIES.length; c++) {
				var cat = CATEGORIES[c];
				var li = document.createElement('li');
				var statusText = cat === 'necessary'
					? (i18n.alwaysActive || 'Always Active')
					: (hasCategoryConsent(state.categories, cat) ? (i18n.allowed || 'Allowed') : (i18n.denied || 'Denied'));
				li.textContent = (hasOwn(labels, cat) ? labels[cat] : cat) + ': ' + statusText;
				ul.appendChild(li);
			}
			el.appendChild(ul);

			var btn = document.createElement('button');
			btn.type = 'button';
			btn.className = 'cg-shortcode-btn';
			btn.setAttribute('data-cg-open-modal', '');
			btn.textContent = i18n.changePreferences || 'Change Cookie Preferences';
			el.appendChild(btn);
		}
	}

	function observeDynamicElements() {
		if (typeof MutationObserver !== 'function' || !document.documentElement) {
			return;
		}
		mutationObserver = new MutationObserver(function (mutations) {
			var found = false;
			for (var i = 0; i < mutations.length; i++) {
				var added = mutations[i].addedNodes;
				for (var j = 0; j < added.length; j++) {
					var node = added[j];
					if (node.nodeType !== 1) {
						continue;
					}
					var tag = node.tagName;
					if (
						((tag === 'SCRIPT' || tag === 'IFRAME' || tag === 'IMG' || tag === 'SOURCE' || tag === 'LINK') && node.getAttribute('data-consent-category')) ||
						(node.querySelector && node.querySelector('script[type="text/plain"][data-consent-category], iframe[data-consent-category], img[data-consent-category], source[data-consent-category], link[data-consent-category]'))
					) {
						found = true;
						break;
					}
				}
				if (found) {
					break;
				}
			}
			if (found && !rescanScheduled) {
				rescanScheduled = true;
				setTimeout(function () {
					rescanScheduled = false;
					enqueueBlockedScripts(state.categories);
					syncIframes(state.categories);
					syncPixelsAndLinks(state.categories);
				}, 0);
			}
		});
		mutationObserver.observe(document.documentElement, { childList: true, subtree: true });
	}

	function bindEvents() {
		document.addEventListener('click', function (e) {
			if (!e.target || typeof e.target.closest !== 'function') {
				return;
			}
			var target = e.target.closest('[data-cg-accept-all], [data-cg-reject-all], [data-cg-open-modal], [data-cg-close-modal], [data-cg-save-prefs], [data-cg-do-not-sell], [data-cg-enable-category]');
			if (!target) {
				return;
			}

			if (target.hasAttribute('data-cg-accept-all')) {
				saveConsent({ necessary: true, preferences: true, analytics: true, marketing: true }, 'accept_all');
			} else if (target.hasAttribute('data-cg-reject-all')) {
				saveConsent({ necessary: true, preferences: false, analytics: false, marketing: false }, 'reject_all');
			} else if (target.hasAttribute('data-cg-open-modal')) {
				openModal();
			} else if (target.hasAttribute('data-cg-close-modal')) {
				closeModal();
			} else if (target.hasAttribute('data-cg-save-prefs')) {
				var updated = { necessary: true, preferences: false, analytics: false, marketing: false };
				var inputs = document.querySelectorAll('#cg-modal input[data-cg-category]');
				for (var i = 0; i < inputs.length; i++) {
					var cat = inputs[i].getAttribute('data-cg-category');
					if (isValidCategory(cat) && cat !== 'necessary') {
						updated[cat] = !!inputs[i].checked;
					}
				}
				saveConsent(updated, 'custom');
			} else if (target.hasAttribute('data-cg-do-not-sell')) {
				var dnsCats = normalizeCategories(state.categories);
				dnsCats.marketing = false;
				saveConsent(dnsCats, 'do_not_sell');
			} else if (target.hasAttribute('data-cg-enable-category')) {
				var enableCat = target.getAttribute('data-cg-enable-category');
				if (isValidCategory(enableCat) && enableCat !== 'necessary') {
					var next = normalizeCategories(state.categories);
					next[enableCat] = true;
					saveConsent(next, 'custom');
				}
			}
		});

		var modalBackdrop = getEl('cg-modal-backdrop');
		if (modalBackdrop) {
			modalBackdrop.addEventListener('click', closeModal);
		}

		document.addEventListener('keydown', function (e) {
			var active = getActiveDialog();
			if (!active) {
				return;
			}
			if (e.key === 'Escape' && active.isPreferencesModal) {
				closeModal();
				return;
			}
			if (e.key === 'Tab') {
				var focusable = getFocusableElements(active.element);
				if (!focusable.length) {
					return;
				}
				var first = focusable[0];
				var last = focusable[focusable.length - 1];
				var inside = active.element.contains(document.activeElement);
				if (!inside) {
					e.preventDefault();
					(e.shiftKey ? last : first).focus();
				} else if (e.shiftKey && document.activeElement === first) {
					e.preventDefault();
					last.focus();
				} else if (!e.shiftKey && document.activeElement === last) {
					e.preventDefault();
					first.focus();
				}
			}
		});
	}

	function init() {
		// Non-destructive migration: remove any legacy v1.0.8 localStorage consent payload.
		clearSyncStorageSignal();

		var rawSaved = readCookie(cfg.cookieName || 'consent_guard_consent');
		var saved = parseValidSavedConsent(rawSaved);
		var gpcEnabled = isGpcActive();

		if (saved) {
			state.id = saved.id;
			state.version = saved.version;
			state.timestamp = saved.timestamp;
			state.action = saved.action;
			state.hasExplicitConsent = true;

			// If GPC is now active while the saved cookie still granted marketing, persist
			// the effective opt-out and record a single gpc_opt_out audit entry.
			if (gpcEnabled && saved.rawMarketing === true) {
				saveConsent(saved.categories, 'gpc_opt_out', { silent: true, skipReload: true });
			} else {
				applyConsent(saved.categories, false);
				hideBanner();
			}
		} else {
			var initial = normalizeCategories(cfg.defaults || {});
			applyConsent(initial, false);

			// In CCPA-only mode with GPC signal, automatically record opt-out without nagging.
			if (cfg.complianceMode === 'ccpa' && gpcEnabled) {
				saveConsent(initial, 'gpc_opt_out', { silent: true, skipReload: true });
			} else {
				showBanner();
			}
		}

		bindEvents();
		setupCrossTabSync();
		observeDynamicElements();
	}

	// Public JS API for site developers and dynamic tag integrations.
	window.ConsentGuard = {
		getConsent: function () {
			return {
				id: state.id,
				version: state.version,
				hasExplicitConsent: state.hasExplicitConsent,
				gpcActive: isGpcActive(),
				categories: normalizeCategories(state.categories)
			};
		},
		hasConsent: function (category) {
			return hasCategoryConsent(state.categories, category);
		},
		openModal: openModal,
		closeModal: closeModal,
		acceptAll: function () {
			saveConsent({ necessary: true, preferences: true, analytics: true, marketing: true }, 'accept_all');
		},
		rejectAll: function () {
			saveConsent({ necessary: true, preferences: false, analytics: false, marketing: false }, 'reject_all');
		},
		doNotSell: function () {
			var next = normalizeCategories(state.categories);
			next.marketing = false;
			saveConsent(next, 'do_not_sell');
		},
		savePreferences: function (categories, action) {
			saveConsent(categories || {}, action || 'custom');
		},
		rescan: function () {
			enqueueBlockedScripts(state.categories);
			syncIframes(state.categories);
			syncPixelsAndLinks(state.categories);
		},
		onConsent: function (category, callback) {
			if (!isValidCategory(category) || typeof callback !== 'function') {
				return;
			}
			var entry = { category: category, fn: callback, fired: false };
			consentCallbacks.push(entry);
			if (hasCategoryConsent(state.categories, category)) {
				entry.fired = true;
				try {
					callback(normalizeCategories(state.categories));
				} catch (e) {
					// Isolate developer callback errors.
				}
			}
		},
		loadScript: function (category, src, attrs) {
			if (!isValidCategory(category) || typeof src !== 'string' || !src.trim()) {
				return null;
			}
			var el = document.createElement('script');
			var safeAttrs = {
				id: true,
				'class': true,
				nonce: true,
				integrity: true,
				crossorigin: true,
				referrerpolicy: true,
				nomodule: true,
				charset: true
			};

			if (attrs && typeof attrs === 'object' && !Array.isArray(attrs)) {
				var keys = Object.keys(attrs);
				for (var i = 0; i < keys.length; i++) {
					var rawKey = keys[i];
					var lowerKey = String(rawKey).toLowerCase();
					var val = attrs[rawKey];

					if (lowerKey === 'type') {
						if (typeof val === 'string' && val.trim().toLowerCase() === 'module') {
							el.setAttribute('data-consent-original-type', 'module');
						}
						continue;
					}
					if (lowerKey === 'async') {
						if (val !== false && val !== 'false') {
							el.setAttribute('data-consent-async', 'true');
						}
						continue;
					}
					if (lowerKey === 'defer') {
						continue;
					}
					if (lowerKey === 'nomodule') {
						if (val === true || val === '' || (typeof val === 'string' && val.trim().toLowerCase() === 'nomodule')) {
							el.setAttribute('nomodule', '');
						}
						continue;
					}
					if (lowerKey === 'group' && typeof val === 'string' && /^[a-zA-Z0-9_-]{1,64}$/.test(val.trim())) {
						el.setAttribute('data-consent-group', val.trim());
						continue;
					}
					if ((lowerKey === 'dependson' || lowerKey === 'depends-on') && typeof val === 'string' && val.trim()) {
						el.setAttribute('data-consent-depends-on', val.trim());
						continue;
					}
					// Never allow caller to overwrite src or internal consent metadata.
					if (lowerKey === 'src' || lowerKey.indexOf('data-consent-') === 0 || lowerKey.indexOf('data-cg-') === 0) {
						continue;
					}
					if (hasOwn(safeAttrs, lowerKey) || (lowerKey.indexOf('data-') === 0 && /^[a-z0-9_-]+$/.test(lowerKey))) {
						if (val !== false && val !== null && val !== undefined) {
							el.setAttribute(lowerKey, val === true ? '' : String(val));
						}
					}
				}
			}

			// Always enforce consent gate attributes last.
			el.setAttribute('type', 'text/plain');
			el.setAttribute('data-consent-category', category);
			el.setAttribute('data-consent-src', src.trim());

			var target = document.head || document.body || document.documentElement;
			if (target) {
				target.appendChild(el);
				enqueueBlockedScripts(state.categories);
			}
			return el;
		},
		setExternalProviderOptOut: function (providerOrId, optedOut) {
			if (typeof providerOrId !== 'string' || !providerOrId.trim()) {
				return;
			}
			var key = providerOrId.trim();
			if (optedOut) {
				externalProviderOptOuts[key] = true;
			} else {
				delete externalProviderOptOuts[key];
			}
		},
		retryCategory: function (categoryOrGroup) {
			if (typeof categoryOrGroup !== 'string' || !categoryOrGroup.trim()) {
				return;
			}
			var key = categoryOrGroup.trim();
			var matchScopes = ['cat:' + key, 'group:' + key, 'id:' + key];

			delete failedDependencyScopes['cat:' + key];
			delete failedDependencyScopes['group:' + key];
			delete failedDependencyScopes['id:' + key];

			var toRetry = [];
			var remainingFailed = [];
			for (var i = 0; i < failedExternalJobs.length; i++) {
				var job = failedExternalJobs[i];
				var matches = false;
				for (var s = 0; s < matchScopes.length; s++) {
					if (job.scopes.indexOf(matchScopes[s]) !== -1) {
						matches = true;
						break;
					}
				}
				if (matches) {
					toRetry.push(job);
				} else {
					remainingFailed.push(job);
				}
			}
			failedExternalJobs = remainingFailed;

			// Reconstruct and prepend failed external scripts ahead of waiting dependents.
			var retryPlaceholders = [];
			for (var r = 0; r < toRetry.length; r++) {
				var failedJob = toRetry[r];
				failedJob.status = 'retried';
				// Also clear all scopes belonging to the retried job if no other failed job holds them.
				for (var fs = 0; fs < failedJob.scopes.length; fs++) {
					var sc = failedJob.scopes[fs];
					var heldByOther = false;
					for (var rf = 0; rf < failedExternalJobs.length; rf++) {
						if (failedExternalJobs[rf].scopes.indexOf(sc) !== -1) {
							heldByOther = true;
							break;
						}
					}
					if (!heldByOther) {
						delete failedDependencyScopes[sc];
					}
				}

				if (!hasCategoryConsent(state.categories, failedJob.category)) {
					continue;
				}

				var retryPh = document.createElement('script');
				for (var ai = 0; ai < failedJob.savedAttrs.length; ai++) {
					retryPh.setAttribute(failedJob.savedAttrs[ai].name, failedJob.savedAttrs[ai].value);
				}
				retryPh.setAttribute('type', 'text/plain');
				retryPh.setAttribute('data-consent-category', failedJob.category);
				retryPh.setAttribute('data-consent-src', failedJob.src);
				retryPh.setAttribute('data-consent-queued', 'true');
				if (failedJob.nonce && !retryPh.nonce) {
					retryPh.nonce = failedJob.nonce;
				}

				if (failedJob.scriptEl && failedJob.scriptEl.parentNode) {
					failedJob.scriptEl.parentNode.replaceChild(retryPh, failedJob.scriptEl);
				} else {
					var target = document.head || document.body || document.documentElement;
					if (target) {
						target.appendChild(retryPh);
					}
				}
				retryPlaceholders.push(retryPh);
			}

			if (retryPlaceholders.length > 0) {
				orderedQueue = retryPlaceholders.concat(orderedQueue);
			}

			enqueueBlockedScripts(state.categories);
		}
	};

	if (document.readyState === 'loading') {
		document.addEventListener('DOMContentLoaded', init);
	} else {
		init();
	}
})();
