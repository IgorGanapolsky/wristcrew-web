(function () {
  var STORAGE_KEY = 'wc_attr_v1';
  var ENDPOINT = '/api/analytics/event';

  var BOT_UA_RE = /bot|crawl|spider|epochal|slurp|yandex|duckduck|bytespider|ahrefs|semrush|mj12|petalbot|headless|phantom|playwright|puppeteer|curl|wget|python|preview|facebookexternalhit|slackbot|discordbot|linkedinbot|telegrambot|whatsapp/i;

  function isOptedOut() {
    try {
      var nav = typeof navigator !== 'undefined' ? navigator : null;
      if (nav && (nav.doNotTrack === '1' || nav.globalPrivacyControl === true)) return true;
      if (typeof window !== 'undefined' && window.doNotTrack === '1') return true;
    } catch (e) {}
    return false;
  }

  function isAutomatedClient() {
    try {
      var nav = typeof navigator !== 'undefined' ? navigator : null;
      if (!nav) return false;
      if (nav.webdriver === true) return true;
      var ua = String(nav.userAgent || '');
      if (ua && BOT_UA_RE.test(ua)) return true;
    } catch (e) {}
    return false;
  }

  function sanitizeToken(val, maxLen) {
    var token = String(val || '')
      .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/gi, ' ')
      .replace(/(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]?\d{3}[\s.-]?\d{4}\b/g, ' ')
      .replace(/\b(?:sk|pk|rk|whsec|ghp|gho|xox[baprs])_[A-Za-z0-9_-]{8,}\b/gi, ' ')
      .replace(/\bbearer\s+[A-Za-z0-9._-]{8,}\b/gi, ' ')
      .replace(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]*)?/g, ' ')
      .replace(/\b[a-f0-9]{32,}\b/gi, ' ')
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, '_')
      .replace(/_+/g, '_')
      .replace(/^[_-]+|[_-]+$/g, '')
      .slice(0, maxLen)
      .replace(/[_-]+$/g, '');
    if (token === '__proto__' || token === 'constructor' || token === 'prototype') return '';
    return token;
  }

  function sanitizeId(val, maxLen) {
    return String(val || '').replace(/[^A-Za-z0-9_-]/g, '').slice(0, maxLen);
  }

  function randomVisitorId() {
    try {
      if (window.crypto && typeof window.crypto.randomUUID === 'function') {
        return 'v_' + window.crypto.randomUUID().replace(/-/g, '').slice(0, 16);
      }
    } catch (e) {}
    return 'v_' + Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-6);
  }

  function readStorage() {
    try {
      var raw = window.localStorage.getItem(STORAGE_KEY);
      if (!raw) return null;
      var parsed = JSON.parse(raw);
      return parsed && typeof parsed === 'object' ? parsed : null;
    } catch (e) {
      return null;
    }
  }

  function writeStorage(data) {
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(data));
    } catch (e) {}
  }

  function currentPagePath() {
    var p = (window.location && window.location.pathname) || '/';
    return p.slice(0, 80) || '/';
  }

  function currentReferrerHost() {
    try {
      if (!document.referrer) return '';
      var host = new URL(document.referrer).hostname.toLowerCase();
      return host === window.location.hostname.toLowerCase() ? '' : host;
    } catch (e) {
      return '';
    }
  }

  function parseQueryAttribution() {
    var params = new URLSearchParams((window.location && window.location.search) || '');
    return {
      utmSource: (params.get('utm_source') || '').trim().slice(0, 60),
      utmMedium: (params.get('utm_medium') || '').trim().slice(0, 60),
      utmCampaign: (params.get('utm_campaign') || '').trim().slice(0, 80),
      utmContent: (params.get('utm_content') || '').trim().slice(0, 80),
      ref: (params.get('ref') || '').trim().slice(0, 80),
      company: (params.get('company') || '').trim().slice(0, 80),
      fleetSize: (params.get('fleet') || '').trim().slice(0, 40),
      market: (params.get('market') || '').trim().slice(0, 60),
    };
  }

  function mergeTouch(base, incoming) {
    var out = {};
    var sourceChanged = Boolean(incoming && incoming.utmSource && base && base.utmSource && incoming.utmSource !== base.utmSource);
    var utmKeys = ['utmSource', 'utmMedium', 'utmCampaign', 'utmContent', 'ref'];
    var bizKeys = ['company', 'fleetSize', 'market'];
    for (var i = 0; i < utmKeys.length; i += 1) {
      var uk = utmKeys[i];
      out[uk] = (incoming && incoming[uk]) || (sourceChanged ? '' : ((base && base[uk]) || ''));
    }
    for (var j = 0; j < bizKeys.length; j += 1) {
      var bk = bizKeys[j];
      out[bk] = (incoming && incoming[bk]) || (base && base[bk]) || '';
    }
    return out;
  }

  function initState() {
    var existing = readStorage();
    var incoming = parseQueryAttribution();
    var now = new Date().toISOString();
    var page = currentPagePath();
    var visitorId = (existing && sanitizeId(existing.visitorId, 40)) || randomVisitorId();
    var hasIncoming = Object.keys(incoming).some(function (k) { return Boolean(incoming[k]); });
    var firstTouch = existing && existing.firstTouch
      ? existing.firstTouch
      : Object.assign(mergeTouch({}, incoming), { landingPage: page, ts: now });
    var priorLast = (existing && existing.lastTouch) || firstTouch;
    var lastTouch = Object.assign(
      mergeTouch(priorLast, hasIncoming ? incoming : {}),
      { page: page, ts: now }
    );
    var state = {
      visitorId: visitorId,
      firstTouch: firstTouch,
      lastTouch: lastTouch,
    };
    writeStorage(state);
    return state;
  }

  var optedOut = isOptedOut() || isAutomatedClient();
  if (optedOut) {
    window.wcTrack = function () {};
    window.wcTagStripeLinks = function () {};
    window.wcGetAttribution = function () { return { utmSource: 'direct', page: currentPagePath() }; };
    window.wcBuildClientReferenceId = buildClientReferenceId;
    return;
  }

  var state = initState();

  function activeAttribution() {
    var lt = state.lastTouch || {};
    var ft = state.firstTouch || {};
    var hasLastUtm = Boolean(lt.utmSource || lt.utmMedium || lt.utmCampaign || lt.utmContent || lt.ref);
    var utm = hasLastUtm ? lt : ft;
    return {
      visitorId: state.visitorId,
      page: currentPagePath(),
      referrerHost: currentReferrerHost(),
      utmSource: utm.utmSource || 'direct',
      utmMedium: utm.utmMedium || '',
      utmCampaign: utm.utmCampaign || '',
      utmContent: utm.utmContent || '',
      ref: utm.ref || '',
      company: lt.company || ft.company || '',
      fleetSize: lt.fleetSize || ft.fleetSize || '',
      market: lt.market || ft.market || '',
    };
  }

  function buildClientReferenceId(attr) {
    var a = attr || activeAttribution();
    var src = sanitizeToken(a.utmSource, 32) || 'direct';
    var cmp = sanitizeToken(a.utmCampaign, 40);
    var co = sanitizeToken(a.company, 36);
    var rawPage = String(a.page || '/').replace(/^\/+|\/+$/g, '');
    var pg = sanitizeToken(rawPage || 'home', 32) || 'home';
    var vid = sanitizeId(a.visitorId, 24);
    var parts = ['src_' + src];
    if (cmp) parts.push('cmp_' + cmp);
    if (co) parts.push('co_' + co);
    if (pg) parts.push('pg_' + pg);
    if (vid) parts.push('vid_' + vid);
    return parts.join('__').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 190).replace(/[_-]+$/g, '') || 'src_direct';
  }

  function sendPayload(payload) {
    var body = JSON.stringify(payload);
    try {
      if (navigator && typeof navigator.sendBeacon === 'function') {
        var sent = navigator.sendBeacon(ENDPOINT, new Blob([body], { type: 'application/json' }));
        if (sent) return;
      }
    } catch (e) {}
    try {
      if (typeof fetch === 'function') {
        fetch(ENDPOINT, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: body,
          keepalive: true,
        }).catch(function () {});
      }
    } catch (e) {}
  }

  var EXTRA_KEYS = ['page', 'utmSource', 'utmMedium', 'utmCampaign', 'utmContent', 'ref', 'company', 'fleetSize', 'market', 'offer'];

  function wcTrack(eventName, extra) {
    if (!eventName || typeof eventName !== 'string') return;
    var attr = activeAttribution();
    var payload = {
      event: eventName,
      visitorId: attr.visitorId,
      page: attr.page || currentPagePath(),
      referrerHost: attr.referrerHost,
      utmSource: attr.utmSource,
      utmMedium: attr.utmMedium,
      utmCampaign: attr.utmCampaign,
      utmContent: attr.utmContent,
      ref: attr.ref,
      company: attr.company,
      fleetSize: attr.fleetSize,
      market: attr.market,
      offer: '',
    };
    if (extra && typeof extra === 'object') {
      for (var i = 0; i < EXTRA_KEYS.length; i += 1) {
        var key = EXTRA_KEYS[i];
        if (Object.prototype.hasOwnProperty.call(extra, key) && extra[key] !== undefined && extra[key] !== null) {
          payload[key] = String(extra[key]);
        }
      }
    }
    payload.clientReferenceId = buildClientReferenceId(payload);
    sendPayload(payload);
    return payload.clientReferenceId;
  }

  function tagStripeLink(anchor) {
    if (!anchor || !anchor.getAttribute) return;
    var rawHref = anchor.getAttribute('href');
    if (!rawHref || rawHref.indexOf('buy.stripe.com') === -1) return;
    try {
      var parsed = new URL(rawHref, window.location.origin);
      if (parsed.hostname !== 'buy.stripe.com' && !parsed.hostname.endsWith('.buy.stripe.com')) return;
      var refId = buildClientReferenceId(activeAttribution());
      if (parsed.searchParams.get('client_reference_id') === refId) return;
      parsed.searchParams.set('client_reference_id', refId);
      anchor.setAttribute('href', parsed.toString());
    } catch (e) {}
  }

  function tagAllStripeLinks() {
    if (!document || !document.querySelectorAll) return;
    var links = document.querySelectorAll('a[href*="buy.stripe.com"]');
    for (var i = 0; i < links.length; i += 1) {
      tagStripeLink(links[i]);
    }
  }

  function extractOfferLabel(anchor) {
    var explicit = anchor.getAttribute('data-offer');
    if (explicit) return explicit;
    if (anchor.id) return anchor.id;
    return (anchor.textContent || '').replace(/\s+/g, ' ').trim().slice(0, 80) || 'stripe_checkout';
  }

  function bindGlobalListeners() {
    if (!document || !document.addEventListener) return;
    document.addEventListener('click', function (ev) {
      var target = ev.target && ev.target.closest ? ev.target.closest('a[href]') : null;
      if (!target) return;
      var href = target.getAttribute('href') || '';
      if (href.indexOf('buy.stripe.com') !== -1) {
        tagStripeLink(target);
        wcTrack('checkout_clicked', { offer: extractOfferLabel(target) });
        return;
      }
      if (href.indexOf('/api/tesla/oauth/start') !== -1) {
        wcTrack('oauth_connect_clicked', { offer: target.getAttribute('data-offer') || 'tesla_oauth' });
      }
    }, true);

    if (typeof MutationObserver === 'function' && document.documentElement) {
      var observer = new MutationObserver(function (mutations) {
        for (var i = 0; i < mutations.length; i += 1) {
          var m = mutations[i];
          if (m.type === 'attributes' && m.target && m.target.tagName === 'A') {
            tagStripeLink(m.target);
          } else if (m.type === 'childList' && m.addedNodes && m.addedNodes.length) {
            for (var j = 0; j < m.addedNodes.length; j += 1) {
              var node = m.addedNodes[j];
              if (!node || node.nodeType !== 1) continue;
              if (node.tagName === 'A') tagStripeLink(node);
              if (node.querySelectorAll) {
                var nested = node.querySelectorAll('a[href*="buy.stripe.com"]');
                for (var k = 0; k < nested.length; k += 1) tagStripeLink(nested[k]);
              }
            }
          }
        }
      });
      observer.observe(document.documentElement, {
        subtree: true,
        childList: true,
        attributes: true,
        attributeFilter: ['href'],
      });
    }
  }

  window.wcTrack = wcTrack;
  window.wcTagStripeLinks = tagAllStripeLinks;
  window.wcGetAttribution = activeAttribution;
  window.wcBuildClientReferenceId = buildClientReferenceId;

  function boot() {
    tagAllStripeLinks();
    bindGlobalListeners();
    wcTrack('page_view');
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', boot, { once: true });
  } else {
    boot();
  }
})();
