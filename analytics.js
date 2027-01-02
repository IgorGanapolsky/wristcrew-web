import crypto from 'node:crypto';
import fs from 'node:fs';

const BOT = /bot|crawl|spider|epochal|slurp|yandex|duckduckbot|bytespider|ahrefs|semrush|mj12|petalbot|preview|curl|wget|python|headless|phantom|playwright|puppeteer|monitor|uptime|fetch|http-client|claude|chatgpt|perplexity|facebookexternalhit|slackbot|discordbot|linkedinbot|telegrambot/i;
const UTM = ['utm_source', 'utm_medium', 'utm_campaign'];

export function isBotUserAgent(req) {
  const ua = String((req && req.headers && req.headers['user-agent']) || '');
  return Boolean(ua && BOT.test(ua));
}

export const FUNNEL_EVENT_TYPES = Object.freeze([
  'page_view',
  'calculator_used',
  'pdf_exported',
  'sunpass_matched',
  'concierge_asked',
  'dealer_appraisal_generated',
  'oauth_connect_clicked',
  'checkout_clicked',
  'audit_submitted',
]);

const FUNNEL_EVENT_SET = new Set(FUNNEL_EVENT_TYPES);

export const HIGH_INTENT_EVENTS = new Set([
  'checkout_clicked',
  'oauth_connect_clicked',
  'pdf_exported',
  'audit_submitted',
  'dealer_appraisal_generated',
  'sunpass_matched',
]);

const TOOL_EVENTS = new Set([
  'calculator_used',
  'concierge_asked',
  'pdf_exported',
  'sunpass_matched',
  'dealer_appraisal_generated',
]);

const EMAIL_RE = /[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/gi;
const PHONE_RE = /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]?\d{3}[\s.-]?\d{4}\b/g;
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
const SECRET_PREFIX_RE = /\b(?:sk|pk|rk|whsec|ghp|gho|ghu|ghs|ghr|xox[baprs]|phc|AIza|AKIA)[_-]?[A-Za-z0-9_-]{12,}\b/g;
const LONG_HEX_RE = /\b[A-Fa-f0-9]{32,}\b/g;

function stripPii(value, maxLen = 80) {
  if (value === undefined || value === null) return '';
  const cleaned = String(value)
    .replace(EMAIL_RE, ' ')
    .replace(BEARER_RE, ' ')
    .replace(JWT_RE, ' ')
    .replace(SECRET_PREFIX_RE, ' ')
    .replace(LONG_HEX_RE, ' ')
    .replace(PHONE_RE, ' ')
    .replace(/[\u0000-\u001F\u007F]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return cleaned.slice(0, maxLen);
}

function toSafeToken(value, maxLen = 36) {
  const token = stripPii(value, maxLen * 2)
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[_-]+|[_-]+$/g, '')
    .slice(0, maxLen)
    .replace(/[_-]+$/g, '');
  if (token === '__proto__' || token === 'constructor' || token === 'prototype') return '';
  return token;
}

function sanitizePagePath(rawPage) {
  const input = String(rawPage || '').trim();
  if (!input) return '/';
  let pathname = input;
  try {
    pathname = new URL(input, 'https://wristcrew.app').pathname;
  } catch {
    pathname = input.split(/[?#]/)[0];
  }
  const clean = stripPii(pathname, 80).replace(/[^A-Za-z0-9/_-]/g, '');
  if (!clean) return '/';
  return clean.startsWith('/') ? clean : `/${clean}`;
}

function sanitizeHost(rawHost) {
  const input = String(rawHost || '').trim();
  if (!input) return '';
  let host = input;
  if (input.includes('://') || input.includes('/')) {
    try {
      host = new URL(input.includes('://') ? input : `https://${input}`).hostname;
    } catch {
      host = input.split(/[/?#]/)[0];
    }
  }
  return stripPii(host, 100)
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, '')
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 100);
}

function sanitizeIdentifier(value, maxLen) {
  if (value === undefined || value === null) return '';
  const stripped = String(value)
    .replace(EMAIL_RE, '')
    .replace(PHONE_RE, '')
    .replace(/[^A-Za-z0-9_-]/g, '')
    .slice(0, maxLen);
  return stripped;
}

function roundPct(numerator, denominator) {
  if (!denominator || denominator <= 0) return 0;
  return Math.min(100, Math.round((numerator / denominator) * 10000) / 100);
}

export function optedOut(req) {
  return req.headers['sec-gpc'] === '1' || req.headers.dnt === '1';
}

export function buildEvent(req, url, event) {
  const ua = req.headers['user-agent'] || '';
  const properties = {
    path: url.pathname,
    device: /Mobi|iPhone|Android/.test(ua) ? 'phone' : 'computer',
    automated: !ua || BOT.test(ua),
  };
  try {
    const host = new URL(req.headers.referer).hostname;
    if (host !== 'wristcrew.app') properties.referrer_domain = host;
  } catch {}
  for (const name of UTM) {
    const value = url.searchParams.get(name);
    if (value && /^[\w.-]{1,60}$/.test(value)) properties[name] = value;
  }
  properties.$process_person_profile = false;
  properties.$geoip_disable = true;
  return { event, distinct_id: crypto.randomUUID(), properties };
}

export function posthogSender(apiKey) {
  return (event) => {
    fetch('https://us.i.posthog.com/i/v0/e/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey, ...event }),
      signal: AbortSignal.timeout(3000),
    }).catch(() => {});
  };
}

export function buildStripeClientReferenceId(attribution = {}) {
  const input = attribution && typeof attribution === 'object' ? attribution : {};
  const src = toSafeToken(input.utmSource ?? input.utm_source, 32) || 'direct';
  const cmp = toSafeToken(input.utmCampaign ?? input.utm_campaign, 40);
  const co = toSafeToken(input.company, 36);
  const rawPage = input.page;
  const pageClean = rawPage ? sanitizePagePath(rawPage).replace(/^\/+|\/+$/g, '') : '';
  const pg = rawPage ? (toSafeToken(pageClean || 'home', 32) || 'home') : '';
  const vid = sanitizeIdentifier(input.visitorId ?? input.visitor_id, 24);

  const parts = [`src_${src}`];
  if (cmp) parts.push(`cmp_${cmp}`);
  if (co) parts.push(`co_${co}`);
  if (pg) parts.push(`pg_${pg}`);
  if (vid) parts.push(`vid_${vid}`);

  const token = parts.join('__').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 190).replace(/[_-]+$/g, '');
  return token || 'src_direct';
}

export function parseClientReferenceId(rawRef) {
  const result = {
    utmSource: 'direct',
    utmCampaign: '',
    company: '',
    page: '',
    visitorId: '',
  };
  const input = String(rawRef || '').trim();
  if (!input) return result;
  for (const part of input.split('__')) {
    if (part.startsWith('src_')) {
      const val = toSafeToken(part.slice(4), 32);
      if (val) result.utmSource = val;
    } else if (part.startsWith('cmp_')) {
      result.utmCampaign = toSafeToken(part.slice(4), 40);
    } else if (part.startsWith('co_')) {
      result.company = toSafeToken(part.slice(3), 36);
    } else if (part.startsWith('pg_')) {
      const pg = toSafeToken(part.slice(3), 32);
      if (pg) result.page = pg === 'home' ? '/' : `/${pg}`;
    } else if (part.startsWith('vid_')) {
      result.visitorId = sanitizeIdentifier(part.slice(4), 24);
    }
  }
  return result;
}

export function verifyStripeWebhookSignature(
  rawBody,
  sigHeader,
  secret,
  { toleranceSec = 300, nowSec = Math.floor(Date.now() / 1000) } = {},
) {
  const key = String(secret || '').trim();
  if (!key) return { ok: false, error: 'stripe_webhook_unconfigured' };
  const header = String(sigHeader || '').trim();
  if (!header) return { ok: false, error: 'missing_stripe_signature' };

  let timestamp = null;
  const signatures = [];
  for (const piece of header.split(',')) {
    const idx = piece.indexOf('=');
    if (idx <= 0) continue;
    const k = piece.slice(0, idx).trim();
    const v = piece.slice(idx + 1).trim();
    if (k === 't' && /^\d{9,12}$/.test(v)) {
      timestamp = Number(v);
    } else if (k === 'v1' && /^[a-f0-9]{64}$/i.test(v)) {
      signatures.push(v.toLowerCase());
    }
  }
  if (timestamp === null || signatures.length === 0) {
    return { ok: false, error: 'malformed_stripe_signature' };
  }
  if (Math.abs(nowSec - timestamp) > toleranceSec) {
    return { ok: false, error: 'expired_stripe_signature' };
  }

  const expected = crypto
    .createHmac('sha256', key)
    .update(`${timestamp}.${String(rawBody || '')}`, 'utf8')
    .digest('hex');
  const expectedBuf = Buffer.from(expected, 'utf8');
  const matched = signatures.some((sig) => {
    const buf = Buffer.from(sig, 'utf8');
    return buf.length === expectedBuf.length && crypto.timingSafeEqual(buf, expectedBuf);
  });
  return matched ? { ok: true, timestamp } : { ok: false, error: 'invalid_stripe_signature' };
}

export function sanitizeFunnelEvent(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, status: 400, error: 'invalid_funnel_event' };
  }
  const event = String(raw.event || '').trim();
  if (!FUNNEL_EVENT_SET.has(event)) {
    return { ok: false, status: 400, error: 'invalid_funnel_event' };
  }

  const page = sanitizePagePath(raw.page);
  const utmSource = toSafeToken(raw.utmSource ?? raw.utm_source, 60) || 'direct';
  const utmMedium = toSafeToken(raw.utmMedium ?? raw.utm_medium, 60);
  const utmCampaign = toSafeToken(raw.utmCampaign ?? raw.utm_campaign, 80);
  const utmContent = toSafeToken(raw.utmContent ?? raw.utm_content, 80);
  const ref = stripPii(raw.ref, 80);
  const company = stripPii(raw.company, 80);
  const fleetSize = stripPii(raw.fleetSize ?? raw.fleet_size ?? raw.fleet, 40);
  const market = stripPii(raw.market, 60);
  const offer = stripPii(raw.offer, 80);
  const visitorId = sanitizeIdentifier(raw.visitorId ?? raw.visitor_id, 40);
  const referrerHost = sanitizeHost(raw.referrerHost ?? raw.referrer_host);

  const clientReferenceId = buildStripeClientReferenceId({
    utmSource,
    utmCampaign,
    company,
    page,
    visitorId,
  });

  const parsedTs = raw.ts ? new Date(raw.ts) : null;
  const ts = parsedTs && !Number.isNaN(parsedTs.getTime()) ? parsedTs.toISOString() : new Date().toISOString();

  return {
    ok: true,
    event: {
      ts,
      event,
      highIntent: HIGH_INTENT_EVENTS.has(event),
      page,
      utmSource,
      utmMedium,
      utmCampaign,
      utmContent,
      ref,
      company,
      fleetSize,
      market,
      offer,
      clientReferenceId,
      visitorId,
      referrerHost,
    },
  };
}

export class FunnelAnalyticsStore {
  constructor({
    maxEvents = 2000,
    logPath = process.env.ANALYTICS_LOG_PATH || '/tmp/wristcrew-funnel.jsonl',
    hydrate = false,
  } = {}) {
    this.maxEvents = Math.max(1, Number(maxEvents) || 2000);
    this.logPath = logPath || '';
    this.events = [];
    this.conversions = [];
    this.seenConversionIds = new Set();
    if (hydrate && this.logPath) {
      this.#hydrateFromLog();
    }
  }

  #hydrateFromLog() {
    try {
      const content = fs.readFileSync(this.logPath, 'utf8');
      const lines = content.split('\n').filter(Boolean);
      const recentLines = lines.slice(-this.maxEvents);
      for (const line of recentLines) {
        try {
          const parsed = JSON.parse(line);
          if (parsed && parsed.kind === 'stripe_conversion') {
            this.recordStripeConversion(parsed, { persist: false });
            continue;
          }
          const sanitized = sanitizeFunnelEvent(parsed);
          if (sanitized.ok) this.events.push(sanitized.event);
        } catch {}
      }
    } catch {}
  }

  recordStripeConversion(raw, { persist = true } = {}) {
    if (!raw || typeof raw !== 'object') {
      return { ok: false, error: 'invalid_conversion' };
    }
    const eventId = sanitizeIdentifier(raw.eventId ?? raw.id, 80);
    if (!eventId) return { ok: false, error: 'missing_event_id' };
    if (this.seenConversionIds.has(eventId)) {
      return { ok: true, duplicate: true, recorded: false };
    }
    const amountCents = Number(raw.amountCents ?? raw.amount_total ?? raw.amount_paid ?? 0);
    const livemode = Boolean(raw.livemode);
    const currency = toSafeToken(raw.currency || 'usd', 8) || 'usd';
    const eventType = stripPii(raw.eventType || 'checkout.session.completed', 60);
    const refId = sanitizeIdentifier(raw.clientReferenceId ?? raw.client_reference_id, 190);
    const parsedRef = parseClientReferenceId(refId);
    const parsedTs = raw.ts ? new Date(raw.ts) : null;
    const ts = parsedTs && !Number.isNaN(parsedTs.getTime()) ? parsedTs.toISOString() : new Date().toISOString();

    this.seenConversionIds.add(eventId);
    if (!livemode || !Number.isFinite(amountCents) || amountCents <= 0) {
      return { ok: true, duplicate: false, recorded: false, ignoredReason: livemode ? 'non_positive_amount' : 'test_mode', attribution: parsedRef };
    }

    const entry = {
      kind: 'stripe_conversion',
      ts,
      eventId,
      eventType,
      livemode: true,
      currency,
      amountCents: Math.round(amountCents),
      amountUsd: Math.round(amountCents) / 100,
      clientReferenceId: refId,
      utmSource: parsedRef.utmSource,
      utmCampaign: parsedRef.utmCampaign,
      company: parsedRef.company,
      page: parsedRef.page,
      visitorId: parsedRef.visitorId,
    };
    this.conversions.push(entry);
    while (this.conversions.length > this.maxEvents) {
      this.conversions.shift();
    }
    if (persist && this.logPath) {
      try {
        fs.appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, 'utf8');
      } catch {}
    }
    return { ok: true, duplicate: false, recorded: true, conversion: entry, attribution: parsedRef };
  }

  record(raw) {
    const sanitized = sanitizeFunnelEvent(raw);
    if (!sanitized.ok) return sanitized;
    const entry = sanitized.event;
    this.events.push(entry);
    while (this.events.length > this.maxEvents) {
      this.events.shift();
    }
    if (this.logPath) {
      try {
        fs.appendFileSync(this.logPath, `${JSON.stringify(entry)}\n`, 'utf8');
      } catch {}
    }
    return { ok: true, event: entry };
  }

  getSummary() {
    const funnelCounts = Object.fromEntries(FUNNEL_EVENT_TYPES.map((name) => [name, 0]));
    const visitors = new Set();
    const bySource = {};
    const byCampaign = {};
    const highIntentEvents = [];
    let toolEvents = 0;

    const bumpBucket = (map, key, ev) => {
      if (!Object.hasOwn(map, key)) map[key] = { views: 0, highIntent: 0, checkoutClicks: 0 };
      if (ev.event === 'page_view') map[key].views += 1;
      if (ev.highIntent) map[key].highIntent += 1;
      if (ev.event === 'checkout_clicked') map[key].checkoutClicks += 1;
    };

    for (const ev of this.events) {
      if (Object.hasOwn(funnelCounts, ev.event)) funnelCounts[ev.event] += 1;
      if (ev.visitorId) visitors.add(ev.visitorId);
      if (TOOL_EVENTS.has(ev.event)) toolEvents += 1;
      if (ev.highIntent) highIntentEvents.push(ev);
      bumpBucket(bySource, ev.utmSource || 'direct', ev);
      bumpBucket(byCampaign, ev.utmCampaign || 'none', ev);
    }

    const highIntentCount = highIntentEvents.length;
    const recentHighIntent = highIntentEvents
      .slice(-25)
      .reverse()
      .map((ev) => ({
        ts: ev.ts,
        event: ev.event,
        page: ev.page,
        company: ev.company,
        market: ev.market,
        fleetSize: ev.fleetSize,
        offer: ev.offer,
        utmSource: ev.utmSource,
        utmCampaign: ev.utmCampaign,
        clientReferenceId: ev.clientReferenceId,
      }));

    let settledCents = 0;
    const revenueBySource = {};
    const revenueByCampaign = {};
    for (const conv of this.conversions) {
      settledCents += conv.amountCents;
      const src = conv.utmSource || 'direct';
      const cmp = conv.utmCampaign || 'none';
      if (!Object.hasOwn(revenueBySource, src)) revenueBySource[src] = { paidCount: 0, revenueUsd: 0 };
      revenueBySource[src].paidCount += 1;
      revenueBySource[src].revenueUsd = Math.round((revenueBySource[src].revenueUsd + conv.amountUsd) * 100) / 100;
      if (!Object.hasOwn(revenueByCampaign, cmp)) revenueByCampaign[cmp] = { paidCount: 0, revenueUsd: 0 };
      revenueByCampaign[cmp].paidCount += 1;
      revenueByCampaign[cmp].revenueUsd = Math.round((revenueByCampaign[cmp].revenueUsd + conv.amountUsd) * 100) / 100;
    }

    const paidCount = this.conversions.length;
    const settledRevenueUsd = Math.round(settledCents) / 100;

    return {
      totalEvents: this.events.length,
      uniqueVisitors: visitors.size,
      funnelCounts,
      conversionRates: {
        toolToHighIntentPct: roundPct(highIntentCount, toolEvents),
        visitToCheckoutPct: roundPct(funnelCounts.checkout_clicked, funnelCounts.page_view),
        checkoutToPaidPct: roundPct(paidCount, funnelCounts.checkout_clicked),
        visitToPaidPct: roundPct(paidCount, funnelCounts.page_view),
        highIntentCount,
      },
      bySource,
      byCampaign,
      revenue: {
        settledRevenueUsd,
        paidConversionsCount: paidCount,
        bySource: revenueBySource,
        byCampaign: revenueByCampaign,
        targetAfterTaxDailyUsd: 300,
        requiredGrossDailyUsd: 445,
      },
      recentHighIntent,
    };
  }

  getRevOpsObservability({
    release = '',
    uptimeSeconds = 0,
    sentryConfigured = false,
    teslaReady = false,
    stripeWebhookConfigured = false,
  } = {}) {
    const summary = this.getSummary();
    return {
      ...summary,
      observability: {
        release: String(release || ''),
        uptimeSeconds: Math.max(0, Math.round(Number(uptimeSeconds) || 0)),
        sentryConfigured: Boolean(sentryConfigured),
        teslaReady: Boolean(teslaReady),
        stripeWebhookConfigured: Boolean(stripeWebhookConfigured),
        analyticsPersistence: Boolean(this.logPath),
        botFilteringEnabled: true,
        offSwitchActive: false,
      },
    };
  }
}
