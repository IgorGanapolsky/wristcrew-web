import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  A2AChannelRouter,
  isEmergencyNumber,
  verifyMetaHubSignature,
  verifySlackSignature,
} from './a2a-router.js';
import {
  Sentry,
  initSentry,
  isSentryActive,
  resolveSentryRelease,
  startChannelsCronHeartbeat,
  withRequestSpan,
} from './sentry.js';
import {
  buildEvent,
  FunnelAnalyticsStore,
  isBotUserAgent,
  optedOut,
  parseClientReferenceId,
  posthogSender,
  verifyStripeWebhookSignature,
} from './analytics.js';
import { bucketStore, parseSignup, rateLimiter, removeListed } from './waitlist.js';
import { estimateMarkdownTokens, handleSiteMcpRequest } from './agent-readiness.js';
import {
  buildAgent402Catalog,
  buildAgent402Challenge,
  buildAgentSkillMarkdown,
  buildOffersCatalog,
  buildOpenApiSpec,
  buildRideshareFleetAudit,
  buildTeslaOAuthStart,
  buildTeslaStatus,
  buildTuroTurnoverPacket,
  dispatchGuestConciergeEscalation,
  estimateFleetApiMonthlyCost,
  evaluateFleetExpansionEconomics,
  evaluateFleetTelemetryAnomaly,
  evaluateGuestConciergeQuestion,
  evaluateTeslaCommuteEvent,
  evaluateUsedTeslaAppraisal,
  exchangeTeslaOAuthCode,
  fetchZeroWakeCachedSnapshot,
  manageTeslaGuestKey,
  matchSunPassCsv,
  normalizePublicKeyPem,
  parseTeslaOAuthStateCookie,
  signTeslaAuditSession,
  signTeslaOAuthState,
  verifyTeslaAuditSession,
  verifyTeslaOAuthState,
  verifyTeslaWebhookSignature,
} from './tesla-fleet.js';
import {
  analyzePowerwallFleetMl,
  diagnoseTeslaServiceGraphRag,
} from './tesla-intelligence.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const STARTED_AT = new Date().toISOString();

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function readBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    const declaredLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      req.pause();
      reject(new Error('payload_too_large'));
      return;
    }
    const chunks = [];
    let size = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      size += chunk.length;
      if (size > maxBytes) {
        settled = true;
        chunks.length = 0;
        req.pause();
        reject(new Error('payload_too_large'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) resolve(Buffer.concat(chunks).toString('utf8'));
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

// The answer to a sign-up sent without JavaScript.
function renderSignupResult(ok, message) {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Waitlist — Wristcrew</title>
<style>:root{color-scheme:dark}body{font-family:-apple-system,sans-serif;background:#080b10;color:#f3f6fb;max-width:560px;margin:0 auto;padding:64px 20px;line-height:1.6}a{color:#bff84f}</style>
</head><body><h1>${ok ? "You're on the list" : 'Not saved'}</h1><p>${message}</p><p><a href="/#waitlist">Back to Wristcrew</a></p></body></html>`;
}

function renderLegalPage({ path: pagePath, title, heading, updated, bodyHtml }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='9' fill='%23bff84f'/%3E%3Ctext x='16' y='23' font-family='sans-serif' font-weight='900' font-size='20' text-anchor='middle' fill='%230a1204'%3EW%3C/text%3E%3C/svg%3E">
  <title>${title} — Wristcrew</title>
  <link rel="canonical" href="https://wristcrew.app${pagePath}" />
  <style>
    :root { color-scheme: dark; --bg: #080b10; --card: #11161f; --text: #f3f6fb; --muted: #9aa7b8; --lime: #bff84f; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", sans-serif; background: var(--bg); color: var(--text); line-height: 1.65; }
    main { max-width: 760px; margin: 0 auto; padding: 48px 20px 80px; }
    a { color: var(--lime); }
    .card { background: var(--card); border: 1px solid rgba(255,255,255,.1); border-radius: 18px; padding: 28px; margin-top: 20px; }
    h1 { margin: 0 0 8px; font-size: 2rem; }
    .meta { color: var(--muted); font-size: 0.9rem; }
  </style>
</head>
<body>
  <main>
    <a href="/">&larr; Back to Wristcrew</a>
    <div class="card">
      <h1>${heading}</h1>
      <p class="meta">Effective ${updated} · Operated by Igor Ganapolsky</p>
      ${bodyHtml}
    </div>
  </main>
</body>
</html>`;
}

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

export function resolveTeslaRedirectUri(value) {
  const raw = String(value || '').trim();
  if (!raw) return { ok: true, redirectUri: '' };
  try {
    const parsed = new URL(raw);
    const secure = parsed.protocol === 'https:' || (parsed.protocol === 'http:' && LOCAL_HOSTS.has(parsed.hostname));
    if (!secure || parsed.username || parsed.password || parsed.search || parsed.hash || parsed.pathname !== '/api/tesla/oauth/callback') {
      return { ok: false, redirectUri: '' };
    }
    return { ok: true, redirectUri: parsed.toString() };
  } catch {
    return { ok: false, redirectUri: '' };
  }
}

export function resolveFrameAncestors(value) {
  return String(value || '').split(/[\s,]+/).filter(Boolean).flatMap((item) => {
    try {
      const parsed = new URL(item);
      if (parsed.protocol !== 'https:' || parsed.origin !== item.replace(/\/$/, '')) return [];
      return [parsed.origin];
    } catch {
      return [];
    }
  });
}

export function createServer({
  adminToken = process.env.WRISTCREW_ADMIN_TOKEN || '',
  clarityId = process.env.CLARITY_PROJECT_ID || '',
  a2aSecret = process.env.A2A_WEBHOOK_SECRET || '',
  slackSigningSecret = process.env.SLACK_SIGNING_SECRET || '',
  whatsappVerifyToken = process.env.WHATSAPP_VERIFY_TOKEN || '',
  whatsappAppSecret = process.env.WHATSAPP_APP_SECRET || '',
  allowlistedPeers = (process.env.A2A_PEER_ALLOWLIST || '').split(',').map((s) => s.trim()).filter(Boolean),
  posthogKey = process.env.POSTHOG_KEY || '',
  track = posthogKey ? posthogSender(posthogKey) : () => {},
  saveSignup = bucketStore(),
  allowSignup = rateLimiter(),
  teslaPublicKeyPem = process.env.TESLA_FLEET_PUBLIC_KEY_PEM || '',
  teslaClientId = process.env.TESLA_CLIENT_ID || '',
  teslaClientSecret = process.env.TESLA_CLIENT_SECRET || '',
  teslaWebhookSecret = process.env.TESLA_WEBHOOK_SECRET || '',
  teslaCheckoutUrl = process.env.TESLA_CHECKOUT_URL || '',
  teslaRedirectUri = process.env.TESLA_REDIRECT_URI || '',
  frameAncestors = process.env.WRISTCREW_FRAME_ANCESTORS || '',
  teslaFetch = fetch,
  guestEscalationNotifier = null,
  wristcrewFleetCheckoutUrl = process.env.WRISTCREW_FLEET_CHECKOUT_URL || '',
  wristcrewProCheckoutUrl = process.env.WRISTCREW_PRO_CHECKOUT_URL || '',
  wristcrewConciergeCheckoutUrl = process.env.WRISTCREW_CONCIERGE_CHECKOUT_URL || '',
  wristcrewGumroadKitUrl = process.env.WRISTCREW_GUMROAD_KIT_URL || '',
  stripeWebhookSecret = process.env.STRIPE_WEBHOOK_SECRET || '',
  analyticsLogPath = process.env.ANALYTICS_LOG_PATH || '/tmp/wristcrew-funnel.jsonl',
  funnelStore = new FunnelAnalyticsStore({ logPath: analyticsLogPath }),
} = {}) {
  const oauthStateKey = String(teslaWebhookSecret || teslaClientSecret || crypto.randomBytes(32).toString('hex'));
  const teslaRedirect = resolveTeslaRedirectUri(teslaRedirectUri);
  const frameAncestorOrigins = resolveFrameAncestors(frameAncestors);
  const isSecureRequest = (req) => {
    const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
    if (proto === 'https' || Boolean(req.socket?.encrypted)) return true;
    const rawHost = String(req.headers.host || '').trim().toLowerCase();
    const host = rawHost.startsWith('[') ? rawHost.slice(0, rawHost.indexOf(']') + 1) : rawHost.split(':')[0];
    return host !== 'localhost' && host !== '127.0.0.1' && host !== '[::1]';
  };
  const formatOAuthCookie = (req, name, value, maxAge) => {
    const attrs = [`${name}=${value}`, 'HttpOnly'];
    if (isSecureRequest(req)) attrs.push('Secure');
    attrs.push('SameSite=Lax', 'Path=/api/tesla/oauth', `Max-Age=${maxAge}`);
    return attrs.join('; ');
  };
  const readCookie = (req, name) => {
    const raw = String(req.headers.cookie || '');
    for (const part of raw.split(';')) {
      const idx = part.indexOf('=');
      if (idx > 0 && part.slice(0, idx).trim() === name) {
        return part.slice(idx + 1).trim();
      }
    }
    return '';
  };
  const safeClarity = /^[a-zA-Z0-9]{6,20}$/.test(clarityId) ? clarityId : '';
  const count = (req, url, event) => {
    if (posthogKey && !optedOut(req)) track(buildEvent(req, url, event));
  };
  const COUNTED_PAGES = new Set(['/', '/index.html', '/whats-new', '/privacy', '/terms', '/tesla', '/guest', '/dealer', '/rideshare', '/energy', '/repair', '/guide/turo-tesla-supercharger-reimbursement', '/guide/turo-fsd-supervised-extra-setup', '/app', '/services', '/start']);
  const TAPS = { '/e/waitlist': 'waitlist_click', '/e/mac': 'mac_contact_click', '/e/tesla': 'tesla_click', '/e/webapp': 'webapp_click', '/e/services': 'services_click', '/e/start': 'start_quiz_click' };
  const indexHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  const teslaHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'tesla.html'), 'utf8');
  const guestHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'guest.html'), 'utf8');
  const dealerHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'dealer.html'), 'utf8');
  const rideshareHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'rideshare.html'), 'utf8');
  const energyHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'energy.html'), 'utf8');
  const repairHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'repair.html'), 'utf8');
  const guideTuroHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'guide-turo-supercharger.html'), 'utf8');
  const guideFsdHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'guide-turo-fsd-extra.html'), 'utf8');
  const appHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'app.html'), 'utf8');
  const servicesHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'services.html'), 'utf8');
  const startHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'start.html'), 'utf8');
  const manifestJson = fs.readFileSync(path.join(PUBLIC_DIR, 'manifest.webmanifest'), 'utf8');
  const attributionJs = fs.readFileSync(path.join(PUBLIC_DIR, 'attribution.js'), 'utf8');
  const teslaEnv = {
    TESLA_FLEET_PUBLIC_KEY_PEM: teslaPublicKeyPem,
    TESLA_CLIENT_ID: teslaClientId,
    TESLA_CLIENT_SECRET: teslaClientSecret,
    TESLA_WEBHOOK_SECRET: teslaWebhookSecret,
    TESLA_CHECKOUT_URL: teslaCheckoutUrl,
    WRISTCREW_FLEET_CHECKOUT_URL: wristcrewFleetCheckoutUrl,
    WRISTCREW_PRO_CHECKOUT_URL: wristcrewProCheckoutUrl,
    WRISTCREW_CONCIERGE_CHECKOUT_URL: wristcrewConciergeCheckoutUrl,
    WRISTCREW_GUMROAD_KIT_URL: wristcrewGumroadKitUrl,
  };
  const heroJpg = fs.readFileSync(path.join(PUBLIC_DIR, 'assets', 'wristcrew-autopilot-hero.jpg'));
  const archJpg = fs.readFileSync(path.join(PUBLIC_DIR, 'assets', 'zero-wake-tesla-architecture.jpg'));
  // What's new shares the home page's styles.
  const whatsNewHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'whats-new.html'), 'utf8')
    .replace('<!--STYLE-->', indexHtml.match(/<style>[\s\S]*?<\/style>/)[0]);
  const appShot = fs.readFileSync(path.join(PUBLIC_DIR, 'app-home.webp'));
  const llmsTxt = fs.readFileSync(path.join(PUBLIC_DIR, 'llms.txt'), 'utf8');
  const sitemapXml = fs.readFileSync(path.join(PUBLIC_DIR, 'sitemap.xml'), 'utf8');
  const agentCardJson = fs.readFileSync(path.join(PUBLIC_DIR, '.well-known', 'agent-card.json'), 'utf8');
  const mcpCardJson = fs.readFileSync(path.join(PUBLIC_DIR, '.well-known', 'mcp.json'), 'utf8');
  const router = new A2AChannelRouter({ allowlistedPeers });

  return http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (frameAncestorOrigins.length) {
      res.setHeader('Content-Security-Policy', `frame-ancestors 'self' ${frameAncestorOrigins.join(' ')}`);
    } else {
      res.setHeader('X-Frame-Options', 'DENY');
    }
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    try {
      await withRequestSpan(req, res, pathname, async () => {
    if (pathname === '/' || pathname === '/index.html' || pathname === '/index.md') {
      res.setHeader('Vary', 'Accept, DNT, Sec-GPC');
      res.setHeader('Content-Signal', 'ai-train=no, search=yes, ai-input=yes');
      res.setHeader('Link', '</llms.txt>; rel="alternate"; type="text/markdown", </.well-known/mcp.json>; rel="mcp", </sitemap.xml>; rel="sitemap"; type="application/xml"');
      const acceptsMarkdown = pathname === '/index.md' || (req.headers.accept || '').split(',').some(item =>
        /^text\/markdown(?:\s*;.*)?$/i.test(item.trim()) && !/;\s*q=0(?:\.0*)?(?:\s*;|\s*$)/i.test(item));
      if (acceptsMarkdown && ['HEAD', 'GET'].includes(req.method)) {
        res.writeHead(200, {
          'Content-Type': 'text/markdown; charset=utf-8',
          'x-markdown-tokens': String(estimateMarkdownTokens(llmsTxt)),
        });
        res.end(req.method === 'HEAD' ? '' : llmsTxt);
        return;
      }
    }
    if (req.method === 'GET' && COUNTED_PAGES.has(pathname)) count(req, url, 'site_page_view');

    if (req.method === 'POST' && TAPS[pathname]) {
      if (req.headers['sec-fetch-site'] === 'same-origin') count(req, url, TAPS[pathname]);
      res.writeHead(204);
      res.end();
      return;
    }
    if (req.method === 'POST' && pathname === '/waitlist') {
      const wantsJson = String(req.headers.accept || '').includes('application/json');
      const answer = (status, ok, message) => {
        res.writeHead(status, {
          'Content-Type': wantsJson ? 'application/json; charset=utf-8' : 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(wantsJson ? JSON.stringify({ ok, message }) : renderSignupResult(ok, message));
      };
      const thanks = "You're on the list. We'll email you when there's something to try.";
      const down = 'We could not save that. Email igor+wristcrew@igorganapolsky.com instead.';
      // Browsers say where a form was sent from; refuse other sites.
      if (req.headers['sec-fetch-site'] && req.headers['sec-fetch-site'] !== 'same-origin') return answer(403, false, down);
      let fields;
      try {
        fields = new URLSearchParams(await readBody(req, 4096));
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, {
            'Content-Type': wantsJson ? 'application/json; charset=utf-8' : 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            Connection: 'close',
          });
          res.end(wantsJson ? JSON.stringify({ ok: false, message: 'Submission too large.' }) : renderSignupResult(false, 'Submission too large.'));
        }
        return;
      }
      // A field people never see; only scripts fill it in.
      if (fields.get('company')) return answer(200, true, thanks);
      const signup = parseSignup(fields);
      if (signup.error) return answer(400, false, signup.error);
      const client = req.headers['x-real-ip'] || req.socket.remoteAddress || '';
      if (!allowSignup(client)) return answer(429, false, 'Too many tries. Please try again in an hour.');
      if (!saveSignup) return answer(503, false, down);
      try {
        await saveSignup({ ...signup, at: new Date().toISOString() });
      } catch (err) {
        if (isSentryActive()) Sentry.captureMessage('Waitlist storage unavailable', 'error');
        console.error('Waitlist storage unavailable');
        return answer(502, false, down);
      }
      const referral = new URL('https://wristcrew.app/waitlist');
      if (url.searchParams.get('utm_source') === 'igorganapolsky.com') {
        referral.search = 'utm_source=igorganapolsky.com&utm_medium=referral&utm_campaign=portfolio';
      }
      count(req, referral, 'waitlist_signup');
      return answer(200, true, thanks);
    }
    if (pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        ok: true,
        service: 'wristcrew-web',
        version: '1.1.0',
        release: resolveSentryRelease(),
        startedAt: STARTED_AT,
        uptimeSeconds: Math.floor(process.uptime()),
        sentryConfigured: isSentryActive(),
        waitlistConfigured: Boolean(saveSignup),
        webAppLive: true,
        teslaReady: true,
        servicesLive: true,
        liveCheckoutCount: buildOffersCatalog(teslaEnv).liveCheckoutCount,
      }));
      return;
    }

    if (pathname === '/services' || pathname === '/services/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(servicesHtml);
      return;
    }

    if (pathname === '/start' || pathname === '/start/' || pathname === '/quiz' || pathname === '/quiz/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(startHtml);
      return;
    }

    if (pathname === '/pricing' || pathname === '/pricing/') {
      res.writeHead(302, { Location: '/services' });
      res.end();
      return;
    }

    if (pathname === '/api/offers' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(buildOffersCatalog(teslaEnv)));
      return;
    }

    if ((pathname === '/api/402/offers' || pathname === '/.well-known/402.json') && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(JSON.stringify(buildAgent402Catalog(teslaEnv)));
      return;
    }

    if (pathname === '/api/402/checkout' && req.method === 'POST') {
      let body = {};
      try {
        const raw = await readBody(req, 8192);
        body = raw ? JSON.parse(raw) : {};
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const challenge = buildAgent402Challenge(body.offerId, teslaEnv);
      res.writeHead(challenge.status, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*',
        ...(challenge.status === 402
          ? { 'X-Payment-Required': 'true', 'X-Payment-Protocol': 'http-402-stripe-v1' }
          : {}),
      });
      res.end(JSON.stringify(challenge));
      return;
    }

    if (pathname === '/openapi.json' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(JSON.stringify(buildOpenApiSpec()));
      return;
    }

    if (pathname === '/skill.md' && req.method === 'GET') {
      res.writeHead(200, {
        'Content-Type': 'text/markdown; charset=utf-8',
        'Cache-Control': 'public, max-age=300',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(buildAgentSkillMarkdown(teslaEnv));
      return;
    }

    if (pathname === '/assets/wristcrew-autopilot-hero.jpg' && ['GET', 'HEAD'].includes(req.method)) {
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=86400' });
      res.end(req.method === 'HEAD' ? '' : heroJpg);
      return;
    }

    if (pathname === '/assets/zero-wake-tesla-architecture.jpg' && ['GET', 'HEAD'].includes(req.method)) {
      res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Cache-Control': 'public, max-age=86400' });
      res.end(req.method === 'HEAD' ? '' : archJpg);
      return;
    }

    if (pathname === '/app' || pathname === '/app/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(appHtml);
      return;
    }

    if (pathname === '/tesla' || pathname === '/tesla/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(teslaHtml);
      return;
    }

    if (pathname === '/guest' || pathname === '/guest/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(guestHtml);
      return;
    }

    if (pathname === '/dealer' || pathname === '/dealer/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(dealerHtml);
      return;
    }

    if (pathname === '/rideshare' || pathname === '/rideshare/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(rideshareHtml);
      return;
    }

    if (pathname === '/energy' || pathname === '/energy/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(energyHtml);
      return;
    }

    if (pathname === '/repair' || pathname === '/repair/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(repairHtml);
      return;
    }

    if (pathname === '/guide/turo-tesla-supercharger-reimbursement' || pathname === '/guide/turo-tesla-supercharger-reimbursement/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(guideTuroHtml);
      return;
    }

    if (pathname === '/guide/turo-fsd-supervised-extra-setup' || pathname === '/guide/turo-fsd-supervised-extra-setup/') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(guideFsdHtml);
      return;
    }

    if (pathname === '/fleet' || pathname === '/fleet/') {
      res.writeHead(302, { Location: '/tesla' });
      res.end();
      return;
    }

    if (pathname === '/manifest.webmanifest') {
      res.writeHead(200, { 'Content-Type': 'application/manifest+json; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
      res.end(manifestJson);
      return;
    }

    if (pathname === '/attribution.js' && ['GET', 'HEAD'].includes(req.method)) {
      res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=300' });
      res.end(req.method === 'HEAD' ? '' : attributionJs);
      return;
    }

    if (pathname === '/api/analytics/event' && req.method === 'POST') {
      if (optedOut(req)) {
        res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, skipped: 'opted_out' }));
        return;
      }
      if (isBotUserAgent(req)) {
        res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, skipped: 'automated' }));
        return;
      }
      let body = null;
      try {
        const raw = await readBody(req, 8192);
        body = raw ? JSON.parse(raw) : null;
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', Connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      let enriched = body;
      if (body.referrerHost === undefined && body.referrer_host === undefined && req.headers.referer) {
        try {
          const refHost = new URL(req.headers.referer).hostname.toLowerCase();
          const reqHost = String(req.headers.host || '').split(':')[0].toLowerCase();
          if (refHost && refHost !== 'wristcrew.app' && refHost !== reqHost) {
            enriched = { ...body, referrerHost: refHost };
          }
        } catch {}
      }
      const recorded = funnelStore.record(enriched);
      if (!recorded.ok) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: recorded.error }));
        return;
      }
      res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        ok: true,
        highIntent: recorded.event.highIntent,
        clientReferenceId: recorded.event.clientReferenceId,
      }));
      return;
    }

    if (pathname === '/api/analytics/funnel' && req.method === 'GET') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        ok: true,
        generatedAt: new Date().toISOString(),
        ...funnelStore.getSummary(),
      }));
      return;
    }

    if (pathname === '/api/analytics/revops' && req.method === 'GET') {
      const teslaStatus = buildTeslaStatus(teslaEnv);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        ok: true,
        generatedAt: new Date().toISOString(),
        ...funnelStore.getRevOpsObservability({
          release: resolveSentryRelease(),
          uptimeSeconds: (Date.now() - Date.parse(STARTED_AT)) / 1000,
          sentryConfigured: isSentryActive(),
          teslaReady: Boolean(teslaStatus.readiness && teslaStatus.readiness.oauthConfigured && teslaStatus.readiness.publicKeyConfigured),
          stripeWebhookConfigured: Boolean(String(stripeWebhookSecret || '').trim()),
        }),
      }));
      return;
    }

    if (pathname === '/api/stripe/webhook' && req.method === 'POST') {
      if (!String(stripeWebhookSecret || '').trim()) {
        res.writeHead(503, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'stripe_webhook_unconfigured' }));
        return;
      }
      let rawBody = '';
      try {
        rawBody = await readBody(req, 65536);
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', Connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_body' }));
        return;
      }
      const sigCheck = verifyStripeWebhookSignature(rawBody, req.headers['stripe-signature'], stripeWebhookSecret);
      if (!sigCheck.ok) {
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: sigCheck.error }));
        return;
      }
      let stripeEvent = null;
      try {
        stripeEvent = rawBody ? JSON.parse(rawBody) : null;
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      if (!stripeEvent || typeof stripeEvent !== 'object') {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const eventType = String(stripeEvent.type || '');
      const obj = (stripeEvent.data && stripeEvent.data.object) || {};
      const isPaidCheckout = eventType === 'checkout.session.completed' && String(obj.payment_status || '') === 'paid';
      const isPaidInvoice = eventType === 'invoice.paid';
      if (!isPaidCheckout && !isPaidInvoice) {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, recorded: false, ignoredEventType: eventType }));
        return;
      }
      const refId = obj.client_reference_id || (obj.metadata && obj.metadata.client_reference_id) || '';
      const amountCents = isPaidCheckout ? obj.amount_total : obj.amount_paid;
      const recorded = funnelStore.recordStripeConversion({
        eventId: stripeEvent.id,
        eventType,
        livemode: Boolean(stripeEvent.livemode),
        amountCents,
        currency: obj.currency || 'usd',
        clientReferenceId: refId,
      });
      if (recorded.recorded && isSentryActive()) {
        Sentry.addBreadcrumb({
          category: 'revops.stripe',
          level: 'info',
          message: `Paid conversion attributed to ${recorded.attribution.utmSource}`,
          data: {
            utmSource: recorded.attribution.utmSource,
            utmCampaign: recorded.attribution.utmCampaign,
            amountUsd: recorded.conversion.amountUsd,
          },
        });
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        ok: true,
        recorded: Boolean(recorded.recorded),
        duplicate: Boolean(recorded.duplicate),
        ignoredReason: recorded.ignoredReason || null,
        attribution: recorded.attribution || parseClientReferenceId(refId),
      }));
      return;
    }

    if (pathname === '/.well-known/appspecific/com.tesla.3p.public-key.pem') {
      const pem = normalizePublicKeyPem(teslaPublicKeyPem);
      if (!pem) {
        res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({
          error: 'tesla_public_key_not_configured',
          hint: 'Set TESLA_FLEET_PUBLIC_KEY_PEM (EC P-256 public key) in Railway environment variables for Tesla Fleet API domain registration.',
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/x-pem-file; charset=utf-8', 'Cache-Control': 'public, max-age=3600' });
      res.end(pem);
      return;
    }

    if (pathname === '/api/tesla/status') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(buildTeslaStatus(teslaEnv)));
      return;
    }

    if (pathname === '/api/tesla/fleet/economics' && req.method === 'GET') {
      const report = estimateFleetApiMonthlyCost({
        vehicles: url.searchParams.get('vehicles') || 5,
        signalsPerVehiclePerDay: url.searchParams.get('signalsPerDay') || 60,
        commandsPerVehiclePerDay: url.searchParams.get('commandsPerDay') || 4,
        wakesPerVehiclePerDay: url.searchParams.get('wakesPerDay') || 0.5,
        pricePerVehicleUsd: url.searchParams.get('pricePerVehicle') || 29,
      });
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(report));
      return;
    }

    if (pathname === '/api/tesla/fleet/expansion-roi' && req.method === 'GET') {
      const report = evaluateFleetExpansionEconomics(Object.fromEntries(url.searchParams));
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(report));
      return;
    }

    if (pathname === '/api/tesla/guest/concierge' && req.method === 'POST') {
      let body = {};
      try {
        const raw = await readBody(req, 8192);
        body = raw ? JSON.parse(raw) : {};
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const evaluated = evaluateGuestConciergeQuestion(body);
      const reply = evaluated.escalateToHost
        ? await dispatchGuestConciergeEscalation(evaluated, body, { notifier: guestEscalationNotifier })
        : evaluated;
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(reply));
      return;
    }

    if (pathname === '/api/tesla/dealer/appraisal-report' && req.method === 'POST') {
      let body = {};
      try {
        const raw = await readBody(req, 8192);
        body = raw ? JSON.parse(raw) : {};
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const appraisal = evaluateUsedTeslaAppraisal(body);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(appraisal));
      return;
    }

    if (pathname === '/api/tesla/fleet/cached-snapshot' && req.method === 'GET') {
      const snap = await fetchZeroWakeCachedSnapshot({
        vin: url.searchParams.get('vin') || '',
        authorizationHeader: req.headers.authorization || '',
        fetchImpl: teslaFetch,
      });
      res.writeHead(snap.status || 200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(snap));
      return;
    }

    if (pathname === '/api/tesla/fleet/match-sunpass' && req.method === 'POST') {
      let body = {};
      try {
        const raw = await readBody(req, 65536);
        body = raw ? JSON.parse(raw) : {};
      } catch (err) {
        if (err && err.message === 'payload_too_large') {
          res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'payload_too_large' }));
          return;
        }
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const matched = matchSunPassCsv(body);
      res.writeHead(matched.status || 200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(matched));
      return;
    }

    if (pathname === '/api/tesla/fleet/guest-key' && (req.method === 'POST' || req.method === 'DELETE')) {
      let body = {};
      try {
        const raw = await readBody(req, 4096);
        body = raw ? JSON.parse(raw) : {};
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const out = await manageTeslaGuestKey({
        action: req.method === 'DELETE' ? 'revoke' : 'create',
        vin: body.vin || url.searchParams.get('vin') || '',
        shareUserId: body.shareUserId || url.searchParams.get('share_user_id') || '',
        authorizationHeader: req.headers.authorization || '',
        fetchImpl: teslaFetch,
      });
      res.writeHead(out.status || 200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(out));
      return;
    }

    if (pathname === '/api/tesla/fleet/turnover-packet' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch (err) {
        const isTooLarge = err && err.message === 'payload_too_large';
        res.writeHead(isTooLarge ? 413 : 400, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'close',
        });
        res.end(JSON.stringify({ ok: false, error: isTooLarge ? 'payload_too_large' : 'request_read_error' }));
        return;
      }
      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch {
        payload = null;
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const packet = buildTuroTurnoverPacket(payload);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(packet));
      return;
    }

    if (pathname === '/api/tesla/fleet/rideshare-audit' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch (err) {
        const isTooLarge = err && err.message === 'payload_too_large';
        res.writeHead(isTooLarge ? 413 : 400, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'close',
        });
        res.end(JSON.stringify({ ok: false, error: isTooLarge ? 'payload_too_large' : 'request_read_error' }));
        return;
      }
      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch {
        payload = null;
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const audit = buildRideshareFleetAudit(payload);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({ ok: true, ...audit }));
      return;
    }

    if (pathname === '/api/tesla/energy/ml-audit' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch (err) {
        const isTooLarge = err && err.message === 'payload_too_large';
        res.writeHead(isTooLarge ? 413 : 400, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'close',
        });
        res.end(JSON.stringify({ ok: false, error: isTooLarge ? 'payload_too_large' : 'request_read_error' }));
        return;
      }
      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch {
        payload = null;
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const report = analyzePowerwallFleetMl(payload);
      res.writeHead(report.status || 200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(report));
      return;
    }

    if (pathname === '/api/tesla/repair/graphrag-diagnose' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch (err) {
        const isTooLarge = err && err.message === 'payload_too_large';
        res.writeHead(isTooLarge ? 413 : 400, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          Connection: 'close',
        });
        res.end(JSON.stringify({ ok: false, error: isTooLarge ? 'payload_too_large' : 'request_read_error' }));
        return;
      }
      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch {
        payload = null;
      }
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'invalid_json' }));
        return;
      }
      const report = diagnoseTeslaServiceGraphRag(payload);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify(report));
      return;
    }

    if (pathname === '/api/tesla/fleet/telemetry' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch {
        res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
        res.end(JSON.stringify({ error: 'payload_too_large' }));
        return;
      }
      if (!verifyTeslaWebhookSignature({
        secret: teslaWebhookSecret,
        rawBody: raw,
        signatureHeader: req.headers['x-tesla-signature'] || '',
      })) {
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_tesla_signature' }));
        return;
      }
      try {
        const payload = JSON.parse(raw || '{}');
        const report = evaluateFleetTelemetryAnomaly(payload);
        res.writeHead(report.status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(report));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_json' }));
      }
      return;
    }

    if (pathname === '/api/tesla/oauth/start' && req.method === 'GET') {
      if (!teslaRedirect.ok) {
        res.writeHead(503, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: 'tesla_redirect_uri_invalid', hint: 'TESLA_REDIRECT_URI must be an https URL, or http on localhost, ending in /api/tesla/oauth/callback.' }));
        return;
      }
      const start = buildTeslaOAuthStart({
        clientId: teslaClientId,
        ...(teslaRedirect.redirectUri ? { redirectUri: teslaRedirect.redirectUri } : {}),
        returnTo: url.searchParams.get('returnTo'),
      });
      if (!start.ok) {
        res.writeHead(start.status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: false, error: start.error, hint: start.hint }));
        return;
      }
      const signedState = signTeslaOAuthState(start.state, oauthStateKey, start.returnTo);
      res.writeHead(302, {
        Location: start.location,
        'Cache-Control': 'no-store',
        'Set-Cookie': formatOAuthCookie(req, 'wc_tesla_oauth_state', signedState, 600),
      });
      res.end();
      return;
    }

    if (pathname === '/api/tesla/oauth/audit-session' && req.method === 'GET') {
      const auditCookie = readCookie(req, 'wc_tesla_audit_session');
      const verified = verifyTeslaAuditSession(auditCookie, oauthStateKey);
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end(JSON.stringify({
        ok: true,
        connected: verified.ok,
        audit: verified.ok ? verified.audit : null,
      }));
      return;
    }

    if (pathname === '/api/tesla/oauth/callback' && req.method === 'GET') {
      const clearStateCookie = formatOAuthCookie(req, 'wc_tesla_oauth_state', '', 0);
      const cookieVal = readCookie(req, 'wc_tesla_oauth_state');
      const parsedState = parseTeslaOAuthStateCookie(cookieVal, oauthStateKey);
      const returnTo = parsedState.ok ? parsedState.returnTo : '/tesla';
      const oauthErr = url.searchParams.get('error');
      if (oauthErr) {
        res.writeHead(302, {
          Location: `${returnTo}?tesla_error=access_denied`,
          'Cache-Control': 'no-store',
          'Set-Cookie': clearStateCookie,
        });
        res.end();
        return;
      }
      const code = url.searchParams.get('code') || '';
      const state = url.searchParams.get('state') || '';
      if (!code || !verifyTeslaOAuthState(cookieVal, state, oauthStateKey)) {
        res.writeHead(302, {
          Location: '/tesla?tesla_error=invalid_state',
          'Cache-Control': 'no-store',
          'Set-Cookie': clearStateCookie,
        });
        res.end();
        return;
      }
      const result = await exchangeTeslaOAuthCode({
        code,
        clientId: teslaClientId,
        clientSecret: teslaClientSecret,
        ...(teslaRedirect.redirectUri ? { redirectUri: teslaRedirect.redirectUri } : {}),
        fetchImpl: teslaFetch,
      });
      if (!result.ok) {
        const errCode = result.error === 'tesla_client_secret_not_configured'
          ? 'client_secret_missing'
          : 'token_exchange_failed';
        res.writeHead(302, {
          Location: `${returnTo}?tesla_error=${errCode}`,
          'Cache-Control': 'no-store',
          'Set-Cookie': clearStateCookie,
        });
        res.end();
        return;
      }
      const signedAudit = signTeslaAuditSession(result.audit, oauthStateKey);
      const cookies = signedAudit
        ? [clearStateCookie, formatOAuthCookie(req, 'wc_tesla_audit_session', signedAudit, 900)]
        : clearStateCookie;
      res.writeHead(302, {
        Location: `${returnTo}?connected=1`,
        'Cache-Control': 'no-store',
        'Set-Cookie': cookies,
      });
      res.end();
      return;
    }

    if (pathname === '/api/tesla/webhook' && req.method === 'POST') {
      let raw = '';
      try {
        raw = await readBody(req, 16384);
      } catch {
        res.writeHead(413, { 'Content-Type': 'application/json; charset=utf-8', Connection: 'close' });
        res.end(JSON.stringify({ error: 'payload_too_large' }));
        return;
      }
      if (!verifyTeslaWebhookSignature({
        secret: teslaWebhookSecret,
        rawBody: raw,
        signatureHeader: req.headers['x-tesla-signature'] || '',
      })) {
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_tesla_signature' }));
        return;
      }
      try {
        const payload = JSON.parse(raw || '{}');
        const decision = evaluateTeslaCommuteEvent(payload);
        res.writeHead(decision.status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify(decision));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_json' }));
      }
      return;
    }

    if (pathname === '/download') {
      res.writeHead(302, { Location: '/#waitlist' });
      res.end();
      return;
    }

    if (pathname === '/changelog') {
      res.writeHead(302, { Location: '/whats-new' });
      res.end();
      return;
    }

    if (pathname === '/.well-known/agent-card.json') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(agentCardJson);
      return;
    }

    if (pathname === '/.well-known/mcp.json') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(mcpCardJson);
      return;
    }

    if (pathname === '/mcp') {
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Accept, MCP-Protocol-Version');
      res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
      if (req.method === 'OPTIONS') {
        res.writeHead(204);
        res.end();
        return;
      }
      if (req.method !== 'POST') {
        res.writeHead(405, { 'Content-Type': 'application/json; charset=utf-8', Allow: 'POST, OPTIONS' });
        res.end(JSON.stringify({ error: 'method_not_allowed', hint: 'POST JSON-RPC 2.0 Streamable HTTP to /mcp' }));
        return;
      }
      try {
        const raw = await readBody(req, 16384);
        const payload = JSON.parse(raw || '{}');
        const out = handleSiteMcpRequest(payload, teslaEnv);
        res.writeHead(out.status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(out.body ? JSON.stringify(out.body) : '');
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      }
      return;
    }

    if (pathname === '/api/a2a/channels') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        agentId: 'wristcrew-orchestrator',
        allowlistedPeersCount: router.allowlistedPeers.size,
        maxAutomatedHops: router.maxHops,
        airgapEnforced: true,
        channels: {
          agentCard: { status: 'live', path: '/.well-known/agent-card.json' },
          email: { status: a2aSecret ? 'armed' : 'awaiting_secret_and_inbox', path: '/api/a2a/email/inbound', providers: ['AgentMail', 'Cloudflare Email Routing'] },
          slack: { status: slackSigningSecret ? 'armed' : 'ready_for_slack_manifest', path: '/api/a2a/slack/events' },
          whatsapp: { status: whatsappVerifyToken ? 'armed' : 'ready_for_meta_cloud_api', path: '/api/a2a/whatsapp/webhook' },
          sms: { status: 'ready_for_twilio_a2p_10dlc', path: '/api/a2a/twilio/sms' },
          voice: { status: 'ready_for_twilio_voice', path: '/api/a2a/twilio/voice' },
        },
      }));
      return;
    }

    if (pathname === '/api/a2a/email/inbound' && req.method === 'POST') {
      const provided = req.headers['x-a2a-secret'] || '';
      if (!a2aSecret || !safeCompare(provided, a2aSecret)) {
        res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'unauthorized', message: 'Valid X-A2A-Secret required.' }));
        return;
      }
      try {
        const raw = await readBody(req);
        const payload = JSON.parse(raw || '{}');
        const result = router.evaluateInbound({
          channel: 'email',
          sender: payload.from || payload.sender,
          threadId: payload.threadId || payload.inReplyTo || payload.messageId,
          subject: payload.subject || '',
          body: payload.text || payload.body || '',
          loopCounter: payload.loopCounter ?? payload.headers?.['x-loop-counter'] ?? 0,
          intentHash: payload.intentHash ?? payload.headers?.['x-intent-hash'] ?? '',
        });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_json' }));
      }
      return;
    }

    if (pathname === '/api/a2a/slack/events' && req.method === 'POST') {
      try {
        const raw = await readBody(req);
        const payload = JSON.parse(raw || '{}');
        if (payload.type === 'url_verification' && typeof payload.challenge === 'string') {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ challenge: payload.challenge }));
          return;
        }
        if (slackSigningSecret) {
          const valid = verifySlackSignature({
            signingSecret: slackSigningSecret,
            timestamp: req.headers['x-slack-request-timestamp'],
            rawBody: raw,
            signature: req.headers['x-slack-signature'],
          });
          if (!valid) {
            res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
            res.end(JSON.stringify({ error: 'invalid_slack_signature' }));
            return;
          }
        } else {
          res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'slack_signing_secret_not_configured' }));
          return;
        }
        const ev = payload.event || {};
        if (ev.bot_id || ev.subtype === 'bot_message') {
          res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ decision: 'ignored_bot_self_echo' }));
          return;
        }
        const result = router.evaluateInbound({
          channel: 'slack',
          sender: `slack:${ev.user || 'unknown'}`,
          threadId: ev.thread_ts || ev.ts || ev.channel,
          subject: ev.channel || 'slack',
          body: ev.text || '',
        });
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify(result));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'invalid_slack_payload' }));
      }
      return;
    }

    if (pathname === '/api/a2a/whatsapp/webhook') {
      if (req.method === 'GET') {
        const mode = url.searchParams.get('hub.mode');
        const token = url.searchParams.get('hub.verify_token') || '';
        const challenge = url.searchParams.get('hub.challenge') || '';
        if (mode === 'subscribe' && whatsappVerifyToken && safeCompare(token, whatsappVerifyToken)) {
          res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
          res.end(challenge);
          return;
        }
        res.writeHead(403, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'whatsapp_verify_failed' }));
        return;
      }
      if (req.method === 'POST') {
        const raw = await readBody(req);
        if (!whatsappAppSecret || !verifyMetaHubSignature({
          appSecret: whatsappAppSecret,
          rawBody: raw,
          signatureHeader: req.headers['x-hub-signature-256'],
        })) {
          res.writeHead(401, { 'Content-Type': 'application/json; charset=utf-8' });
          res.end(JSON.stringify({ error: 'invalid_meta_signature' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ received: true }));
        return;
      }
    }

    if ((pathname === '/api/a2a/twilio/sms' || pathname === '/api/a2a/twilio/voice') && req.method === 'POST') {
      const raw = await readBody(req);
      const params = new URLSearchParams(raw);
      const from = params.get('From') || '';
      const body = params.get('Body') || '';
      if (isEmergencyNumber(from) || isEmergencyNumber(params.get('To') || '')) {
        res.writeHead(403, { 'Content-Type': 'text/xml; charset=utf-8' });
        res.end('<?xml version="1.0" encoding="UTF-8"?><Response><Say>Emergency numbers are not supported. Dial directly from your phone.</Say></Response>');
        return;
      }
      const decision = router.evaluateInbound({
        channel: pathname.endsWith('/sms') ? 'sms' : 'voice',
        sender: `phone:${from}`,
        threadId: params.get('CallSid') || params.get('MessageSid') || from,
        body,
      });
      res.writeHead(200, { 'Content-Type': 'text/xml; charset=utf-8' });
      if (pathname.endsWith('/sms')) {
        const replyText = decision.autoReplyAllowed
          ? 'Wristcrew received your message and logged it for crew coordination.'
          : 'Wristcrew queued your message for Igor Ganapolsky.';
        res.end(`<?xml version="1.0" encoding="UTF-8"?><Response><Message>${replyText}</Message></Response>`);
      } else {
        res.end('<?xml version="1.0" encoding="UTF-8"?><Response><Say voice="Polly.Joanna">Wristcrew orchestrator is online. Please state your update after the tone, or approve actions in the Wristcrew app.</Say></Response>');
      }
      return;
    }

    if (pathname === '/llms.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(llmsTxt);
      return;
    }

    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: https://wristcrew.app/sitemap.xml\n');
      return;
    }

    if (pathname === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(sitemapXml);
      return;
    }

    if (pathname === '/app-home.webp') {
      res.writeHead(200, { 'Content-Type': 'image/webp', 'Cache-Control': 'public, max-age=86400' });
      res.end(appShot);
      return;
    }

    if (pathname === '/whats-new') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(whatsNewHtml);
      return;
    }

    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderLegalPage({
        path: '/privacy',
        title: 'Privacy Policy',
        heading: 'Wristcrew Privacy Policy',
        updated: 'December 31, 2026',
        bodyHtml: `
          <h2>Wristcrew Beta for iPhone</h2>
          <p>Joining the waitlist gives us no access to your projects or accounts. The iPhone beta is in private testing. It signs in with Google and asks for access to Google Drive, Gmail and Calendar. This policy does not yet describe how the beta handles that data; for questions, email <a href="mailto:igor+wristcrew@igorganapolsky.com">igor+wristcrew@igorganapolsky.com</a>. The Mac app is in development.</p>
          <h2>This website</h2>
          <p>We count page views, waitlist link clicks and successful signup submissions, using PostHog and cookie-free Cloudflare Web Analytics. Your email address is never sent to analytics. This count uses no cookies and no identifier, and your IP address and browser details are not passed on. It keeps the page, the site or campaign link you came from, and whether you used a phone or a computer. Browsers that send Do Not Track or Global Privacy Control are not counted by PostHog.</p>
          ${safeClarity ? '<p>The home page also uses Microsoft Clarity, which records how the page is used (such as taps and scrolling) and may set cookies. It is not loaded for browsers that send Do Not Track or Global Privacy Control. See <a href="https://privacy.microsoft.com/privacystatement">Microsoft\'s privacy statement</a>.</p>' : ''}
          <h2>Waitlist and Fleet Audit Requests</h2>
          <p>If you join the waitlist or submit a Fleet Audit request, we keep your email address, the apps you picked (iPhone, Mac, Web App, Tesla, Fleet), any optional fleet details you enter (fleet size, airport market, top bottleneck), and the date. We use it only to email you about onboarding, audits, and launching Wristcrew. We do not sell or share it. It is stored in a private file store run by Railway, our web host. To be removed, email <a href="mailto:igor+wristcrew@igorganapolsky.com">igor+wristcrew@igorganapolsky.com</a>.</p>
          <h2>Billing</h2>
          <p>Paid plans and setup sprints on <a href="/services">/services</a> and <a href="/tesla">/tesla</a> are processed directly by Stripe. Wristcrew does not store credit card numbers on its servers. Contact <a href="mailto:igor+wristcrew@igorganapolsky.com">igor+wristcrew@igorganapolsky.com</a> for invoices, cancellations, refunds, or privacy requests.</p>
        `,
      }));
      return;
    }

    if (pathname === '/terms') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderLegalPage({
        path: '/terms',
        title: 'Terms of Use',
        heading: 'Wristcrew Terms of Use',
        updated: 'January 1, 2027',
        bodyHtml: `
          <h2>Services, Subscriptions, and Beta Access</h2>
          <p>Wristcrew offers live web software and paid fleet automation plans through Stripe on <a href="/services">/services</a> and <a href="/tesla">/tesla</a>, while native iPhone, Apple Watch, and Mac apps remain in private testing. Monthly plans carry zero long-term contracts and can be cancelled anytime from your Stripe receipts. The 48-Hour Setup Sprint is wired end to end within 48 hours of onboarding access or refunded 100%.</p>
          <h2>Human-in-the-Loop Safety</h2>
          <p>You remain responsible for approving outbound calls, messages, reimbursement claims, and agent actions. Wristcrew blocks emergency number dialing and requires explicit confirmation before high-impact external actions.</p>
        `,
      }));
      return;
    }

    if (pathname === '/admin') {
      const authHeader = req.headers.authorization || '';
      const bearer = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : '';
      const authorized = adminToken && safeCompare(bearer, adminToken);
      if (!authorized) {
        res.writeHead(401, {
          'Content-Type': 'application/json; charset=utf-8',
          'WWW-Authenticate': 'Bearer realm="Wristcrew Owner Admin"',
        });
        res.end(JSON.stringify({
          error: 'unauthorized',
          message: 'Owner bearer token required for /admin.',
        }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        service: 'wristcrew-admin',
        status: 'online',
        northStarDailyNetUSD: 300,
        verifiedExternalMRR: 0,
        revenuecatProject: 'c9bc310c',
        offering: 'default',
        entitlement: 'pro',
        sentryProject: 'max-smith-kdp-llc/wristcrew',
        clarityProject: clarityId || null,
        a2aAllowlistedPeers: router.allowlistedPeers.size,
        startedAt: STARTED_AT,
      }));
      return;
    }

    if (pathname === '/' || pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      const outHtml = safeClarity && !optedOut(req)
        ? indexHtml.replace('</head>', `  <script>(function(c,l,a,r,i,t,y){c[a]=c[a]||function(){(c[a].q=c[a].q||[]).push(arguments)};t=l.createElement(r);t.async=1;t.src="https://www.clarity.ms/tag/"+i;y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);})(window,document,"clarity","script","${safeClarity}");</script>\n</head>`)
        : indexHtml;
      res.end(outHtml);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'not_found', path: pathname }));
      });
    } catch {
      if (!res.headersSent) {
        res.writeHead(500, { 'Content-Type': 'application/json; charset=utf-8' });
        res.end(JSON.stringify({ error: 'internal_server_error' }));
      }
    }
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const sentryState = initSentry();
  if (sentryState.enabled) {
    process.on('uncaughtException', (err) => {
      Sentry.captureException(err);
    });
    process.on('unhandledRejection', (reason) => {
      Sentry.captureException(reason instanceof Error ? reason : new Error(String(reason)));
    });
  }
  const port = Number(process.env.PORT || 3000);
  removeListed(bucketStore(), process.env.WAITLIST_REMOVE)
    .then((n) => { if (n) console.log(`waitlist: removed ${n} listed entries`); })
    .catch((err) => console.error('waitlist removal failed:', err.message));
  createServer({ funnelStore: new FunnelAnalyticsStore({ hydrate: true }) }).listen(port, '0.0.0.0', () => {
    console.log(`wristcrew-web listening on :${port} (sentry=${sentryState.enabled ? 'on' : 'off'}, release=${sentryState.release})`);
    startChannelsCronHeartbeat({
      checkFn: () => ({ ok: true }),
    });
  });
}
