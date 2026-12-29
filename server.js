import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.join(__dirname, 'public');
const STARTED_AT = new Date().toISOString();

function safeCompare(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function renderLegalPage({ title, heading, updated, bodyHtml }) {
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>${title} — Wristcrew</title>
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

export function createServer({ adminToken = process.env.WRISTCREW_ADMIN_TOKEN || '', clarityId = process.env.CLARITY_PROJECT_ID || '' } = {}) {
  const indexHtml = fs.readFileSync(path.join(PUBLIC_DIR, 'index.html'), 'utf8');
  const llmsTxt = fs.readFileSync(path.join(PUBLIC_DIR, 'llms.txt'), 'utf8');
  const sitemapXml = fs.readFileSync(path.join(PUBLIC_DIR, 'sitemap.xml'), 'utf8');

  return http.createServer((req, res) => {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    const pathname = url.pathname;

    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');

    if (pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify({
        ok: true,
        service: 'wristcrew-web',
        version: '1.0.0',
        startedAt: STARTED_AT,
        uptimeSeconds: Math.floor(process.uptime()),
        revenuecatProject: 'c9bc310c',
        bundleId: 'com.iganapolsky.projectdesk',
      }));
      return;
    }

    if (pathname === '/llms.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end(llmsTxt);
      return;
    }

    if (pathname === '/robots.txt') {
      res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('User-agent: *\nAllow: /\nDisallow: /admin\nSitemap: https://www.wristcrew.io/sitemap.xml\n');
      return;
    }

    if (pathname === '/sitemap.xml') {
      res.writeHead(200, { 'Content-Type': 'application/xml; charset=utf-8' });
      res.end(sitemapXml);
      return;
    }

    if (pathname === '/privacy') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderLegalPage({
        title: 'Privacy Policy',
        heading: 'Wristcrew Privacy Policy',
        updated: 'December 29, 2026',
        bodyHtml: `
          <h2>Privacy-First Architecture</h2>
          <p>Wristcrew is engineered for on-device privacy. Raw voice capture in Private Memory Vault is transcribed on your Apple device and audio is never stored on third-party servers. Secrets and PII are structurally redacted before sync.</p>
          <h2>Compartmentalized Memory</h2>
          <p>Personal, Ventures, and Private Vault compartments remain isolated. Corporate and third-party workplace data is never ingested into personal memory.</p>
          <h2>Subscriptions &amp; Billing</h2>
          <p>iOS subscriptions are processed securely through Apple App Store / StoreKit 2 and RevenueCat (no raw payment card data is stored by Wristcrew). Contact <a href="mailto:ig5973700@gmail.com">ig5973700@gmail.com</a> for deletion or privacy requests.</p>
        `,
      }));
      return;
    }

    if (pathname === '/terms') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(renderLegalPage({
        title: 'Terms of Use',
        heading: 'Wristcrew Terms of Use',
        updated: 'December 29, 2026',
        bodyHtml: `
          <h2>Subscriptions &amp; Free Trials</h2>
          <p>Wristcrew Pro is offered as an auto-renewable Annual subscription ($39.99/year with a 4-day introductory free trial) or Monthly subscription ($6.99/month with a 3-day introductory free trial). Payment is charged to your Apple ID account at confirmation after the trial period unless canceled at least 24 hours before renewal in Apple Subscriptions.</p>
          <h2>Human-in-the-Loop Safety</h2>
          <p>You remain responsible for approving outbound calls, messages, and agent actions. Wristcrew blocks emergency number dialing and requires explicit confirmation before high-impact external actions.</p>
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
        startedAt: STARTED_AT,
      }));
      return;
    }

    if (pathname === '/' || pathname === '/index.html') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      const safeClarity = /^[a-zA-Z0-9]{6,20}$/.test(clarityId) ? clarityId : '';
      const outHtml = safeClarity
        ? indexHtml.replace('</head>', `  <script>(function(c,l,a,r,i,t,y){c[a]=c[a]||function(){(c[a].q=c[a].q||[]).push(arguments)};t=l.createElement(r);t.async=1;t.src="https://www.clarity.ms/tag/"+i;y=l.getElementsByTagName(r)[0];y.parentNode.insertBefore(t,y);})(window,document,"clarity","script","${safeClarity}");</script>\n</head>`)
        : indexHtml;
      res.end(outHtml);
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8' });
    res.end(JSON.stringify({ error: 'not_found', path: pathname }));
  });
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.env.PORT || 3000);
  createServer().listen(port, '0.0.0.0', () => {
    console.log(`wristcrew-web listening on :${port}`);
  });
}
