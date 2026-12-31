import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../server.js';

async function withServer(opts, fn) {
  const srv = createServer(opts);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('GET / returns the beta waitlist and legal links', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(`${base}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /Wristcrew/);
    assert.match(html, /id="waitlist"/);
    assert.match(html, /mailto:igor\+wristcrew@igorganapolsky\.com/);
    assert.match(html, /\/privacy/);
    assert.match(html, /\/terms/);
  });
});

test('GET /health, /privacy, /terms, /llms.txt return 200', async () => {
  await withServer({}, async (base) => {
    const health = await fetch(`${base}/health`);
    assert.equal(health.status, 200);
    const body = await health.json();
    assert.equal(body.ok, true);
    assert.equal(body.revenuecatProject, undefined);
    assert.equal(body.bundleId, undefined);

    for (const p of ['/privacy', '/terms', '/llms.txt', '/sitemap.xml', '/robots.txt']) {
      const r = await fetch(`${base}${p}`);
      assert.equal(r.status, 200, `${p} must return 200`);
    }
  });
});

test('GET /admin fails closed with 401 without valid owner bearer token', async () => {
  await withServer({ adminToken: 'test-owner-token-123' }, async (base) => {
    const unauth = await fetch(`${base}/admin`);
    assert.equal(unauth.status, 401);

    const wrong = await fetch(`${base}/admin`, { headers: { Authorization: 'Bearer wrong' } });
    assert.equal(wrong.status, 401);

    const ok = await fetch(`${base}/admin`, { headers: { Authorization: 'Bearer test-owner-token-123' } });
    assert.equal(ok.status, 200);
    const data = await ok.json();
    assert.equal(data.service, 'wristcrew-admin');
    assert.equal(data.northStarDailyNetUSD, 300);
  });
});

test('GET / injects Microsoft Clarity only when valid clarityId is configured', async () => {
  await withServer({ clarityId: 'ab12cd34ef' }, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /clarity\.ms\/tag\//);
    assert.match(html, /"clarity","script","ab12cd34ef"/);
  });
  await withServer({ clarityId: 'invalid<script>' }, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.doesNotMatch(html, /clarity\.ms\/tag/);
  });
});

test('no page offers a price or trial, or points at a domain we do not own', async () => {
  await withServer({}, async (base) => {
    for (const p of ['/', '/terms', '/privacy', '/llms.txt', '/sitemap.xml', '/robots.txt', '/.well-known/agent-card.json']) {
      const text = await (await fetch(`${base}${p}`)).text();
      assert.doesNotMatch(text, /39\.99|6\.99|free trial|introductory|wristcrew\.io|ig5973700/i, p);
    }
  });
});

test('header waitlist button stays on one line and fits a phone', async () => {
  await withServer({}, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /\.nav-links a \{ white-space: nowrap; \}/);
    assert.match(html, /@media \(max-width: 600px\) \{ \.nav-links a:not\(\.cta\) \{ display: none; \}/);
    // the muted link colour must not override the button's dark-on-lime text
    assert.doesNotMatch(html, /\.nav-links a \{[^}]*color:/);
  });
});

test("What's new page lists changes, says nobody can install yet, and is linked", async () => {
  await withServer({}, async (base) => {
    const res = await fetch(`${base}/whats-new`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /You can&rsquo;t install Wristcrew yet/);
    assert.match(html, /\.nav-links a \{ white-space: nowrap; \}/); // same styles as the home page
    assert.doesNotMatch(html, /39\.99|6\.99|free trial/i);
    assert.match(await (await fetch(`${base}/`)).text(), /href="\/whats-new"/);
    assert.match(await (await fetch(`${base}/sitemap.xml`)).text(), /\/whats-new</);
  });
});

test('home shows the app screenshot, links the public repo, and every page has a canonical address', async () => {
  await withServer({}, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /<img[^>]+src="\/app-home\.webp"[^>]+alt="[^"]+"/);
    assert.match(html, /simulated iPhone, with made-up projects/);
    assert.match(html, /https:\/\/github\.com\/IgorGanapolsky\/wristcrew"/);
    const img = await fetch(`${base}/app-home.webp`);
    assert.equal(img.headers.get('content-type'), 'image/webp');
    assert.ok((await img.arrayBuffer()).byteLength < 60000);
    for (const p of ['/', '/whats-new', '/privacy', '/terms']) {
      const text = await (await fetch(`${base}${p}`)).text();
      assert.match(text, /<link rel="canonical" href="https:\/\/wristcrew\.app\//, p);
    }
  });
});

test('Mac concept offers only the waitlist, with no download or store link', async () => {
  await withServer({}, async (base) => {
    const html = await (await fetch(base + '/')).text();
    assert.match(html, /href="#mac"/);
    const mac = html.match(/<section id="mac"[^>]*>([\s\S]*?)<\/section>/)?.[1] || '';
    for (const label of ['In development', 'Wristcrew for Mac', 'Projects', 'Recent', 'New chat',
      'What needs your attention?', 'conversation history', 'keyboard', 'voice', 'Design preview']) {
      assert.ok(mac.includes(label), label);
    }
    assert.match(mac, /role="img" aria-label="[^"]+"/);
    assert.doesNotMatch(mac, /<(?:input|button|form|script)\b|\bdownload=|apps\.apple\.com/i);
    assert.deepEqual([...mac.matchAll(/href="([^"]+)"/g)].map(match => match[1]), ['#waitlist']);
  });
});

test('both platforms are discoverable as previews in HTML and public Markdown', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(base, { headers: { accept: 'text/markdown' } });
    assert.match(res.headers.get('content-type'), /text\/markdown/);
    assert.match(res.headers.get('vary'), /Accept/);
    assert.match(res.headers.get('link'), /sitemap.xml/);
    const md = await res.text();
    for (const text of ['Wristcrew Beta', 'iPhone', 'Mac', '#waitlist']) assert.ok(md.includes(text));
    const html = await (await fetch(base, { headers: { accept: 'text/html, text/markdown;q=0' } })).text();
    assert.match(html, /Wristcrew Beta/);
    assert.doesNotMatch(html, /<input[^>]*name="app"[^>]*checked|apps\.apple\.com|testflight\.apple\.com/);
    for (const app of ['mac', 'iphone']) assert.ok(html.includes('data-pick="' + app + '"'));
  });
});

test('public pages do not describe the retired sign-in beta', async () => {
  const fs = await import('node:fs/promises');
  for (const file of ['server.js', 'agent-readiness.js']) {
    const source = await fs.readFile(new URL(`../${file}`, import.meta.url), 'utf8');
    assert.doesNotMatch(source, /Sign in with Apple|wristcrew-beta-560670228696/);
  }
});
