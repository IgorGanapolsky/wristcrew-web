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

test('GET / returns consumer-first landing page with pricing and legal links', async () => {
  await withServer({}, async (base) => {
    const res = await fetch(`${base}/`);
    assert.equal(res.status, 200);
    const html = await res.text();
    assert.match(html, /Wristcrew/);
    assert.match(html, /\$39\.99 \/ year/);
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
    assert.equal(body.revenuecatProject, 'c9bc310c');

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
