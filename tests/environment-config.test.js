import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer, resolveFrameAncestors, resolveTeslaRedirectUri } from '../server.js';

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

test('framing stays denied by default and allows only configured https origins', async () => {
  assert.deepEqual(resolveFrameAncestors(''), []);
  assert.deepEqual(resolveFrameAncestors('https://preview.example.com http://evil.test https://ok.example.com/path *'), ['https://preview.example.com']);

  await withServer({ frameAncestors: '' }, async (base) => {
    const res = await fetch(`${base}/health`);
    assert.equal(res.headers.get('x-frame-options'), 'DENY');
    assert.equal(res.headers.get('content-security-policy'), null);
  });

  await withServer({ frameAncestors: 'https://preview.example.com' }, async (base) => {
    const res = await fetch(`${base}/health`);
    assert.equal(res.headers.get('x-frame-options'), null);
    assert.equal(res.headers.get('content-security-policy'), "frame-ancestors 'self' https://preview.example.com");
  });
});

test('Tesla OAuth uses a validated staging callback for both authorization steps', async () => {
  const redirectUri = 'https://staging.example.com/api/tesla/oauth/callback';
  assert.deepEqual(resolveTeslaRedirectUri(''), { ok: true, redirectUri: '' });
  assert.deepEqual(resolveTeslaRedirectUri(redirectUri), { ok: true, redirectUri });
  assert.equal(resolveTeslaRedirectUri('http://localhost:3000/api/tesla/oauth/callback').ok, true);
  for (const bad of ['http://staging.example.com/api/tesla/oauth/callback', 'https://staging.example.com/other', 'https://staging.example.com/api/tesla/oauth/callback?next=x', 'not a url']) {
    assert.equal(resolveTeslaRedirectUri(bad).ok, false, bad);
  }

  let tokenBody = '';
  await withServer({
    teslaClientId: 'test-client',
    teslaClientSecret: 'test-client-value',
    teslaWebhookSecret: 'test-state-key-with-enough-length',
    teslaRedirectUri: redirectUri,
    teslaFetch: async (_url, init) => {
      tokenBody = String(init.body);
      return new Response('{}', { status: 400 });
    },
  }, async (base) => {
    const start = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    assert.equal(start.status, 302);
    const location = new URL(start.headers.get('location'));
    assert.equal(location.searchParams.get('redirect_uri'), redirectUri);
    const cookie = start.headers.get('set-cookie').split(';')[0];
    const state = location.searchParams.get('state');
    const callback = await fetch(`${base}/api/tesla/oauth/callback?code=test-code&state=${encodeURIComponent(state)}`, {
      redirect: 'manual',
      headers: { cookie },
    });
    assert.equal(callback.status, 302);
    assert.equal(new URLSearchParams(tokenBody).get('redirect_uri'), redirectUri);
  });

  await withServer({ teslaClientId: 'test-client', teslaRedirectUri: 'http://staging.example.com/api/tesla/oauth/callback' }, async (base) => {
    const res = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    assert.equal(res.status, 503);
    assert.equal((await res.json()).error, 'tesla_redirect_uri_invalid');
  });
});
