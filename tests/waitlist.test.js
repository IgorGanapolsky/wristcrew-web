import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../server.js';
import { bucketStore, rateLimiter, removeListed, signupKey } from '../waitlist.js';

async function withServer(opts, fn) {
  const saved = [];
  const events = [];
  const srv = createServer({ saveSignup: async (r) => saved.push(r), posthogKey: 'phc_test', track: (e) => events.push(e), ...opts });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const join = (body, headers = {}) => fetch(`${base}/waitlist`, {
    method: 'POST', headers: { accept: 'application/json', 'sec-fetch-site': 'same-origin', ...headers },
    body: new URLSearchParams(body),
  });
  try {
    await fn({ base, join, saved, events });
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}
const good = [['email', ' Ann@Example.com '], ['app', 'iphone'], ['app', 'mac'], ['adult', 'yes']];

test('a sign-up is saved once with both apps, and the count carries no email', async () => {
  await withServer({}, async ({ join, saved, events }) => {
    const res = await join(good);
    assert.equal(res.status, 200);
    assert.equal((await res.json()).ok, true);
    assert.equal(saved.length, 1);
    assert.equal(saved[0].email, 'ann@example.com');
    assert.deepEqual(saved[0].apps, ['iphone', 'mac']);
    assert.deepEqual(events.map((e) => e.event), ['waitlist_signup']);
    assert.doesNotMatch(JSON.stringify(events), /ann@/i);
  });
});

test('bad input, under-18, other sites and scripts save nothing', async () => {
  await withServer({}, async ({ join, saved }) => {
    assert.equal((await join([['email', 'nope'], ['app', 'mac'], ['adult', 'yes']])).status, 400);
    assert.equal((await join([['email', 'a@b.co'], ['adult', 'yes']])).status, 400);
    assert.equal((await join([['email', 'a@b.co'], ['app', 'mac']])).status, 400);
    assert.equal((await join(good, { 'sec-fetch-site': 'cross-site' })).status, 403);
    assert.equal((await join([...good, ['company', 'spam']])).status, 200);
    assert.equal(saved.length, 0);
  });
});

test('it says so when nothing could be saved', async () => {
  for (const [saveSignup, status] of [[null, 503], [async () => { throw new Error('down'); }, 502]]) {
    await withServer({ saveSignup }, async ({ join, events }) => {
      const res = await join(good);
      assert.equal(res.status, status);
      assert.equal((await res.json()).ok, false);
      assert.equal(events.length, 0);
    });
  }
});

test('floods are stopped, and a plain form post gets a page back', async () => {
  await withServer({ allowSignup: rateLimiter({ perClient: 1 }) }, async ({ join }) => {
    const page = await join(good, { accept: 'text/html' });
    assert.match(page.headers.get('content-type'), /text\/html/);
    assert.match(await page.text(), /on the list/);
    assert.equal((await join(good)).status, 429);
  });
});

test('the bucket gets one signed file per email', async () => {
  assert.equal(bucketStore({}), null);
  const sent = [];
  const save = bucketStore({
    WAITLIST_BUCKET: 'waitlist-abc', WAITLIST_ENDPOINT: 'https://storage.example.com',
    WAITLIST_ACCESS_KEY_ID: 'id', WAITLIST_SECRET_ACCESS_KEY: 'secret',
  }, async (req) => { sent.push(req); return new Response('', { status: 200 }); });
  await save({ email: 'a@b.co', apps: ['mac'] });
  assert.equal(sent[0].method, 'PUT');
  assert.equal(sent[0].url, `https://waitlist-abc.storage.example.com/${signupKey('a@b.co')}`);
  assert.match(sent[0].headers.get('authorization'), /^AWS4-HMAC-SHA256 /);
});

test('the home page has the form and the privacy page explains it', async () => {
  await withServer({}, async ({ base }) => {
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /<form id="signup" action="\/waitlist" method="post" data-clarity-mask="true">/);
    assert.match(await (await fetch(`${base}/privacy`)).text(), /<h2>Waitlist/);
  });
});

test('fleet audit submissions persist bounded fleetSize, market, bottleneck, and intent', async () => {
  await withServer({}, async ({ join, saved }) => {
    const res = await join([
      ['email', 'owner@miamievfleet.com'],
      ['app', 'fleet'],
      ['adult', 'yes'],
      ['intent', 'fleet_audit'],
      ['fleetSize', '16-50+ Teslas'],
      ['market', 'MIA / FLL'],
      ['bottleneck', 'Supercharging & toll claims'],
    ]);
    assert.equal(res.status, 200);
    assert.equal(saved.length, 1);
    assert.deepEqual(saved[0].fleetAudit, {
      intent: 'fleet_audit',
      fleetSize: '16-50+ Teslas',
      market: 'MIA / FLL',
      bottleneck: 'Supercharging & toll claims',
    });
  });
});

test('listed addresses are deleted, by email or file hash', async () => {
  const sent = [];
  const store = bucketStore({
    WAITLIST_BUCKET: 'b', WAITLIST_ENDPOINT: 'https://storage.example.com',
    WAITLIST_ACCESS_KEY_ID: 'id', WAITLIST_SECRET_ACCESS_KEY: 'secret',
  }, async (req) => { sent.push(`${req.method} ${new URL(req.url).pathname}`); return new Response(null, { status: 204 }); });
  const hash = signupKey('c@d.co').slice('signups/'.length, -'.json'.length);
  assert.equal(await removeListed(store, ` A@b.co, ${hash}`), 2);
  assert.deepEqual(sent, [`DELETE /${signupKey('a@b.co')}`, `DELETE /${signupKey('c@d.co')}`]);
  assert.equal(await removeListed(store, undefined), 0);
});

test('portfolio attribution only counts a saved form and respects global privacy control', async () => {
  await withServer({}, async ({ base, saved, events }) => {
    const url = base + '/waitlist?utm_source=igorganapolsky.com&utm_term=private&email=secret';
    for (const headers of [{}, { 'sec-gpc': '1' }]) {
      const r = await fetch(url, { method:'POST', headers, body:new URLSearchParams(good) });
      assert.equal(r.status, 200);
    }
    assert.equal(saved.length, 2);
    assert.equal(events.length, 1);
    assert.equal(events[0].properties.utm_source, 'igorganapolsky.com');
    assert.equal(events[0].properties.utm_campaign, 'portfolio');
    assert.doesNotMatch(JSON.stringify(events), /private|secret|ann@/);
  });
});
