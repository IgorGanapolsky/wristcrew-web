import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from '../server.js';

async function withServer(opts, fn) {
  const events = [];
  const srv = createServer({ track: (e) => events.push(e), ...opts });
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  try {
    await fn(`http://127.0.0.1:${srv.address().port}`, events);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}
const phone = 'Mozilla/5.0 (iPhone; CPU iPhone OS 27_0 like Mac OS X) Mobile/15E148';

test('a page view is counted with no identifier, address or browser string', async () => {
  await withServer({ posthogKey: 'phc_test' }, async (base, events) => {
    await fetch(`${base}/?utm_source=x&email=a@b.c`, { headers: { 'user-agent': phone, referer: 'https://t.co/abc?q=secret' } });
    assert.equal(events.length, 1);
    const [e] = events;
    assert.equal(e.event, 'site_page_view');
    assert.deepEqual(e.properties, {
      path: '/', device: 'phone', automated: false, referrer_domain: 't.co', utm_source: 'x',
      $process_person_profile: false, $geoip_disable: true,
    });
    assert.doesNotMatch(JSON.stringify(e), /iPhone OS|secret|a@b|127\.0\.0\.1/);
    await fetch(`${base}/`, { headers: { 'user-agent': phone } });
    assert.notEqual(events[1].distinct_id, e.distinct_id);
  });
});

test('health checks, unknown paths and opted-out browsers are not counted; bots are marked', async () => {
  await withServer({ posthogKey: 'phc_test' }, async (base, events) => {
    await fetch(`${base}/health`);
    await fetch(`${base}/nope`);
    await fetch(`${base}/`, { headers: { 'sec-gpc': '1' } });
    await fetch(`${base}/`, { headers: { dnt: '1' } });
    await fetch(`${base}/`, { method: 'HEAD' });
    assert.equal(events.length, 0);
    await fetch(`${base}/whats-new`, { headers: { 'user-agent': 'Googlebot/2.1' } });
    assert.equal(events[0].properties.automated, true);
    // seen on the live site the day counting started
    await fetch(`${base}/`, { headers: { 'user-agent': 'Go-http-client/1.1' } });
    await fetch(`${base}/`, { headers: { 'user-agent': 'Mozilla/5.0 (compatible; Claude-User/1.0)' } });
    assert.deepEqual(events.slice(1).map((e) => e.properties.automated), [true, true]);
  });
});

test('nothing is counted without a key', async () => {
  await withServer({ posthogKey: '' }, async (base, events) => {
    await fetch(`${base}/`);
    assert.equal(events.length, 0);
  });
});

test('a tap on an email button is counted only when it comes from our own page', async () => {
  await withServer({ posthogKey: 'phc_test' }, async (base, events) => {
    const own = { 'sec-fetch-site': 'same-origin', 'user-agent': phone };
    for (const name of ['waitlist', 'mac']) {
      assert.equal((await fetch(`${base}/e/${name}`, { method: 'POST', headers: own })).status, 204);
    }
    assert.deepEqual(events.map((e) => e.event), ['waitlist_click', 'mac_contact_click']);
    await fetch(`${base}/e/waitlist`, { method: 'POST', headers: { 'sec-fetch-site': 'cross-site' } });
    await fetch(`${base}/e/waitlist`, { method: 'POST' });
    assert.equal(events.length, 2);
    assert.equal((await fetch(`${base}/e/other`, { method: 'POST', headers: own })).status, 404);
    const html = await (await fetch(`${base}/`)).text();
    assert.match(html, /sendBeacon\('\/e\/'/);
  });
});

test('privacy page says what the site counts, and names Clarity only when it runs', async () => {
  await withServer({}, async (base) => {
    const text = await (await fetch(`${base}/privacy`)).text();
    assert.match(text, /This website/);
    assert.match(text, /PostHog/);
    assert.doesNotMatch(text, /Clarity/);
  });
  await withServer({ clarityId: 'ab12cd34ef' }, async (base) => {
    assert.match(await (await fetch(`${base}/privacy`)).text(), /Microsoft Clarity/);
    const off = await (await fetch(`${base}/`, { headers: { 'sec-gpc': '1' } })).text();
    assert.doesNotMatch(off, /clarity\.ms/);
  });
});

test('shared links show a title, description and picture', async () => {
  await withServer({}, async (base) => {
    const html = await (await fetch(`${base}/`)).text();
    for (const p of ['og:title', 'og:description', 'og:url', 'og:image']) assert.match(html, new RegExp(`property="${p}" content="[^"]+"`));
    assert.match(html, /name="twitter:card" content="summary"/);
  });
});
