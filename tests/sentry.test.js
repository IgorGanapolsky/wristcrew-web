import test from 'node:test';
import assert from 'node:assert/strict';
import {
  Sentry,
  initSentry,
  normalizeRoute,
  resolveSentryRelease,
  resolveTracesSampleRate,
  scrubEventHeaders,
} from '../sentry.js';
import { createServer } from '../server.js';

test('initSentry is a clean no-op when SENTRY_DSN is unset', () => {
  const res = initSentry({});
  assert.equal(res.enabled, false);
  assert.equal(res.release, 'wristcrew-web@1.1.0');
  assert.equal(res.tracesSampleRate, 0.2);
});

test('resolveSentryRelease prefers SENTRY_RELEASE then RAILWAY_GIT_COMMIT_SHA', () => {
  assert.equal(
    resolveSentryRelease({ SENTRY_RELEASE: 'wristcrew-web@custom', RAILWAY_GIT_COMMIT_SHA: 'abcdef1234567890' }),
    'wristcrew-web@custom'
  );
  assert.equal(
    resolveSentryRelease({ RAILWAY_GIT_COMMIT_SHA: 'abcdef1234567890' }),
    'wristcrew-web@abcdef123456'
  );
});

test('resolveTracesSampleRate clamps invalid and out-of-range inputs', () => {
  assert.equal(resolveTracesSampleRate({}), 0.2);
  assert.equal(resolveTracesSampleRate({ SENTRY_TRACES_SAMPLE_RATE: '0.5' }), 0.5);
  assert.equal(resolveTracesSampleRate({ SENTRY_TRACES_SAMPLE_RATE: '5' }), 1);
  assert.equal(resolveTracesSampleRate({ SENTRY_TRACES_SAMPLE_RATE: '-2' }), 0);
  assert.equal(resolveTracesSampleRate({ SENTRY_TRACES_SAMPLE_RATE: 'abc' }), 0.2);
});

test('normalizeRoute collapses unknown paths to prevent high-cardinality span explosion', () => {
  assert.equal(normalizeRoute('/health'), '/health');
  assert.equal(normalizeRoute('/api/a2a/channels'), '/api/a2a/channels');
  assert.equal(normalizeRoute('/random-scanner-404-path'), '/*');
});

test('scrubEventHeaders strips auth, cookies, and webhook secrets', () => {
  const scrubbed = scrubEventHeaders({
    request: {
      cookies: { sid: 'secret' },
      headers: {
        authorization: 'Bearer top-secret',
        cookie: 'sid=secret',
        'x-a2a-secret': 'a2a-secret',
        'x-slack-signature': 'v0=abc',
        'user-agent': 'SentryCheck/1.0',
      },
    },
  });
  assert.equal('cookies' in scrubbed.request, false);
  assert.equal('headers' in scrubbed.request, false);
});

test('GET /health reports sentryConfigured boolean and release without leaking secrets', async () => {
  const srv = createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    const res = await fetch(`http://127.0.0.1:${port}/health`);
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.sentryConfigured, false);
    assert.equal(body.sentryProject, undefined);
    assert.match(body.release, /^wristcrew-web@/);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
});

test('waitlist diagnostics omit form, referring URL and query data', () => {
  const event = scrubEventHeaders({ request: { url: '/waitlist?email=private', data: 'private',
    query_string: 'private', headers: { Referer: 'https://example.org/?private' } } });
  assert.deepEqual(event.request, { url: '/waitlist' });
});

test('real waitlist POSTs export route, status and errors without visitor data', async () => {
  const envelopes = [];
  initSentry({
    SENTRY_DSN: 'https://public@example.invalid/1',
    SENTRY_TRACES_SAMPLE_RATE: '1',
    SENTRY_ENVIRONMENT: 'test',
  }, {
    transport: () => ({
      send: async envelope => { envelopes.push(envelope); return { statusCode: 200 }; },
      flush: async () => true,
    }),
  });
  let fail = false;
  const srv = createServer({
    posthogKey: '', track: () => {},
    saveSignup: async () => { if (fail) throw new Error('storage down'); },
  });
  try {
    await new Promise(resolve => srv.listen(0, '127.0.0.1', resolve));
    for (const status of [200, 502]) {
      fail = status === 502;
      const res = await fetch(`http://127.0.0.1:${srv.address().port}/waitlist?source=query-marker`, {
        method: 'POST',
        headers: {
          'sec-fetch-site': 'same-origin', referer: 'https://example.org/referrer-marker',
          'x-real-ip': '192.0.2.41', 'x-forwarded-for': '192.0.2.42', 'x-private': 'header-marker',
        },
        body: new URLSearchParams({ email: 'body-marker@example.com', app: 'mac', adult: 'yes' }),
      });
      await res.text();
      assert.equal(res.status, status);
    }
  } finally {
    await new Promise(resolve => srv.close(resolve));
    await Sentry.close(3000);
    initSentry({});
  }
  const items = envelopes.flatMap(([, entries]) => entries);
  const spans = items.flatMap(([header, payload]) => header.type === 'span' ? payload.items : []);
  const signups = spans.filter(span => span.name === 'POST /waitlist');
  assert.deepEqual(signups.map(span => span.attributes['http.response.status_code'].value).sort(), [200, 502]);
  assert.ok(items.some(([header, payload]) =>
    header.type === 'event' && payload.message === 'Waitlist storage unavailable'));
  for (const envelope of envelopes) {
    assert.doesNotMatch(JSON.stringify(envelope),
      /body-marker|query-marker|referrer-marker|header-marker|192\.0\.2\.4[12]|client\.address|user\.ip_address/);
  }
});
