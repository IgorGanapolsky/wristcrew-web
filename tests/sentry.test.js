import test from 'node:test';
import assert from 'node:assert/strict';
import {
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
  assert.deepEqual(scrubbed.request.headers, { 'user-agent': 'SentryCheck/1.0' });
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
  assert.deepEqual(event.request, { url: '/waitlist', headers: {} });
});
