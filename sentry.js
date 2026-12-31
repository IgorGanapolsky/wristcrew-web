import * as Sentry from '@sentry/node';

const KNOWN_ROUTES = new Set([
  '/',
  '/index.html',
  '/health',
  '/whats-new',
  '/privacy',
  '/terms',
  '/admin',
  '/llms.txt',
  '/robots.txt',
  '/sitemap.xml',
  '/app-home.webp',
  '/waitlist',
  '/e/waitlist',
  '/e/mac',
  '/.well-known/agent-card.json',
  '/api/a2a/channels',
  '/api/a2a/email/inbound',
  '/api/a2a/slack/events',
  '/api/a2a/whatsapp/webhook',
  '/api/a2a/twilio/sms',
  '/api/a2a/twilio/voice',
]);

const REDACTED_HEADERS = new Set([
  'authorization',
  'cookie',
  'set-cookie',
  'x-a2a-secret',
  'x-slack-signature',
  'x-hub-signature-256',
]);

let sentryActive = false;

export function resolveSentryRelease(env = process.env) {
  if (env.SENTRY_RELEASE && String(env.SENTRY_RELEASE).trim()) {
    return String(env.SENTRY_RELEASE).trim();
  }
  const sha = String(env.RAILWAY_GIT_COMMIT_SHA || env.GITHUB_SHA || '').trim();
  if (sha) {
    return `wristcrew-web@${sha.slice(0, 12)}`;
  }
  return 'wristcrew-web@1.1.0';
}

export function resolveTracesSampleRate(env = process.env) {
  const raw = env.SENTRY_TRACES_SAMPLE_RATE;
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return 0.2;
  }
  const parsed = Number(raw);
  if (!Number.isFinite(parsed)) return 0.2;
  return Math.min(1, Math.max(0, parsed));
}

export function normalizeRoute(pathname) {
  const clean = String(pathname || '/');
  return KNOWN_ROUTES.has(clean) ? clean : '/*';
}

export function scrubEventHeaders(event) {
  if (!event || typeof event !== 'object') return event;
  if (event.request) {
    delete event.request.data;
    delete event.request.query_string;
    if (typeof event.request.url === 'string') event.request.url = event.request.url.split(/[?#]/)[0];
  }
  if (event.request && event.request.headers && typeof event.request.headers === 'object') {
    const clean = {};
    for (const [k, v] of Object.entries(event.request.headers)) {
      if (k.toLowerCase() !== 'referer' && !REDACTED_HEADERS.has(k.toLowerCase())) {
        clean[k] = v;
      }
    }
    event.request.headers = clean;
  }
  if (event.request && 'cookies' in event.request) {
    delete event.request.cookies;
  }
  return event;
}

export function initSentry(env = process.env) {
  const dsn = String(env.SENTRY_DSN || '').trim();
  const release = resolveSentryRelease(env);
  const environment = String(
    env.SENTRY_ENVIRONMENT || env.RAILWAY_ENVIRONMENT_NAME || env.NODE_ENV || 'production'
  ).trim();
  const tracesSampleRate = resolveTracesSampleRate(env);

  if (!dsn) {
    sentryActive = false;
    return { enabled: false, release, environment, tracesSampleRate };
  }

  Sentry.init({
    dsn,
    environment,
    release,
    tracesSampleRate,
    enableLogs: env.SENTRY_LOGS_ENABLED !== 'false',
    sendDefaultPii: false,
    beforeSend(event) {
      return scrubEventHeaders(event);
    },
    beforeSendTransaction(event) {
      return scrubEventHeaders(event);
    },
  });

  sentryActive = true;
  if (Sentry.logger && typeof Sentry.logger.info === 'function') {
    Sentry.logger.info('wristcrew-web started', { release, environment, tracesSampleRate });
  }
  return { enabled: true, release, environment, tracesSampleRate };
}

export function isSentryActive() {
  return sentryActive;
}

export async function withRequestSpan(req, res, pathname, handler) {
  const method = req.method || 'GET';
  const route = normalizeRoute(pathname);
  if (!sentryActive) {
    return handler();
  }
  return Sentry.startSpan(
    {
      op: 'http.server',
      name: `${method} ${route}`,
      attributes: {
        'http.request.method': method,
        'http.route': route,
      },
    },
    async (span) => {
      try {
        await handler();
        if (span && typeof span.setAttribute === 'function') {
          span.setAttribute('http.response.status_code', res.statusCode || 200);
        }
      } catch (err) {
        Sentry.captureException(err, {
          tags: { http_route: route, http_method: method },
        });
        throw err;
      }
    }
  );
}

export function startChannelsCronHeartbeat({
  monitorSlug = 'wristcrew-channels',
  intervalMs = 15 * 60 * 1000,
  checkFn = () => ({ ok: true }),
} = {}) {
  if (!sentryActive) return null;

  const runCheck = () => {
    const checkInId = Sentry.captureCheckIn(
      { monitorSlug, status: 'in_progress' },
      {
        schedule: { type: 'crontab', value: '*/15 * * * *' },
        checkinMargin: 5,
        maxRuntime: 5,
        timezone: 'UTC',
      }
    );
    try {
      const result = checkFn();
      const ok = Boolean(result && result.ok !== false);
      Sentry.captureCheckIn({
        checkInId,
        monitorSlug,
        status: ok ? 'ok' : 'error',
      });
      if (Sentry.logger && typeof Sentry.logger.info === 'function') {
        Sentry.logger.info('wristcrew.channels.heartbeat', {
          monitorSlug,
          status: ok ? 'ok' : 'error',
        });
      }
    } catch (err) {
      Sentry.captureException(err, { tags: { monitor_slug: monitorSlug } });
      Sentry.captureCheckIn({
        checkInId,
        monitorSlug,
        status: 'error',
      });
    }
  };

  runCheck();
  const timer = setInterval(runCheck, intervalMs);
  if (typeof timer.unref === 'function') {
    timer.unref();
  }
  return timer;
}

export { Sentry };
