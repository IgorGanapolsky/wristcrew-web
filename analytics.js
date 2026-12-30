// Counts page views and email-button taps for wristcrew.app.
// No cookies or identifiers: every event gets a fresh random id, and the visitor's
// address and browser string are never forwarded.
import crypto from 'node:crypto';

const BOT = /bot|crawl|spider|preview|curl|wget|python|headless|monitor|uptime|fetch|http-client|claude|chatgpt|perplexity/i;
const UTM = ['utm_source', 'utm_medium', 'utm_campaign'];

export function optedOut(req) {
  return req.headers['sec-gpc'] === '1' || req.headers.dnt === '1';
}

export function buildEvent(req, url, event) {
  const ua = req.headers['user-agent'] || '';
  const properties = {
    path: url.pathname,
    device: /Mobi|iPhone|Android/.test(ua) ? 'phone' : 'computer',
    automated: !ua || BOT.test(ua),
  };
  try {
    const host = new URL(req.headers.referer).hostname;
    if (host !== 'wristcrew.app') properties.referrer_domain = host;
  } catch { /* no referrer */ }
  for (const name of UTM) {
    const value = url.searchParams.get(name);
    if (value && /^[\w.-]{1,60}$/.test(value)) properties[name] = value;
  }
  properties.$process_person_profile = false;
  properties.$geoip_disable = true;
  return { event, distinct_id: crypto.randomUUID(), properties };
}

export function posthogSender(apiKey) {
  return (event) => {
    fetch('https://us.i.posthog.com/i/v0/e/', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ api_key: apiKey, ...event }),
      signal: AbortSignal.timeout(3000),
    }).catch(() => { /* counting never affects the page */ });
  };
}
