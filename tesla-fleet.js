// Tesla Fleet API v1 partner endpoints & driving-safety guard for Wristcrew.
// Free tier: Tesla Developer Fleet API provides $10/month free credit (~1.5M streamed signals or 10k commands).
import crypto from 'node:crypto';

export const TESLA_AUTH_URL = 'https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/authorize';
export const TESLA_SCOPES = 'openid vehicle_device_data vehicle_location offline_access';
export const SUPPORTED_TRIGGERS = ['park', 'supercharging', 'unlock', 'commute_start'];

function safeEqualHex(a, b) {
  const bufA = Buffer.from(String(a || '').trim().toLowerCase());
  const bufB = Buffer.from(String(b || '').trim().toLowerCase());
  if (bufA.length !== bufB.length || bufA.length === 0) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function normalizePublicKeyPem(raw = '') {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return '';
  const expanded = trimmed.includes('\\n') ? trimmed.replace(/\\n/g, '\n') : trimmed;
  if (!expanded.includes('BEGIN PUBLIC KEY') || !expanded.includes('END PUBLIC KEY')) return '';
  return expanded.endsWith('\n') ? expanded : `${expanded}\n`;
}

export function verifyTeslaWebhookSignature({ secret, rawBody, signatureHeader }) {
  const cleanSecret = String(secret || '').trim();
  const sig = String(signatureHeader || '').trim().replace(/^sha256=/i, '');
  if (!cleanSecret || !sig) return false;
  const expected = crypto.createHmac('sha256', cleanSecret).update(String(rawBody || ''), 'utf8').digest('hex');
  return safeEqualHex(sig, expected);
}

export function buildTeslaOAuthStart({ clientId, redirectUri = 'https://wristcrew.app/api/tesla/oauth/callback', state }) {
  const id = String(clientId || '').trim();
  if (!id) {
    return {
      ok: false,
      status: 503,
      error: 'tesla_oauth_not_configured',
      hint: 'Set TESLA_CLIENT_ID and TESLA_FLEET_PUBLIC_KEY_PEM after registering Wristcrew on developer.tesla.com ($10/mo free Fleet API credit).',
    };
  }
  const nonce = String(state || crypto.randomBytes(16).toString('hex'));
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: id,
    redirect_uri: redirectUri,
    scope: TESLA_SCOPES,
    state: nonce,
    prompt_missing_scopes: 'true',
  });
  return {
    ok: true,
    status: 302,
    state: nonce,
    location: `${TESLA_AUTH_URL}?${params.toString()}`,
  };
}

export function evaluateTeslaCommuteEvent(payload = {}) {
  const eventType = String(payload.event || payload.trigger || 'park').trim().toLowerCase();
  const shiftState = String(payload.shift_state || payload.shiftState || 'P').trim().toUpperCase();
  const chargingState = String(payload.charging_state || payload.chargingState || '').trim().toLowerCase();
  const batteryLevel = Number.isFinite(Number(payload.battery_level ?? payload.batteryLevel))
    ? Math.max(0, Math.min(100, Math.round(Number(payload.battery_level ?? payload.batteryLevel))))
    : null;
  const isDriving = shiftState === 'D' || shiftState === 'R' || shiftState === 'N';
  const isSupercharging = eventType === 'supercharging' || chargingState === 'charging';

  if (!SUPPORTED_TRIGGERS.includes(eventType)) {
    return {
      ok: false,
      status: 400,
      error: 'unsupported_trigger',
      supportedTriggers: SUPPORTED_TRIGGERS,
    };
  }

  // Safety rule: never prompt touchscreen/browser interaction while the vehicle is out of Park.
  const deliveryChannel = isDriving ? 'handsfree_audio_only' : 'tesla_cockpit_and_voice';
  const action = isDriving
    ? 'queue_siri_bluetooth_brief'
    : (isSupercharging ? 'open_supercharger_approval_deck' : 'queue_parked_brief');

  return {
    ok: true,
    status: 200,
    accepted: true,
    event: eventType,
    shiftState,
    isDriving,
    isSupercharging,
    batteryLevel,
    deliveryChannel,
    touchscreenAllowed: !isDriving,
    action,
    cockpitUrl: isDriving ? null : 'https://wristcrew.app/app?mode=tesla',
    briefPrompt: isDriving
      ? 'Read Igor his top 3 urgent project decisions hands-free over Bluetooth audio (no screen interaction).'
      : 'Prepare pending project approvals, background task status, and unread inbox highlights for the 15.4-inch parked cockpit.',
    receivedAt: new Date().toISOString(),
  };
}

export function buildTeslaStatus(env = process.env) {
  const publicKeyPem = normalizePublicKeyPem(env.TESLA_FLEET_PUBLIC_KEY_PEM || '');
  const oauthConfigured = Boolean(String(env.TESLA_CLIENT_ID || '').trim());
  const webhookArmed = Boolean(String(env.TESLA_WEBHOOK_SECRET || '').trim());
  const rawCheckout = String(env.TESLA_CHECKOUT_URL || '').trim();
  const checkoutUrl = /^https:\/\/[a-z0-9.-]+/i.test(rawCheckout) ? rawCheckout : null;
  return {
    ok: true,
    product: 'Wristcrew for Tesla Drivers',
    webAppUrl: 'https://wristcrew.app/app',
    teslaLandingUrl: 'https://wristcrew.app/tesla',
    publicKeyPath: '/.well-known/appspecific/com.tesla.3p.public-key.pem',
    distribution: {
      nativeInCarAppStore: false,
      inCarChromiumWebApp: true,
      handsFreeDrivingAudio: 'iPhone + Apple Watch + Siri over Tesla Bluetooth',
      fleetApiIntegration: 'Tesla Fleet API OAuth 2.0 + Commute Webhooks ($10/mo free developer credit)',
    },
    readiness: {
      webAppLive: true,
      publicKeyConfigured: Boolean(publicKeyPem),
      oauthConfigured,
      webhookArmed,
      checkoutConfigured: Boolean(checkoutUrl),
    },
    checkoutUrl,
    supportedTriggers: SUPPORTED_TRIGGERS,
    safetyPolicy: 'Browser cockpit is strictly for Parked / Supercharging sessions. Driving events route exclusively to hands-free audio.',
  };
}
