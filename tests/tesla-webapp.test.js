import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createServer } from '../server.js';
import {
  buildTeslaOAuthStart,
  buildTeslaStatus,
  estimateFleetApiMonthlyCost,
  evaluateFleetTelemetryAnomaly,
  evaluateTeslaCommuteEvent,
  normalizePublicKeyPem,
  verifyTeslaWebhookSignature,
} from '../tesla-fleet.js';

function makeRuntimePublicKeyPem() {
  const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  return publicKey.export({ type: 'spki', format: 'pem' }).toString();
}

function makeRuntimeHmacKey() {
  return crypto.randomBytes(16).toString('hex');
}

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

test('GET /app, /tesla, /manifest.webmanifest, and /health report live web app and Tesla cockpit', async () => {
  await withServer({}, async (base) => {
    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.webAppLive, true);
    assert.equal(health.teslaReady, true);

    const appRes = await fetch(`${base}/app`);
    assert.equal(appRes.status, 200);
    const appHtml = await appRes.text();
    assert.match(appHtml, /Wristcrew Web/);
    assert.match(appHtml, /bg-tasks-pill/);
    assert.match(appHtml, /manifest\.webmanifest/);
    assert.match(appHtml, /mode=tesla|Supercharger/i);

    const teslaRes = await fetch(`${base}/tesla`);
    assert.equal(teslaRes.status, 200);
    const teslaHtml = await teslaRes.text();
    assert.match(teslaHtml, /Supercharger/);
    assert.match(teslaHtml, /Drive-Safe/);
    assert.match(teslaHtml, /value="tesla"/);
    assert.match(teslaHtml, /value="web"/);
    assert.doesNotMatch(teslaHtml, /39\.99|6\.99|free trial|wristcrew\.io/i);

    const manifestRes = await fetch(`${base}/manifest.webmanifest`);
    assert.equal(manifestRes.status, 200);
    const manifest = await manifestRes.json();
    assert.equal(manifest.start_url, '/app?source=pwa');
    assert.equal(manifest.display, 'standalone');
  });
});

test('Tesla Fleet status, public key endpoint, and OAuth start fail closed until configured', async () => {
  await withServer({}, async (base) => {
    const status = await (await fetch(`${base}/api/tesla/status`)).json();
    assert.equal(status.ok, true);
    assert.equal(status.readiness.webAppLive, true);
    assert.equal(status.readiness.publicKeyConfigured, false);
    assert.equal(status.readiness.oauthConfigured, false);
    assert.equal(status.readiness.webhookArmed, false);
    assert.equal(status.readiness.checkoutConfigured, false);

    const keyRes = await fetch(`${base}/.well-known/appspecific/com.tesla.3p.public-key.pem`);
    assert.equal(keyRes.status, 404);

    const oauthRes = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    assert.equal(oauthRes.status, 503);
  });
});

test('Tesla Fleet public key, OAuth start, and status work when configured', async () => {
  const pem = makeRuntimePublicKeyPem();
  const escapedPem = pem.replace(/\n/g, '\\n');
  const signingKey = makeRuntimeHmacKey();
  const appId = `wc-${crypto.randomBytes(4).toString('hex')}`;
  const checkoutHref = 'https://buy.stripe.com/example-wristcrew-founding';

  await withServer({
    teslaPublicKeyPem: escapedPem,
    teslaClientId: appId,
    teslaWebhookSecret: signingKey,
    teslaCheckoutUrl: checkoutHref,
  }, async (base) => {
    const status = await (await fetch(`${base}/api/tesla/status`)).json();
    assert.equal(status.readiness.publicKeyConfigured, true);
    assert.equal(status.readiness.oauthConfigured, true);
    assert.equal(status.readiness.webhookArmed, true);
    assert.equal(status.readiness.checkoutConfigured, true);
    assert.equal(status.checkoutUrl, checkoutHref);

    const keyRes = await fetch(`${base}/.well-known/appspecific/com.tesla.3p.public-key.pem`);
    assert.equal(keyRes.status, 200);
    assert.match(keyRes.headers.get('content-type') || '', /application\/x-pem-file/);
    const servedPem = await keyRes.text();
    assert.equal(servedPem, normalizePublicKeyPem(pem));

    const oauthRes = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    assert.equal(oauthRes.status, 302);
    const loc = oauthRes.headers.get('location') || '';
    assert.match(loc, /^https:\/\/fleet-auth\.prd\.vn\.cloud\.tesla\.com\/oauth2\/v3\/authorize\?/);
    assert.ok(loc.includes(`client_id=${appId}`));
  });
});

test('POST /api/tesla/webhook enforces HMAC signature and driving-safety invariant', async () => {
  const signingKey = makeRuntimeHmacKey();
  const sign = (body) => `sha256=${crypto.createHmac('sha256', signingKey).update(body, 'utf8').digest('hex')}`;

  await withServer({ teslaWebhookSecret: signingKey }, async (base) => {
    const parkedBody = JSON.stringify({
      event: 'supercharging',
      shift_state: 'P',
      charging_state: 'Charging',
      battery_level: 64,
    });

    const missingSig = await fetch(`${base}/api/tesla/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: parkedBody,
    });
    assert.equal(missingSig.status, 401);

    const parkedRes = await fetch(`${base}/api/tesla/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Tesla-Signature': sign(parkedBody),
      },
      body: parkedBody,
    });
    assert.equal(parkedRes.status, 200);
    const parked = await parkedRes.json();
    assert.equal(parked.ok, true);
    assert.equal(parked.isDriving, false);
    assert.equal(parked.isSupercharging, true);
    assert.equal(parked.touchscreenAllowed, true);
    assert.equal(parked.action, 'open_supercharger_approval_deck');
    assert.equal(parked.cockpitUrl, 'https://wristcrew.app/app?mode=tesla');

    const drivingBody = JSON.stringify({
      event: 'commute_start',
      shift_state: 'D',
      battery_level: 81,
    });
    const drivingRes = await fetch(`${base}/api/tesla/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Tesla-Signature': sign(drivingBody),
      },
      body: drivingBody,
    });
    assert.equal(drivingRes.status, 200);
    const driving = await drivingRes.json();
    assert.equal(driving.ok, true);
    assert.equal(driving.isDriving, true);
    assert.equal(driving.touchscreenAllowed, false);
    assert.equal(driving.deliveryChannel, 'handsfree_audio_only');
    assert.equal(driving.action, 'queue_siri_bluetooth_brief');
    assert.equal(driving.cockpitUrl, null);

    const badTriggerBody = JSON.stringify({ event: 'honk_horn', shift_state: 'P' });
    const badTriggerRes = await fetch(`${base}/api/tesla/webhook`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Tesla-Signature': sign(badTriggerBody),
      },
      body: badTriggerBody,
    });
    assert.equal(badTriggerRes.status, 400);
  });
});

test('POST /waitlist accepts tesla and web platform selections', async () => {
  const saved = [];
  await withServer({
    saveSignup: async (entry) => saved.push(entry),
    allowSignup: () => true,
  }, async (base) => {
    const form = new URLSearchParams();
    form.append('email', 'driver@example.com');
    form.append('app', 'tesla');
    form.append('app', 'fleet');
    form.append('app', 'web');
    form.append('adult', 'yes');
    const res = await fetch(`${base}/waitlist`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'Sec-Fetch-Site': 'same-origin',
      },
      body: form.toString(),
    });
    assert.equal(res.status, 200);
    const payload = await res.json();
    assert.equal(payload.ok, true);
    assert.equal(saved.length, 1);
    assert.deepEqual(saved[0].apps, ['web', 'tesla', 'fleet']);
  });
});

test('tesla-fleet unit helpers enforce strict validation', () => {
  assert.equal(normalizePublicKeyPem('not-a-pem'), '');
  const signingKey = makeRuntimeHmacKey();
  const sample = '{"event":"park"}';
  const digest = crypto.createHmac('sha256', signingKey).update(sample).digest('hex');
  assert.equal(verifyTeslaWebhookSignature({ secret: signingKey, rawBody: sample, signatureHeader: `sha256=${digest}` }), true);
  assert.equal(verifyTeslaWebhookSignature({ secret: signingKey, rawBody: sample, signatureHeader: 'sha256=deadbeef' }), false);
  assert.equal(buildTeslaOAuthStart({ clientId: '' }).ok, false);
  assert.equal(evaluateTeslaCommuteEvent({ event: 'park', shift_state: 'P' }).touchscreenAllowed, true);
  assert.equal(buildTeslaStatus({ TESLA_CHECKOUT_URL: 'javascript:alert(1)' }).checkoutUrl, null);
  const econ = estimateFleetApiMonthlyCost({ vehicles: 10 });
  assert.equal(econ.vehicles, 10);
  assert.equal(econ.monthlyCostBreakdownUsd.netApi, 0);
  assert.equal(econ.revenueModel.grossMarginPct, 100);
});

test('GET /api/tesla/fleet/economics and POST /api/tesla/fleet/telemetry enforce zero-wake Turo & anomaly ops', async () => {
  const signingKey = makeRuntimeHmacKey();
  const sign = (body) => `sha256=${crypto.createHmac('sha256', signingKey).update(body, 'utf8').digest('hex')}`;

  await withServer({ teslaWebhookSecret: signingKey }, async (base) => {
    const econRes = await fetch(`${base}/api/tesla/fleet/economics?vehicles=25&signalsPerDay=80&commandsPerDay=5&wakesPerDay=0.5`);
    assert.equal(econRes.status, 200);
    const econ = await econRes.json();
    assert.equal(econ.ok, true);
    assert.equal(econ.vehicles, 25);
    assert.ok(econ.revenueModel.grossMarginPct > 95);

    const telemetryBody = JSON.stringify({
      vehicle_id: 'model-y-mia-04',
      event: 'turo_trip_end',
      battery_level: 12,
      plugged_in: false,
      tire_pressure_psi: { fl: 42, fr: 41, rl: 33, rr: 42 },
      supercharging_cost_usd: 18.45,
      toll_cost_usd: 6.20,
    });

    const unauth = await fetch(`${base}/api/tesla/fleet/telemetry`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: telemetryBody,
    });
    assert.equal(unauth.status, 401);

    const okRes = await fetch(`${base}/api/tesla/fleet/telemetry`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Tesla-Signature': sign(telemetryBody),
      },
      body: telemetryBody,
    });
    assert.equal(okRes.status, 200);
    const report = await okRes.json();
    assert.equal(report.ok, true);
    assert.equal(report.wakeRequired, false);
    assert.equal(report.anomalyCount, 3);
    assert.ok(report.anomalies.some((a) => a.code === 'low_tire_pressure'));
    assert.ok(report.anomalies.some((a) => a.code === 'tire_pressure_imbalance'));
    assert.ok(report.anomalies.some((a) => a.code === 'low_soc_unplugged'));
    assert.ok(report.turnoverActions.includes('revoke_expired_guest_virtual_key'));
    assert.ok(report.turnoverActions.includes('reconcile_reimbursement:$24.65'));
    assert.equal(report.reimbursementSummaryUsd.total, 24.65);

    const direct = evaluateFleetTelemetryAnomaly({ event: 'telemetry_push', battery_level: 80, wh_per_mile: 410 });
    assert.ok(direct.anomalies.some((a) => a.code === 'efficiency_drop'));
  });
});

test('GET /services, /pricing redirect, and /api/offers serve live Wristcrew checkout catalog', async () => {
  await withServer({
    wristcrewFleetCheckoutUrl: 'https://buy.stripe.com/fleet-demo',
    wristcrewProCheckoutUrl: 'https://buy.stripe.com/pro-demo',
    wristcrewConciergeCheckoutUrl: 'https://buy.stripe.com/concierge-demo',
  }, async (base) => {
    const svcRes = await fetch(`${base}/services`);
    assert.equal(svcRes.status, 200);
    const html = await svcRes.text();
    assert.match(html, /Tesla Fleet &amp; Turo Autopilot/);
    assert.match(html, /\$29/);
    assert.match(html, /\$499/);
    assert.match(html, /\$19/);

    const pricingRes = await fetch(`${base}/pricing`, { redirect: 'manual' });
    assert.equal(pricingRes.status, 302);
    assert.equal(pricingRes.headers.get('location'), '/services');

    const offersRes = await fetch(`${base}/api/offers`);
    assert.equal(offersRes.status, 200);
    const catalog = await offersRes.json();
    assert.equal(catalog.ok, true);
    assert.equal(catalog.liveCheckoutCount, 3);
    assert.equal(catalog.offers.fleetPilot.checkoutUrl, 'https://buy.stripe.com/fleet-demo');
    assert.equal(catalog.offers.conciergeSprint.checkoutUrl, 'https://buy.stripe.com/concierge-demo');
    assert.equal(catalog.offers.proPass.checkoutUrl, 'https://buy.stripe.com/pro-demo');

    const health = await (await fetch(`${base}/health`)).json();
    assert.equal(health.servicesLive, true);
    assert.equal(health.liveCheckoutCount, 3);
  });
});

test('HTTP 402 agent-buyable endpoints, OpenAPI spec, skill.md, and sales visuals work end-to-end', async () => {
  await withServer({
    wristcrewFleetCheckoutUrl: 'https://buy.stripe.com/fleet-demo',
    wristcrewProCheckoutUrl: 'https://buy.stripe.com/pro-demo',
    wristcrewConciergeCheckoutUrl: 'https://buy.stripe.com/concierge-demo',
  }, async (base) => {
    const openapiRes = await fetch(`${base}/openapi.json`);
    assert.equal(openapiRes.status, 200);
    const openapi = await openapiRes.json();
    assert.equal(openapi.openapi, '3.1.0');
    assert.ok(openapi.paths['/api/402/checkout']);

    const skillRes = await fetch(`${base}/skill.md`);
    assert.equal(skillRes.status, 200);
    const skillMd = await skillRes.text();
    assert.match(skillMd, /name: wristcrew-commerce/);
    assert.match(skillMd, /ThumbGate/);

    const wkRes = await fetch(`${base}/.well-known/402.json`);
    assert.equal(wkRes.status, 200);
    const wk = await wkRes.json();
    assert.equal(wk.protocol, 'http-402-stripe-v1');
    assert.equal(wk.offers.length, 3);

    const checkoutRes = await fetch(`${base}/api/402/checkout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ offerId: 'conciergeSprint' }),
    });
    assert.equal(checkoutRes.status, 402);
    assert.equal(checkoutRes.headers.get('x-payment-required'), 'true');
    const challenge = await checkoutRes.json();
    assert.equal(challenge.error, 'payment_required');
    assert.equal(challenge.payment.amountUsd, 499);
    assert.equal(challenge.payment.checkoutUrl, 'https://buy.stripe.com/concierge-demo');

    const heroRes = await fetch(`${base}/assets/wristcrew-autopilot-hero.jpg`);
    assert.equal(heroRes.status, 200);
    assert.equal(heroRes.headers.get('content-type'), 'image/jpeg');

    const archRes = await fetch(`${base}/assets/zero-wake-tesla-architecture.jpg`);
    assert.equal(archRes.status, 200);
    assert.equal(archRes.headers.get('content-type'), 'image/jpeg');
  });
});
