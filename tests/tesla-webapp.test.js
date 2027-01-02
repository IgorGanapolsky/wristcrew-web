import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { createServer } from '../server.js';
import {
  buildStripeClientReferenceId,
  FunnelAnalyticsStore,
  parseClientReferenceId,
  sanitizeFunnelEvent,
  verifyStripeWebhookSignature,
} from '../analytics.js';
import {
  buildLiveOauthAuditSummary,
  buildRideshareFleetAudit,
  buildTeslaOAuthStart,
  buildTeslaStatus,
  buildTuroTurnoverPacket,
  dispatchGuestConciergeEscalation,
  estimateFleetApiMonthlyCost,
  evaluateFleetExpansionEconomics,
  evaluateFleetTelemetryAnomaly,
  evaluateGuestConciergeQuestion,
  evaluateTeslaCommuteEvent,
  maskTeslaVin,
  normalizePublicKeyPem,
  resolveTeslaOAuthReturnTo,
  signTeslaAuditSession,
  signTeslaOAuthState,
  verifyTeslaAuditSession,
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

test('buildTuroTurnoverPacket enforces Turo recharge tiers, 3-state readiness, virtual key schedule, and RFC-4180 CSV', () => {
  const blockedInput = {
    vehicleName: '2025 Model Y Long Range',
    vin: '7SAYGDEE4SF412088',
    guestName: 'Vance, "Marcus" Jr.',
    tripId: 'TURO-MIA-8492',
    tripDays: 4,
    startSocPct: 86,
    endSocPct: 18,
    superchargingUsd: 18.45,
    superchargingKwh: 43.9,
    tollUsd: 6.20,
    tirePressurePsi: { fl: 42, fr: 41, rl: 33, rr: 42 },
    whPerMile: 396,
    returnAtIso: '2027-01-02T17:15:00.000Z',
  };
  const blocked = buildTuroTurnoverPacket(blockedInput);
  assert.deepEqual(blocked, buildTuroTurnoverPacket(blockedInput));
  assert.equal(blocked.ok, true);
  assert.equal(blocked.readinessState, 'blocked_safety_alert');
  assert.deepEqual(blocked.reimbursement, {
    superchargingUsd: 18.45,
    idleFeeUsd: 0,
    tollUsd: 6.2,
    lowReturnBatteryFeeUsd: 50,
    mileageOverageUsd: 0,
    totalClaimUsd: 74.65,
  });
  assert.equal(blocked.mileage, null);
  assert.deepEqual(blocked.turoDeadline, {
    windowHours: 72,
    deadlineIso: '2027-01-05T17:15:00.000Z',
  });
  assert.deepEqual(blocked.virtualKey, {
    action: 'revoke_guest_virtual_key',
    scheduleWindow: 'Revoke at trip end + 15 min grace',
    wakeRequired: false,
    estimatedApiCostUsd: 0.001,
    pairingUrl: 'https://tesla.com/_ak/wristcrew.app',
  });
  assert.ok(blocked.anomalies.some((a) => a.code === 'low_tire_pressure'));
  assert.ok(blocked.anomalies.some((a) => a.code === 'tire_pressure_imbalance'));
  assert.ok(blocked.anomalies.some((a) => a.code === 'efficiency_drop'));
  assert.doesNotMatch(blocked.turoClaimSummary, /—|–|blocked_safety_alert|low_tire_pressure/);
  assert.doesNotMatch(blocked.guestMessage, /—|–/);
  assert.match(blocked.turoClaimSummary, /\$74\.65/);
  assert.match(blocked.turoClaimSummary, /blocked for safety inspection/);
  assert.match(blocked.guestMessage, /\$74\.65/);
  assert.equal(
    blocked.csvHeader,
    'trip_id,vehicle,vin,guest,supercharging_usd,idle_fee_usd,tolls_usd,recharge_fee_usd,mileage_overage_usd,total_claim_usd,end_soc_pct,readiness_state',
  );
  assert.equal(
    blocked.csvRow,
    'TURO-MIA-8492,2025 Model Y Long Range,7SAYGDEE4SF412088,"Vance, ""Marcus"" Jr.",18.45,0.00,6.20,50.00,0.00,74.65,18,blocked_safety_alert',
  );

  const tier20 = buildTuroTurnoverPacket({ startSocPct: 85, endSocPct: 49, tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 } });
  assert.equal(tier20.reimbursement.lowReturnBatteryFeeUsd, 20);
  assert.equal(tier20.readinessState, 'needs_charge_or_service');

  const tier10 = buildTuroTurnoverPacket({ startSocPct: 85, endSocPct: 74, tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 } });
  assert.equal(tier10.reimbursement.lowReturnBatteryFeeUsd, 10);
  assert.equal(tier10.readinessState, 'needs_charge_or_service');

  const exactGrace = buildTuroTurnoverPacket({ startSocPct: 85, endSocPct: 75, tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 } });
  assert.equal(exactGrace.reimbursement.lowReturnBatteryFeeUsd, 0);
  assert.equal(exactGrace.readinessState, 'ready_for_next_guest');

  const highSocDrop = buildTuroTurnoverPacket({ startSocPct: 95, endSocPct: 82, tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 } });
  assert.equal(highSocDrop.reimbursement.lowReturnBatteryFeeUsd, 0);
  assert.equal(highSocDrop.readinessState, 'ready_for_next_guest');

  const mediumAnomalyOnly = buildTuroTurnoverPacket({ startSocPct: 85, endSocPct: 82, whPerMile: 405 });
  assert.equal(mediumAnomalyOnly.readinessState, 'needs_charge_or_service');
});

test('evaluateFleetExpansionEconomics computes zero-wake savings, Florida 2027/2026 Broward surtax, and fleet ROI', () => {
  const report2027 = evaluateFleetExpansionEconomics({
    vehicles: 10,
    tripsPerCarPerMonth: 6,
    missedReimbursementPerTripUsd: 14,
    hoursSavedPerCarPerMonth: 3.5,
    operatorHourlyRateUsd: 35,
    purchasePriceUsd: 42990,
    dealerFeesUsd: 1195,
    tradeInUsd: 16500,
    thirdPartyOfferUsd: 18000,
    taxYear: 2027,
    monthlyRentalGrossPerCarUsd: 1650,
    monthlyInsurancePerCarUsd: 220,
    monthlyLoanOrLeasePerCarUsd: 620,
    monthlyChargingAndMaintenanceUsd: 160,
  });

  assert.equal(report2027.ok, true);
  assert.equal(report2027.telemetryComparison.zeroWake.grossApi, 4.32);
  assert.equal(report2027.telemetryComparison.zeroWake.netApi, 0);
  assert.equal(report2027.telemetryComparison.naivePolling.grossApi, 49.56);
  assert.equal(report2027.telemetryComparison.naivePolling.netApi, 39.56);

  assert.equal(report2027.floridaTax.withoutTradeIn.countySurtaxUsd, 62.5);
  assert.equal(report2027.floridaTax.withoutTradeIn.totalTaxUsd, 2713.6);
  assert.equal(report2027.floridaTax.withTradeIn.totalTaxUsd, 1723.6);
  assert.equal(report2027.floridaTax.tradeTaxSavingsUsd, 990);
  assert.equal(report2027.floridaTax.thirdPartyBreakEvenUsd, 17490);
  assert.equal(report2027.floridaTax.bestDispositionRoute, 'third_party_sale');

  assert.equal(report2027.roi.wristcrewMonthlyFeeUsd, 290);
  assert.equal(report2027.roi.monthlyRecoveredLeakageUsd, 840);
  assert.equal(report2027.roi.monthlyLaborSavedUsd, 1225);
  assert.equal(report2027.roi.monthlyPollingWasteAvoidedUsd, 39.56);
  assert.equal(report2027.roi.totalMonthlyValueUsd, 2104.56);
  assert.equal(report2027.roi.netMonthlyRoiUsd, 1814.56);
  assert.equal(report2027.roi.paybackDays, 4.1);

  assert.equal(report2027.fleetProfit.monthlyGrossRevenueUsd, 16500);
  assert.equal(report2027.fleetProfit.monthlyOperatingCostsUsd, 10290);
  assert.equal(report2027.fleetProfit.monthlyNetProfitUsd, 6210);
  assert.equal(report2027.fleetProfit.perCarMonthlyNetProfitUsd, 621);

  const report2026DealerWins = evaluateFleetExpansionEconomics({
    vehicles: 5,
    purchasePriceUsd: 42990,
    dealerFeesUsd: 1195,
    tradeInUsd: 16500,
    thirdPartyOfferUsd: 17200,
    taxYear: 2026,
  });
  assert.equal(report2026DealerWins.floridaTax.withTradeIn.countySurtaxUsd, 50);
  assert.equal(report2026DealerWins.floridaTax.bestDispositionRoute, 'dealer_trade_in');

  const belowCapTrade = evaluateFleetExpansionEconomics({
    vehicles: 1,
    purchasePriceUsd: 20000,
    dealerFeesUsd: 1000,
    tradeInUsd: 19000,
    thirdPartyOfferUsd: 20000,
    taxYear: 2027,
    tripsPerCarPerMonth: 0,
    hoursSavedPerCarPerMonth: 0,
  });
  assert.equal(belowCapTrade.floridaTax.withTradeIn.countySurtaxUsd, 25);
  assert.equal(belowCapTrade.floridaTax.tradeTaxSavingsUsd, 1177.5);
  assert.equal(belowCapTrade.roi.paybackDays, null);
});

test('GET /fleet redirects to /tesla, new fleet API routes validate input, and /tesla renders the interactive workbench', async () => {
  await withServer({}, async (base) => {
    for (const fleetPath of ['/fleet', '/fleet/']) {
      const redir = await fetch(`${base}${fleetPath}`, { redirect: 'manual' });
      assert.equal(redir.status, 302);
      assert.equal(redir.headers.get('location'), '/tesla');
    }

    const packetRes = await fetch(`${base}/api/tesla/fleet/turnover-packet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vehicleName: '2025 Model Y',
        vin: '7SAYGDEE4SF412088',
        guestName: 'Elena Rostova',
        tripId: 'TURO-FLL-3105',
        startSocPct: 84,
        endSocPct: 81,
        superchargingUsd: 0,
        tollUsd: 0,
        tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 },
      }),
    });
    assert.equal(packetRes.status, 200);
    assert.equal(packetRes.headers.get('cache-control'), 'no-store');
    const packet = await packetRes.json();
    assert.equal(packet.ok, true);
    assert.equal(packet.readinessState, 'ready_for_next_guest');
    assert.equal(packet.reimbursement.totalClaimUsd, 0);

    const badJsonRes = await fetch(`${base}/api/tesla/fleet/turnover-packet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{not-json',
    });
    assert.equal(badJsonRes.status, 400);

    const arrayJsonRes = await fetch(`${base}/api/tesla/fleet/turnover-packet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '[]',
    });
    assert.equal(arrayJsonRes.status, 400);

    const oversizeRes = await fetch(`${base}/api/tesla/fleet/turnover-packet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vehicleName: 'x'.repeat(17000) }),
    });
    assert.equal(oversizeRes.status, 413);

    const roiRes = await fetch(`${base}/api/tesla/fleet/expansion-roi?vehicles=12&taxYear=2027&tradeInUsd=0&thirdPartyOfferUsd=15000`);
    assert.equal(roiRes.status, 200);
    assert.equal(roiRes.headers.get('cache-control'), 'no-store');
    const roi = await roiRes.json();
    assert.equal(roi.ok, true);
    assert.equal(roi.vehicles, 12);
    assert.equal(roi.floridaTax.tradeTaxSavingsUsd, 0);
    assert.equal(roi.floridaTax.bestDispositionRoute, 'third_party_sale');

    const teslaHtml = await (await fetch(`${base}/tesla`)).text();
    assert.match(teslaHtml, /id="turnover-workbench"/);
    assert.match(teslaHtml, /id="fleet-ops"/);
    assert.match(teslaHtml, /id="checkout-cta"/);
    assert.match(teslaHtml, /https:\/\/buy\.stripe\.com\/bJe7sLeyU7DgaK5eOD3sJ15/);
    assert.match(teslaHtml, /https:\/\/buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    assert.match(teslaHtml, /\/api\/tesla\/fleet\/turnover-packet/);
    assert.match(teslaHtml, /\/api\/tesla\/fleet\/expansion-roi/);
    assert.match(teslaHtml, /value="fleet"/);
    assert.match(teslaHtml, /\/app\?mode=tesla/);
    assert.doesNotMatch(teslaHtml, /—|&mdash;|third_party_sale beats|dealer_trade_in beats/i);

    const waitlistOversize = await fetch(`${base}/waitlist`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'Sec-Fetch-Site': 'same-origin',
      },
      body: `email=${'a'.repeat(5000)}@example.com&app=tesla&adult=yes`,
    });
    assert.equal(waitlistOversize.status, 413);

    const startRes = await fetch(`${base}/start`);
    assert.equal(startRes.status, 200);
    const startHtml = await startRes.text();
    assert.match(startHtml, /60-Second Wristcrew Automation Plan/i);
    assert.match(startHtml, /https:\/\/buy\.stripe\.com\/bJe7sLeyU7DgaK5eOD3sJ15/);
    assert.match(startHtml, /https:\/\/buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    assert.match(startHtml, /https:\/\/buy\.stripe\.com\/3cI28r4Yk7Dg7xTcGv3sJ16/);
    assert.match(startHtml, /id="brief-preview"/);
    assert.match(startHtml, /id="live-race-widget"/);
    assert.match(startHtml, /6 \/ 6 ACTIVE/);
    assert.match(startHtml, /Siri \/ ChatGPT Voice/);
    assert.match(startHtml, /\$0\.97\/car\/day/);
    const quizAlias = await fetch(`${base}/quiz`);
    assert.equal(quizAlias.status, 200);
  });
});

test('GET /api/tesla/oauth/start, /callback, and /audit-session enforce returnTo allowlist, zero-wake reads, and zero token leaks', async () => {
  const clientId = '363201ae-test-client-id';
  const clientSecret = `sec-${crypto.randomBytes(8).toString('hex')}`;
  const webhookSecret = makeRuntimeHmacKey();
  const fakeAccessToken = `tok-${crypto.randomBytes(8).toString('hex')}`;
  const fakeRefreshToken = `ref-${crypto.randomBytes(8).toString('hex')}`;
  const primaryVin = '7SAYGDEE4RF412088';

  assert.deepEqual(resolveTeslaOAuthReturnTo(undefined), { ok: true, returnTo: '/tesla' });
  assert.deepEqual(resolveTeslaOAuthReturnTo(''), { ok: true, returnTo: '/tesla' });
  assert.deepEqual(resolveTeslaOAuthReturnTo('/tesla'), { ok: true, returnTo: '/tesla' });
  assert.deepEqual(resolveTeslaOAuthReturnTo('/dealer'), { ok: true, returnTo: '/dealer' });
  for (const badReturn of ['https://evil.com', '//evil.com', '//evil.com/tesla', '/admin', '/tesla?next=evil', 'javascript:alert(1)']) {
    const check = resolveTeslaOAuthReturnTo(badReturn);
    assert.equal(check.ok, false, `must reject ${badReturn}`);
    assert.equal(check.error, 'invalid_return_to');
  }
  assert.equal(maskTeslaVin(primaryVin), '***412088');

  const unitAudit = buildLiveOauthAuditSummary({
    vehicleCheckOk: true,
    vehicles: [{ id_s: '101', vin: primaryVin, display_name: 'Model Y MIA 1', state: 'online' }],
    cachedVehicleData: {
      response: {
        charge_state: { battery_level: 79, battery_range: 227.52 },
        vehicle_state: { odometer: 14880.4 },
      },
    },
    cachedDataStatus: 'ok',
    cachedHttpStatus: 200,
  });
  assert.equal(unitAudit.vehicleCount, 1);
  assert.equal(unitAudit.primaryDisplayName, 'Model Y MIA 1');
  assert.equal(unitAudit.maskedVin, '***412088');
  assert.equal(unitAudit.batterySocPct, 79);
  assert.equal(unitAudit.odometerMi, 14880.4);
  assert.equal(unitAudit.fullRatedRangeMi, 288);
  assert.equal(unitAudit.ai4Likely, true);
  assert.match(unitAudit.fsdReadinessHint, /AI4.*\$15\/day/i);
  assert.equal(unitAudit.virtualKeyPairingUrl, 'https://tesla.com/_ak/wristcrew.app');
  assert.equal(unitAudit.wakesUsed, 0);
  assert.equal(unitAudit.wakeCostUsd, 0);
  assert.ok(!JSON.stringify(unitAudit).includes(primaryVin));

  const vinNameAudit = buildLiveOauthAuditSummary({
    vehicleCheckOk: true,
    vehicles: [{ id_s: '102', vin: primaryVin, display_name: primaryVin, state: 'asleep' }],
  });
  assert.equal(vinNameAudit.primaryDisplayName, '***412088');
  assert.ok(!JSON.stringify(vinNameAudit).includes(primaryVin));

  const signedAuditNow = signTeslaAuditSession(unitAudit, webhookSecret, { nowMs: 1_700_000_000_000, ttlSeconds: 900 });
  assert.equal(verifyTeslaAuditSession(signedAuditNow, webhookSecret, { nowMs: 1_700_000_100_000 }).ok, true);
  assert.equal(verifyTeslaAuditSession(signedAuditNow, webhookSecret, { nowMs: 1_700_001_000_000 }).ok, false);
  const stateCookieForCrossTest = signTeslaOAuthState('nonce123', webhookSecret, '/tesla');
  assert.equal(verifyTeslaAuditSession(stateCookieForCrossTest, webhookSecret).ok, false);

  const fetchedUrls = [];
  await withServer({
    teslaClientId: clientId,
    teslaClientSecret: clientSecret,
    teslaWebhookSecret: webhookSecret,
    teslaFetch: async (url) => {
      const target = String(url);
      fetchedUrls.push(target);
      if (target.includes('/oauth2/v3/token')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({ access_token: fakeAccessToken, refresh_token: fakeRefreshToken, expires_in: 28800 }),
        };
      }
      if (target.endsWith('/api/1/vehicles')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            response: [
              { id_s: '101', vin: primaryVin, display_name: 'Model Y MIA 1', state: 'asleep' },
              { id_s: '102', vin: '5YJ3E1EA8PF551234', display_name: 'Model 3 FLL 2', state: 'online' },
            ],
          }),
        };
      }
      if (target.includes(`/api/1/vehicles/${primaryVin}/vehicle_data_cached`)) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            response: {
              charge_state: { battery_level: 79, battery_range: 227.52 },
              vehicle_state: { odometer: 14880 },
            },
          }),
        };
      }
      throw new Error(`Unexpected Tesla URL called: ${target}`);
    },
  }, async (base) => {
    const status = await (await fetch(`${base}/api/tesla/status`)).json();
    assert.equal(status.readiness.oauthCallbackReady, true);
    assert.equal(status.readiness.clientSecretConfigured, true);

    const emptySession = await (await fetch(`${base}/api/tesla/oauth/audit-session`)).json();
    assert.deepEqual(emptySession, { ok: true, connected: false, audit: null });

    for (const badTarget of ['https://evil.com', '//evil.com']) {
      const badStart = await fetch(`${base}/api/tesla/oauth/start?returnTo=${encodeURIComponent(badTarget)}`, { redirect: 'manual' });
      assert.equal(badStart.status, 400);
      const badBody = await badStart.json();
      assert.equal(badBody.ok, false);
      assert.equal(badBody.error, 'invalid_return_to');
    }

    const startRes = await fetch(`${base}/api/tesla/oauth/start?returnTo=/tesla`, { redirect: 'manual' });
    assert.equal(startRes.status, 302);
    const loc = new URL(startRes.headers.get('location'));
    const state = loc.searchParams.get('state');
    const setCookie = startRes.headers.get('set-cookie') || '';
    assert.match(setCookie, /^wc_tesla_oauth_state=/);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /SameSite=Lax/i);
    const cookiePair = setCookie.split(';')[0];

    const httpsStartRes = await fetch(`${base}/api/tesla/oauth/start?returnTo=/dealer`, {
      redirect: 'manual',
      headers: { 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(httpsStartRes.status, 302);
    const httpsState = new URL(httpsStartRes.headers.get('location')).searchParams.get('state');
    const httpsStateCookie = httpsStartRes.headers.get('set-cookie') || '';
    assert.match(httpsStateCookie, /Secure/i);
    const httpsCookiePair = httpsStateCookie.split(';')[0];

    const badStateRes = await fetch(`${base}/api/tesla/oauth/callback?code=abc&state=tampered`, {
      redirect: 'manual',
      headers: { Cookie: cookiePair },
    });
    assert.equal(badStateRes.status, 302);
    assert.equal(badStateRes.headers.get('location'), '/tesla?tesla_error=invalid_state');

    const okRes = await fetch(`${base}/api/tesla/oauth/callback?code=valid-code&state=${encodeURIComponent(state)}`, {
      redirect: 'manual',
      headers: { Cookie: cookiePair },
    });
    assert.equal(okRes.status, 302);
    const okLoc = okRes.headers.get('location') || '';
    assert.equal(okLoc, '/tesla?connected=1');

    const setCookies = okRes.headers.getSetCookie();
    const auditSetCookie = setCookies.find((c) => c.startsWith('wc_tesla_audit_session=')) || '';
    assert.ok(auditSetCookie, 'callback must set wc_tesla_audit_session cookie');
    assert.match(auditSetCookie, /HttpOnly/i);
    assert.match(auditSetCookie, /SameSite=Lax/i);
    assert.match(auditSetCookie, /Max-Age=900/i);
    assert.doesNotMatch(auditSetCookie, /Secure/i);

    const auditCookiePair = auditSetCookie.split(';')[0];
    const auditPayloadB64 = auditCookiePair.split('=')[1].split('.')[0];
    const decodedCookieJson = Buffer.from(auditPayloadB64, 'base64url').toString('utf8');

    for (const secret of [fakeAccessToken, fakeRefreshToken, clientSecret, primaryVin]) {
      assert.ok(!okLoc.includes(secret), 'redirect must not leak secrets or full VIN');
      assert.ok(!auditSetCookie.includes(secret), 'cookie must not leak secrets or full VIN');
      assert.ok(!decodedCookieJson.includes(secret), 'decoded cookie must not leak secrets or full VIN');
    }

    assert.ok(fetchedUrls.some((u) => u.endsWith('/api/1/vehicles')));
    assert.ok(fetchedUrls.some((u) => u.includes(`/api/1/vehicles/${primaryVin}/vehicle_data_cached?endpoints=charge_state;vehicle_state`)));
    assert.ok(fetchedUrls.every((u) => !u.includes('wake_up')), 'must never call Tesla wake_up');

    const sessionRes = await fetch(`${base}/api/tesla/oauth/audit-session`, {
      headers: { Cookie: auditCookiePair },
    });
    assert.equal(sessionRes.status, 200);
    assert.equal(sessionRes.headers.get('cache-control'), 'no-store');
    const sessionJson = await sessionRes.json();
    const sessionRaw = JSON.stringify(sessionJson);
    for (const secret of [fakeAccessToken, fakeRefreshToken, clientSecret, primaryVin]) {
      assert.ok(!sessionRaw.includes(secret), 'audit-session JSON must not leak secrets or full VIN');
    }
    assert.equal(sessionJson.ok, true);
    assert.equal(sessionJson.connected, true);
    assert.equal(sessionJson.audit.vehicleCount, 2);
    assert.equal(sessionJson.audit.primaryDisplayName, 'Model Y MIA 1');
    assert.equal(sessionJson.audit.maskedVin, '***412088');
    assert.equal(sessionJson.audit.batterySocPct, 79);
    assert.equal(sessionJson.audit.odometerMi, 14880);
    assert.equal(sessionJson.audit.fullRatedRangeMi, 288);
    assert.equal(sessionJson.audit.wakesUsed, 0);
    assert.equal(sessionJson.audit.virtualKeyPairingUrl, 'https://tesla.com/_ak/wristcrew.app');

    const tamperedSession = await (await fetch(`${base}/api/tesla/oauth/audit-session`, {
      headers: { Cookie: `${auditCookiePair}tampered` },
    })).json();
    assert.deepEqual(tamperedSession, { ok: true, connected: false, audit: null });

    const dealerCbRes = await fetch(`${base}/api/tesla/oauth/callback?code=valid-code&state=${encodeURIComponent(httpsState)}`, {
      redirect: 'manual',
      headers: { Cookie: httpsCookiePair, 'X-Forwarded-Proto': 'https' },
    });
    assert.equal(dealerCbRes.status, 302);
    assert.equal(dealerCbRes.headers.get('location'), '/dealer?connected=1');
    const dealerAuditCookie = dealerCbRes.headers.getSetCookie().find((c) => c.startsWith('wc_tesla_audit_session=')) || '';
    assert.match(dealerAuditCookie, /HttpOnly/i);
    assert.match(dealerAuditCookie, /Secure/i);
    assert.match(dealerAuditCookie, /SameSite=Lax/i);
    assert.match(dealerAuditCookie, /Max-Age=900/i);

    const teslaPageHtml = await (await fetch(`${base}/tesla`)).text();
    assert.match(teslaPageHtml, /Connect 1 Tesla Free \(Zero-Wake, 60s\)/);
    assert.match(teslaPageHtml, /href="\/api\/tesla\/oauth\/start\?returnTo=\/tesla"/);
    assert.match(teslaPageHtml, /Connected Zero-Wake Tesla Audit/);
    assert.match(teslaPageHtml, /\/api\/tesla\/oauth\/audit-session/);
    assert.match(teslaPageHtml, /https:\/\/tesla\.com\/_ak\/wristcrew\.app/);
    for (const m of teslaPageHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
      assert.doesNotThrow(() => new vm.Script(m[1], { filename: 'public/tesla.html' }));
    }

    const dealerPageHtml = await (await fetch(`${base}/dealer`)).text();
    assert.match(dealerPageHtml, /Connect 1 Tesla Free \(Zero-Wake, 60s\)/);
    assert.match(dealerPageHtml, /href="\/api\/tesla\/oauth\/start\?returnTo=\/dealer"/);
    assert.match(dealerPageHtml, /Connected Zero-Wake Tesla Audit/);
    assert.match(dealerPageHtml, /\/api\/tesla\/oauth\/audit-session/);
    assert.match(dealerPageHtml, /https:\/\/tesla\.com\/_ak\/wristcrew\.app/);
    assert.match(dealerPageHtml, /https:\/\/buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    assert.match(dealerPageHtml, /https:\/\/buy\.stripe\.com\/bJe7sLeyU7DgaK5eOD3sJ15/);

    const dealerScriptMatch = dealerPageHtml.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(dealerScriptMatch);
    const dealerEls = new Map();
    const makeDealerEl = (id, initial = {}) => {
      const el = {
        id,
        value: initial.value ?? '',
        textContent: '',
        href: initial.href ?? '',
        style: { display: initial.display ?? '' },
        addEventListener() {},
        appendChild() {},
      };
      dealerEls.set(id, el);
      return el;
    };
    for (const [id, val] of [
      ['d-vin', '7SAYGDEE4RF412088'],
      ['d-year', '2024'],
      ['d-trim', 'Model Y Long Range AWD'],
      ['d-odo', '28500'],
      ['d-fc', '34'],
      ['d-new-range', '310'],
      ['d-cur-range', '288'],
      ['d-price', '34500'],
      ['d-trade', '16500'],
      ['d-fsd', 'subscription_ready'],
    ]) makeDealerEl(id, { value: val });
    for (const id of [
      'dealer-form', 'btn-print-appraisal', 'out-grade', 'out-soh', 'out-deg', 'out-war', 'out-tax',
      'out-meta', 'out-flags', 'dealer-oauth-banner', 'live-oauth-audit-card',
      'audit-session-summary', 'audit-kpi-vehicles', 'audit-kpi-vin', 'audit-kpi-battery',
      'audit-kpi-odometer', 'audit-kpi-range', 'audit-kpi-wakes', 'audit-session-fsd',
      'audit-virtual-key-cta',
    ]) makeDealerEl(id, { display: id === 'live-oauth-audit-card' ? 'none' : '' });
    vm.runInNewContext(dealerScriptMatch[1], {
      window: { location: { search: '?connected=1' }, print() {} },
      URLSearchParams,
      Number,
      Math,
      fetch: (u, opts = {}) => fetch(`${base}${u}`, {
        ...opts,
        headers: { ...(opts.headers || {}), Cookie: auditCookiePair },
      }),
      document: {
        getElementById: (id) => dealerEls.get(id),
        createElement: () => ({ className: '', textContent: '' }),
      },
    }, { filename: 'dealer-connected-harness.js' });
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(dealerEls.get('live-oauth-audit-card').style.display, 'block');
    assert.equal(dealerEls.get('audit-kpi-vehicles').textContent, '2');
    assert.equal(dealerEls.get('audit-kpi-vin').textContent, '***412088');
    assert.equal(dealerEls.get('audit-kpi-battery').textContent, '79%');
    assert.equal(dealerEls.get('audit-kpi-odometer').textContent, '14,880 mi');
    assert.equal(dealerEls.get('audit-kpi-wakes').textContent, '0 wakes ($0.00 wake cost)');
    assert.equal(dealerEls.get('audit-virtual-key-cta').href, 'https://tesla.com/_ak/wristcrew.app');
    assert.equal(dealerEls.get('d-odo').value, '14880');
  });

  for (const cacheErrStatus of [408, 404]) {
    const asleepFetchedUrls = [];
    await withServer({
      teslaClientId: clientId,
      teslaClientSecret: clientSecret,
      teslaWebhookSecret: webhookSecret,
      teslaFetch: async (url) => {
        const target = String(url);
        asleepFetchedUrls.push(target);
        if (target.includes('/oauth2/v3/token')) {
          return { ok: true, status: 200, json: async () => ({ access_token: fakeAccessToken }) };
        }
        if (target.endsWith('/api/1/vehicles')) {
          return {
            ok: true,
            status: 200,
            json: async () => ({
              response: [{ id_s: '101', vin: primaryVin, display_name: 'Sleeping Model Y', state: 'asleep' }],
            }),
          };
        }
        if (target.includes('/vehicle_data_cached')) {
          return { ok: false, status: cacheErrStatus, json: async () => ({ error: 'vehicle_cache_unavailable' }) };
        }
        throw new Error(`Unexpected Tesla URL called during ${cacheErrStatus} fallback: ${target}`);
      },
    }, async (base) => {
      const startRes = await fetch(`${base}/api/tesla/oauth/start?returnTo=/dealer`, { redirect: 'manual' });
      const state = new URL(startRes.headers.get('location')).searchParams.get('state');
      const cookiePair = (startRes.headers.get('set-cookie') || '').split(';')[0];
      const cbRes = await fetch(`${base}/api/tesla/oauth/callback?code=valid-code&state=${encodeURIComponent(state)}`, {
        redirect: 'manual',
        headers: { Cookie: cookiePair },
      });
      assert.equal(cbRes.status, 302);
      assert.equal(cbRes.headers.get('location'), '/dealer?connected=1');
      assert.ok(asleepFetchedUrls.every((u) => !u.includes('wake_up')));

      const auditCookiePair = (cbRes.headers.getSetCookie().find((c) => c.startsWith('wc_tesla_audit_session=')) || '').split(';')[0];
      const session = await (await fetch(`${base}/api/tesla/oauth/audit-session`, {
        headers: { Cookie: auditCookiePair },
      })).json();
      assert.equal(session.ok, true);
      assert.equal(session.connected, true);
      assert.equal(session.audit.vehicleCount, 1);
      assert.equal(session.audit.maskedVin, '***412088');
      assert.equal(session.audit.batterySocPct, null);
      assert.equal(session.audit.odometerMi, null);
      assert.equal(session.audit.wakesUsed, 0);
      assert.equal(session.audit.cachedDataStatus, 'asleep_or_unavailable');
      assert.equal(session.audit.cachedHttpStatus, cacheErrStatus);
    });
  }

  await withServer({
    teslaClientId: clientId,
    teslaClientSecret: clientSecret,
    teslaWebhookSecret: webhookSecret,
    teslaFetch: async (url) => {
      if (String(url).includes('/oauth2/v3/token')) {
        return { ok: true, status: 200, json: async () => ({ access_token: fakeAccessToken }) };
      }
      return { ok: false, status: 503, json: async () => ({ error: 'upstream_down' }) };
    },
  }, async (base) => {
    const startRes = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    const state = new URL(startRes.headers.get('location')).searchParams.get('state');
    const cookiePair = (startRes.headers.get('set-cookie') || '').split(';')[0];
    const degradedRes = await fetch(`${base}/api/tesla/oauth/callback?code=valid-code&state=${encodeURIComponent(state)}`, {
      redirect: 'manual',
      headers: { Cookie: cookiePair },
    });
    assert.equal(degradedRes.status, 302);
    assert.equal(degradedRes.headers.get('location'), '/tesla?connected=1');
    const auditCookiePair = (degradedRes.headers.getSetCookie().find((c) => c.startsWith('wc_tesla_audit_session=')) || '').split(';')[0];
    const session = await (await fetch(`${base}/api/tesla/oauth/audit-session`, {
      headers: { Cookie: auditCookiePair },
    })).json();
    assert.equal(session.connected, true);
    assert.equal(session.audit.vehicleCheckOk, false);
    assert.equal(session.audit.wakesUsed, 0);
  });

  await withServer({
    teslaClientId: clientId,
    teslaWebhookSecret: webhookSecret,
  }, async (base) => {
    const startRes = await fetch(`${base}/api/tesla/oauth/start`, { redirect: 'manual' });
    const state = new URL(startRes.headers.get('location')).searchParams.get('state');
    const cookiePair = (startRes.headers.get('set-cookie') || '').split(';')[0];
    const missingSecretRes = await fetch(`${base}/api/tesla/oauth/callback?code=valid-code&state=${encodeURIComponent(state)}`, {
      redirect: 'manual',
      headers: { Cookie: cookiePair },
    });
    assert.equal(missingSecretRes.status, 302);
    assert.equal(missingSecretRes.headers.get('location'), '/tesla?tesla_error=client_secret_missing');
  });
});

test('buildTuroTurnoverPacket computes idle fees, mileage overage, 72h Turo deadline, and virtual key pairing URL', async () => {
  const overagePacket = buildTuroTurnoverPacket({
    vehicleName: '2025 Model Y Long Range',
    vin: '7SAYGDEE4SF412088',
    guestName: 'Jordan Cole',
    tripId: 'TURO-MIA-9001',
    tripDays: 4,
    startSocPct: 86,
    endSocPct: 18,
    superchargingUsd: 18.45,
    idleFeeUsd: 8.5,
    tollUsd: 6.2,
    startOdometerMi: 14200,
    endOdometerMi: 15120,
    returnAtIso: '2027-01-02T17:15:00.000Z',
    tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 },
  });

  assert.deepEqual(overagePacket.mileage, {
    startOdometerMi: 14200,
    endOdometerMi: 15120,
    milesDriven: 920,
    includedMiles: 800,
    overageMiles: 120,
    overageRatePerMileUsd: 0.35,
    mileageOverageUsd: 42,
  });
  assert.deepEqual(overagePacket.reimbursement, {
    superchargingUsd: 18.45,
    idleFeeUsd: 8.5,
    tollUsd: 6.2,
    lowReturnBatteryFeeUsd: 50,
    mileageOverageUsd: 42,
    totalClaimUsd: 125.15,
  });
  assert.deepEqual(overagePacket.turoDeadline, {
    windowHours: 72,
    deadlineIso: '2027-01-05T17:15:00.000Z',
  });
  assert.equal(overagePacket.virtualKey.pairingUrl, 'https://tesla.com/_ak/wristcrew.app');
  assert.match(overagePacket.turoClaimSummary, /idle\/congestion fee \$8\.50/);
  assert.match(overagePacket.turoClaimSummary, /mileage overage \$42\.00/);
  assert.match(overagePacket.turoClaimSummary, /2027-01-05T17:15:00\.000Z/);
  assert.match(overagePacket.guestMessage, /Supercharger idle fee \(\$8\.50\)/);
  assert.match(overagePacket.guestMessage, /mileage overage \(\$42\.00\)/);
  assert.equal(overagePacket.csvRow.split(',').length, overagePacket.csvHeader.split(',').length);
  const cols = overagePacket.csvRow.split(',');
  const feeSum = Number(cols[4]) + Number(cols[5]) + Number(cols[6]) + Number(cols[7]) + Number(cols[8]);
  assert.equal(Math.round(feeSum * 100) / 100, Number(cols[9]));
  assert.equal(overagePacket.mileageWarning, null);

  const barTelemetry = evaluateFleetTelemetryAnomaly({
    TpmsPressureFl: 2.9,
    TpmsPressureFr: 2.9,
    TpmsPressureRl: 2.9,
    TpmsPressureRr: 2.9,
  });
  assert.equal(barTelemetry.anomalyCount, 0);
  const lowBarTelemetry = evaluateFleetTelemetryAnomaly({
    tire_pressure_bar: { fl: 2.9, fr: 2.9, rl: 2.2, rr: 2.9 },
  });
  assert.ok(lowBarTelemetry.anomalies.some((a) => a.code === 'low_tire_pressure'));

  const invalidOdo = buildTuroTurnoverPacket({
    startOdometerMi: '   ',
    endOdometerMi: false,
    whPerMile: 'bad',
  });
  assert.equal(invalidOdo.mileage, null);
  assert.equal(invalidOdo.vehicle.whPerMile, null);

  const negOdo = buildTuroTurnoverPacket({
    startOdometerMi: -10,
    endOdometerMi: 500,
  });
  assert.equal(negOdo.mileage, null);

  const withinLimit = buildTuroTurnoverPacket({
    tripDays: 3,
    startSocPct: 84,
    endSocPct: 81,
    startOdometerMi: 21400,
    endOdometerMi: 21840,
    includedMilesPerDay: 200,
    overageRatePerMileUsd: 0.45,
    tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 },
  });
  assert.equal(withinLimit.mileage.milesDriven, 440);
  assert.equal(withinLimit.mileage.includedMiles, 600);
  assert.equal(withinLimit.mileage.overageMiles, 0);
  assert.equal(withinLimit.mileage.mileageOverageUsd, 0);
  assert.equal(withinLimit.turoDeadline.windowHours, 72);
  assert.equal(withinLimit.turoDeadline.deadlineIso, null);

  const reversedOdo = buildTuroTurnoverPacket({
    startOdometerMi: 15000,
    endOdometerMi: 14000,
  });
  assert.equal(reversedOdo.mileage, null);
  assert.equal(reversedOdo.reimbursement.mileageOverageUsd, 0);
  assert.match(reversedOdo.mileageWarning, /greater than or equal to start odometer/i);

  await withServer({}, async (base) => {
    const res = await fetch(`${base}/api/tesla/fleet/turnover-packet`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        tripDays: 2,
        startSocPct: 85,
        endSocPct: 82,
        superchargingUsd: 10,
        idleFeeUsd: 6,
        tollUsd: 4,
        startOdometerMi: 10000,
        endOdometerMi: 10500,
        includedMilesPerDay: 200,
        overageRatePerMileUsd: 0.5,
        returnAtIso: '2027-02-01T12:00:00.000Z',
        tirePressurePsi: { fl: 42, fr: 42, rl: 42, rr: 42 },
      }),
    });
    assert.equal(res.status, 200);
    const packet = await res.json();
    assert.equal(packet.mileage.overageMiles, 100);
    assert.equal(packet.reimbursement.mileageOverageUsd, 50);
    assert.equal(packet.reimbursement.idleFeeUsd, 6);
    assert.equal(packet.reimbursement.totalClaimUsd, 70);
    assert.equal(packet.turoDeadline.deadlineIso, '2027-02-04T12:00:00.000Z');
    assert.equal(packet.virtualKey.pairingUrl, 'https://tesla.com/_ak/wristcrew.app');
  });
});

test('conversion pages, FAQPage JSON-LD, fleet audit form, llms.txt, and deploy starter stack meet quality gates', async () => {
  const forbidden = /39\.99|6\.99|free trial|introductory|wristcrew\.io|ig5973700|—|&mdash;|–|&ndash;/i;

  await withServer({}, async (base) => {
    const teslaHtml = await (await fetch(`${base}/tesla`)).text();
    const servicesHtml = await (await fetch(`${base}/services`)).text();
    const llmsTxt = await (await fetch(`${base}/llms.txt`)).text();

    for (const [label, body] of [['/tesla', teslaHtml], ['/services', servicesHtml], ['/llms.txt', llmsTxt]]) {
      assert.doesNotMatch(body, forbidden, `${label} must not contain forbidden phrases or em/en dashes`);
    }

    const ldMatches = [...teslaHtml.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)];
    assert.ok(ldMatches.length >= 2, 'Expected SoftwareApplication and FAQPage JSON-LD scripts');
    const parsedLd = ldMatches.map((m) => JSON.parse(m[1]));
    const faqLd = parsedLd.find((node) => node['@type'] === 'FAQPage');
    assert.ok(faqLd, 'Expected FAQPage JSON-LD block on /tesla');
    assert.ok(Array.isArray(faqLd.mainEntity) && faqLd.mainEntity.length >= 4);
    const faqText = JSON.stringify(faqLd.mainEntity);
    assert.match(faqText, /150,000/);
    assert.match(faqText, /\$0\.02/);
    assert.match(faqText, /\$10\/month/);
    assert.match(faqText, /\$64\.34/);
    assert.match(faqText, /72-hour/);
    assert.match(faqText, /Lease Trust/);
    assert.match(faqText, /\$62\.50/);
    assert.match(faqText, /https:\/\/tesla\.com\/_ak\/wristcrew\.app/);

    assert.match(teslaHtml, /id="fleet-faq"/);
    assert.match(teslaHtml, /48h Setup Sprint Deliverable/);
    assert.doesNotMatch(teslaHtml, /<span class="tag live">Co-Host Permission Bridge<\/span>/);
    assert.match(teslaHtml, /id="tw-idle-usd"/);
    assert.match(teslaHtml, /id="tw-start-odo"/);
    assert.match(teslaHtml, /id="tw-end-odo"/);
    assert.match(teslaHtml, /id="tw-included-mi"/);
    assert.match(teslaHtml, /id="tw-overage-rate"/);
    assert.match(teslaHtml, /id="tw-return-at"/);
    assert.match(teslaHtml, /id="btn-print-pdf"/);
    assert.match(teslaHtml, /@media print/);
    assert.match(teslaHtml, /id="pvp-fleet-banner"/);
    assert.match(teslaHtml, /id="out-turo-deadline"/);
    assert.match(teslaHtml, /https:\/\/tesla\.com\/_ak\/wristcrew\.app/);

    for (const [label, html] of [['/tesla', teslaHtml], ['/services', servicesHtml]]) {
      assert.match(html, /48 hours or 100% refunded/i, `${label} missing 48h refund guarantee`);
      assert.match(html, /Stripe PDF invoice/i, `${label} missing Stripe PDF invoice copy`);
      assert.match(html, /Zero long-term contracts/i, `${label} missing zero long-term contracts copy`);
      assert.match(html, /15 cars = \$435\/mo/, `${label} missing 15-car multi-car anchor`);
      assert.match(html, /\$64\.34\/mo/, `${label} missing updated 150k signals/$1 naive polling savings`);
    }

    assert.match(teslaHtml, /id="fleet-audit-form"/);
    assert.match(teslaHtml, /action="\/waitlist"/);
    assert.match(teslaHtml, /name="app" value="fleet"/);
    assert.match(teslaHtml, /id="audit-adult" type="checkbox" name="adult" value="yes" required/);
    assert.doesNotMatch(teslaHtml, /<input type="hidden" name="adult" value="yes"/);
    assert.match(teslaHtml, /3-5 Teslas/);
    assert.match(teslaHtml, /6-15 Teslas/);
    assert.match(teslaHtml, /16-50\+ Teslas/);
    assert.match(teslaHtml, /Supercharging &amp; toll claims/);
    assert.match(teslaHtml, /Guest virtual keys/);
    assert.match(teslaHtml, /Tesla Fleet API wake fees/);
    assert.match(teslaHtml, /Tire &amp; low-SOC alerts/);
    assert.match(teslaHtml, /mailto:igor\+wristcrew@igorganapolsky\.com\?subject=Free%20Tesla%20Fleet%20Audit/);

    const openApi = await (await fetch(`${base}/openapi.json`)).json();
    assert.ok(openApi.paths['/api/tesla/fleet/turnover-packet'], 'OpenAPI missing turnover-packet');
    assert.ok(openApi.paths['/api/tesla/fleet/expansion-roi'], 'OpenAPI missing expansion-roi');

    const privacyHtml = await (await fetch(`${base}/privacy`)).text();
    const termsHtml = await (await fetch(`${base}/terms`)).text();
    assert.match(privacyHtml, /processed directly by Stripe/i);
    assert.doesNotMatch(privacyHtml, /Nothing is for sale today/i);
    assert.match(termsHtml, /Stripe/i);
    assert.doesNotMatch(termsHtml, /Nothing is for sale/i);

    assert.match(llmsTxt, /https:\/\/wristcrew\.app\/tesla/);
    assert.match(llmsTxt, /\/api\/tesla\/fleet\/turnover-packet/);
    assert.match(llmsTxt, /\/api\/tesla\/fleet\/expansion-roi/);
    assert.match(llmsTxt, /Zero-Wake/i);
    assert.match(llmsTxt, /Florida 2027/);

    const inlineScripts = [...teslaHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.ok(inlineScripts.length >= 1, 'Expected inline script block in public/tesla.html');
    for (const match of inlineScripts) {
      assert.doesNotThrow(() => new vm.Script(match[1], { filename: 'public/tesla.html' }));
    }

    assert.match(teslaHtml, /id="btn-copy-guest-link"/);
    const guestRes = await fetch(`${base}/guest`);
    assert.equal(guestRes.status, 200);
    const guestHtml = await guestRes.text();
    assert.doesNotMatch(guestHtml, forbidden, '/guest must not contain forbidden phrases or em/en dashes');
    assert.match(guestHtml, /https:\/\/tesla\.com\/_ak\/wristcrew\.app/);
    assert.match(guestHtml, /id="btn-copy-checkin"/);
    assert.match(guestHtml, /id="qa-answer"/);
    const guestScripts = [...guestHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.ok(guestScripts.length >= 1, 'Expected inline script block in public/guest.html');
    for (const match of guestScripts) {
      assert.doesNotThrow(() => new vm.Script(match[1], { filename: 'public/guest.html' }));
    }
  });

  const serverCfg = JSON.parse(fs.readFileSync(new URL('../deploy/tesla-fleet-telemetry/config.json', import.meta.url), 'utf8'));
  assert.deepEqual(serverCfg.records.V, ['logger']);
  assert.equal(serverCfg.webhooks, undefined);
  assert.equal(serverCfg.fields, undefined);

  const vehicleCfg = JSON.parse(fs.readFileSync(new URL('../deploy/tesla-fleet-telemetry/vehicle-fields-config.json', import.meta.url), 'utf8'));
  for (const field of ['Odometer', 'ChargeState', 'EnergyRemaining', 'Soc', 'TpmsPressureFl', 'TpmsPressureFr', 'TpmsPressureRl', 'TpmsPressureRr', 'Location', 'Locked']) {
    assert.ok(vehicleCfg.fields[field], `Expected zero-wake telemetry field ${field}`);
    assert.equal(vehicleCfg.fields[field].resend_interval_seconds, 86400);
  }
  assert.equal(Object.keys(vehicleCfg.fields).length, 10);

  const schemaSql = fs.readFileSync(new URL('../deploy/tesla-fleet-telemetry/supabase-schema.sql', import.meta.url), 'utf8');
  assert.match(schemaSql, /enable row level security/i);
  assert.match(schemaSql, /reimbursement_packets/);

  const composeRaw = fs.readFileSync(new URL('../deploy/tesla-fleet-telemetry/docker-compose.yml', import.meta.url), 'utf8');
  assert.match(composeRaw, /tesla\/fleet-telemetry:latest/);
  assert.match(composeRaw, /"\/fleet-telemetry"/);
  assert.match(composeRaw, /tesla\/vehicle-command:latest/);
  assert.match(composeRaw, /TESLA_HTTP_PROXY_TLS_CERT/);
  assert.match(composeRaw, /TESLA_HTTP_PROXY_TLS_KEY/);
  assert.doesNotMatch(composeRaw, /- "tesla-http-proxy"/);
  assert.doesNotMatch(composeRaw, /BEGIN (EC )?PRIVATE KEY|sk_live_|whsec_/i);
});

test('AI guest concierge, used Tesla dealer appraisal, speeding/geofence alerts, cached snapshot, and AEO guide work end-to-end', async () => {
  const forbidden = /39\.99|6\.99|free trial|introductory|wristcrew\.io|ig5973700|—|&mdash;|–|&ndash;/i;
  const speedAlert = evaluateFleetTelemetryAnomaly({ speed_mph: 102, outside_geofence: true, battery_level: 65 });
  assert.ok(speedAlert.anomalies.some((a) => a.code === 'excessive_speed'));
  assert.ok(speedAlert.anomalies.some((a) => a.code === 'geofence_exit'));
  assert.ok(speedAlert.turnoverActions.includes('alert_host_sms_whatsapp'));

  await withServer({
    teslaFetch: async (u) => {
      assert.match(String(u), /\/api\/1\/vehicles\/7SAYGDEE4RF412088\/vehicle_data_cached/);
      return {
        ok: true,
        status: 200,
        json: async () => ({
          response: {
            charge_state: { battery_level: 79, charge_energy_added: 32.4 },
            vehicle_state: { odometer: 14880, timestamp: 1798849999000 },
            drive_state: { latitude: 26.072, longitude: -80.152 },
          },
        }),
      };
    },
  }, async (base) => {
    const chargeQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'How do I open the charge port near MIA?', batterySocPct: 62, airport: 'MIA' }),
    })).json();
    assert.equal(chargeQ.ok, true);
    assert.equal(chargeQ.category, 'charging_and_supercharging');
    assert.equal(chargeQ.escalateToHost, false);

    const emergencyQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'I have a flat tire on I-95', batterySocPct: 45 }),
    })).json();
    assert.equal(emergencyQ.escalateToHost, true);

    const lowSocQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Where do I park?', batterySocPct: 11 }),
    })).json();
    assert.equal(lowSocQ.escalateToHost, true);

    const appraisal = await (await fetch(`${base}/api/tesla/dealer/appraisal-report`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        vin: '7SAYGDEE4RF412088',
        modelYear: 2024,
        modelTrim: 'Model Y Long Range AWD',
        odometerMi: 28500,
        ratedRangeNewMi: 310,
        currentFullRangeMi: 288,
        fastChargePct: 34,
        askingPriceUsd: 34500,
        tradeInUsd: 16500,
      }),
    })).json();
    assert.equal(appraisal.ok, true);
    assert.equal(appraisal.batteryHealth.estimatedSohPct, 92.9);
    assert.equal(appraisal.vehicle.turoFsdExtraEligible, true);
    assert.equal(appraisal.warranty.active, true);
    assert.equal(appraisal.floridaTax.tradeTaxSavingsUsd, 990);

    const unauthSnap = await fetch(`${base}/api/tesla/fleet/cached-snapshot?vin=7SAYGDEE4RF412088`);
    assert.equal(unauthSnap.status, 401);
    const snap = await (await fetch(`${base}/api/tesla/fleet/cached-snapshot?vin=7SAYGDEE4RF412088`, {
      headers: { Authorization: 'Bearer fake-tesla-token-123456' },
    })).json();
    assert.equal(snap.ok, true);
    assert.equal(snap.wakeRequired, false);
    assert.equal(snap.batterySocPct, 79);
    assert.equal(snap.odometerMi, 14880);

    const dealerHtml = await (await fetch(`${base}/dealer`)).text();
    assert.doesNotMatch(dealerHtml, forbidden);
    assert.match(dealerHtml, /btn-print-appraisal/);
    for (const m of dealerHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
      assert.doesNotThrow(() => new vm.Script(m[1], { filename: 'public/dealer.html' }));
    }

    const guideHtml = await (await fetch(`${base}/guide/turo-tesla-supercharger-reimbursement`)).text();
    assert.doesNotMatch(guideHtml, forbidden);
    assert.match(guideHtml, /vehicle_data_cached/);
    assert.match(guideHtml, /150,000 streamed telemetry signals/);

    const openApi = await (await fetch(`${base}/openapi.json`)).json();
    assert.ok(openApi.paths['/api/tesla/guest/concierge']);
    assert.ok(openApi.paths['/api/tesla/dealer/appraisal-report']);

    const sunpassCsv = [
      'Transponder/Plate,Transaction Date/Time,Plaza/Location,Amount',
      'FL-EV991,2027-01-01T14:20:00Z,FL Turnpike Sawgrass,$3.45',
      'FL-EV991,2027-01-02T11:05:00Z,MDX SR-836 Airport Expy,$2.75',
      'FL-EV991,2027-01-05T09:00:00Z,Outside Window Toll,$5.00',
      'OTHER-1,2027-01-01T15:00:00Z,Other Car Toll,$4.00',
    ].join('\n');
    const matchedTolls = await (await fetch(`${base}/api/tesla/fleet/match-sunpass`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: 'FL-EV991',
        tripStartIso: '2027-01-01T12:00:00Z',
        tripEndIso: '2027-01-02T18:00:00Z',
        csvText: sunpassCsv,
      }),
    })).json();
    assert.equal(matchedTolls.ok, true);
    assert.equal(matchedTolls.tollCount, 2);
    assert.equal(matchedTolls.totalReimbursementUsd, 6.2);

    const keyUnauth = await fetch(`${base}/api/tesla/fleet/guest-key`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ vin: '7SAYGDEE4RF412088' }),
    });
    assert.equal(keyUnauth.status, 401);

    const superchargerQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Where is the nearest Supercharger?', batterySocPct: 62, airport: 'MIA' }),
    })).json();
    assert.equal(superchargerQ.category, 'charging_and_supercharging');
    assert.equal(superchargerQ.escalateToHost, false);

    const startChargingQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'How do I start charging?', batterySocPct: 62, airport: 'MIA' }),
    })).json();
    assert.equal(startChargingQ.category, 'charging_and_supercharging');
    assert.equal(startChargingQ.escalateToHost, false);

    const returnChargingQ = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'How much charging is required before return?', batterySocPct: 95, returnSocPct: 85 }),
    })).json();
    assert.equal(returnChargingQ.category, 'return_and_billing');
    assert.match(returnChargingQ.answer, /85%/);
    assert.equal(returnChargingQ.escalateToHost, false);

    assert.equal(emergencyQ.hostNotified, false);
    assert.equal(emergencyQ.escalationStatus, 'unconfirmed');
    assert.equal(emergencyQ.escalationReceipt, null);
    assert.match(emergencyQ.answer, /UNCONFIRMED/);

    assert.equal(lowSocQ.hostNotified, false);
    assert.equal(lowSocQ.escalationStatus, 'unconfirmed');
    assert.equal(lowSocQ.escalationReceipt, null);
    assert.match(lowSocQ.answer, /UNCONFIRMED/);

    const fifteenPctControl = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Where do I park?', batterySocPct: 15 }),
    })).json();
    assert.equal(fifteenPctControl.escalateToHost, false);
    assert.equal(fifteenPctControl.hostNotified, false);
    assert.equal(fifteenPctControl.escalationStatus, 'none');
    assert.equal(fifteenPctControl.escalationReceipt, null);

    const exactTollCsv = [
      'Transponder/Plate,Transaction Date/Time,Plaza/Location,Amount',
      '12345,2027-01-01T14:20:00Z,Expected Car,$1.00',
      '912345,2027-01-01T15:00:00Z,Other Car Overlap,$7.50',
    ].join('\n');
    const exactTolls = await (await fetch(`${base}/api/tesla/fleet/match-sunpass`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        identifier: '12345',
        tripStartIso: '2027-01-01T12:00:00Z',
        tripEndIso: '2027-01-02T18:00:00Z',
        csvText: exactTollCsv,
      }),
    })).json();
    assert.equal(exactTolls.ok, true);
    assert.equal(exactTolls.tollCount, 1);
    assert.equal(exactTolls.totalReimbursementUsd, 1);
  });

  await withServer({
    guestEscalationNotifier: async () => ({ ok: false, channel: 'webhook', error: 'delivery_rejected' }),
  }, async (base) => {
    const rejectedFlat = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Flat tire on I-95', batterySocPct: 45 }),
    })).json();
    assert.equal(rejectedFlat.escalateToHost, true);
    assert.equal(rejectedFlat.hostNotified, false);
    assert.equal(rejectedFlat.escalationStatus, 'rejected');
    assert.equal(rejectedFlat.escalationReceipt?.status, 'rejected');
    assert.equal(rejectedFlat.escalationReceipt?.receiptId, null);
    assert.match(rejectedFlat.answer, /UNCONFIRMED/);

    const rejectedLow = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Where do I park?', batterySocPct: 11 }),
    })).json();
    assert.equal(rejectedLow.hostNotified, false);
    assert.equal(rejectedLow.escalationStatus, 'rejected');
    assert.match(rejectedLow.answer, /UNCONFIRMED/);
  });

  await withServer({
    guestEscalationNotifier: async ({ escalationId }) => ({
      ok: true,
      escalationId,
      receiptId: 'rcpt-live-991',
      channel: 'host-webhook',
    }),
  }, async (base) => {
    const confirmedFlat = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Flat tire on I-95', batterySocPct: 45 }),
    })).json();
    assert.equal(confirmedFlat.escalateToHost, true);
    assert.equal(confirmedFlat.hostNotified, true);
    assert.equal(confirmedFlat.escalationStatus, 'confirmed');
    assert.equal(confirmedFlat.escalationReceipt?.receiptId, 'rcpt-live-991');
    assert.match(confirmedFlat.answer, /CONFIRMED.*rcpt-live-991/);

    const confirmedControl = await (await fetch(`${base}/api/tesla/guest/concierge`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ question: 'Where is the nearest Supercharger?', batterySocPct: 15 }),
    })).json();
    assert.equal(confirmedControl.escalateToHost, false);
    assert.equal(confirmedControl.hostNotified, false);
    assert.equal(confirmedControl.escalationStatus, 'none');
    assert.equal(confirmedControl.category, 'charging_and_supercharging');
  });

  const schemaSqlCheck = fs.readFileSync(new URL('../deploy/tesla-fleet-telemetry/supabase-schema.sql', import.meta.url), 'utf8');
  assert.match(schemaSqlCheck, /foreign key \(vehicle_id, fleet_id\) references public\.vehicles\(id, fleet_id\)/i);
  assert.match(schemaSqlCheck, /foreign key \(trip_id, fleet_id\) references public\.trips\(id, fleet_id\)/i);

  await withServer({}, async (base) => {
    const guestPage = await (await fetch(`${base}/guest`)).text();
    const teslaPage = await (await fetch(`${base}/tesla`)).text();
    assert.match(teslaPage, /id="guest-link-fallback"/);
    assert.match(teslaPage, /id="guest-link-preview"/);
    assert.doesNotMatch(guestPage, /HOST ALERT TRIGGERED/);

    const guestScriptMatch = guestPage.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(guestScriptMatch);

    async function runGuestHarness({ search = '?startSoc=95&milesPerDay=0', serverBase }) {
      const elements = new Map();
      const makeEl = (id, init = {}) => {
        const listeners = {};
        const el = {
          id,
          value: init.value !== undefined ? init.value : '',
          textContent: '',
          href: init.href || '',
          style: { display: 'none' },
          attributes: { ...(init.attributes || {}) },
          classList: {
            set: new Set(init.classes || []),
            toggle(c, force) { if (force) this.set.add(c); else this.set.delete(c); },
            remove(c) { this.set.delete(c); },
          },
          getAttribute(k) { return this.attributes[k] || null; },
          addEventListener(ev, fn) { (listeners[ev] ||= []).push(fn); },
          dispatch(ev, evtObj = {}) { return (listeners[ev] || []).map((fn) => fn({ preventDefault() {}, ...evtObj })); },
        };
        elements.set(id, el);
        return el;
      };
      const qaBtns = ['charge_port', 'supercharging_bill', 'nearest_sc', 'phone_key', 'return_soc', 'emergency'].map((k, idx) =>
        makeEl(`qa-btn-${k}`, { attributes: { 'data-qa': k }, classes: idx === 0 ? ['active'] : [] }),
      );
      makeEl('g-company');
      makeEl('g-company-repeat');
      makeEl('g-vehicle');
      makeEl('g-trip');
      makeEl('g-airport');
      makeEl('guest-key-link', { href: 'https://www.tesla.com/support/how-add-or-remove-drivers-tesla-app' });
      const socEl = makeEl('g-start-soc', { value: '' });
      const odoEl = makeEl('g-start-odo', { value: '' });
      const statusEl = makeEl('guest-status');
      const receiptEl = makeEl('checkin-receipt');
      const qaAnswerEl = makeEl('qa-answer');
      const conciergeInputEl = makeEl('concierge-input');
      const escEl = makeEl('concierge-escalation');
      const formEl = makeEl('concierge-form');
      const copyBtnEl = makeEl('btn-copy-checkin');

      let copied = null;
      const sandbox = {
        window: { location: { search } },
        URLSearchParams,
        Number,
        Math,
        Date,
        navigator: {
          clipboard: {
            writeText: async (t) => { copied = t; },
          },
        },
        fetch: (u, opts) => fetch(`${serverBase}${u}`, opts),
        document: {
          getElementById: (id) => elements.get(id),
          querySelectorAll: (sel) => {
            if (sel === '.qa-btn') return qaBtns;
            if (sel === '.chk-item' || sel === '.chk-item:checked') return [];
            return [];
          },
          querySelector: (sel) => (sel === '.qa-btn.active' ? qaBtns.find((b) => b.classList.set.has('active')) : null),
        },
      };
      vm.runInNewContext(guestScriptMatch[1], sandbox, { filename: 'guest-inline-harness.js' });
      return {
        socEl,
        odoEl,
        statusEl,
        receiptEl,
        qaAnswerEl,
        conciergeInputEl,
        escEl,
        formEl,
        copyBtnEl,
        qaBtns,
        getCopied: () => copied,
        elements,
      };
    }

    const absentDom = await runGuestHarness({ search: '?startSoc=95&milesPerDay=0', serverBase: base });
    absentDom.qaBtns.find((b) => b.getAttribute('data-qa') === 'return_soc').dispatch('click');
    assert.match(absentDom.qaAnswerEl.textContent, /85%/);
    assert.match(absentDom.qaAnswerEl.textContent, /0 mi\/day/);

    absentDom.socEl.value = '';
    absentDom.socEl.dispatch('input');
    absentDom.copyBtnEl.dispatch('click');
    assert.match(absentDom.receiptEl.textContent, /Pending \(enter starting battery\)/);
    assert.doesNotMatch(absentDom.receiptEl.textContent, /Start Battery: 86%/);
    assert.equal(absentDom.getCopied(), null);
    assert.match(absentDom.statusEl.textContent, /Enter valid starting battery/);

    absentDom.socEl.value = '11';
    absentDom.conciergeInputEl.value = 'Flat tire';
    absentDom.formEl.dispatch('submit');
    await new Promise((r) => setTimeout(r, 80));
    assert.match(absentDom.qaAnswerEl.textContent, /UNCONFIRMED/);
    assert.match(absentDom.escEl.textContent, /HOST ALERT UNCONFIRMED/);
    assert.equal(absentDom.escEl.style.display, 'block');

    absentDom.socEl.value = '15';
    absentDom.conciergeInputEl.value = 'Where do I park?';
    absentDom.formEl.dispatch('submit');
    await new Promise((r) => setTimeout(r, 80));
    assert.equal(absentDom.escEl.style.display, 'none');
    assert.equal(absentDom.escEl.textContent, '');

    await withServer({
      guestEscalationNotifier: async () => ({ ok: false, channel: 'webhook', error: 'rejected_by_receiver' }),
    }, async (rejectedBase) => {
      const rejectedDom = await runGuestHarness({ search: '', serverBase: rejectedBase });
      rejectedDom.socEl.value = '45';
      rejectedDom.conciergeInputEl.value = 'Flat tire';
      rejectedDom.formEl.dispatch('submit');
      await new Promise((r) => setTimeout(r, 80));
      assert.match(rejectedDom.qaAnswerEl.textContent, /UNCONFIRMED/);
      assert.match(rejectedDom.escEl.textContent, /HOST ALERT UNCONFIRMED/);
      assert.equal(rejectedDom.escEl.style.display, 'block');
    });

    await withServer({
      guestEscalationNotifier: async ({ escalationId }) => ({
        ok: true,
        escalationId: `${escalationId}-mismatch`,
        receiptId: 'rcpt-spoofed',
        channel: 'webhook',
      }),
    }, async (mismatchedBase) => {
      const mismatchedRes = await (await fetch(`${mismatchedBase}/api/tesla/guest/concierge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: 'Flat tire', batterySocPct: 45 }),
      })).json();
      assert.equal(mismatchedRes.hostNotified, false);
      assert.equal(mismatchedRes.escalationStatus, 'rejected');
      assert.equal(mismatchedRes.escalationReceipt?.receiptId, null);
      assert.match(mismatchedRes.answer, /UNCONFIRMED/);
    });

    await withServer({
      guestEscalationNotifier: async () => ({
        ok: true,
        receiptId: 'rcpt-missing-escalation-id',
        channel: 'webhook',
      }),
    }, async (missingIdBase) => {
      const missingIdRes = await (await fetch(`${missingIdBase}/api/tesla/guest/concierge`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ question: 'Flat tire', batterySocPct: 45 }),
      })).json();
      assert.equal(missingIdRes.hostNotified, false);
      assert.equal(missingIdRes.escalationStatus, 'rejected');
      assert.equal(missingIdRes.escalationReceipt?.receiptId, null);
      assert.match(missingIdRes.answer, /UNCONFIRMED/);
    });

    const timeoutRes = await dispatchGuestConciergeEscalation(
      evaluateGuestConciergeQuestion({ question: 'Flat tire', batterySocPct: 45 }),
      { question: 'Flat tire' },
      { notifier: () => new Promise(() => {}), timeoutMs: 25 },
    );
    assert.equal(timeoutRes.hostNotified, false);
    assert.equal(timeoutRes.escalationStatus, 'unconfirmed');
    assert.equal(timeoutRes.escalationReceipt, null);
    assert.match(timeoutRes.answer, /UNCONFIRMED/);

    await withServer({
      guestEscalationNotifier: async ({ escalationId }) => ({
        ok: true,
        escalationId,
        receiptId: 'rcpt-dom-777',
        channel: 'host-webhook',
      }),
    }, async (confirmedBase) => {
      const confirmedDom = await runGuestHarness({ search: '', serverBase: confirmedBase });
      assert.match(confirmedDom.receiptEl.textContent, /Pending \(enter starting battery\)/);
      assert.doesNotMatch(confirmedDom.receiptEl.textContent, /86%/);
      confirmedDom.qaBtns.find((b) => b.getAttribute('data-qa') === 'return_soc').dispatch('click');
      assert.match(confirmedDom.qaAnswerEl.textContent, /Enter your starting battery/);
      assert.doesNotMatch(confirmedDom.qaAnswerEl.textContent, /76%/);

      confirmedDom.socEl.value = '11';
      confirmedDom.conciergeInputEl.value = 'Where do I park?';
      confirmedDom.formEl.dispatch('submit');
      await new Promise((r) => setTimeout(r, 80));
      assert.match(confirmedDom.qaAnswerEl.textContent, /CONFIRMED.*rcpt-dom-777/);
      assert.match(confirmedDom.escEl.textContent, /HOST ALERT CONFIRMED \(Receipt rcpt-dom-777\)/);
      assert.equal(confirmedDom.escEl.style.display, 'block');

      confirmedDom.odoEl.value = '15000';
      confirmedDom.odoEl.dispatch('input');
      assert.match(confirmedDom.qaAnswerEl.textContent, /CONFIRMED.*rcpt-dom-777/);

      confirmedDom.socEl.value = '15';
      confirmedDom.conciergeInputEl.value = 'Where is the nearest Supercharger?';
      confirmedDom.formEl.dispatch('submit');
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(confirmedDom.escEl.style.display, 'none');
      assert.equal(confirmedDom.escEl.textContent, '');
      assert.match(confirmedDom.qaAnswerEl.textContent, /Supercharger/i);
    });
  });
});

test('buildStripeClientReferenceId, sanitizeFunnelEvent, and FunnelAnalyticsStore enforce deterministic attribution, PII stripping, and bounded storage', () => {
  const exact = buildStripeClientReferenceId({
    utmSource: 'email_pvp',
    utmCampaign: 'jan2027',
    company: 'Joulez',
    page: '/tesla',
  });
  assert.equal(exact, 'src_email_pvp__cmp_jan2027__co_joulez__pg_tesla');
  assert.equal(exact, buildStripeClientReferenceId({
    utmSource: 'email_pvp',
    utmCampaign: 'jan2027',
    company: 'Joulez',
    page: '/tesla',
  }));

  const oversized = buildStripeClientReferenceId({
    utmSource: 'x'.repeat(120),
    utmCampaign: 'y'.repeat(120),
    company: 'Acme Fleet alice@example.com (201) 555-0199 ' + 'z'.repeat(120),
    page: '/guide/turo-tesla-supercharger-reimbursement?email=leak@test.com',
    visitorId: 'v_' + 'a1b2c3d4'.repeat(10),
  });
  assert.ok(oversized.length <= 190, `length was ${oversized.length}`);
  assert.match(oversized, /^[A-Za-z0-9_-]{1,190}$/);
  assert.doesNotMatch(oversized, /alice|example|555|leak/i);

  assert.equal(buildStripeClientReferenceId({}), 'src_direct');

  const rejected = sanitizeFunnelEvent({ event: 'unknown_event' });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.status, 400);

  const syntheticApiKey = ['sk', 'live', 'fixture12345678901234'].join('_');
  const sanitized = sanitizeFunnelEvent({
    event: 'checkout_clicked',
    page: '/tesla?email=secret@fleet.io',
    utmSource: 'email_pvp',
    utmCampaign: 'jan2027',
    company: 'Joulez Rentals owner@joulez.io (305) 555-0144 Bearer tok_abc1234567890123',
    fleetSize: '16-50+ Teslas',
    market: 'MIA / FLL',
    offer: `setup_sprint_499 ${syntheticApiKey}`,
    visitorId: 'v_1234abcd',
    referrerHost: 'https://t.co/redirect?token=abc',
  });
  assert.equal(sanitized.ok, true);
  assert.equal(sanitized.event.highIntent, true);
  assert.equal(sanitized.event.page, '/tesla');
  assert.equal(sanitized.event.referrerHost, 't.co');
  assert.equal(sanitized.event.company, 'Joulez Rentals');
  assert.equal(sanitized.event.offer, 'setup_sprint_499');
  assert.doesNotMatch(JSON.stringify(sanitized.event), /owner@joulez|secret@fleet|555-0144|fixture123456|tok_abc/i);

  const tmpLog = path.join(os.tmpdir(), `wristcrew-funnel-test-${Date.now()}-${Math.random().toString(36).slice(2)}.jsonl`);
  try {
    const store = new FunnelAnalyticsStore({ maxEvents: 3, logPath: tmpLog });
    for (let i = 0; i < 5; i += 1) {
      store.record({ event: 'page_view', page: '/tesla', utmSource: 'email_pvp', visitorId: `v_${i}` });
    }
    const summary = store.getSummary();
    assert.equal(summary.totalEvents, 3);
    assert.equal(summary.uniqueVisitors, 3);
    const lines = fs.readFileSync(tmpLog, 'utf8').trim().split('\n');
    assert.equal(lines.length, 5);

    const hydrated = new FunnelAnalyticsStore({ maxEvents: 3, logPath: tmpLog, hydrate: true });
    assert.equal(hydrated.getSummary().totalEvents, 3);
  } finally {
    fs.rmSync(tmpLog, { force: true });
  }

  const readOnlyStore = new FunnelAnalyticsStore({ logPath: '/dev/null/cannot-create/funnel.jsonl' });
  const rec = readOnlyStore.record({ event: 'pdf_exported', page: '/tesla', utmSource: 'direct' });
  assert.equal(rec.ok, true);
  assert.equal(readOnlyStore.getSummary().totalEvents, 1);
});

test('POST /api/analytics/event, GET /api/analytics/funnel, GET /attribution.js, and conversion upgrades on /tesla and /services work end-to-end', async () => {
  await withServer({ analyticsLogPath: '' }, async (base) => {
    const attrRes = await fetch(`${base}/attribution.js`);
    assert.equal(attrRes.status, 200);
    assert.match(attrRes.headers.get('content-type') || '', /application\/javascript/);
    const attrScript = await attrRes.text();
    assert.doesNotThrow(() => new vm.Script(attrScript, { filename: 'public/attribution.js' }));

    const badEvent = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event: 'not_allowed', page: '/tesla' }),
    });
    assert.equal(badEvent.status, 400);

    const badJson = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid',
    });
    assert.equal(badJson.status, 400);

    const tooBig = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event: 'page_view', company: 'a'.repeat(9000) }),
    });
    assert.equal(tooBig.status, 413);

    const eventsToPost = [
      { event: 'page_view', page: '/tesla', utmSource: 'email_pvp', utmCampaign: 'jan2027', company: 'Joulez', market: 'MIA', fleetSize: '16-50+ Teslas', visitorId: 'v_joulez1' },
      { event: 'calculator_used', page: '/tesla', utmSource: 'email_pvp', utmCampaign: 'jan2027', company: 'Joulez', market: 'MIA', fleetSize: '16-50+ Teslas', visitorId: 'v_joulez1' },
      { event: 'pdf_exported', page: '/tesla', utmSource: 'email_pvp', utmCampaign: 'jan2027', company: 'Joulez ceo@joulez.io', market: 'MIA', fleetSize: '16-50+ Teslas', offer: 'turo_turnover_pdf', visitorId: 'v_joulez1' },
      { event: 'checkout_clicked', page: '/tesla', utmSource: 'email_pvp', utmCampaign: 'jan2027', company: 'Joulez', market: 'MIA', fleetSize: '16-50+ Teslas', offer: 'setup_sprint_499', visitorId: 'v_joulez1' },
      { event: 'page_view', page: '/services', utmSource: 'x_24x7', utmCampaign: 'launch', visitorId: 'v_x2' },
      { event: 'audit_submitted', page: '/tesla', utmSource: 'x_24x7', utmCampaign: 'launch', market: 'FLL', fleetSize: '6-15 Teslas', offer: 'free_1_car_audit', visitorId: 'v_x2' },
    ];

    for (const payload of eventsToPost) {
      const res = await fetch(`${base}/api/analytics/event`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      });
      assert.equal(res.status, 202);
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(typeof body.highIntent, 'boolean');
      assert.match(body.clientReferenceId, /^[A-Za-z0-9_-]{1,190}$/);
    }

    const funnelRes = await fetch(`${base}/api/analytics/funnel`);
    assert.equal(funnelRes.status, 200);
    assert.equal(funnelRes.headers.get('cache-control'), 'no-store');
    const summary = await funnelRes.json();
    assert.equal(summary.ok, true);
    assert.ok(summary.generatedAt);
    assert.equal(summary.totalEvents, 6);
    assert.equal(summary.uniqueVisitors, 2);
    assert.equal(summary.funnelCounts.page_view, 2);
    assert.equal(summary.funnelCounts.calculator_used, 1);
    assert.equal(summary.funnelCounts.pdf_exported, 1);
    assert.equal(summary.funnelCounts.checkout_clicked, 1);
    assert.equal(summary.funnelCounts.audit_submitted, 1);
    assert.equal(summary.conversionRates.highIntentCount, 3);
    assert.equal(summary.conversionRates.visitToCheckoutPct, 50);
    assert.equal(summary.bySource.email_pvp.views, 1);
    assert.equal(summary.bySource.email_pvp.highIntent, 2);
    assert.equal(summary.bySource.email_pvp.checkoutClicks, 1);
    assert.equal(summary.bySource.x_24x7.views, 1);
    assert.equal(summary.bySource.x_24x7.highIntent, 1);
    assert.equal(summary.byCampaign.jan2027.checkoutClicks, 1);
    assert.equal(summary.recentHighIntent.length, 3);
    for (const item of summary.recentHighIntent) {
      assert.deepEqual(
        Object.keys(item).sort(),
        ['clientReferenceId', 'company', 'event', 'fleetSize', 'market', 'offer', 'page', 'ts', 'utmCampaign', 'utmSource'],
      );
      assert.equal(item.visitorId, undefined);
      assert.doesNotMatch(JSON.stringify(item), /ceo@joulez\.io/i);
    }

    const storageMap = new Map();
    const beacons = [];
    let clickHandler = null;
    const stripeLink = {
      tagName: 'A',
      id: 'cta-fleet',
      textContent: 'Start Fleet Autopilot ($29/car/mo)',
      attrs: {
        href: 'https://buy.stripe.com/bJe7sLeyU7DgaK5eOD3sJ15?prefilled_promo_code=LAUNCH',
        'data-offer': 'fleet_autopilot_29',
      },
      getAttribute(k) { return this.attrs[k] || null; },
      setAttribute(k, v) { this.attrs[k] = v; },
      closest(sel) { return sel === 'a[href]' ? this : null; },
    };
    const oauthLink = {
      tagName: 'A',
      id: 'connect-tesla-cta',
      textContent: 'Connect Tesla Fleet (OAuth)',
      attrs: { href: '/api/tesla/oauth/start', 'data-offer': 'tesla_oauth' },
      getAttribute(k) { return this.attrs[k] || null; },
      setAttribute(k, v) { this.attrs[k] = v; },
      closest(sel) { return sel === 'a[href]' ? this : null; },
    };
    const attrWindow = {
      location: {
        origin: 'https://wristcrew.app',
        hostname: 'wristcrew.app',
        pathname: '/tesla',
        search: '?utm_source=email_pvp&utm_medium=email&utm_campaign=jan2027&company=Joulez&fleet=15&market=MIA',
      },
      localStorage: {
        getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
        setItem: (k, v) => storageMap.set(k, String(v)),
      },
      crypto: { randomUUID: () => '11112222-3333-4444-5555-666677778888' },
    };
    const attrSandbox = {
      window: attrWindow,
      URL,
      URLSearchParams,
      Date,
      Math,
      Blob: class MockBlob { constructor(parts) { this.textVal = parts.join(''); } },
      navigator: {
        sendBeacon: (url, blob) => {
          beacons.push({ url, body: JSON.parse(blob.textVal) });
          return true;
        },
      },
      document: {
        readyState: 'complete',
        referrer: 'https://mail.google.com/mail/u/0/',
        documentElement: {},
        querySelectorAll: (sel) => (sel === 'a[href*="buy.stripe.com"]' ? [stripeLink] : []),
        addEventListener: (ev, fn) => { if (ev === 'click') clickHandler = fn; },
      },
    };
    vm.runInNewContext(attrScript, attrSandbox, { filename: 'public/attribution.js' });

    const taggedUrl = new URL(stripeLink.getAttribute('href'));
    assert.equal(taggedUrl.origin + taggedUrl.pathname, 'https://buy.stripe.com/bJe7sLeyU7DgaK5eOD3sJ15');
    assert.equal(taggedUrl.searchParams.get('prefilled_promo_code'), 'LAUNCH');
    assert.equal(
      taggedUrl.searchParams.get('client_reference_id'),
      'src_email_pvp__cmp_jan2027__co_joulez__pg_tesla__vid_v_1111222233334444',
    );
    assert.equal(beacons.length, 1);
    assert.equal(beacons[0].url, '/api/analytics/event');
    assert.equal(beacons[0].body.event, 'page_view');
    assert.equal(beacons[0].body.utmSource, 'email_pvp');
    assert.equal(beacons[0].body.company, 'Joulez');
    assert.ok(storageMap.has('wc_attr_v1'));

    clickHandler({ target: stripeLink });
    clickHandler({ target: oauthLink });
    attrWindow.wcTrack('sunpass_matched', { offer: 'sunpass_csv_matcher' });
    assert.deepEqual(
      beacons.map((b) => b.body.event),
      ['page_view', 'checkout_clicked', 'oauth_connect_clicked', 'sunpass_matched'],
    );
    assert.equal(beacons[1].body.offer, 'fleet_autopilot_29');

    const roiGuaranteeCopy = 'Wired in 48 hours. Recover $499+ in missed charging, tolls, or software waste in 30 days or 100% refunded.';
    for (const route of ['/tesla', '/services', '/guest', '/dealer']) {
      const html = await (await fetch(`${base}${route}`)).text();
      assert.match(html, /<script src="\/attribution\.js" defer><\/script>/, `${route} must load /attribution.js`);
    }
    for (const route of ['/tesla', '/services']) {
      const html = await (await fetch(`${base}${route}`)).text();
      assert.ok(html.includes(roiGuaranteeCopy), `${route} missing 48-hour ROI guarantee badge`);
      assert.match(html, /\$499/);
      assert.match(html, /\$29/);
      assert.match(html, /\$1,500/);
      assert.match(html, /https:\/\/buy\.stripe\.com\/bJe7sLeyU7DgaK5eOD3sJ15/);
      assert.match(html, /https:\/\/buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    }
  });
});

function parseRfc4180Row(line) {
  const cells = [];
  let current = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"') {
        if (line[i + 1] === '"') {
          current += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        current += ch;
      }
    } else if (ch === ',') {
      cells.push(current);
      current = '';
    } else if (ch === '"' && current === '') {
      inQuotes = true;
    } else {
      current += ch;
    }
  }
  assert.equal(inQuotes, false, `Unterminated quote in CSV row: ${line}`);
  cells.push(current);
  return cells;
}

test('buildRideshareFleetAudit reconciles weekly leakage, zero-wake API costs, offer tiers, and RFC-4180 Friday ACH CSV', () => {
  const defaults = buildRideshareFleetAudit();
  assert.equal(defaults.ok, true);
  assert.deepEqual(defaults.inputs, {
    fleetSize: 30,
    weeklyRentUsd: 450,
    avgWeeklySuperchargingUsd: 145,
    avgWeeklyTollsUsd: 45,
    latePaymentPct: 8,
    companyName: 'Your Rideshare Fleet',
    market: 'LAS / CHI / ATL / MIA',
  });
  assert.equal(defaults.weeklySuperchargingVolumeUsd, 4350);
  assert.equal(defaults.monthlySuperchargingVolumeUsd, 18835.5);
  assert.equal(defaults.monthlyTollsVolumeUsd, 5845.5);
  assert.equal(defaults.leakageBreakdown.uncollectedPassThroughMonthlyUsd, 1974.48);
  assert.equal(defaults.leakageBreakdown.adminSavingsMonthlyUsd, 1575);
  assert.equal(defaults.estimatedMonthlyLeakagePreventedUsd, 3549.48);
  assert.equal(defaults.teslaApiZeroWakeNetMonthlyUsd, 2.96);
  assert.equal(defaults.teslaApiNaivePollingNetMonthlyUsd, 138.68);
  assert.equal(defaults.teslaApiMonthlySavingsUsd, 135.72);
  assert.equal(defaults.recommendedOffer.setupUsd, 1500);
  assert.equal(defaults.recommendedOffer.retainerMonthlyUsd, 499);
  assert.equal(defaults.recommendedOffer.billingModel, 'flat_retainer');

  const headers = parseRfc4180Row(defaults.fridayAchCsvHeader);
  assert.equal(defaults.fridayAchCsvRows.length, 5);
  const rentIdx = headers.indexOf('weekly_rent_usd');
  const scIdx = headers.indexOf('supercharging_usd');
  const tollsIdx = headers.indexOf('tolls_usd');
  const totalIdx = headers.indexOf('total_ach_debit_usd');
  for (const row of defaults.fridayAchCsvRows) {
    const cells = parseRfc4180Row(row);
    assert.equal(cells.length, headers.length);
    const reconciled = Math.round((Number(cells[rentIdx]) + Number(cells[scIdx]) + Number(cells[tollsIdx])) * 100) / 100;
    assert.equal(Number(cells[totalIdx]), reconciled);
  }

  const smallFleet = buildRideshareFleetAudit({ fleetSize: 10 });
  assert.equal(smallFleet.recommendedOffer.setupUsd, 1500);
  assert.equal(smallFleet.recommendedOffer.retainerMonthlyUsd, 290);
  assert.equal(smallFleet.recommendedOffer.billingModel, 'per_car');
  assert.equal(smallFleet.teslaApiZeroWakeNetMonthlyUsd, 0);

  const clampedMax = buildRideshareFleetAudit({
    fleetSize: 5000,
    latePaymentPct: 90,
    companyName: 'DrivrSelect, "West" LLC\nBranch',
    market: 'LAS, CHI',
  });
  assert.equal(clampedMax.inputs.fleetSize, 1000);
  assert.equal(clampedMax.inputs.latePaymentPct, 50);
  assert.equal(clampedMax.teslaApiZeroWakeNetMonthlyUsd, 422);
  assert.equal(clampedMax.teslaApiNaivePollingNetMonthlyUsd, 4946);
  const quotedCells = parseRfc4180Row(clampedMax.fridayAchCsvRows[0]);
  assert.equal(quotedCells[headers.indexOf('company')], 'DrivrSelect, "West" LLC Branch');
  assert.equal(quotedCells[headers.indexOf('market')], 'LAS, CHI');
  assert.doesNotMatch(clampedMax.fridayAchCsvRows[0], /[\r\n]/);

  const clampedMin = buildRideshareFleetAudit({ fleetSize: -5, latePaymentPct: -10 });
  assert.equal(clampedMin.inputs.fleetSize, 1);
  assert.equal(clampedMin.inputs.latePaymentPct, 0);
  assert.equal(clampedMin.fridayAchCsvRows.length, 1);
  assert.match(clampedMin.fridayAchCsvRows[0], /,scheduled_friday_ach,none$/);
});

test('GET /rideshare, POST /api/tesla/fleet/rideshare-audit, PVP prefill, and discovery files work end-to-end', async () => {
  const forbidden = /39\.99|6\.99|free trial|introductory|wristcrew\.io|ig5973700|—|&mdash;|–|&ndash;/i;

  await withServer({}, async (base) => {
    const pageRes = await fetch(`${base}/rideshare`);
    assert.equal(pageRes.status, 200);
    assert.match(pageRes.headers.get('content-type') || '', /text\/html; charset=utf-8/i);
    const html = await pageRes.text();
    assert.doesNotMatch(html, forbidden);
    assert.match(html, /<link rel="canonical" href="https:\/\/wristcrew\.app\/rideshare"/);
    assert.match(html, /<script src="\/attribution\.js" defer><\/script>/);
    assert.match(html, /Stop Eating.*\$4,350\+.*Unpaid Uber &amp; Lyft Driver Supercharging/);
    assert.match(html, /48-Hour 100% ROI Guarantee/);
    assert.match(html, /href="\/api\/tesla\/oauth\/start\?returnTo=\/tesla"/);
    assert.match(html, /href="https:\/\/buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17"/);
    assert.match(html, /href="https:\/\/buy\.stripe\.com\/bJe7sLeyU7DgaK5eOD3sJ15"/);
    assert.match(html, /\$1,500 White-Label Commercial Deployment/);
    assert.match(html, /id="btn-export-ach-csv"/);

    const ldMatches = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)];
    assert.ok(ldMatches.length >= 1);
    const softwareLd = ldMatches.map((m) => JSON.parse(m[1])).find((n) => n['@type'] === 'SoftwareApplication');
    assert.ok(softwareLd);
    assert.equal(softwareLd.url, 'https://wristcrew.app/rideshare');

    const inlineScripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/g)];
    assert.equal(inlineScripts.length, 1);
    assert.doesNotThrow(() => new vm.Script(inlineScripts[0][1], { filename: 'public/rideshare.html' }));

    const slashRes = await fetch(`${base}/rideshare/`);
    assert.equal(slashRes.status, 200);

    const auditRes = await fetch(`${base}/api/tesla/fleet/rideshare-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        fleetSize: 30,
        companyName: 'DrivrSelect',
        market: 'LAS/CHI/ATL',
      }),
    });
    assert.equal(auditRes.status, 200);
    const audit = await auditRes.json();
    assert.equal(audit.ok, true);
    assert.equal(audit.monthlySuperchargingVolumeUsd, 18835.5);
    assert.equal(audit.monthlyTollsVolumeUsd, 5845.5);
    assert.equal(audit.estimatedMonthlyLeakagePreventedUsd, 3549.48);
    assert.equal(audit.teslaApiZeroWakeNetMonthlyUsd, 2.96);
    assert.equal(audit.teslaApiNaivePollingNetMonthlyUsd, 138.68);
    assert.equal(audit.recommendedOffer.setupUsd, 1500);
    assert.equal(audit.recommendedOffer.retainerMonthlyUsd, 499);
    assert.equal(audit.fridayAchCsvRows.length, 5);
    assert.match(audit.fridayAchCsvRows[0], /DrivrSelect,LAS\/CHI\/ATL/);

    const badJsonRes = await fetch(`${base}/api/tesla/fleet/rideshare-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{invalid',
    });
    assert.equal(badJsonRes.status, 400);

    const arrayJsonRes = await fetch(`${base}/api/tesla/fleet/rideshare-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '[]',
    });
    assert.equal(arrayJsonRes.status, 400);

    const tooLargeRes = await fetch(`${base}/api/tesla/fleet/rideshare-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ companyName: 'x'.repeat(17000) }),
    });
    assert.equal(tooLargeRes.status, 413);

    const sitemapXml = await (await fetch(`${base}/sitemap.xml`)).text();
    assert.match(sitemapXml, /<loc>https:\/\/wristcrew\.app\/rideshare<\/loc>/);

    const llmsTxt = await (await fetch(`${base}/llms.txt`)).text();
    assert.doesNotMatch(llmsTxt, forbidden);
    assert.match(llmsTxt, /https:\/\/wristcrew\.app\/rideshare/);
    assert.match(llmsTxt, /\/api\/tesla\/fleet\/rideshare-audit/);

    const openApi = await (await fetch(`${base}/openapi.json`)).json();
    assert.ok(openApi.paths['/api/tesla/fleet/rideshare-audit']);

    const elements = new Map();
    const makeEl = (id, init = {}) => {
      const listeners = new Map();
      const children = [];
      const el = {
        id,
        value: '',
        textContent: '',
        className: '',
        style: {},
        children,
        appendChild(child) { children.push(child); return child; },
        remove() {},
        click() { el.clicked = true; },
        addEventListener(type, fn) {
          if (!listeners.has(type)) listeners.set(type, []);
          listeners.get(type).push(fn);
        },
        dispatch(type, event = { preventDefault() {} }) {
          for (const fn of listeners.get(type) || []) fn(event);
        },
        ...init,
      };
      elements.set(id, el);
      return el;
    };

    makeEl('rs-fleet', { value: '30' });
    makeEl('rs-rent', { value: '450' });
    makeEl('rs-sc', { value: '145' });
    makeEl('rs-tolls', { value: '45' });
    makeEl('rs-late', { value: '8' });
    makeEl('rs-company', { value: 'Your Rideshare Fleet' });
    makeEl('rs-market', { value: 'LAS / CHI / ATL / MIA' });
    makeEl('rideshare-form');
    makeEl('hero-weekly-sc');
    makeEl('pvp-fleet-banner');
    makeEl('out-monthly-sc');
    makeEl('out-monthly-tolls');
    makeEl('out-leakage');
    makeEl('out-api-compare');
    makeEl('out-offer-summary');
    makeEl('out-leakage-breakdown');
    makeEl('ach-table-body');
    makeEl('ach-csv-preview');
    const exportBtn = makeEl('btn-export-ach-csv');
    makeEl('btn-copy-ach-csv');
    const exportStatus = makeEl('ach-export-status');

    let exportedBlobText = '';
    let exportedDownloadName = '';
    const sandbox = {
      window: { location: { search: '?fleet=30&company=DrivrSelect&market=LAS%2FCHI%2FATL' } },
      URLSearchParams,
      Number,
      Math,
      setTimeout,
      clearTimeout,
      Blob: class MockBlob {
        constructor(parts) { this.text = parts.join(''); }
      },
      URL: {
        createObjectURL(blob) {
          exportedBlobText = blob.text;
          return 'blob:mock-ach';
        },
        revokeObjectURL() {},
      },
      navigator: { clipboard: { writeText: async () => {} } },
      fetch: (u, opts) => fetch(`${base}${u}`, opts),
      document: {
        body: {
          appendChild(node) {
            if (node.download) exportedDownloadName = node.download;
            return node;
          },
        },
        getElementById: (id) => elements.get(id),
        createElement(tag) {
          const children = [];
          return {
            tag,
            className: '',
            textContent: '',
            href: '',
            download: '',
            children,
            appendChild(c) { children.push(c); return c; },
            click() {},
            remove() {},
          };
        },
      },
    };

    vm.runInNewContext(inlineScripts[0][1], sandbox, { filename: 'rideshare-inline-harness.js' });
    await new Promise((r) => setTimeout(r, 80));

    assert.equal(elements.get('rs-rent').value, '450');
    assert.equal(elements.get('rs-sc').value, '145');
    assert.equal(elements.get('rs-tolls').value, '45');
    assert.equal(elements.get('rs-late').value, '8');
    assert.equal(elements.get('pvp-fleet-banner').style.display, 'block');
    assert.match(elements.get('pvp-fleet-banner').textContent, /Pre-loaded for DrivrSelect \(30 Teslas \| LAS\/CHI\/ATL\)/);
    assert.equal(elements.get('out-monthly-sc').textContent, '$18,835.50');
    assert.equal(elements.get('out-leakage').textContent, '$3,549.48');
    assert.equal(elements.get('ach-table-body').children.length, 5);

    exportBtn.dispatch('click');
    assert.equal(exportedDownloadName, 'friday-ach-settlement-drivrselect.csv');
    assert.match(exportedBlobText, /^settlement_date,company,market,/);
    assert.match(exportedBlobText, /DrivrSelect,LAS\/CHI\/ATL/);
    assert.match(exportStatus.textContent, /Exported Friday ACH CSV \(5 reconciled driver rows\)/);
  });
});

test('bot user agents do not rewrite Stripe links or pollute funnel analytics, and FSD Extra AEO guide serves cleanly', async () => {
  await withServer({ analyticsLogPath: '' }, async (base) => {
    const botRes = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 (compatible; Epochal-Search/1.0; +https://epochal.ai) Chrome/149.0.0.0',
      },
      body: JSON.stringify({ event: 'checkout_clicked', page: '/dealer', offer: 'dealer_999' }),
    });
    assert.equal(botRes.status, 202);
    assert.deepEqual(await botRes.json(), { ok: true, skipped: 'automated' });

    const funnel = await (await fetch(`${base}/api/analytics/funnel`)).json();
    assert.equal(funnel.totalEvents, 0);

    const ddgHuman = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 Chrome/149.0.0.0 Mobile Safari/537.36 DuckDuckGo/5',
      },
      body: JSON.stringify({ event: 'page_view', page: '/dealer', utmSource: 'email_pvp' }),
    });
    assert.equal(ddgHuman.status, 202);
    const ddgHumanBody = await ddgHuman.json();
    assert.equal(ddgHumanBody.ok, true);
    assert.equal(ddgHumanBody.skipped, undefined);

    const ddgBot = await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'User-Agent': 'DuckDuckBot/1.0; (+http://duckduckgo.com/duckduckbot.html)',
      },
      body: JSON.stringify({ event: 'checkout_clicked', page: '/dealer' }),
    });
    assert.equal(ddgBot.status, 202);
    assert.deepEqual(await ddgBot.json(), { ok: true, skipped: 'automated' });

    const attrScript = await (await fetch(`${base}/attribution.js`)).text();
    for (const botNav of [
      { userAgent: 'Mozilla/5.0 (compatible; Epochal-Search/1.0) Chrome/149.0.0.0', webdriver: false },
      { userAgent: 'Mozilla/5.0 Chrome/149.0.0.0', webdriver: true },
    ]) {
      const beacons = [];
      let href = 'https://buy.stripe.com/eVq3cvgH26zccSdfSH3sJ17';
      const stripeLink = {
        tagName: 'A',
        getAttribute: (n) => (n === 'href' ? href : null),
        setAttribute: (n, v) => { if (n === 'href') href = v; },
      };
      const storage = new Map();
      const win = {
        location: { origin: 'https://wristcrew.app', pathname: '/dealer', search: '', hostname: 'wristcrew.app' },
        localStorage: {
          getItem: (k) => (storage.has(k) ? storage.get(k) : null),
          setItem: (k, v) => { storage.set(k, String(v)); },
        },
      };
      vm.runInNewContext(attrScript, {
        window: win,
        URL,
        URLSearchParams,
        Blob: class MockBlob { constructor(p) { this.parts = p; } },
        navigator: { ...botNav, sendBeacon: (u, b) => { beacons.push({ u, b }); return true; } },
        document: {
          readyState: 'complete',
          referrer: '',
          documentElement: {},
          querySelectorAll: () => [stripeLink],
          addEventListener: () => {},
        },
      }, { filename: 'public/attribution.js' });
      assert.equal(href, 'https://buy.stripe.com/eVq3cvgH26zccSdfSH3sJ17');
      assert.equal(beacons.length, 0);
      assert.equal(storage.size, 0);
    }

    const fsdRes = await fetch(`${base}/guide/turo-fsd-supervised-extra-setup`);
    assert.equal(fsdRes.status, 200);
    const fsdHtml = await fsdRes.text();
    assert.match(fsdHtml, /FSD \(Supervised\) \$15\/Day Extra/);
    assert.match(fsdHtml, /"@type": "FAQPage"/);
    assert.match(fsdHtml, /src="\/attribution\.js"/);

    const scGuideHtml = await (await fetch(`${base}/guide/turo-tesla-supercharger-reimbursement`)).text();
    assert.match(scGuideHtml, /src="\/attribution\.js"/);

    const sitemap = await (await fetch(`${base}/sitemap.xml`)).text();
    assert.match(sitemap, /\/guide\/turo-fsd-supervised-extra-setup/);
    const llms = await (await fetch(`${base}/llms.txt`)).text();
    assert.match(llms, /\/guide\/turo-fsd-supervised-extra-setup/);
  });
});

test('POST /api/stripe/webhook verifies HMAC signatures, attributes paid livemode revenue into GET /api/analytics/revops, and ships valid Grok Build plugin manifests', async () => {
  const secret = `whsec_${crypto.randomBytes(16).toString('hex')}`;
  const signStripe = (body, ts = Math.floor(Date.now() / 1000)) => {
    const sig = crypto.createHmac('sha256', secret).update(`${ts}.${body}`, 'utf8').digest('hex');
    return `t=${ts},v1=${sig}`;
  };

  const parsedRef = parseClientReferenceId('src_email_pvp__cmp_jan27_tesla__co_towerev__pg_rideshare__vid_v_abc123');
  assert.deepEqual(parsedRef, {
    utmSource: 'email_pvp',
    utmCampaign: 'jan27_tesla',
    company: 'towerev',
    page: '/rideshare',
    visitorId: 'v_abc123',
  });
  assert.equal(parseClientReferenceId('src___proto____co_constructor').utmSource, 'direct');

  assert.equal(verifyStripeWebhookSignature('{}', '', secret).ok, false);
  assert.equal(verifyStripeWebhookSignature('{}', signStripe('{}', 1000000000), secret).error, 'expired_stripe_signature');

  await withServer({ analyticsLogPath: '' }, async (base) => {
    const unconf = await fetch(`${base}/api/stripe/webhook`, { method: 'POST', body: '{}' });
    assert.equal(unconf.status, 503);
  });

  const pem = makeRuntimePublicKeyPem();
  await withServer({ analyticsLogPath: '', stripeWebhookSecret: secret, teslaPublicKeyPem: pem, teslaClientId: 'wc-test-id' }, async (base) => {
    const badSig = await fetch(`${base}/api/stripe/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'stripe-signature': 't=1700000000,v1=deadbeef' },
      body: '{}',
    });
    assert.equal(badSig.status, 401);

    await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Macintosh' },
      body: JSON.stringify({ event: 'page_view', page: '/rideshare', utmSource: 'email_pvp', utmCampaign: 'jan27_tesla', company: 'TowerEV', visitorId: 'v_abc123' }),
    });
    await fetch(`${base}/api/analytics/event`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': 'Mozilla/5.0 Macintosh' },
      body: JSON.stringify({ event: 'checkout_clicked', page: '/rideshare', utmSource: 'email_pvp', utmCampaign: 'jan27_tesla', company: 'TowerEV', offer: 'setup_sprint_499', visitorId: 'v_abc123' }),
    });

    const testModePayload = JSON.stringify({
      id: 'evt_test_001',
      type: 'checkout.session.completed',
      livemode: false,
      data: { object: { payment_status: 'paid', amount_total: 49900, currency: 'usd', client_reference_id: 'src_email_pvp__cmp_jan27_tesla__co_towerev__pg_rideshare__vid_v_abc123' } },
    });
    const testRes = await fetch(`${base}/api/stripe/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'stripe-signature': signStripe(testModePayload) },
      body: testModePayload,
    });
    assert.equal(testRes.status, 200);
    const testJson = await testRes.json();
    assert.equal(testJson.recorded, false);
    assert.equal(testJson.ignoredReason, 'test_mode');

    const livePayload = JSON.stringify({
      id: 'evt_live_499',
      type: 'checkout.session.completed',
      livemode: true,
      data: { object: { payment_status: 'paid', amount_total: 49900, currency: 'usd', client_reference_id: 'src_email_pvp__cmp_jan27_tesla__co_towerev__pg_rideshare__vid_v_abc123' } },
    });
    const liveRes = await fetch(`${base}/api/stripe/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'stripe-signature': signStripe(livePayload) },
      body: livePayload,
    });
    assert.equal(liveRes.status, 200);
    const liveJson = await liveRes.json();
    assert.equal(liveJson.recorded, true);
    assert.equal(liveJson.attribution.utmSource, 'email_pvp');

    const dupRes = await fetch(`${base}/api/stripe/webhook`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'stripe-signature': signStripe(livePayload) },
      body: livePayload,
    });
    assert.equal(dupRes.status, 200);
    assert.equal((await dupRes.json()).duplicate, true);

    const revops = await (await fetch(`${base}/api/analytics/revops`)).json();
    assert.equal(revops.ok, true);
    assert.equal(revops.revenue.settledRevenueUsd, 499);
    assert.equal(revops.revenue.paidConversionsCount, 1);
    assert.equal(revops.revenue.bySource.email_pvp.revenueUsd, 499);
    assert.equal(revops.conversionRates.checkoutToPaidPct, 100);
    assert.equal(revops.observability.stripeWebhookConfigured, true);
    assert.equal(revops.observability.teslaReady, true);
    assert.equal(revops.observability.botFilteringEnabled, true);
  });

  const pluginJson = JSON.parse(fs.readFileSync(path.join(process.cwd(), '.grok-plugin', 'plugin.json'), 'utf8'));
  const mcpJson = JSON.parse(fs.readFileSync(path.join(process.cwd(), '.mcp.json'), 'utf8'));
  assert.equal(pluginJson.name, 'wristcrew-tesla-fleet');
  assert.ok(pluginJson.domains.includes('wristcrew.app'));
  assert.equal(mcpJson.mcpServers['wristcrew-tesla-fleet'].url, 'https://wristcrew.app/mcp');
});
