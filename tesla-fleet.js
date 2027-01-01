// Tesla Fleet API v1 partner endpoints & driving-safety guard for Wristcrew.
// Free tier: Tesla Developer Fleet API provides $10/month free credit (~1.5M streamed signals or 10k commands).
import crypto from 'node:crypto';

export const TESLA_AUTH_URL = 'https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/authorize';
export const TESLA_SCOPES = 'openid vehicle_device_data vehicle_location offline_access';
export const SUPPORTED_TRIGGERS = ['park', 'supercharging', 'unlock', 'commute_start'];
export const FLEET_API_PRICING = Object.freeze({
  signalUsd: 0.0001,
  commandUsd: 0.001,
  wakeUsd: 0.02,
  freeMonthlyCreditUsd: 10,
  pilotTargetPerVehicleUsd: 29,
});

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

export function estimateFleetApiMonthlyCost({
  vehicles = 5,
  signalsPerVehiclePerDay = 60,
  commandsPerVehiclePerDay = 4,
  wakesPerVehiclePerDay = 0.5,
  pricePerVehicleUsd = FLEET_API_PRICING.pilotTargetPerVehicleUsd,
} = {}) {
  const count = Math.max(1, Math.min(500, Math.round(Number(vehicles) || 1)));
  const signals = Math.max(0, Math.min(50000, Number(signalsPerVehiclePerDay) || 0));
  const commands = Math.max(0, Math.min(500, Number(commandsPerVehiclePerDay) || 0));
  const wakes = Math.max(0, Math.min(100, Number(wakesPerVehiclePerDay) || 0));
  const price = Math.max(0, Math.min(500, Number(pricePerVehicleUsd) || 0));
  const days = 30;

  const monthlySignalUsd = count * signals * days * FLEET_API_PRICING.signalUsd;
  const monthlyCommandUsd = count * commands * days * FLEET_API_PRICING.commandUsd;
  const monthlyWakeUsd = count * wakes * days * FLEET_API_PRICING.wakeUsd;
  const grossApiUsd = monthlySignalUsd + monthlyCommandUsd + monthlyWakeUsd;
  const netApiUsd = Math.max(0, grossApiUsd - FLEET_API_PRICING.freeMonthlyCreditUsd);
  const projectedRevenueUsd = count * price;
  const netMarginUsd = projectedRevenueUsd - netApiUsd;
  const grossMarginPct = projectedRevenueUsd > 0 ? Math.round((netMarginUsd / projectedRevenueUsd) * 1000) / 10 : 0;

  return {
    ok: true,
    vehicles: count,
    assumptions: {
      days,
      signalsPerVehiclePerDay: signals,
      commandsPerVehiclePerDay: commands,
      wakesPerVehiclePerDay: wakes,
      zeroWakePolicy: wakes <= 1,
    },
    unitRatesUsd: FLEET_API_PRICING,
    monthlyCostBreakdownUsd: {
      signals: Math.round(monthlySignalUsd * 100) / 100,
      commands: Math.round(monthlyCommandUsd * 100) / 100,
      wakes: Math.round(monthlyWakeUsd * 100) / 100,
      grossApi: Math.round(grossApiUsd * 100) / 100,
      freeCreditApplied: Math.round(Math.min(grossApiUsd, FLEET_API_PRICING.freeMonthlyCreditUsd) * 100) / 100,
      netApi: Math.round(netApiUsd * 100) / 100,
      netApiPerVehicle: Math.round((netApiUsd / count) * 100) / 100,
    },
    revenueModel: {
      pilotPricePerVehicleUsd: price,
      projectedMonthlyRevenueUsd: Math.round(projectedRevenueUsd * 100) / 100,
      projectedMonthlyGrossProfitUsd: Math.round(netMarginUsd * 100) / 100,
      grossMarginPct,
    },
  };
}

export function evaluateFleetTelemetryAnomaly(payload = {}) {
  const vehicleId = String(payload.vehicle_id || payload.vehicleId || 'fleet-vehicle').trim().slice(0, 64);
  const eventType = String(payload.event || 'telemetry_push').trim().toLowerCase();
  const batterySoc = Number.isFinite(Number(payload.battery_level ?? payload.soc))
    ? Math.max(0, Math.min(100, Number(payload.battery_level ?? payload.soc)))
    : null;
  const pluggedIn = Boolean(payload.plugged_in ?? payload.pluggedIn ?? false);
  const tpms = payload.tire_pressure_psi || payload.tpms || {};
  const pressures = Object.entries(tpms)
    .map(([wheel, val]) => [wheel, Number(val)])
    .filter(([, val]) => Number.isFinite(val) && val > 0);

  const anomalies = [];
  if (pressures.length) {
    const vals = pressures.map(([, v]) => v);
    const minPsi = Math.min(...vals);
    const maxPsi = Math.max(...vals);
    if (minPsi < 36) {
      const lowWheels = pressures.filter(([, v]) => v < 36).map(([w, v]) => `${w}:${v}psi`);
      anomalies.push({ code: 'low_tire_pressure', severity: 'high', detail: `Low tire pressure detected (${lowWheels.join(', ')})` });
    }
    if (pressures.length >= 2 && (maxPsi - minPsi) >= 4) {
      anomalies.push({ code: 'tire_pressure_imbalance', severity: 'medium', detail: `Tire pressure spread ${Math.round((maxPsi - minPsi) * 10) / 10} PSI across wheels` });
    }
  }
  if (batterySoc !== null && batterySoc < 15 && !pluggedIn) {
    anomalies.push({ code: 'low_soc_unplugged', severity: 'high', detail: `Vehicle unplugged at ${batterySoc}% SOC` });
  }
  const whPerMile = Number(payload.wh_per_mile ?? payload.whPerMile);
  if (Number.isFinite(whPerMile) && whPerMile > 380) {
    anomalies.push({ code: 'efficiency_drop', severity: 'medium', detail: `High energy consumption (${whPerMile} Wh/mi) — inspect tires/alignment/HVAC` });
  }

  const turnoverActions = [];
  const superchargingUsd = Number(payload.supercharging_cost_usd ?? payload.superchargingCostUsd ?? 0);
  const tollUsd = Number(payload.toll_cost_usd ?? payload.tollCostUsd ?? 0);
  if (eventType === 'turo_trip_end' || eventType === 'guest_checkout') {
    turnoverActions.push('revoke_expired_guest_virtual_key');
    if (superchargingUsd > 0 || tollUsd > 0) {
      turnoverActions.push(`reconcile_reimbursement:$${(superchargingUsd + tollUsd).toFixed(2)}`);
    }
    turnoverActions.push('draft_guest_checkout_and_next_checkin_brief');
    if (batterySoc !== null && batterySoc < 75) {
      turnoverActions.push('schedule_pre_next_guest_charge');
    }
  }

  return {
    ok: true,
    status: 200,
    vehicleId,
    event: eventType,
    transport: 'protobuf_fleet_telemetry_push',
    wakeRequired: false,
    estimatedSignalCostUsd: FLEET_API_PRICING.signalUsd,
    anomalyCount: anomalies.length,
    anomalies,
    turnoverActions,
    reimbursementSummaryUsd: {
      supercharging: Math.round(Math.max(0, superchargingUsd) * 100) / 100,
      tolls: Math.round(Math.max(0, tollUsd) * 100) / 100,
      total: Math.round(Math.max(0, superchargingUsd + tollUsd) * 100) / 100,
    },
    receivedAt: new Date().toISOString(),
  };
}

function safeHttpsUrl(raw = '') {
  const s = String(raw || '').trim();
  return /^https:\/\/[a-z0-9.-]+/i.test(s) ? s : null;
}

export function buildOffersCatalog(env = process.env) {
  const fleetUrl = safeHttpsUrl(env.WRISTCREW_FLEET_CHECKOUT_URL || env.TESLA_CHECKOUT_URL || '');
  const conciergeUrl = safeHttpsUrl(env.WRISTCREW_CONCIERGE_CHECKOUT_URL || '');
  const proUrl = safeHttpsUrl(env.WRISTCREW_PRO_CHECKOUT_URL || '');
  const offers = {
    fleetPilot: {
      id: 'tesla_fleet_pilot_29',
      name: 'Wristcrew Tesla Fleet & Turo Autopilot',
      priceUsd: 29,
      billing: 'per_vehicle_month',
      checkoutUrl: fleetUrl,
    },
    conciergeSprint: {
      id: 'wristcrew_concierge_499',
      name: 'Wristcrew Done-For-You Setup Sprint (48h)',
      priceUsd: 499,
      billing: 'one_time',
      checkoutUrl: conciergeUrl,
    },
    proPass: {
      id: 'wristcrew_pro_19',
      name: 'Wristcrew Pro Founding Pass',
      priceUsd: 19,
      billing: 'month',
      checkoutUrl: proUrl,
    },
  };
  const liveCheckoutCount = Object.values(offers).filter((o) => Boolean(o.checkoutUrl)).length;
  return {
    ok: true,
    currency: 'usd',
    servicesUrl: 'https://wristcrew.app/services',
    liveCheckoutCount,
    offers,
  };
}

export function buildTeslaStatus(env = process.env) {
  const publicKeyPem = normalizePublicKeyPem(env.TESLA_FLEET_PUBLIC_KEY_PEM || '');
  const oauthConfigured = Boolean(String(env.TESLA_CLIENT_ID || '').trim());
  const webhookArmed = Boolean(String(env.TESLA_WEBHOOK_SECRET || '').trim());
  const checkoutUrl = safeHttpsUrl(env.WRISTCREW_FLEET_CHECKOUT_URL || env.TESLA_CHECKOUT_URL || '');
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
