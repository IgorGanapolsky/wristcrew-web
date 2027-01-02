import crypto from 'node:crypto';

export const TESLA_AUTH_URL = 'https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/authorize';
export const TESLA_TOKEN_URL = 'https://fleet-auth.prd.vn.cloud.tesla.com/oauth2/v3/token';
export const TESLA_FLEET_API_BASE = 'https://fleet-api.prd.na.vn.cloud.tesla.com';
export const TESLA_SCOPES = 'openid vehicle_device_data vehicle_location offline_access';
export const SUPPORTED_TRIGGERS = ['park', 'supercharging', 'unlock', 'commute_start'];
export const FLEET_API_PRICING = Object.freeze({
  signalsPerDollar: 150000,
  signalUsd: 1 / 150000,
  commandUsd: 0.001,
  wakeUsd: 0.02,
  freeMonthlyCreditUsd: 10,
  pilotTargetPerVehicleUsd: 29,
});
const BAR_TO_PSI = 14.5038;

const TURO_EV_RECHARGE_TIERS = Object.freeze([
  Object.freeze({ maxExclusiveSocPct: 20, feeUsd: 50 }),
  Object.freeze({ maxExclusiveSocPct: 50, feeUsd: 20 }),
  Object.freeze({ maxExclusiveSocPct: 80, feeUsd: 10 }),
]);

const TURNOVER_READINESS_STATES = Object.freeze({
  BLOCKED: 'blocked_safety_alert',
  NEEDS_SERVICE: 'needs_charge_or_service',
  READY: 'ready_for_next_guest',
});

const TURNOVER_READINESS_LABELS = Object.freeze({
  blocked_safety_alert: 'blocked for safety inspection',
  needs_charge_or_service: 'needs charging or service',
  ready_for_next_guest: 'ready for the next guest',
});

const TURO_TURNOVER_CSV_HEADER = 'trip_id,vehicle,vin,guest,supercharging_usd,idle_fee_usd,tolls_usd,recharge_fee_usd,mileage_overage_usd,total_claim_usd,end_soc_pct,readiness_state';
const TURO_REIMBURSEMENT_WINDOW_HOURS = 72;
const TESLA_VIRTUAL_KEY_PAIRING_URL = 'https://tesla.com/_ak/wristcrew.app';
const DEFAULT_INCLUDED_MILES_PER_DAY = 200;
const DEFAULT_OVERAGE_RATE_PER_MILE_USD = 0.35;

const FL_STATE_TAX_RATE = 0.06;
const BROWARD_SURTAX_CAP_USD = 5000;

const NAIVE_POLLING_BASELINE = Object.freeze({
  signalsPerVehiclePerDay: 180,
  commandsPerVehiclePerDay: 4,
  wakesPerVehiclePerDay: 8,
});

const RIDESHARE_WEEKS_PER_MONTH = 4.33;
const RIDESHARE_ADMIN_HOURS_SAVED_PER_CAR_MONTH = 1.5;
const RIDESHARE_OPERATOR_HOURLY_RATE_USD = 35;
const RIDESHARE_RETAINER_THRESHOLD_CARS = 18;
const RIDESHARE_COMMERCIAL_SETUP_USD = 1500;
const RIDESHARE_FLAT_RETAINER_MONTHLY_USD = 499;
const FRIDAY_ACH_CSV_HEADER = 'settlement_date,company,market,driver_id,driver_name,vehicle_vin,weekly_rent_usd,supercharging_usd,tolls_usd,total_ach_debit_usd,payment_status,lockout_action';

const RIDESHARE_SAMPLE_DRIVERS = Object.freeze([
  Object.freeze({ id: 'DRV-101', name: 'Marcus Vega', vin: '5YJ3E1EA8RF410101' }),
  Object.freeze({ id: 'DRV-102', name: 'Devon Brooks', vin: '7SAYGDEE4RF410202' }),
  Object.freeze({ id: 'DRV-103', name: 'Elena Morales', vin: '5YJ3E1EB2RF410303' }),
  Object.freeze({ id: 'DRV-104', name: 'Tariq Hassan', vin: '7SAYGDEF6RF410404' }),
  Object.freeze({ id: 'DRV-105', name: 'Jordan Kim', vin: '5YJ3E1EA9RF410505' }),
]);

const RIDESHARE_SAMPLE_MULTIPLIERS = Object.freeze({
  1: Object.freeze([1.0]),
  2: Object.freeze([1.05, 0.95]),
  3: Object.freeze([1.0, 1.1, 0.9]),
  4: Object.freeze([1.1, 0.9, 1.05, 0.95]),
  5: Object.freeze([1.0, 1.15, 0.85, 1.1, 0.9]),
});

function roundCents(value) {
  return Math.round(value * 100) / 100;
}

function clampNumber(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function parseOptionalNumber(raw, min, max) {
  if (raw === undefined || raw === null || typeof raw === 'boolean' || Array.isArray(raw)) return null;
  if (typeof raw === 'string' && raw.trim() === '') return null;
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) return null;
  return n;
}

function escapeCsvCell(value) {
  const text = String(value ?? '');
  if (/[",\r\n]/.test(text)) {
    return `"${text.replace(/"/g, '""')}"`;
  }
  return text;
}

function computeFloridaBrowardTax(taxableBaseUsd, taxYear) {
  const base = Math.max(0, taxableBaseUsd);
  const countySurtaxRate = taxYear >= 2027 ? 0.0125 : 0.01;
  const stateTaxUsd = roundCents(base * FL_STATE_TAX_RATE);
  const countySurtaxUsd = roundCents(Math.min(base, BROWARD_SURTAX_CAP_USD) * countySurtaxRate);
  return {
    taxableBaseUsd: roundCents(base),
    stateTaxRate: FL_STATE_TAX_RATE,
    countySurtaxRate,
    countySurtaxCapUsd: BROWARD_SURTAX_CAP_USD,
    stateTaxUsd,
    countySurtaxUsd,
    totalTaxUsd: roundCents(stateTaxUsd + countySurtaxUsd),
  };
}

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

export const TESLA_OAUTH_RETURN_PATHS = Object.freeze(['/tesla', '/dealer']);

const TESLA_OAUTH_RETURN_PATH_SET = new Set(TESLA_OAUTH_RETURN_PATHS);
const TESLA_VIN_PATTERN = /^[A-HJ-NPR-Z0-9]{11,17}$/;
const VIN_MODEL_YEAR_CODES = Object.freeze({
  G: 2016,
  H: 2017,
  J: 2018,
  K: 2019,
  L: 2020,
  M: 2021,
  N: 2022,
  P: 2023,
  R: 2024,
  S: 2025,
  T: 2026,
  V: 2027,
  W: 2028,
  X: 2029,
  Y: 2030,
});

function isValidTeslaVin(raw) {
  return TESLA_VIN_PATTERN.test(String(raw || '').trim().toUpperCase());
}

function decodeVinModelYear(rawVin) {
  const clean = String(rawVin || '').trim().toUpperCase();
  if (clean.length !== 17 || !TESLA_VIN_PATTERN.test(clean)) return null;
  return VIN_MODEL_YEAR_CODES[clean[9]] ?? null;
}

export function maskTeslaVin(rawVin) {
  const clean = String(rawVin || '').trim().toUpperCase();
  if (clean.length < 6) return null;
  return `***${clean.slice(-6)}`;
}

export function resolveTeslaOAuthReturnTo(raw) {
  if (raw === undefined || raw === null || String(raw).trim() === '') {
    return { ok: true, returnTo: '/tesla' };
  }
  const candidate = String(raw).trim();
  if (!TESLA_OAUTH_RETURN_PATH_SET.has(candidate)) {
    return {
      ok: false,
      error: 'invalid_return_to',
      allowed: [...TESLA_OAUTH_RETURN_PATHS],
    };
  }
  return { ok: true, returnTo: candidate };
}

export function buildTeslaOAuthStart({
  clientId,
  redirectUri = 'https://wristcrew.app/api/tesla/oauth/callback',
  state,
  returnTo,
}) {
  const resolvedReturn = resolveTeslaOAuthReturnTo(returnTo);
  if (!resolvedReturn.ok) {
    return {
      ok: false,
      status: 400,
      error: resolvedReturn.error,
      hint: 'returnTo must be /tesla or /dealer.',
      allowed: resolvedReturn.allowed,
    };
  }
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
    returnTo: resolvedReturn.returnTo,
    location: `${TESLA_AUTH_URL}?${params.toString()}`,
  };
}

export function signTeslaOAuthState(nonce, secret, returnTo = '/tesla') {
  const cleanNonce = String(nonce || '').trim();
  const cleanSecret = String(secret || '').trim();
  const resolvedReturn = resolveTeslaOAuthReturnTo(returnTo);
  if (!cleanNonce || !cleanSecret || !resolvedReturn.ok) return '';
  const payloadB64 = Buffer.from(
    JSON.stringify({ n: cleanNonce, r: resolvedReturn.returnTo }),
    'utf8',
  ).toString('base64url');
  const mac = crypto.createHmac('sha256', cleanSecret).update(`state:${payloadB64}`, 'utf8').digest('hex');
  return `${payloadB64}.${mac}`;
}

export function parseTeslaOAuthStateCookie(cookieValue, secret) {
  const cleanCookie = String(cookieValue || '').trim();
  const cleanSecret = String(secret || '').trim();
  if (!cleanCookie || !cleanSecret) return { ok: false, nonce: '', returnTo: '/tesla' };
  const dotIdx = cleanCookie.indexOf('.');
  if (dotIdx <= 0 || cleanCookie.indexOf('.', dotIdx + 1) !== -1) {
    return { ok: false, nonce: '', returnTo: '/tesla' };
  }
  const payloadB64 = cleanCookie.slice(0, dotIdx);
  const cookieMac = cleanCookie.slice(dotIdx + 1);
  const expectedMac = crypto.createHmac('sha256', cleanSecret).update(`state:${payloadB64}`, 'utf8').digest('hex');
  if (!safeEqualHex(cookieMac, expectedMac)) {
    return { ok: false, nonce: '', returnTo: '/tesla' };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    const nonce = typeof parsed?.n === 'string' ? parsed.n.trim() : '';
    const returnTo = typeof parsed?.r === 'string' ? parsed.r.trim() : '';
    if (!nonce || !TESLA_OAUTH_RETURN_PATH_SET.has(returnTo)) {
      return { ok: false, nonce: '', returnTo: '/tesla' };
    }
    return { ok: true, nonce, returnTo };
  } catch {
    return { ok: false, nonce: '', returnTo: '/tesla' };
  }
}

export function verifyTeslaOAuthState(cookieValue, queryState, secret) {
  const cleanState = String(queryState || '').trim();
  if (!cleanState) return false;
  const parsed = parseTeslaOAuthStateCookie(cookieValue, secret);
  if (!parsed.ok) return false;
  return safeEqualHex(parsed.nonce, cleanState);
}

export function buildLiveOauthAuditSummary({
  vehicleCheckOk = true,
  vehicles = [],
  cachedVehicleData = null,
  cachedDataStatus = null,
  cachedHttpStatus = null,
  nowIso = new Date().toISOString(),
} = {}) {
  const rows = Array.isArray(vehicles) ? vehicles : [];
  const primaryRow = rows.find((v) => isValidTeslaVin(v?.vin)) || rows[0] || null;
  const rawVin = primaryRow?.vin ? String(primaryRow.vin).trim().toUpperCase() : '';
  const maskedVin = isValidTeslaVin(rawVin) ? maskTeslaVin(rawVin) : null;
  const modelYear = decodeVinModelYear(rawVin);
  const rawDisplayName = primaryRow
    ? String(primaryRow.display_name || primaryRow.displayName || 'Tesla Vehicle').trim()
    : null;
  const primaryDisplayName = rawDisplayName
    ? rawDisplayName
      .replace(/\b[A-HJ-NPR-Z0-9]{17}\b/gi, (m) => maskTeslaVin(m) || '***')
      .slice(0, 64)
    : null;
  const primaryVehicleState = primaryRow?.state
    ? String(primaryRow.state).trim().slice(0, 32)
    : null;

  const data = cachedVehicleData?.response && typeof cachedVehicleData.response === 'object'
    ? cachedVehicleData.response
    : (cachedVehicleData && typeof cachedVehicleData === 'object' ? cachedVehicleData : null);
  const chargeState = data?.charge_state && typeof data.charge_state === 'object' ? data.charge_state : {};
  const vehicleState = data?.vehicle_state && typeof data.vehicle_state === 'object' ? data.vehicle_state : {};

  const rawSoc = parseOptionalNumber(chargeState.battery_level, 0, 100);
  const batterySocPct = rawSoc === null ? null : Math.round(rawSoc);
  const rawOdo = parseOptionalNumber(vehicleState.odometer, 0, 2000000);
  const odometerMi = rawOdo === null ? null : Math.round(rawOdo * 10) / 10;

  let fullRatedRangeMi = parseOptionalNumber(
    chargeState.full_rated_range ?? chargeState.rated_range_mi,
    50,
    700,
  );
  if (fullRatedRangeMi !== null) {
    fullRatedRangeMi = Math.round(fullRatedRangeMi * 10) / 10;
  } else if (batterySocPct !== null && batterySocPct >= 5) {
    const currentRange = parseOptionalNumber(
      chargeState.battery_range ?? chargeState.ideal_battery_range,
      1,
      700,
    );
    if (currentRange !== null) {
      const extrapolated = Math.round((currentRange / (batterySocPct / 100)) * 10) / 10;
      if (extrapolated >= 50 && extrapolated <= 700) {
        fullRatedRangeMi = extrapolated;
      }
    }
  }

  let ai4Likely = null;
  let fsdReadinessHint = 'Verify AI4 hardware in Controls > Software to unlock Turo $15/day FSD (Supervised) Extra.';
  if (modelYear !== null && modelYear >= 2024) {
    ai4Likely = true;
    fsdReadinessHint = `AI4 hardware likely (${modelYear}) - eligible for Turo $15/day FSD (Supervised) Extra.`;
  } else if (modelYear === 2023) {
    ai4Likely = null;
    fsdReadinessHint = '2023 build - verify AI4 hardware in Controls > Software for Turo $15/day FSD (Supervised) Extra.';
  } else if (modelYear !== null) {
    ai4Likely = false;
    fsdReadinessHint = `${modelYear} build - confirm FSD computer version before listing Turo $15/day FSD Extra.`;
  }

  const resolvedCachedStatus = cachedDataStatus
    || (batterySocPct !== null || odometerMi !== null || fullRatedRangeMi !== null
      ? 'ok'
      : (rows.length === 0 ? 'no_vehicle' : 'asleep_or_unavailable'));

  return {
    vehicleCheckOk: Boolean(vehicleCheckOk),
    vehicleCount: vehicleCheckOk ? rows.length : 0,
    primaryDisplayName,
    primaryVehicleState,
    maskedVin,
    modelYear,
    batterySocPct,
    odometerMi,
    fullRatedRangeMi,
    ai4Likely,
    fsdReadinessHint,
    virtualKeyPairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL,
    wakesUsed: 0,
    wakeCostUsd: 0,
    cachedDataStatus: String(resolvedCachedStatus).slice(0, 32),
    cachedHttpStatus: Number.isInteger(cachedHttpStatus) ? cachedHttpStatus : null,
    checkedAt: String(nowIso || new Date().toISOString()),
  };
}

function pickSafeAuditSummary(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  return {
    vehicleCheckOk: Boolean(raw.vehicleCheckOk),
    vehicleCount: Math.max(0, Math.min(500, Math.round(Number(raw.vehicleCount) || 0))),
    primaryDisplayName: typeof raw.primaryDisplayName === 'string' && raw.primaryDisplayName.trim()
      ? raw.primaryDisplayName.trim().slice(0, 64)
      : null,
    primaryVehicleState: typeof raw.primaryVehicleState === 'string' && raw.primaryVehicleState.trim()
      ? raw.primaryVehicleState.trim().slice(0, 32)
      : null,
    maskedVin: typeof raw.maskedVin === 'string' && /^\*{3}[A-HJ-NPR-Z0-9]{6}$/.test(raw.maskedVin)
      ? raw.maskedVin
      : null,
    modelYear: parseOptionalNumber(raw.modelYear, 2012, 2035),
    batterySocPct: parseOptionalNumber(raw.batterySocPct, 0, 100),
    odometerMi: parseOptionalNumber(raw.odometerMi, 0, 2000000),
    fullRatedRangeMi: parseOptionalNumber(raw.fullRatedRangeMi, 50, 700),
    ai4Likely: typeof raw.ai4Likely === 'boolean' ? raw.ai4Likely : null,
    fsdReadinessHint: typeof raw.fsdReadinessHint === 'string'
      ? raw.fsdReadinessHint.trim().slice(0, 200)
      : '',
    virtualKeyPairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL,
    wakesUsed: 0,
    wakeCostUsd: 0,
    cachedDataStatus: typeof raw.cachedDataStatus === 'string'
      ? raw.cachedDataStatus.trim().slice(0, 32)
      : 'asleep_or_unavailable',
    cachedHttpStatus: Number.isInteger(raw.cachedHttpStatus) ? raw.cachedHttpStatus : null,
    checkedAt: typeof raw.checkedAt === 'string' ? raw.checkedAt.slice(0, 40) : '',
  };
}

export function signTeslaAuditSession(auditSummary, secret, { nowMs = Date.now(), ttlSeconds = 900 } = {}) {
  const cleanSecret = String(secret || '').trim();
  const safeAudit = pickSafeAuditSummary(auditSummary);
  if (!cleanSecret || !safeAudit) return '';
  const exp = Math.floor(nowMs / 1000) + Math.max(60, Math.min(3600, Math.round(Number(ttlSeconds) || 900)));
  const payloadB64 = Buffer.from(JSON.stringify({ exp, audit: safeAudit }), 'utf8').toString('base64url');
  const mac = crypto.createHmac('sha256', cleanSecret).update(`audit:${payloadB64}`, 'utf8').digest('hex');
  return `${payloadB64}.${mac}`;
}

export function verifyTeslaAuditSession(cookieValue, secret, { nowMs = Date.now() } = {}) {
  const cleanCookie = String(cookieValue || '').trim();
  const cleanSecret = String(secret || '').trim();
  if (!cleanCookie || !cleanSecret) return { ok: false, audit: null };
  const dotIdx = cleanCookie.indexOf('.');
  if (dotIdx <= 0 || cleanCookie.indexOf('.', dotIdx + 1) !== -1) {
    return { ok: false, audit: null };
  }
  const payloadB64 = cleanCookie.slice(0, dotIdx);
  const cookieMac = cleanCookie.slice(dotIdx + 1);
  const expectedMac = crypto.createHmac('sha256', cleanSecret).update(`audit:${payloadB64}`, 'utf8').digest('hex');
  if (!safeEqualHex(cookieMac, expectedMac)) {
    return { ok: false, audit: null };
  }
  try {
    const parsed = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
    if (typeof parsed?.exp !== 'number' || parsed.exp < Math.floor(nowMs / 1000)) {
      return { ok: false, audit: null };
    }
    const safeAudit = pickSafeAuditSummary(parsed.audit);
    if (!safeAudit) return { ok: false, audit: null };
    return { ok: true, audit: safeAudit };
  } catch {
    return { ok: false, audit: null };
  }
}

export async function exchangeTeslaOAuthCode({
  code,
  clientId,
  clientSecret,
  redirectUri = 'https://wristcrew.app/api/tesla/oauth/callback',
  fetchImpl = fetch,
} = {}) {
  const cleanCode = String(code || '').trim();
  const cleanId = String(clientId || '').trim();
  const cleanSecret = String(clientSecret || '').trim();
  if (!cleanCode) {
    return { ok: false, status: 400, error: 'missing_authorization_code' };
  }
  if (!cleanId) {
    return { ok: false, status: 503, error: 'tesla_oauth_not_configured' };
  }
  if (!cleanSecret) {
    return { ok: false, status: 503, error: 'tesla_client_secret_not_configured' };
  }

  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: cleanId,
    client_secret: cleanSecret,
    code: cleanCode,
    redirect_uri: redirectUri,
    audience: TESLA_FLEET_API_BASE,
  });

  let tokenPayload;
  try {
    const tokenRes = await fetchImpl(TESLA_TOKEN_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: form.toString(),
    });
    if (!tokenRes.ok) {
      return { ok: false, status: 502, error: 'token_exchange_failed', upstreamStatus: tokenRes.status };
    }
    tokenPayload = await tokenRes.json();
  } catch {
    return { ok: false, status: 502, error: 'token_exchange_network_error' };
  }

  const accessToken = String(tokenPayload?.access_token || '').trim();
  if (!accessToken) {
    return { ok: false, status: 502, error: 'token_missing_in_response' };
  }

  let vehicleCheckOk = false;
  let vehicleCount = null;
  let vehicles = [];
  let rawRows = [];
  let cachedVehicleData = null;
  let cachedDataStatus = 'asleep_or_unavailable';
  let cachedHttpStatus = null;

  try {
    const vehRes = await fetchImpl(`${TESLA_FLEET_API_BASE}/api/1/vehicles`, {
      method: 'GET',
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
    });
    if (vehRes.ok) {
      const vehJson = await vehRes.json();
      rawRows = Array.isArray(vehJson?.response) ? vehJson.response : [];
      vehicleCheckOk = true;
      vehicleCount = rawRows.length;
      vehicles = rawRows.slice(0, 50).map((v) => ({
        id: String(v.id_s || v.id || ''),
        displayName: String(v.display_name || 'Tesla Vehicle').slice(0, 64),
        state: String(v.state || 'unknown').slice(0, 32),
      }));

      const vinRow = rawRows.find((v) => isValidTeslaVin(v?.vin));
      if (!rawRows.length) {
        cachedDataStatus = 'no_vehicle';
      } else if (vinRow) {
        const primaryVin = String(vinRow.vin).trim().toUpperCase();
        try {
          const cachedRes = await fetchImpl(
            `${TESLA_FLEET_API_BASE}/api/1/vehicles/${encodeURIComponent(primaryVin)}/vehicle_data_cached?endpoints=charge_state;vehicle_state`,
            {
              method: 'GET',
              headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
            },
          );
          cachedHttpStatus = cachedRes.status;
          if (cachedRes.ok) {
            cachedVehicleData = await cachedRes.json();
            cachedDataStatus = 'ok';
          } else {
            cachedDataStatus = 'asleep_or_unavailable';
          }
        } catch {
          cachedDataStatus = 'asleep_or_unavailable';
          cachedHttpStatus = null;
        }
      }
    }
  } catch {
    vehicleCheckOk = false;
    vehicleCount = null;
  }

  const audit = buildLiveOauthAuditSummary({
    vehicleCheckOk,
    vehicles: rawRows,
    cachedVehicleData,
    cachedDataStatus,
    cachedHttpStatus,
  });

  return {
    ok: true,
    status: 200,
    verified: true,
    grantPersisted: false,
    vehicleCheckOk,
    vehicleCount,
    vehicles,
    audit,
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
  const count = Math.max(1, Math.min(1000, Math.round(Number(vehicles) || 1)));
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
  const rawTpmsBar = payload.tire_pressure_bar || {};
  const protoBar = {
    ...(payload.TpmsPressureFl !== undefined ? { fl: payload.TpmsPressureFl } : {}),
    ...(payload.TpmsPressureFr !== undefined ? { fr: payload.TpmsPressureFr } : {}),
    ...(payload.TpmsPressureRl !== undefined ? { rl: payload.TpmsPressureRl } : {}),
    ...(payload.TpmsPressureRr !== undefined ? { rr: payload.TpmsPressureRr } : {}),
  };
  const mergedBar = { ...protoBar, ...rawTpmsBar };
  const tpmsPsi = payload.tire_pressure_psi || payload.tpms || {};
  const pressures = Object.keys(tpmsPsi).length
    ? Object.entries(tpmsPsi)
      .map(([wheel, val]) => [wheel, Number(val)])
      .filter(([, val]) => Number.isFinite(val) && val > 0)
    : Object.entries(mergedBar)
      .map(([wheel, val]) => [wheel, Math.round(Number(val) * BAR_TO_PSI * 10) / 10])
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
    anomalies.push({ code: 'efficiency_drop', severity: 'medium', detail: `High energy consumption (${whPerMile} Wh/mi), inspect tires, alignment, or HVAC` });
  }

  const speedMph = Number(payload.speed_mph ?? payload.speedMph);
  if (Number.isFinite(speedMph) && speedMph > 95) {
    anomalies.push({ code: 'excessive_speed', severity: 'high', detail: `Vehicle speed ${Math.round(speedMph)} mph exceeded 95 mph fleet limit` });
  }
  const outsideGeofence = Boolean(payload.outside_geofence ?? payload.outsideGeofence ?? false);
  if (outsideGeofence) {
    anomalies.push({ code: 'geofence_exit', severity: 'high', detail: 'Vehicle exited configured airport or metro geofence boundary' });
  }

  const turnoverActions = [];
  if (anomalies.some((a) => a.code === 'excessive_speed' || a.code === 'geofence_exit' || a.code === 'low_soc_unplugged')) {
    turnoverActions.push('alert_host_sms_whatsapp');
  }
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

export function buildTuroTurnoverPacket(input = {}) {
  const vehicleName = String(input.vehicleName || 'Model Y Long Range').trim().slice(0, 80);
  const vin = String(input.vin || '5YJYGDEE0RF000001').trim().toUpperCase().slice(0, 32);
  const guestName = String(input.guestName || 'Turo Guest').trim().slice(0, 80);
  const tripId = String(input.tripId || 'TR-2027-0101').trim().slice(0, 48);
  const tripDays = Math.round(clampNumber(input.tripDays, 3, 1, 90));
  const startSocPct = Math.round(clampNumber(input.startSocPct, 85, 0, 100));
  const endSocPct = Math.round(clampNumber(input.endSocPct, 80, 0, 100));
  const superchargingUsd = roundCents(clampNumber(input.superchargingUsd, 0, 0, 5000));
  const superchargingKwh = Math.round(clampNumber(input.superchargingKwh, 0, 0, 5000) * 10) / 10;
  const idleFeeUsd = roundCents(clampNumber(input.idleFeeUsd, 0, 0, 2000));
  const tollUsd = roundCents(clampNumber(input.tollUsd, 0, 0, 2000));
  const includedMilesPerDay = Math.round(clampNumber(input.includedMilesPerDay, DEFAULT_INCLUDED_MILES_PER_DAY, 0, 5000));
  const overageRatePerMileUsd = roundCents(clampNumber(input.overageRatePerMileUsd, DEFAULT_OVERAGE_RATE_PER_MILE_USD, 0, 50));
  const rawStartOdo = parseOptionalNumber(input.startOdometerMi, 0, 2000000);
  const rawEndOdo = parseOptionalNumber(input.endOdometerMi, 0, 2000000);
  const startOdometerMi = rawStartOdo === null ? null : Math.round(rawStartOdo * 10) / 10;
  const endOdometerMi = rawEndOdo === null ? null : Math.round(rawEndOdo * 10) / 10;
  const rawWh = parseOptionalNumber(input.whPerMile, 100, 1500);
  const whPerMile = rawWh === null ? null : Math.round(rawWh);

  const rawTpms = input.tirePressurePsi && typeof input.tirePressurePsi === 'object' ? input.tirePressurePsi : {};
  const tirePressurePsi = {};
  for (const [wheel, val] of Object.entries(rawTpms)) {
    const cleanKey = String(wheel).trim().toLowerCase().slice(0, 8);
    const num = Number(val);
    if (cleanKey && Number.isFinite(num) && num > 0 && num <= 100) {
      tirePressurePsi[cleanKey] = Math.round(num * 10) / 10;
    }
  }

  const parsedReturn = input.returnAtIso ? new Date(String(input.returnAtIso)) : null;
  const returnAtIso = parsedReturn && !Number.isNaN(parsedReturn.getTime()) ? parsedReturn.toISOString() : null;

  const telemetry = evaluateFleetTelemetryAnomaly({
    battery_level: endSocPct,
    plugged_in: Boolean(input.pluggedIn),
    tire_pressure_psi: tirePressurePsi,
    ...(whPerMile !== null ? { wh_per_mile: whPerMile } : {}),
  });

  const matchedRechargeTier = endSocPct < startSocPct - 10
    ? TURO_EV_RECHARGE_TIERS.find((tier) => endSocPct < tier.maxExclusiveSocPct)
    : null;
  const lowReturnBatteryFeeUsd = matchedRechargeTier ? matchedRechargeTier.feeUsd : 0;

  const hasHighAnomaly = telemetry.anomalies.some((anomaly) => anomaly.severity === 'high');
  const readinessState = hasHighAnomaly
    ? TURNOVER_READINESS_STATES.BLOCKED
    : (telemetry.anomalies.length > 0 || endSocPct < 75
      ? TURNOVER_READINESS_STATES.NEEDS_SERVICE
      : TURNOVER_READINESS_STATES.READY);

  let mileage = null;
  let mileageWarning = null;
  let mileageOverageUsd = 0;
  if (startOdometerMi !== null && endOdometerMi !== null) {
    if (endOdometerMi < startOdometerMi) {
      mileageWarning = 'End odometer must be greater than or equal to start odometer.';
    } else {
      const milesDriven = Math.round((endOdometerMi - startOdometerMi) * 10) / 10;
      const includedMiles = tripDays * includedMilesPerDay;
      const overageMiles = Math.round(Math.max(0, milesDriven - includedMiles) * 10) / 10;
      mileageOverageUsd = roundCents(overageMiles * overageRatePerMileUsd);
      mileage = {
        startOdometerMi,
        endOdometerMi,
        milesDriven,
        includedMiles,
        overageMiles,
        overageRatePerMileUsd,
        mileageOverageUsd,
      };
    }
  }

  const turoDeadline = {
    windowHours: TURO_REIMBURSEMENT_WINDOW_HOURS,
    deadlineIso: returnAtIso
      ? new Date(Date.parse(returnAtIso) + TURO_REIMBURSEMENT_WINDOW_HOURS * 3600 * 1000).toISOString()
      : null,
  };

  const totalClaimUsd = roundCents(superchargingUsd + idleFeeUsd + tollUsd + lowReturnBatteryFeeUsd + mileageOverageUsd);
  const reimbursement = {
    superchargingUsd,
    idleFeeUsd,
    tollUsd,
    lowReturnBatteryFeeUsd,
    mileageOverageUsd,
    totalClaimUsd,
  };

  const virtualKey = {
    action: 'revoke_guest_virtual_key',
    scheduleWindow: 'Revoke at trip end + 15 min grace',
    wakeRequired: false,
    estimatedApiCostUsd: FLEET_API_PRICING.commandUsd,
    pairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL,
  };

  const chargeText = superchargingKwh > 0
    ? `$${superchargingUsd.toFixed(2)} (${superchargingKwh} kWh)`
    : `$${superchargingUsd.toFixed(2)}`;
  const itemizedParts = [`Supercharging ${chargeText}`];
  if (idleFeeUsd > 0) itemizedParts.push(`idle/congestion fee $${idleFeeUsd.toFixed(2)}`);
  itemizedParts.push(`tolls $${tollUsd.toFixed(2)}`);
  itemizedParts.push(`EV recharge fee $${lowReturnBatteryFeeUsd.toFixed(2)}`);
  if (mileage && mileageOverageUsd > 0) {
    itemizedParts.push(`mileage overage $${mileageOverageUsd.toFixed(2)} (${mileage.overageMiles} mi over ${mileage.includedMiles} mi included at $${mileage.overageRatePerMileUsd.toFixed(2)}/mi)`);
  }
  const lastItemized = itemizedParts.pop();
  const itemizedSentence = `${itemizedParts.join(', ')}, and ${lastItemized}`;

  const summaryLines = [
    `Turo trip ${tripId} (${tripDays} ${tripDays === 1 ? 'day' : 'days'}) for ${vehicleName}, VIN ${vin}, guest ${guestName}.`,
    `Battery moved from ${startSocPct}% at start to ${endSocPct}% at return${returnAtIso ? ` on ${returnAtIso}` : ''}.`,
    `Itemized charges include ${itemizedSentence}.`,
    `Total reimbursement claim is $${totalClaimUsd.toFixed(2)}.`,
    `Vehicle status is ${TURNOVER_READINESS_LABELS[readinessState]}, and guest virtual key access revokes at trip end plus 15 min grace.`,
  ];
  if (mileage) {
    summaryLines.push(`Odometer moved from ${mileage.startOdometerMi} mi to ${mileage.endOdometerMi} mi (${mileage.milesDriven} mi driven vs ${mileage.includedMiles} mi included).`);
  }
  if (turoDeadline.deadlineIso) {
    summaryLines.push(`Submit reimbursement in Turo within ${TURO_REIMBURSEMENT_WINDOW_HOURS} hours (by ${turoDeadline.deadlineIso}).`);
  }
  if (telemetry.anomalies.length > 0) {
    const flags = telemetry.anomalies.map((anomaly) => `${anomaly.detail} (${anomaly.severity})`).join('; ');
    summaryLines.push(`Inspection alerts: ${flags}.`);
  }
  const turoClaimSummary = summaryLines.join('\n');

  const claimItems = [];
  if (superchargingUsd > 0) claimItems.push(`Supercharging ($${superchargingUsd.toFixed(2)})`);
  if (idleFeeUsd > 0) claimItems.push(`Supercharger idle fee ($${idleFeeUsd.toFixed(2)})`);
  if (tollUsd > 0) claimItems.push(`tolls ($${tollUsd.toFixed(2)})`);
  if (lowReturnBatteryFeeUsd > 0) claimItems.push(`EV recharge fee ($${lowReturnBatteryFeeUsd.toFixed(2)})`);
  if (mileageOverageUsd > 0) claimItems.push(`mileage overage ($${mileageOverageUsd.toFixed(2)})`);

  const guestMessage = totalClaimUsd > 0
    ? `Hi ${guestName}, thanks for returning the ${vehicleName} for trip ${tripId}. Your Tesla digital key access is set to end after the 15 min return window. Here is the itemized post-trip reimbursement summary for $${totalClaimUsd.toFixed(2)} covering ${claimItems.join(', ')} (pending submission in Turo). Safe travels.`
    : `Hi ${guestName}, thanks for returning the ${vehicleName} for trip ${tripId} at ${endSocPct}% battery with no extra charging or toll balances. Your Tesla digital key access is set to end after the 15 min return window. Safe travels.`;

  const csvRow = [
    tripId,
    vehicleName,
    vin,
    guestName,
    reimbursement.superchargingUsd.toFixed(2),
    reimbursement.idleFeeUsd.toFixed(2),
    reimbursement.tollUsd.toFixed(2),
    reimbursement.lowReturnBatteryFeeUsd.toFixed(2),
    reimbursement.mileageOverageUsd.toFixed(2),
    reimbursement.totalClaimUsd.toFixed(2),
    String(endSocPct),
    readinessState,
  ].map(escapeCsvCell).join(',');

  return {
    ok: true,
    vehicle: {
      name: vehicleName,
      vin,
      startSocPct,
      endSocPct,
      whPerMile,
      tirePressurePsi,
    },
    trip: {
      tripId,
      guestName,
      tripDays,
      returnAtIso,
    },
    readinessState,
    anomalies: telemetry.anomalies,
    anomalyCount: telemetry.anomalies.length,
    mileage,
    mileageWarning,
    turoDeadline,
    reimbursement,
    virtualKey,
    turoClaimSummary,
    guestMessage,
    csvHeader: TURO_TURNOVER_CSV_HEADER,
    csvRow,
  };
}

export function evaluateFleetExpansionEconomics(input = {}) {
  const vehicles = Math.round(clampNumber(input.vehicles, 5, 1, 500));
  const tripsPerCarPerMonth = clampNumber(input.tripsPerCarPerMonth, 6, 0, 30);
  const missedReimbursementPerTripUsd = clampNumber(input.missedReimbursementPerTripUsd, 14, 0, 500);
  const hoursSavedPerCarPerMonth = clampNumber(input.hoursSavedPerCarPerMonth, 3.5, 0, 100);
  const operatorHourlyRateUsd = clampNumber(input.operatorHourlyRateUsd, 35, 0, 500);
  const purchasePriceUsd = roundCents(clampNumber(input.purchasePriceUsd, 42990, 0, 500000));
  const dealerFeesUsd = roundCents(clampNumber(input.dealerFeesUsd, 1195, 0, 25000));
  const tradeInUsd = roundCents(clampNumber(input.tradeInUsd, 16500, 0, 500000));
  const thirdPartyOfferUsd = roundCents(clampNumber(input.thirdPartyOfferUsd, 18000, 0, 500000));
  const taxYear = Math.round(clampNumber(input.taxYear, 2027, 2024, 2035));
  const monthlyRentalGrossPerCarUsd = roundCents(clampNumber(input.monthlyRentalGrossPerCarUsd, 1650, 0, 20000));
  const monthlyInsurancePerCarUsd = roundCents(clampNumber(input.monthlyInsurancePerCarUsd, 220, 0, 5000));
  const monthlyLoanOrLeasePerCarUsd = roundCents(clampNumber(input.monthlyLoanOrLeasePerCarUsd, 620, 0, 10000));
  const monthlyChargingAndMaintenanceUsd = roundCents(clampNumber(input.monthlyChargingAndMaintenanceUsd, 160, 0, 5000));

  const zeroWake = estimateFleetApiMonthlyCost({ vehicles });
  const naivePolling = estimateFleetApiMonthlyCost({
    vehicles,
    signalsPerVehiclePerDay: NAIVE_POLLING_BASELINE.signalsPerVehiclePerDay,
    commandsPerVehiclePerDay: NAIVE_POLLING_BASELINE.commandsPerVehiclePerDay,
    wakesPerVehiclePerDay: NAIVE_POLLING_BASELINE.wakesPerVehiclePerDay,
  });

  const monthlyPollingWasteAvoidedUsd = roundCents(
    naivePolling.monthlyCostBreakdownUsd.netApi - zeroWake.monthlyCostBreakdownUsd.netApi,
  );
  const monthlyGrossPollingWasteAvoidedUsd = roundCents(
    naivePolling.monthlyCostBreakdownUsd.grossApi - zeroWake.monthlyCostBreakdownUsd.grossApi,
  );

  const taxWithoutTrade = computeFloridaBrowardTax(purchasePriceUsd + dealerFeesUsd, taxYear);
  const taxWithTrade = computeFloridaBrowardTax(purchasePriceUsd + dealerFeesUsd - tradeInUsd, taxYear);
  const tradeTaxSavingsUsd = roundCents(Math.max(0, taxWithoutTrade.totalTaxUsd - taxWithTrade.totalTaxUsd));
  const thirdPartyBreakEvenUsd = roundCents(tradeInUsd + tradeTaxSavingsUsd);
  const bestDispositionRoute = thirdPartyOfferUsd > thirdPartyBreakEvenUsd ? 'third_party_sale' : 'dealer_trade_in';

  const wristcrewMonthlyFeeUsd = roundCents(vehicles * FLEET_API_PRICING.pilotTargetPerVehicleUsd);
  const monthlyRecoveredLeakageUsd = roundCents(vehicles * tripsPerCarPerMonth * missedReimbursementPerTripUsd);
  const monthlyLaborSavedUsd = roundCents(vehicles * hoursSavedPerCarPerMonth * operatorHourlyRateUsd);
  const totalMonthlyValueUsd = roundCents(
    monthlyRecoveredLeakageUsd + monthlyLaborSavedUsd + monthlyPollingWasteAvoidedUsd,
  );
  const netMonthlyRoiUsd = roundCents(totalMonthlyValueUsd - wristcrewMonthlyFeeUsd);
  const paybackDays = totalMonthlyValueUsd > 0
    ? Math.round(((wristcrewMonthlyFeeUsd / totalMonthlyValueUsd) * 30) * 10) / 10
    : null;

  const monthlyGrossRevenueUsd = roundCents(vehicles * monthlyRentalGrossPerCarUsd);
  const perCarBaseCostsUsd = monthlyInsurancePerCarUsd + monthlyLoanOrLeasePerCarUsd + monthlyChargingAndMaintenanceUsd;
  const monthlyOperatingCostsUsd = roundCents(
    vehicles * perCarBaseCostsUsd + wristcrewMonthlyFeeUsd + zeroWake.monthlyCostBreakdownUsd.netApi,
  );
  const monthlyNetProfitUsd = roundCents(monthlyGrossRevenueUsd - monthlyOperatingCostsUsd);
  const perCarMonthlyNetProfitUsd = roundCents(monthlyNetProfitUsd / vehicles);
  const fsdExtraPerTripUsd = Math.min(150, 15 * 4);
  const monthlyFsdExtraUpliftUsd = roundCents(vehicles * Math.min(tripsPerCarPerMonth, 2) * fsdExtraPerTripUsd);
  const directRepeatShare = 0.25;
  const avgMarketplaceCommission = 0.15;
  const monthlyDirectCommissionSavedUsd = roundCents(monthlyGrossRevenueUsd * directRepeatShare * avgMarketplaceCommission);

  return {
    ok: true,
    vehicles,
    assumptions: {
      tripsPerCarPerMonth,
      missedReimbursementPerTripUsd,
      hoursSavedPerCarPerMonth,
      operatorHourlyRateUsd,
      monthlyRentalGrossPerCarUsd,
      monthlyInsurancePerCarUsd,
      monthlyLoanOrLeasePerCarUsd,
      monthlyChargingAndMaintenanceUsd,
    },
    telemetryComparison: {
      zeroWake: zeroWake.monthlyCostBreakdownUsd,
      naivePolling: naivePolling.monthlyCostBreakdownUsd,
      monthlyNetSavingsUsd: monthlyPollingWasteAvoidedUsd,
      monthlyGrossSavingsUsd: monthlyGrossPollingWasteAvoidedUsd,
    },
    floridaTax: {
      taxYear,
      purchasePriceUsd,
      dealerFeesUsd,
      tradeInUsd,
      thirdPartyOfferUsd,
      withTradeIn: taxWithTrade,
      withoutTradeIn: taxWithoutTrade,
      tradeTaxSavingsUsd,
      thirdPartyBreakEvenUsd,
      bestDispositionRoute,
      dispositionAdvantageUsd: roundCents(Math.abs(thirdPartyOfferUsd - thirdPartyBreakEvenUsd)),
    },
    roi: {
      wristcrewMonthlyFeeUsd,
      monthlyRecoveredLeakageUsd,
      monthlyLaborSavedUsd,
      monthlyPollingWasteAvoidedUsd,
      monthlyFsdExtraUpliftUsd,
      monthlyDirectCommissionSavedUsd,
      totalMonthlyValueUsd,
      netMonthlyRoiUsd,
      paybackDays,
    },
    fleetProfit: {
      monthlyGrossRevenueUsd,
      monthlyOperatingCostsUsd,
      monthlyNetProfitUsd,
      perCarMonthlyNetProfitUsd,
    },
  };
}

function sanitizeSingleLineText(raw, fallback, maxLen = 80) {
  const cleaned = String(raw ?? '').replace(/[\r\n]+/g, ' ').trim().slice(0, maxLen);
  return cleaned || fallback;
}

function nextFridayIso(now = new Date()) {
  const day = now.getUTCDay();
  const daysUntilFriday = (5 - day + 7) % 7;
  const target = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() + daysUntilFriday));
  return target.toISOString().slice(0, 10);
}

export function buildRideshareFleetAudit(input = {}) {
  const safeInput = input && typeof input === 'object' ? input : {};
  const fleetSize = Math.round(clampNumber(safeInput.fleetSize, 30, 1, 1000));
  const weeklyRentUsd = roundCents(clampNumber(safeInput.weeklyRentUsd, 450, 0, 5000));
  const avgWeeklySuperchargingUsd = roundCents(clampNumber(safeInput.avgWeeklySuperchargingUsd, 145, 0, 1000));
  const avgWeeklyTollsUsd = roundCents(clampNumber(safeInput.avgWeeklyTollsUsd, 45, 0, 500));
  const latePaymentPct = roundCents(clampNumber(safeInput.latePaymentPct, 8, 0, 50));
  const companyName = sanitizeSingleLineText(safeInput.companyName, 'Your Rideshare Fleet', 80);
  const market = sanitizeSingleLineText(safeInput.market, 'LAS / CHI / ATL / MIA', 80);

  const weeklySuperchargingVolumeUsd = roundCents(fleetSize * avgWeeklySuperchargingUsd);
  const weeklyTollsVolumeUsd = roundCents(fleetSize * avgWeeklyTollsUsd);
  const weeklyRentVolumeUsd = roundCents(fleetSize * weeklyRentUsd);

  const monthlySuperchargingVolumeUsd = roundCents(fleetSize * avgWeeklySuperchargingUsd * RIDESHARE_WEEKS_PER_MONTH);
  const monthlyTollsVolumeUsd = roundCents(fleetSize * avgWeeklyTollsUsd * RIDESHARE_WEEKS_PER_MONTH);
  const uncollectedPassThroughMonthlyUsd = roundCents(
    (monthlySuperchargingVolumeUsd + monthlyTollsVolumeUsd) * (latePaymentPct / 100),
  );
  const adminHoursSavedMonthly = roundCents(fleetSize * RIDESHARE_ADMIN_HOURS_SAVED_PER_CAR_MONTH);
  const adminSavingsMonthlyUsd = roundCents(adminHoursSavedMonthly * RIDESHARE_OPERATOR_HOURLY_RATE_USD);
  const estimatedMonthlyLeakagePreventedUsd = roundCents(
    uncollectedPassThroughMonthlyUsd + adminSavingsMonthlyUsd,
  );

  const zeroWake = estimateFleetApiMonthlyCost({ vehicles: fleetSize });
  const naivePolling = estimateFleetApiMonthlyCost({
    vehicles: fleetSize,
    signalsPerVehiclePerDay: NAIVE_POLLING_BASELINE.signalsPerVehiclePerDay,
    commandsPerVehiclePerDay: NAIVE_POLLING_BASELINE.commandsPerVehiclePerDay,
    wakesPerVehiclePerDay: NAIVE_POLLING_BASELINE.wakesPerVehiclePerDay,
  });
  const teslaApiZeroWakeNetMonthlyUsd = zeroWake.monthlyCostBreakdownUsd.netApi;
  const teslaApiNaivePollingNetMonthlyUsd = naivePolling.monthlyCostBreakdownUsd.netApi;
  const teslaApiMonthlySavingsUsd = roundCents(
    teslaApiNaivePollingNetMonthlyUsd - teslaApiZeroWakeNetMonthlyUsd,
  );

  const isPerCarTier = fleetSize < RIDESHARE_RETAINER_THRESHOLD_CARS;
  const retainerMonthlyUsd = isPerCarTier
    ? roundCents(fleetSize * FLEET_API_PRICING.pilotTargetPerVehicleUsd)
    : RIDESHARE_FLAT_RETAINER_MONTHLY_USD;
  const recommendedOffer = {
    tier: isPerCarTier ? 'fleet_pilot_per_car' : 'commercial_white_label_retainer',
    billingModel: isPerCarTier ? 'per_car' : 'flat_retainer',
    setupUsd: RIDESHARE_COMMERCIAL_SETUP_USD,
    sprintSetupUsd: 499,
    perCarMonthlyUsd: FLEET_API_PRICING.pilotTargetPerVehicleUsd,
    retainerMonthlyUsd,
    guarantee: '48-Hour 100% ROI Guarantee',
    summary: isPerCarTier
      ? `$29/car/mo ($${retainerMonthlyUsd.toFixed(0)}/mo for ${fleetSize} ${fleetSize === 1 ? 'car' : 'cars'}) + optional $499 48h Setup Sprint or $1,500 White-Label Commercial Deployment`
      : `$1,500 White-Label Commercial Deployment + $499/mo flat fleet retainer for ${fleetSize} cars`,
  };

  const settlementDate = nextFridayIso();
  const sampleCount = Math.min(fleetSize, RIDESHARE_SAMPLE_DRIVERS.length);
  const multipliers = RIDESHARE_SAMPLE_MULTIPLIERS[sampleCount];
  const delinquentSlots = latePaymentPct <= 0
    ? 0
    : sampleCount === 1
      ? (latePaymentPct >= 50 ? 1 : 0)
      : Math.min(sampleCount, Math.max(1, Math.round(sampleCount * (latePaymentPct / 100))));

  const sampleDrivers = [];
  const fridayAchCsvRows = [];
  for (let i = 0; i < sampleCount; i += 1) {
    const driver = RIDESHARE_SAMPLE_DRIVERS[i];
    const mult = multipliers[i];
    const rent = weeklyRentUsd;
    const supercharging = roundCents(avgWeeklySuperchargingUsd * mult);
    const tolls = roundCents(avgWeeklyTollsUsd * mult);
    const totalDebit = roundCents(rent + supercharging + tolls);
    const isDelinquent = delinquentSlots > 0 && i >= sampleCount - delinquentSlots;
    const paymentStatus = isDelinquent ? 'past_due_ach_retry' : 'scheduled_friday_ach';
    const lockoutAction = isDelinquent ? 'speed_limit_55_pin_to_drive_armed' : 'none';

    sampleDrivers.push({
      settlementDate,
      driverId: driver.id,
      driverName: driver.name,
      vehicleVin: driver.vin,
      weeklyRentUsd: rent,
      superchargingUsd: supercharging,
      tollsUsd: tolls,
      totalAchDebitUsd: totalDebit,
      paymentStatus,
      lockoutAction,
    });

    fridayAchCsvRows.push([
      settlementDate,
      companyName,
      market,
      driver.id,
      driver.name,
      driver.vin,
      rent.toFixed(2),
      supercharging.toFixed(2),
      tolls.toFixed(2),
      totalDebit.toFixed(2),
      paymentStatus,
      lockoutAction,
    ].map(escapeCsvCell).join(','));
  }

  return {
    ok: true,
    inputs: {
      fleetSize,
      weeklyRentUsd,
      avgWeeklySuperchargingUsd,
      avgWeeklyTollsUsd,
      latePaymentPct,
      companyName,
      market,
    },
    weeklySuperchargingVolumeUsd,
    weeklyTollsVolumeUsd,
    weeklyRentVolumeUsd,
    monthlySuperchargingVolumeUsd,
    monthlyTollsVolumeUsd,
    estimatedMonthlyLeakagePreventedUsd,
    leakageBreakdown: {
      uncollectedPassThroughMonthlyUsd,
      adminHoursSavedMonthly,
      operatorHourlyRateUsd: RIDESHARE_OPERATOR_HOURLY_RATE_USD,
      adminSavingsMonthlyUsd,
    },
    teslaApiZeroWakeNetMonthlyUsd,
    teslaApiNaivePollingNetMonthlyUsd,
    teslaApiMonthlySavingsUsd,
    teslaApiUnitRatesUsd: FLEET_API_PRICING,
    recommendedOffer,
    settlementDate,
    sampleDrivers,
    fridayAchCsvHeader: FRIDAY_ACH_CSV_HEADER,
    fridayAchCsvRows,
  };
}

function buildGuestEscalationAnswer({ isLowBattery, batterySocPct, vehicleName, status, receipt }) {
  const baseLead = isLowBattery
    ? `Your ${vehicleName} is at ${batterySocPct}% battery. Navigate immediately to the nearest Supercharger via the lightning icon on screen, or pull over safely.`
    : 'Pull over to a safe location first and dial 911 for any medical or traffic emergency. Contact Roadside Assistance inside the Turo app.';
  if (status === 'confirmed' && receipt && receipt.receiptId) {
    return `${baseLead} Host alert CONFIRMED (receipt ${receipt.receiptId} via ${receipt.channel || 'webhook'}).`;
  }
  if (status === 'rejected') {
    return `${baseLead} Host notification FAILED / UNCONFIRMED (delivery rejected; no receipt). Message your host directly inside the Turo app right now.`;
  }
  return `${baseLead} Host notification is UNCONFIRMED (no delivery receipt). Message your host directly inside the Turo app right now.`;
}

export function evaluateGuestConciergeQuestion(input = {}) {
  const question = String(input.question || '').trim().slice(0, 400);
  const vehicleName = String(input.vehicleName || 'Tesla Model Y').trim().slice(0, 80);
  const airport = String(input.airport || 'MIA / FLL').trim().slice(0, 60);
  const batterySocPct = Math.round(clampNumber(input.batterySocPct, 78, 0, 100));
  const defaultReturnSoc = Math.max(0, batterySocPct - 10);
  const hasReturnSoc = input.returnSocPct !== undefined && input.returnSocPct !== null && String(input.returnSocPct).trim() !== '';
  const returnSocPct = hasReturnSoc
    ? Math.round(clampNumber(input.returnSocPct, defaultReturnSoc, 0, 100))
    : defaultReturnSoc;
  const hasMiles = input.milesPerDay !== undefined && input.milesPerDay !== null && String(input.milesPerDay).trim() !== '';
  const milesPerDay = hasMiles
    ? Math.round(clampNumber(input.milesPerDay, 200, 0, 5000))
    : 200;
  const fsdEnabled = Boolean(input.fsdEnabled);
  const q = question.toLowerCase();

  let category = 'general_guidance';
  let escalateToHost = false;
  let escalationReason = null;
  let hostNotified = false;
  let escalationStatus = 'none';
  let escalationReceipt = null;
  let answer = `For your ${vehicleName} (${batterySocPct}% battery, ${airport}), tap the touchscreen Controls menu for mirrors, wipers, and charging, or use the Tesla app to lock and unlock. Reply here if you need live help.`;

  if (/\b(accident|crash|hit|collision|tow|towing|flat|puncture|blowout|airbag|injured|911|police|stranded|dead battery)\b/.test(q) || batterySocPct < 15) {
    category = 'emergency_or_low_battery';
    escalateToHost = true;
    const isLowBattery = batterySocPct < 15;
    escalationReason = isLowBattery
      ? `Critical battery (${batterySocPct}% SOC) or roadside incident requires host attention`
      : 'Safety, accident, or roadside issue detected';
    escalationStatus = 'unconfirmed';
    answer = buildGuestEscalationAnswer({ isLowBattery, batterySocPct, vehicleName, status: 'unconfirmed', receipt: null });
  } else if (/\b(return(?:ing)?|drop|toll|sunpass|mile|mileage|overage|recharge fee)\b/.test(q)) {
    category = 'return_and_billing';
    answer = `Return the ${vehicleName} to your assigned ${airport} pickup zone at or above ${returnSocPct}% charge (within 10% of your starting charge) to avoid EV recharge fees. Included mileage is ${milesPerDay} mi/day. Supercharging and SunPass tolls post automatically and are itemized within Turo's 72-hour reimbursement window.`;
  } else if (/\b(charg(?:e|ed|es|ing)|charger|chargers|supercharg(?:e|ed|er|ers|ing)|plug(?:ged|ging|s)?|port|kwh|idle|cable|adapter)\b/.test(q)) {
    category = 'charging_and_supercharging';
    answer = `Press the Supercharger handle button near the rear-left taillight or tap the lightning icon on screen to open the charge port. At ${batterySocPct}% battery, tap the map lightning icon near ${airport} to precondition and navigate to the nearest Supercharger. Move the car within 5 minutes after charging finishes to avoid Tesla idle fees.`;
  } else if (/\b(key|unlock|lock|bluetooth|phone|door|card|pin|access)\b/.test(q)) {
    category = 'virtual_key_and_access';
    answer = `Ask your host to send a Tesla driver invite in the Tesla app, keep Bluetooth turned on, and keep the official Tesla app open in the background. If the ${vehicleName} does not unlock on walk-up, toggle Bluetooth off and on or tap Unlock inside the Tesla app.`;
  } else if (/\b(fsd|autopilot|self[- ]driving|navigate on autopilot|supervised)\b/.test(q)) {
    category = 'fsd_supervised';
    answer = fsdEnabled
      ? `Full Self-Driving (Supervised) is enabled on this ${vehicleName}. Keep your hands ready and eyes on the road at all times, enter your destination on the touchscreen, and press the right scroll wheel or stalk once to engage.`
      : `Standard Autopilot / Traffic-Aware Cruise Control is available on highway stretches. Confirm inside your booking whether the Turo \$15/day Full Self-Driving (Supervised) Extra is active on this vehicle.`;
  } else if (/\b(garage|airport|park|battery)\b/.test(q)) {
    category = 'return_and_billing';
    answer = `Return the ${vehicleName} to your assigned ${airport} pickup zone at or above ${returnSocPct}% charge (within 10% of your starting charge) to avoid EV recharge fees. Included mileage is ${milesPerDay} mi/day. Supercharging and SunPass tolls post automatically and are itemized within Turo's 72-hour reimbursement window.`;
  }

  return {
    ok: true,
    category,
    escalateToHost,
    hostNotified,
    escalationStatus,
    escalationReceipt,
    escalationReason,
    vehicleContext: { vehicleName, airport, batterySocPct, returnSocPct, milesPerDay, fsdEnabled },
    answer,
    respondedAt: new Date().toISOString(),
  };
}

export async function dispatchGuestConciergeEscalation(reply, input = {}, { notifier = null, timeoutMs = 4000 } = {}) {
  if (!reply || !reply.escalateToHost) return reply;
  const escalationId = crypto.randomUUID();
  const ctx = reply.vehicleContext || {};
  const isLowBattery = Number(ctx.batterySocPct) < 15;
  if (typeof notifier !== 'function') {
    return {
      ...reply,
      hostNotified: false,
      escalationStatus: 'unconfirmed',
      escalationReceipt: null,
      answer: buildGuestEscalationAnswer({
        isLowBattery,
        batterySocPct: ctx.batterySocPct,
        vehicleName: ctx.vehicleName || 'Tesla Model Y',
        status: 'unconfirmed',
        receipt: null,
      }),
    };
  }
  const deadlineMs = Math.max(10, Math.min(30000, Number(timeoutMs) || 4000));
  let timerId = null;
  let timedOut = false;
  try {
    const notifierPromise = Promise.resolve().then(() => notifier({
      escalationId,
      question: String(input.question || '').trim().slice(0, 400),
      reason: reply.escalationReason,
      vehicleName: ctx.vehicleName,
      airport: ctx.airport,
      batterySocPct: ctx.batterySocPct,
    }));
    notifierPromise.catch(() => {});
    const timeoutPromise = new Promise((_, reject) => {
      timerId = setTimeout(() => {
        timedOut = true;
        reject(new Error('escalation_notifier_timeout'));
      }, deadlineMs);
    });
    const res = await Promise.race([notifierPromise, timeoutPromise]);
    const receiptId = res && typeof res.receiptId === 'string' ? res.receiptId.trim() : '';
    const idMatches = Boolean(res && typeof res.escalationId === 'string' && res.escalationId === escalationId);
    if (res && res.ok === true && receiptId && idMatches) {
      const confirmedReceipt = {
        status: 'confirmed',
        escalationId,
        receiptId,
        channel: String(res.channel || 'webhook').trim() || 'webhook',
        deliveredAt: String(res.deliveredAt || new Date().toISOString()),
      };
      return {
        ...reply,
        hostNotified: true,
        escalationStatus: 'confirmed',
        escalationReceipt: confirmedReceipt,
        answer: buildGuestEscalationAnswer({
          isLowBattery,
          batterySocPct: ctx.batterySocPct,
          vehicleName: ctx.vehicleName || 'Tesla Model Y',
          status: 'confirmed',
          receipt: confirmedReceipt,
        }),
      };
    }
    const rejectedReceipt = {
      status: 'rejected',
      escalationId,
      receiptId: null,
      channel: res && res.channel ? String(res.channel) : null,
      error: (res && res.error) ? String(res.error) : 'unmatched_or_rejected_receipt',
    };
    return {
      ...reply,
      hostNotified: false,
      escalationStatus: 'rejected',
      escalationReceipt: rejectedReceipt,
      answer: buildGuestEscalationAnswer({
        isLowBattery,
        batterySocPct: ctx.batterySocPct,
        vehicleName: ctx.vehicleName || 'Tesla Model Y',
        status: 'rejected',
        receipt: rejectedReceipt,
      }),
    };
  } catch (err) {
    if (timedOut) {
      return {
        ...reply,
        hostNotified: false,
        escalationStatus: 'unconfirmed',
        escalationReceipt: null,
        answer: buildGuestEscalationAnswer({
          isLowBattery,
          batterySocPct: ctx.batterySocPct,
          vehicleName: ctx.vehicleName || 'Tesla Model Y',
          status: 'unconfirmed',
          receipt: null,
        }),
      };
    }
    const rejectedReceipt = {
      status: 'rejected',
      escalationId,
      receiptId: null,
      channel: null,
      error: err && err.message ? String(err.message) : 'notifier_error',
    };
    return {
      ...reply,
      hostNotified: false,
      escalationStatus: 'rejected',
      escalationReceipt: rejectedReceipt,
      answer: buildGuestEscalationAnswer({
        isLowBattery,
        batterySocPct: ctx.batterySocPct,
        vehicleName: ctx.vehicleName || 'Tesla Model Y',
        status: 'rejected',
        receipt: rejectedReceipt,
      }),
    };
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

export function evaluateUsedTeslaAppraisal(input = {}) {
  const vin = String(input.vin || '7SAYGDEE4RF412088').trim().toUpperCase().slice(0, 32);
  const modelYear = Math.round(clampNumber(input.modelYear, 2024, 2016, 2027));
  const modelTrim = String(input.modelTrim || 'Model Y Long Range AWD').trim().slice(0, 80);
  const odometerMi = Math.round(clampNumber(input.odometerMi, 28500, 0, 500000));
  const ratedRangeNewMi = Math.round(clampNumber(input.ratedRangeNewMi, 310, 150, 500));
  const currentFullRangeMi = Math.round(clampNumber(input.currentFullRangeMi, 288, 80, 500));
  const fastChargePct = Math.round(clampNumber(input.fastChargePct, 34, 0, 100));
  const fsdPackage = String(input.fsdPackage || 'subscription_ready').trim().slice(0, 40);
  const askingPriceUsd = roundCents(clampNumber(input.askingPriceUsd, 34500, 5000, 250000));
  const tradeInUsd = roundCents(clampNumber(input.tradeInUsd, 16500, 0, 250000));
  const taxYear = Math.round(clampNumber(input.taxYear, 2027, 2024, 2035));

  const batterySohPct = Math.min(100, Math.round((currentFullRangeMi / ratedRangeNewMi) * 1000) / 10);
  const degradationPct = Math.round(Math.max(0, 100 - batterySohPct) * 10) / 10;
  const isLongRangeOrPerf = /long range|performance|plaid|cybertruck|model s|model x/i.test(modelTrim);
  const warrantyMaxMiles = /model s|model x|cybertruck/i.test(modelTrim) ? 150000 : (isLongRangeOrPerf ? 120000 : 100000);
  const warrantyEndYear = modelYear + 8;
  const remainingWarrantyMiles = Math.max(0, warrantyMaxMiles - odometerMi);
  const remainingWarrantyYears = Math.max(0, warrantyEndYear - 2027);
  const batteryWarrantyActive = remainingWarrantyMiles > 0 && remainingWarrantyYears > 0;
  const ai4HardwareLikely = modelYear >= 2024;
  const turoFsdExtraEligible = ai4HardwareLikely && fsdPackage !== 'none';

  const riskFlags = [];
  if (batterySohPct < 85) {
    riskFlags.push({ severity: 'high', code: 'elevated_degradation', detail: `Estimated SoH ${batterySohPct}% (${degradationPct}% degradation vs ${ratedRangeNewMi} mi new)` });
  }
  if (fastChargePct > 65) {
    riskFlags.push({ severity: 'medium', code: 'heavy_supercharging_history', detail: `${fastChargePct}% DC fast-charge ratio increases pack thermal wear` });
  }
  if (!batteryWarrantyActive) {
    riskFlags.push({ severity: 'high', code: 'battery_warranty_expired', detail: `Exceeded 8-year / ${warrantyMaxMiles.toLocaleString('en-US')} mi factory battery warranty` });
  }

  const grade = batterySohPct >= 92 && riskFlags.length === 0
    ? 'A (Front-Line Retail Ready)'
    : (batterySohPct >= 86 && !riskFlags.some((f) => f.severity === 'high') ? 'B (Retail Ready With Disclosure)' : 'C (Wholesale / Recondition Adjust)');

  const taxWithTrade = computeFloridaBrowardTax(askingPriceUsd - tradeInUsd, taxYear);
  const taxWithoutTrade = computeFloridaBrowardTax(askingPriceUsd, taxYear);
  const tradeTaxSavingsUsd = roundCents(Math.max(0, taxWithoutTrade.totalTaxUsd - taxWithTrade.totalTaxUsd));

  return {
    ok: true,
    vehicle: { vin, modelYear, modelTrim, odometerMi, ai4HardwareLikely, fsdPackage, turoFsdExtraEligible },
    batteryHealth: {
      ratedRangeNewMi,
      currentFullRangeMi,
      estimatedSohPct: batterySohPct,
      degradationPct,
      fastChargePct,
      grade,
    },
    warranty: {
      active: batteryWarrantyActive,
      maxMiles: warrantyMaxMiles,
      remainingMiles: remainingWarrantyMiles,
      expiresYear: warrantyEndYear,
      remainingYears: remainingWarrantyYears,
    },
    floridaTax: {
      taxYear,
      askingPriceUsd,
      tradeInUsd,
      taxWithTradeUsd: taxWithTrade.totalTaxUsd,
      taxWithoutTradeUsd: taxWithoutTrade.totalTaxUsd,
      tradeTaxSavingsUsd,
    },
    riskFlags,
    oauthReadOnlyNote: 'Connect customer Tesla via read-only OAuth 2.0 (vehicle_device_data + service_history) to pull cached odometer and pack metrics with zero wake fees.',
    generatedAt: new Date().toISOString(),
  };
}

export async function fetchZeroWakeCachedSnapshot({ vin, authorizationHeader, fetchImpl = fetch } = {}) {
  const cleanVin = String(vin || '').trim().toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{11,17}$/.test(cleanVin)) {
    return { ok: false, status: 400, error: 'invalid_vin' };
  }
  const auth = String(authorizationHeader || '').trim();
  if (!/^Bearer\s+\S{10,}$/i.test(auth)) {
    return { ok: false, status: 401, error: 'bearer_token_required', pairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL };
  }
  const url = `${TESLA_FLEET_API_BASE}/api/1/vehicles/${encodeURIComponent(cleanVin)}/vehicle_data_cached?endpoints=charge_state%3Bdrive_state%3Bvehicle_state`;
  try {
    const resp = await fetchImpl(url, {
      method: 'GET',
      headers: { Authorization: auth, Accept: 'application/json' },
    });
    if (!resp.ok) {
      return { ok: false, status: resp.status, error: 'tesla_cached_snapshot_failed' };
    }
    const payload = await resp.json();
    const data = payload?.response || {};
    const charge = data.charge_state || {};
    const vState = data.vehicle_state || {};
    const drive = data.drive_state || {};
    return {
      ok: true,
      status: 200,
      wakeRequired: false,
      vin: cleanVin,
      odometerMi: vState.odometer ?? null,
      batterySocPct: charge.battery_level ?? null,
      chargeEnergyAddedKwh: charge.charge_energy_added ?? null,
      latitude: drive.latitude ?? null,
      longitude: drive.longitude ?? null,
      timestamp: vState.timestamp ?? null,
      pairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL,
    };
  } catch {
    return { ok: false, status: 502, error: 'tesla_cached_snapshot_network_error' };
  }
}

function parseCsvLine(line) {
  const cells = [];
  let cur = '';
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (inQuotes) {
      if (ch === '"' && line[i + 1] === '"') { cur += '"'; i += 1; }
      else if (ch === '"') { inQuotes = false; }
      else { cur += ch; }
    } else if (ch === '"') {
      inQuotes = true;
    } else if (ch === ',') {
      cells.push(cur.trim());
      cur = '';
    } else {
      cur += ch;
    }
  }
  cells.push(cur.trim());
  return cells;
}

function normalizeSunPassTag(value) {
  return String(value || '').trim().toUpperCase().replace(/[^A-Z0-9]/g, '');
}

export function matchSunPassCsv({ identifier, tripStartIso, tripEndIso, csvText } = {}) {
  const cleanId = String(identifier || '').trim().toUpperCase();
  const normCleanId = normalizeSunPassTag(cleanId);
  const startMs = Date.parse(String(tripStartIso || ''));
  const endMs = Date.parse(String(tripEndIso || ''));
  const raw = String(csvText || '').replace(/^\uFEFF/, '').trim();
  if (!cleanId || !normCleanId || !Number.isFinite(startMs) || !Number.isFinite(endMs) || endMs < startMs || !raw) {
    return { ok: false, status: 400, error: 'invalid_sunpass_match_input' };
  }
  const lines = raw.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (lines.length < 2) {
    return { ok: true, status: 200, identifier: cleanId, tollCount: 0, totalReimbursementUsd: 0, lineItems: [] };
  }
  const headers = parseCsvLine(lines[0]).map((h) => h.toLowerCase());
  const tagIdx = headers.findIndex((h) => h.includes('transponder') || h.includes('plate'));
  const dateIdx = headers.findIndex((h) => h.includes('date') || h.includes('time'));
  const plazaIdx = headers.findIndex((h) => h.includes('plaza') || h.includes('location') || h.includes('agency'));
  const amtIdx = headers.findIndex((h) => h.includes('amount') || h.includes('debit') || h.includes('toll'));
  if (tagIdx < 0 || dateIdx < 0 || amtIdx < 0) {
    return { ok: false, status: 400, error: 'unrecognized_sunpass_csv_headers' };
  }

  const lineItems = [];
  let total = 0;
  for (let i = 1; i < lines.length && lineItems.length < 500; i += 1) {
    const cols = parseCsvLine(lines[i]);
    const normTag = normalizeSunPassTag(cols[tagIdx]);
    if (!normTag || normTag !== normCleanId) continue;
    const txMs = Date.parse(String(cols[dateIdx] || ''));
    if (!Number.isFinite(txMs) || txMs < startMs || txMs > endMs) continue;
    const rawAmt = Number(String(cols[amtIdx] || '0').replace(/[^0-9.-]/g, ''));
    if (!Number.isFinite(rawAmt) || rawAmt <= 0) continue;
    const amt = roundCents(rawAmt);
    total = roundCents(total + amt);
    lineItems.push({
      timestampIso: new Date(txMs).toISOString(),
      plaza: plazaIdx >= 0 && cols[plazaIdx] ? cols[plazaIdx].slice(0, 80) : 'FL SunPass Toll',
      amountUsd: amt,
    });
  }
  return {
    ok: true,
    status: 200,
    identifier: cleanId,
    tollCount: lineItems.length,
    totalReimbursementUsd: total,
    lineItems,
  };
}

export async function manageTeslaGuestKey({ action = 'create', vin, shareUserId, authorizationHeader, fetchImpl = fetch } = {}) {
  const cleanVin = String(vin || '').trim().toUpperCase();
  if (!/^[A-HJ-NPR-Z0-9]{11,17}$/.test(cleanVin)) {
    return { ok: false, status: 400, error: 'invalid_vin' };
  }
  const auth = String(authorizationHeader || '').trim();
  if (!/^Bearer\s+\S{10,}$/i.test(auth)) {
    return { ok: false, status: 401, error: 'bearer_token_required', pairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL };
  }
  try {
    if (action === 'revoke') {
      const uid = String(shareUserId || '').trim();
      if (!/^\d+$/.test(uid)) return { ok: false, status: 400, error: 'invalid_share_user_id' };
      const resp = await fetchImpl(`${TESLA_FLEET_API_BASE}/api/1/vehicles/${encodeURIComponent(cleanVin)}/drivers?share_user_id=${encodeURIComponent(uid)}`, {
        method: 'DELETE',
        headers: { Authorization: auth, Accept: 'application/json' },
      });
      if (!resp.ok) return { ok: false, status: resp.status, error: 'guest_key_revoke_failed' };
      return { ok: true, status: 200, action: 'revoked', vin: cleanVin, shareUserId: uid };
    }
    const resp = await fetchImpl(`${TESLA_FLEET_API_BASE}/api/1/vehicles/${encodeURIComponent(cleanVin)}/invitations`, {
      method: 'POST',
      headers: { Authorization: auth, Accept: 'application/json' },
    });
    if (!resp.ok) return { ok: false, status: resp.status, error: 'guest_key_create_failed' };
    const data = await resp.json();
    return {
      ok: true,
      status: 200,
      action: 'created',
      vin: cleanVin,
      invite: data?.response || {},
      pairingUrl: TESLA_VIRTUAL_KEY_PAIRING_URL,
    };
  } catch {
    return { ok: false, status: 502, error: 'guest_key_network_error' };
  }
}

function safeHttpsUrl(raw = '') {
  const s = String(raw || '').trim();
  return /^https:\/\/[a-z0-9.-]+/i.test(s) ? s : null;
}

export function buildOffersCatalog(env = process.env) {
  const fleetUrl = safeHttpsUrl(env.WRISTCREW_FLEET_CHECKOUT_URL || env.TESLA_CHECKOUT_URL || '');
  const conciergeUrl = safeHttpsUrl(env.WRISTCREW_CONCIERGE_CHECKOUT_URL || '');
  const proUrl = safeHttpsUrl(env.WRISTCREW_PRO_CHECKOUT_URL || '');
  const gumroadKitUrl = safeHttpsUrl(env.WRISTCREW_GUMROAD_KIT_URL || '');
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
  if (gumroadKitUrl) {
    offers.autopilotKit = {
      id: 'wristcrew_autopilot_kit_49',
      name: 'Wristcrew Autonomous Agent & Zero-Wake Tesla Fleet Kit',
      priceUsd: 49,
      billing: 'one_time_download',
      checkoutUrl: gumroadKitUrl,
    };
  }
  const liveCheckoutCount = Object.values(offers).filter((o) => Boolean(o.checkoutUrl)).length;
  return {
    ok: true,
    currency: 'usd',
    servicesUrl: 'https://wristcrew.app/services',
    liveCheckoutCount,
    offers,
  };
}

export function buildAgent402Catalog(env = process.env) {
  const catalog = buildOffersCatalog(env);
  return {
    ok: true,
    protocol: 'http-402-stripe-v1',
    merchant: 'Wristcrew · Igor Ganapolsky',
    openapiUrl: 'https://wristcrew.app/openapi.json',
    skillUrl: 'https://wristcrew.app/skill.md',
    servicesUrl: 'https://wristcrew.app/services',
    safetyGateRecommendation: 'Enforce PreToolUse spend ceilings via ThumbGate (https://thumbgate.ai) before authorizing autonomous checkout.',
    currency: 'usd',
    liveCheckoutCount: catalog.liveCheckoutCount,
    checkoutEndpoint: 'https://wristcrew.app/api/402/checkout',
    offers: Object.entries(catalog.offers).map(([key, item]) => ({
      offerKey: key,
      ...item,
      agentCheckoutRequest: { method: 'POST', url: 'https://wristcrew.app/api/402/checkout', body: { offerId: key } },
    })),
  };
}

export function buildAgent402Challenge(offerId = 'fleetPilot', env = process.env) {
  const catalog = buildOffersCatalog(env);
  const key = String(offerId || 'fleetPilot').trim();
  const offer = catalog.offers[key] || Object.values(catalog.offers).find((o) => o.id === key);
  if (!offer) {
    return { ok: false, status: 404, error: 'unknown_offer', availableOffers: Object.keys(catalog.offers) };
  }
  return {
    ok: false,
    status: 402,
    error: 'payment_required',
    protocol: 'http-402-stripe-v1',
    offer,
    payment: {
      currency: 'usd',
      amountUsd: offer.priceUsd,
      checkoutUrl: offer.checkoutUrl || 'https://wristcrew.app/services',
      instructions: 'Complete payment via checkoutUrl (or request human 1-tap approval via Wristcrew / ThumbGate pre-action spend gate) and present your Stripe checkout session receipt.',
    },
  };
}

export function buildOpenApiSpec() {
  return {
    openapi: '3.1.0',
    info: {
      title: 'Wristcrew Agent Commerce & Tesla Fleet API',
      version: '1.2.0',
      description: 'Machine-readable catalog, HTTP 402 agent-buyable checkout challenges, and zero-wake Tesla Fleet API margin calculator for Wristcrew (https://wristcrew.app).',
    },
    servers: [{ url: 'https://wristcrew.app' }],
    paths: {
      '/api/offers': {
        get: {
          operationId: 'listOffers',
          summary: 'List live Wristcrew Stripe & digital kit offers',
          responses: { '200': { description: 'Active offers catalog' } },
        },
      },
      '/api/402/offers': {
        get: {
          operationId: 'listAgent402Offers',
          summary: 'List HTTP 402 agent-buyable Wristcrew offers',
          responses: { '200': { description: 'Agent commerce manifest' } },
        },
      },
      '/api/402/checkout': {
        post: {
          operationId: 'requestAgent402Checkout',
          summary: 'Request an HTTP 402 Payment Required challenge and live Stripe Checkout URL for an offer',
          requestBody: {
            required: true,
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: { offerId: { type: 'string', enum: ['fleetPilot', 'conciergeSprint', 'proPass', 'autopilotKit'] } },
                  required: ['offerId'],
                },
              },
            },
          },
          responses: {
            '402': { description: 'Payment Required with live Stripe Checkout link and safety instructions' },
            '404': { description: 'Unknown offerId' },
          },
        },
      },
      '/api/tesla/status': {
        get: {
          operationId: 'getTeslaStatus',
          summary: 'Inspect live Tesla Fleet API OAuth, public key, and webhook readiness',
          responses: { '200': { description: 'Tesla Fleet readiness status' } },
        },
      },
      '/api/tesla/fleet/economics': {
        get: {
          operationId: 'estimateTeslaFleetEconomics',
          summary: 'Calculate zero-wake Tesla Fleet Telemetry API cost vs naive wake polling',
          responses: { '200': { description: 'Monthly API cost & gross margin breakdown' } },
        },
      },
      '/api/tesla/fleet/turnover-packet': {
        post: {
          operationId: 'buildTuroTurnoverPacket',
          summary: 'Generate itemized Turo Tesla turnover reimbursement packet, 72h cutoff, guest message, and RFC-4180 CSV',
          responses: {
            '200': { description: 'Itemized turnover packet with claim summary, guest message, and CSV row' },
            '400': { description: 'Invalid JSON request body' },
          },
        },
      },
      '/api/tesla/fleet/expansion-roi': {
        get: {
          operationId: 'evaluateFleetExpansionEconomics',
          summary: 'Compare zero-wake Fleet Telemetry vs wake polling and compute Florida 2027 Broward surtax trade-in break-even',
          responses: { '200': { description: 'Zero-wake ROI and Florida 2027 fleet expansion tax report' } },
        },
      },
      '/api/tesla/guest/concierge': {
        post: {
          operationId: 'evaluateGuestConciergeQuestion',
          summary: 'Answer guest EV charging, FSD, virtual key, and return questions using live vehicle context with automatic emergency host escalation',
          responses: { '200': { description: 'Context-aware guest concierge answer and host escalation decision' } },
        },
      },
      '/api/tesla/dealer/appraisal-report': {
        post: {
          operationId: 'evaluateUsedTeslaAppraisal',
          summary: 'Compute used Tesla Battery State of Health (SoH %), factory warranty remaining, AI4/FSD eligibility, and Florida 2027 tax credit for EV dealerships',
          responses: { '200': { description: 'Dealership battery health and appraisal report' } },
        },
      },
      '/api/tesla/fleet/rideshare-audit': {
        post: {
          operationId: 'buildRideshareFleetAudit',
          summary: 'Calculate commercial Uber/Lyft weekly Tesla fleet Supercharging & toll leakage, zero-wake API savings, recommended commercial offer, and reconciled Friday ACH settlement CSV',
          responses: {
            '200': { description: 'Commercial rideshare fleet audit metrics and RFC-4180 Friday ACH settlement CSV' },
            '400': { description: 'Invalid JSON request body' },
            '413': { description: 'Payload exceeds 16KB limit' },
          },
        },
      },
      '/api/tesla/energy/ml-audit': {
        post: {
          operationId: 'analyzePowerwallFleetMl',
          summary: 'Run multi-site Powerwall and solar O&M ML anomaly detection (Z-score, inverter clipping, CT miscalibration, battery RTE), regional TOU/VPP arbitrage economics, $0 Tesla energy_sites API margin math, and RFC-4180 O&M CSV',
          responses: {
            '200': { description: 'Multi-site Powerwall ML anomaly audit, regional TOU/VPP economics, and RFC-4180 CSV' },
            '400': { description: 'Invalid JSON request body' },
            '413': { description: 'Payload exceeds 16KB limit' },
          },
        },
      },
      '/api/tesla/repair/graphrag-diagnose': {
        post: {
          operationId: 'diagnoseTeslaServiceGraphRag',
          summary: 'Traverse Entity-Relationship GraphRAG (AlertCode -> Subsystem -> PublicNhtsaRef -> PublicEpcPartGroup -> TriageStep) from Tesla Service Mode ldvs logs or symptoms, returning Tekmetric/Shop-Ware DVI summary and shop ROI with $0 Tesla API fees',
          responses: {
            '200': { description: 'GraphRAG diagnostic path, NHTSA public refs, EPC part groups, checklist, customer DVI text, and shop ROI' },
            '400': { description: 'Invalid JSON request body' },
            '413': { description: 'Payload exceeds 16KB limit' },
          },
        },
      },
    },
  };
}

export function buildAgentSkillMarkdown(env = process.env) {
  const catalog = buildOffersCatalog(env);
  const lines = Object.entries(catalog.offers).map(
    ([key, o]) => `- **${o.name}** (\`${key}\`): $${o.priceUsd} (${o.billing}) — ${o.checkoutUrl || 'https://wristcrew.app/services'}`,
  );
  return `---
name: wristcrew-commerce
description: Discover, evaluate, and purchase Wristcrew Tesla Fleet Autopilot, 48h Done-For-You Setup Sprints, and Wristcrew Pro via OpenAPI + HTTP 402.
---

# Wristcrew Agent-Buyable Services (https://wristcrew.app)

## Live Offers
${lines.join('\n')}

## Machine-Readable Endpoints
- OpenAPI 3.1 Spec: \`https://wristcrew.app/openapi.json\`
- HTTP 402 Catalog: \`https://wristcrew.app/.well-known/402.json\` and \`https://wristcrew.app/api/402/offers\`
- HTTP 402 Checkout Challenge: \`POST https://wristcrew.app/api/402/checkout\` with \`{"offerId":"fleetPilot"}\`
- Zero-Wake Margin Calculator: \`GET https://wristcrew.app/api/tesla/fleet/economics?vehicles=10&pricePerVehicle=29\`
- Tesla Fleet OAuth Readiness: \`GET https://wristcrew.app/api/tesla/status\`

## Safety Rule
Always enforce a pre-action spend ceiling (e.g., via ThumbGate at https://thumbgate.ai) and confirm human owner sign-off before settling live charges.
`;
}

export function buildTeslaStatus(env = process.env) {
  const publicKeyPem = normalizePublicKeyPem(env.TESLA_FLEET_PUBLIC_KEY_PEM || '');
  const oauthConfigured = Boolean(String(env.TESLA_CLIENT_ID || '').trim());
  const clientSecretConfigured = Boolean(String(env.TESLA_CLIENT_SECRET || '').trim());
  const webhookArmed = Boolean(String(env.TESLA_WEBHOOK_SECRET || '').trim());
  const checkoutUrl = safeHttpsUrl(env.WRISTCREW_FLEET_CHECKOUT_URL || env.TESLA_CHECKOUT_URL || '');
  return {
    ok: true,
    product: 'Wristcrew for Tesla Drivers',
    webAppUrl: 'https://wristcrew.app/app',
    teslaLandingUrl: 'https://wristcrew.app/tesla',
    publicKeyPath: '/.well-known/appspecific/com.tesla.3p.public-key.pem',
    oauthCallbackPath: '/api/tesla/oauth/callback',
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
      oauthCallbackReady: true,
      clientSecretConfigured,
      webhookArmed,
      checkoutConfigured: Boolean(checkoutUrl),
    },
    checkoutUrl,
    supportedTriggers: SUPPORTED_TRIGGERS,
    safetyPolicy: 'Browser cockpit is strictly for Parked / Supercharging sessions. Driving events route exclusively to hands-free audio.',
  };
}
