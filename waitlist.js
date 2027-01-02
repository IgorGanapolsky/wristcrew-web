// Stores waitlist sign-ups as one small file per email in a private bucket.
// Signing up again replaces the same file, so there are no duplicates and
// deleting a person means deleting one file.
import crypto from 'node:crypto';
import { AwsClient } from 'aws4fetch';

const EMAIL = /^[^\s@<>(),;:"\\]+@[^\s@<>(),;:"\\]+\.[^\s@<>(),;:"\\]{2,}$/;
const APPS = ['iphone', 'watch', 'mac', 'web', 'tesla', 'fleet'];

const cleanField = (raw, maxLen = 80) => String(raw || '').trim().slice(0, maxLen);

export function parseSignup(fields) {
  const email = String(fields.get('email') || '').trim().toLowerCase();
  if (email.length > 254 || !EMAIL.test(email)) return { error: 'Enter a valid email address.' };
  const apps = APPS.filter((app) => fields.getAll('app').includes(app));
  if (!apps.length) return { error: 'Pick at least one platform (iPhone, Apple Watch, Mac, Web App, Tesla, or Fleet).' };
  if (fields.get('adult') !== 'yes') return { error: 'You need to be 18 or older to join.' };
  const fleetSize = cleanField(fields.get('fleetSize'), 40);
  const market = cleanField(fields.get('market'), 100);
  const bottleneck = cleanField(fields.get('bottleneck'), 100);
  const intent = cleanField(fields.get('intent'), 40);
  if (fleetSize || market || bottleneck || intent) {
    return {
      email,
      apps,
      fleetAudit: {
        ...(intent ? { intent } : {}),
        ...(fleetSize ? { fleetSize } : {}),
        ...(market ? { market } : {}),
        ...(bottleneck ? { bottleneck } : {}),
      },
    };
  }
  return { email, apps };
}

export const signupKey = (email) => `signups/${crypto.createHash('sha256').update(email).digest('hex')}.json`;

// Returns null when no bucket is configured, so the page can say sign-up is down
// instead of pretending to have saved anything.
export function bucketStore(env = process.env, fetchImpl) {
  const { WAITLIST_BUCKET: bucket, WAITLIST_ENDPOINT: endpoint, WAITLIST_ACCESS_KEY_ID: accessKeyId,
    WAITLIST_SECRET_ACCESS_KEY: secretAccessKey, WAITLIST_REGION: region = 'auto' } = env;
  if (!bucket || !endpoint || !accessKeyId || !secretAccessKey) return null;
  const client = new AwsClient({ accessKeyId, secretAccessKey, region, service: 's3' });
  const base = new URL(endpoint);
  base.hostname = `${bucket}.${base.hostname}`;
  const call = async (key, init) => {
    const request = await client.sign(new URL(key, base).href, init);
    const res = await (fetchImpl || fetch)(request, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) throw new Error(`waitlist store answered ${res.status}`);
  };
  const save = (record) => call(signupKey(record.email), {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(record),
  });
  save.remove = (key) => call(key, { method: 'DELETE' });
  return save;
}

// Removal requests: list the addresses (or their file hashes) in WAITLIST_REMOVE
// and redeploy. Returns how many files were deleted.
export async function removeListed(store, list = '') {
  if (!store) return 0;
  const keys = list.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean)
    .map((s) => (/^[0-9a-f]{64}$/.test(s) ? `signups/${s}.json` : signupKey(s)));
  for (const key of keys) await store.remove(key);
  return keys.length;
}

// A small in-memory brake on floods: per address and overall. Addresses are only
// held in memory for the window and are never written anywhere.
export function rateLimiter({ perClient = 5, total = 300, windowMs = 3600_000, now = Date.now } = {}) {
  let started = now();
  let count = 0;
  const seen = new Map();
  return (client) => {
    if (now() - started > windowMs) { started = now(); count = 0; seen.clear(); }
    const used = seen.get(client) || 0;
    if (used >= perClient || count >= total) return false;
    seen.set(client, used + 1);
    count += 1;
    return true;
  };
}
