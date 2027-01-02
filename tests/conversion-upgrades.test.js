import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer } from '../server.js';

async function withServer(fn) {
  const srv = createServer();
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('GET /services renders honest Stack Calculator, Outcome Estimator, Capabilities Matrix, and Skydive Comparison', async () => {
  await withServer(async (base) => {
    const res = await fetch(`${base}/services`);
    assert.equal(res.status, 200);
    const html = await res.text();
    for (const marker of [
      'id="capabilities"',
      'id="stack-calculator"',
      'id="outcome-estimator"',
      'id="compare"',
      'Amazon Ergo-1.0',
      'agentskills.io',
      'ChatGPT Skydive',
      'reverses its resolution credit',
      'id="calc-agent"',
      'id="est-threads"',
    ]) {
      assert.ok(html.includes(marker), `missing ${marker}`);
    }
    // Brutal honesty: never invent testimonials, fake reviews, or fake customer counts
    assert.doesNotMatch(html, /10,000\+?\s*customers|rated\s*4\.9\/5|trusted by thousands/i);
  });
});

test('GET /app renders T3-style Continue to Wristcrew sign-in card and Connect preferences without forbidden copy', async () => {
  await withServer(async (base) => {
    const res = await fetch(`${base}/app`);
    assert.equal(res.status, 200);
    const html = await res.text();
    for (const marker of [
      'Continue to Wristcrew',
      'id="signin-email"',
      'id="signin-providers"',
      '/api/tesla/oauth/start?returnTo=/app',
      'id="pref-publish-activity"',
      'id="pref-only-needs-you"',
      'id="pref-send-traces"',
      'id="connect-form"',
      'id="live-ws-url"',
      'id="live-token"',
      'Zero password storage',
    ]) {
      assert.ok(html.includes(marker), `missing ${marker}`);
    }
    assert.doesNotMatch(html, /Microsoft|Sign in with Apple/i);
  });
});

test('wristcrew-web IDE launch, tasks, and devcontainer configs are valid JSON', () => {
  for (const rel of ['../.vscode/launch.json', '../.vscode/tasks.json', '../.devcontainer/devcontainer.json']) {
    const parsed = JSON.parse(fs.readFileSync(new URL(rel, import.meta.url), 'utf8'));
    assert.equal(typeof parsed, 'object');
  }
});
