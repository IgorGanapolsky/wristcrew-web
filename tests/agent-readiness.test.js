import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createServer } from '../server.js';

test('Dockerfile copies every local JS module imported by server.js', () => {
  const serverSrc = fs.readFileSync(new URL('../server.js', import.meta.url), 'utf8');
  const dockerfile = fs.readFileSync(new URL('../Dockerfile', import.meta.url), 'utf8');
  const imports = [...serverSrc.matchAll(/from '\.\/([^']+\.js)'/g)].map((m) => m[1]);
  assert.ok(imports.length >= 4);
  for (const mod of imports) {
    assert.ok(dockerfile.includes(mod), `Dockerfile must COPY ${mod}`);
  }
});

async function withServer(fn, opts = {}) {
  const srv = createServer(opts);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const base = `http://127.0.0.1:${srv.address().port}`;
  try {
    await fn(base);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('GET / supports Markdown for Agents headers, /index.md, /download, and /changelog redirects', async () => {
  await withServer(async (base) => {
    const htmlRes = await fetch(`${base}/`);
    assert.equal(htmlRes.status, 200);
    assert.match(htmlRes.headers.get('content-signal') || '', /search=yes/);
    assert.match(htmlRes.headers.get('link') || '', /\/\.well-known\/mcp\.json/);
    assert.match(htmlRes.headers.get('vary') || '', /Accept/i);

    const mdRes = await fetch(`${base}/`, { headers: { Accept: 'text/markdown' } });
    assert.equal(mdRes.status, 200);
    assert.match(mdRes.headers.get('content-type') || '', /^text\/markdown/);
    assert.ok(Number(mdRes.headers.get('x-markdown-tokens')) > 20);
    const md = await mdRes.text();
    assert.match(md, /# Wristcrew Beta/);
    assert.doesNotMatch(md, /Nothing is for sale today/i);
    assert.match(md, /https:\/\/wristcrew\.app\/services/);

    const idxMd = await fetch(`${base}/index.md`);
    assert.equal(idxMd.status, 200);
    assert.match(idxMd.headers.get('content-type') || '', /^text\/markdown/);

    const dl = await fetch(`${base}/download`, { redirect: 'manual' });
    assert.equal(dl.status, 302);
    assert.equal(dl.headers.get('location'), '/#waitlist');

    const cl = await fetch(`${base}/changelog`, { redirect: 'manual' });
    assert.equal(cl.status, 302);
    assert.equal(cl.headers.get('location'), '/whats-new');
  });
});

test('GET /.well-known/mcp.json and POST /mcp expose public read-only Site MCP tools', async () => {
  await withServer(async (base) => {
    const cardRes = await fetch(`${base}/.well-known/mcp.json`);
    assert.equal(cardRes.status, 200);
    const card = await cardRes.json();
    assert.equal(card.endpoint, 'https://wristcrew.app/mcp');
    assert.equal(card.authentication.type, 'none');

    const rpc = async (payload) => {
      const r = await fetch(`${base}/mcp`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify(payload),
      });
      return { status: r.status, body: r.status === 202 ? null : await r.json() };
    };

    const init = await rpc({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2026-07-28' } });
    assert.equal(init.status, 200);
    assert.equal(init.body.result.protocolVersion, '2026-07-28');

    const list = await rpc({ jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} });
    assert.equal(list.status, 200);
    const names = list.body.result.tools.map((t) => t.name);
    assert.equal(names.length, 10);
    assert.deepEqual(names, [
      'get_wristcrew_beta_overview',
      'get_wristcrew_whats_new',
      'get_wristcrew_waitlist_info',
      'estimate_tesla_fleet_economics',
      'build_turo_turnover_packet',
      'audit_rideshare_tesla_fleet',
      'appraise_used_tesla_battery',
      'get_wristcrew_live_offers_and_checkout',
      'analyze_powerwall_fleet_ml',
      'diagnose_tesla_service_graphrag',
    ]);
    assert.equal(card.tools.length, 10);

    const call = await rpc({ jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_wristcrew_beta_overview', arguments: {} } });
    assert.equal(call.status, 200);
    assert.equal(call.body.result.isError, false);
    assert.equal(call.body.result.structuredContent.product, 'Wristcrew Beta');

    const econ = await rpc({ jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'estimate_tesla_fleet_economics', arguments: { vehicles: 15, wakesPerVehiclePerDay: 0 } } });
    assert.equal(econ.status, 200);
    assert.equal(econ.body.result.isError, false);
    assert.equal(econ.body.result.structuredContent.vehicles, 15);
    assert.equal(econ.body.result.structuredContent.monthlyCostBreakdownUsd.netApi, 0);

    const offers = await rpc({ jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'get_wristcrew_live_offers_and_checkout', arguments: {} } });
    assert.equal(offers.status, 200);
    assert.equal(offers.body.result.structuredContent.protocol, 'http-402-stripe-v1');
    assert.equal(offers.body.result.structuredContent.offers.length, 4);
    assert.equal(offers.body.result.structuredContent.liveCheckoutCount, 4);

    const turo = await rpc({
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'build_turo_turnover_packet', arguments: { tripDays: 3, startSocPct: 85, endSocPct: 18, superchargingUsd: 42.5, idleFeeUsd: 10, tollUsd: 18.25 } },
    });
    assert.equal(turo.status, 200);
    assert.equal(turo.body.result.isError, false);
    assert.equal(turo.body.result.structuredContent.reimbursement.totalClaimUsd, 120.75);

    const rs = await rpc({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'audit_rideshare_tesla_fleet', arguments: { fleetSize: 30, companyName: 'TowerEV' } } });
    assert.equal(rs.status, 200);
    assert.equal(rs.body.result.isError, false);
    assert.equal(rs.body.result.structuredContent.inputs.companyName, 'TowerEV');
    assert.ok(rs.body.result.structuredContent.monthlySuperchargingVolumeUsd > 0);

    const dealer = await rpc({ jsonrpc: '2.0', id: 8, method: 'tools/call', params: { name: 'appraise_used_tesla_battery', arguments: { modelYear: 2024, odometerMi: 24000, currentFullRangeMi: 302, ratedRangeNewMi: 310 } } });
    assert.equal(dealer.status, 200);
    assert.equal(dealer.body.result.isError, false);
    assert.ok(dealer.body.result.structuredContent.batteryHealth.estimatedSohPct > 90);

    const energy = await rpc({
      jsonrpc: '2.0',
      id: 9,
      method: 'tools/call',
      params: { name: 'analyze_powerwall_fleet_ml', arguments: { installerName: 'SunGrid FL', region: 'CA_NEM3', siteCount: 120, avgPowerwallsPerSite: 2 } },
    });
    assert.equal(energy.status, 200);
    assert.equal(energy.body.result.isError, false);
    assert.equal(energy.body.result.structuredContent.commercials.teslaEnergySitesApiMonthlyUsd, 0);
    assert.ok(energy.body.result.structuredContent.commercials.grossMarginPct > 94);
    assert.equal(energy.body.result.structuredContent.arbitrageAndOm.annualArbitrageValueUsd, 163200);

    const repair = await rpc({
      jsonrpc: '2.0',
      id: 10,
      method: 'tools/call',
      params: { name: 'diagnose_tesla_service_graphrag', arguments: { shopName: 'Miami EV Auto', model: 'Model Y', modelYear: 2023, rawAlertsLog: 'THC_d0018 BMS_a079' } },
    });
    assert.equal(repair.status, 200);
    assert.equal(repair.body.result.isError, false);
    assert.equal(repair.body.result.structuredContent.alerts.length, 2);
    assert.equal(repair.body.result.structuredContent.shopRoi.teslaApiMonthlyCostUsd, 0);
    assert.ok(repair.body.result.structuredContent.graphPath.edges.length >= 6);

    const getRes = await fetch(`${base}/mcp`);
    assert.equal(getRes.status, 405);
  }, {
    wristcrewFleetCheckoutUrl: 'https://buy.stripe.com/test_fleet',
    wristcrewConciergeCheckoutUrl: 'https://buy.stripe.com/test_concierge',
    wristcrewProCheckoutUrl: 'https://buy.stripe.com/test_pro',
    wristcrewGumroadKitUrl: 'https://iganapolsky.gumroad.com/l/wristcrew-kit',
  });
});
