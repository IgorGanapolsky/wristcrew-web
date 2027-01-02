import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { createServer } from '../server.js';
import {
  analyzePowerwallFleetMl,
  diagnoseTeslaServiceGraphRag,
  escapeCsvFormulaSafe,
} from '../tesla-intelligence.js';
import { HOME_MARKDOWN } from '../agent-readiness.js';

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

test('analyzePowerwallFleetMl computes Z-score anomalies, all 4 fault flags, regional VPP tiers, $0 API margin, and safe CSV', () => {
  const report = analyzePowerwallFleetMl({
    installerName: '=HYPERLINK("http://evil.invalid","Click")',
    region: 'NE_CONNECTED',
    siteCount: 85,
    avgPowerwallsPerSite: 2,
    avgSystemKw: 10.5,
    monthlyTruckRollCostUsd: 285,
  });

  assert.equal(report.ok, true);
  assert.equal(report.inputs.usedSampleSites, true);
  assert.equal(report.sites.length, 5);
  assert.equal(report.commercials.teslaEnergySitesApiMonthlyUsd, 0);
  assert.ok(report.commercials.grossMarginPct > 94);
  assert.equal(report.commercials.recommendedTier.monthlyPriceUsd, 699);
  assert.equal(report.commercials.netzeroComparison.netzeroConsumerSiteCap, 3);
  assert.equal(report.commercials.netzeroComparison.sitesBlockedByNetzero, 82);
  assert.equal(report.arbitrageAndOm.annualArbitragePerPowerwallUsd, 1150);
  assert.equal(report.arbitrageAndOm.annualArbitrageValueUsd, 85 * 2 * 1150);
  assert.ok(report.arbitrageAndOm.avoidedTruckRollsPerYear >= 40);

  const allFlags = new Set(report.sites.flatMap((s) => s.flags));
  assert.ok(allFlags.has('underperforming_solar'));
  assert.ok(allFlags.has('inverter_clipping'));
  assert.ok(allFlags.has('ct_miscalibration'));
  assert.ok(allFlags.has('battery_rte_degradation'));

  const severities = new Set(report.sites.map((s) => s.severity));
  assert.ok(severities.has('critical'));
  assert.ok(severities.has('high'));
  assert.ok(severities.has('watch'));
  assert.ok(severities.has('healthy'));

  for (let i = 1; i < report.sites.length; i += 1) {
    assert.ok(report.sites[i - 1].anomalyRiskScore >= report.sites[i].anomalyRiskScore);
  }

  assert.equal(report.omActionCsvRows.length, 5);
  assert.match(report.omActionCsvHeader, /^site_id,site_name,installer,region/);
  for (const row of report.omActionCsvRows) {
    assert.match(row, /"'=HYPERLINK\(""http:\/\/evil\.invalid"",""Click""\)"/);
  }
});

test('analyzePowerwallFleetMl enforces all 3 pricing tiers, all 4 regions, custom sites, and formula escaping', () => {
  const small = analyzePowerwallFleetMl({ region: 'FL_FPL', siteCount: 50, avgPowerwallsPerSite: 1 });
  assert.equal(small.commercials.recommendedTier.monthlyPriceUsd, 299);
  assert.equal(small.arbitrageAndOm.annualArbitrageValueUsd, 50 * 240);
  assert.ok(small.commercials.grossMarginPct > 94);

  const mid = analyzePowerwallFleetMl({ region: 'TX_ERCOT', siteCount: 250, avgPowerwallsPerSite: 2 });
  assert.equal(mid.commercials.recommendedTier.monthlyPriceUsd, 699);
  assert.equal(mid.arbitrageAndOm.annualArbitrageValueUsd, 250 * 2 * 420);
  assert.ok(mid.commercials.grossMarginPct > 94);

  const ent = analyzePowerwallFleetMl({
    region: 'CA_NEM3',
    siteCount: 400,
    avgPowerwallsPerSite: 2,
    sites: [
      { siteId: 'S1', name: '+EvilSite', expectedKwh: 60, actualKwh: 60, roundTripEffPct: 91, peakExportKw: 8, ratedInverterKw: 10, ctMismatchPct: 1 },
      { siteId: 'S2', name: 'ClipSite', expectedKwh: 60, actualKwh: 51, roundTripEffPct: 82, peakExportKw: 9.9, ratedInverterKw: 10, ctMismatchPct: 15 },
    ],
  });
  assert.equal(ent.commercials.recommendedTier.monthlyPriceUsd, 1200);
  assert.equal(ent.commercials.recommendedTier.onboardingFeeUsd, 1500);
  assert.equal(ent.arbitrageAndOm.annualArbitrageValueUsd, 400 * 2 * 680);
  assert.equal(ent.inputs.usedSampleSites, false);
  assert.equal(ent.sites.length, 2);
  assert.ok(ent.sites[0].flags.includes('underperforming_solar'));
  assert.ok(ent.sites[0].flags.includes('inverter_clipping'));
  assert.ok(ent.sites[0].flags.includes('ct_miscalibration'));
  assert.ok(ent.sites[0].flags.includes('battery_rte_degradation'));

  assert.equal(escapeCsvFormulaSafe('=SUM(A1)'), "'=SUM(A1)");
  assert.equal(escapeCsvFormulaSafe('+1+1'), "'+1+1");
  assert.equal(escapeCsvFormulaSafe('@cmd'), "'@cmd");
  assert.equal(escapeCsvFormulaSafe('-cmd|test'), "'-cmd|test");
  assert.equal(escapeCsvFormulaSafe('-2.56'), '-2.56');

  const oversizedSites = Array.from({ length: 101 }, (_, i) => ({
    siteId: `S-${i}`,
    expectedKwh: 50,
    actualKwh: i === 100 ? 10 : 50,
  }));
  const rejected = analyzePowerwallFleetMl({ sites: oversizedSites });
  assert.equal(rejected.ok, false);
  assert.equal(rejected.status, 400);
  assert.equal(rejected.error, 'too_many_sites');
  assert.equal(rejected.maxSites, 100);
  assert.equal(rejected.receivedSites, 101);
});

test('diagnoseTeslaServiceGraphRag parses all 10 alert codes including ldvs suffixes, traverses full GraphRAG path, handles symptoms without alerts, and keeps zero OEM copy', () => {
  const all10 = '2027-01-02 VCFRONT_a182_lvSupportLow BMS_a079_maxChargeLevelReduced bms_A066 DI_a138_inverterFault THC_d0018_thermalSysDegraded PCS_a019 CP_a051 UI_a137 GTW_w157 PM_a032 UNKNOWN_a999';
  const full = diagnoseTeslaServiceGraphRag({
    shopName: 'Broward EV Specialists',
    vin: '7SAYGDEE4PF612088',
    model: 'Model Y',
    modelYear: 2023,
    odometerMi: 71200,
    rawAlertsLog: all10,
    monthlyTeslaRos: 30,
    shopLaborRateUsd: 185,
  });

  assert.equal(full.ok, true);
  assert.equal(full.matchMode, 'alert_code_graph_traversal');
  assert.equal(full.alerts.length, 10);
  assert.deepEqual(full.unmatchedCodes, ['UNKNOWN_a999']);
  assert.equal(full.subsystems.length, 9);
  assert.equal(full.nhtsaReferences.length, 9);
  assert.equal(full.epcPartCategories.length, 9);
  assert.ok(full.diagnosticChecklist.length >= 18);
  assert.equal(full.shopRoi.wristcrewShopMonthlyUsd, 199);
  assert.equal(full.shopRoi.teslaApiMonthlyCostUsd, 0);
  assert.ok(full.shopRoi.monthlyBillableCapacityRecoveredUsd > 5000);
  assert.equal(full.inputs.vin, '***612088');
  assert.match(full.customerDviPlainEnglish, /Broward EV Specialists/);
  assert.match(full.customerDviPlainEnglish, /\*\*\*612088/);
  assert.doesNotMatch(JSON.stringify(full), /7SAYGDEE4PF612088/);
  assert.match(full.customerDviPlainEnglish, /nhtsa\.gov/);

  const nodeTypes = new Set(full.graphPath.nodes.map((n) => n.type));
  for (const expectedType of ['AlertCode', 'Subsystem', 'PublicNhtsaRef', 'PublicEpcPartGroup', 'TriageStep']) {
    assert.ok(nodeTypes.has(expectedType), `Missing graph node type ${expectedType}`);
  }
  const edgeRelations = new Set(full.graphPath.edges.map((e) => e.relation));
  for (const rel of ['AFFECTS_SUBSYSTEM', 'LINKED_TO_NHTSA_REF', 'MAPS_TO_EPC_GROUP', 'REQUIRES_TRIAGE_STEP']) {
    assert.ok(edgeRelations.has(rel), `Missing edge relation ${rel}`);
  }
  for (const epc of full.epcPartCategories) {
    assert.equal(epc.catalogUrl, 'https://epc.tesla.com/');
  }

  const symptomOnly = diagnoseTeslaServiceGraphRag({
    model: 'Model 3',
    modelYear: 2022,
    symptomText: 'No cabin heat in cold weather and charge port latch is stuck.',
    rawAlertsLog: '',
  });
  assert.equal(symptomOnly.matchMode, 'symptom_keyword_graph_traversal');
  const codes = symptomOnly.alerts.map((a) => a.code);
  assert.ok(codes.includes('THC_d0018'));
  assert.ok(codes.includes('CP_a051'));
  assert.ok(symptomOnly.alerts.every((a) => a.matchedBy === 'symptom_keyword'));

  const acAndDegrad = diagnoseTeslaServiceGraphRag({
    model: 'Model Y',
    modelYear: 2023,
    symptomText: 'AC charging fails. Battery degradation noticed and AC blowing warm air.',
    rawAlertsLog: '',
  });
  assert.equal(acAndDegrad.matchMode, 'symptom_keyword_graph_traversal');
  const stemCodes = acAndDegrad.alerts.map((a) => a.code);
  assert.ok(stemCodes.includes('PCS_a019'));
  assert.ok(stemCodes.includes('BMS_a066'));
  assert.ok(stemCodes.includes('THC_d0018'));

  const intakeOnly = diagnoseTeslaServiceGraphRag({
    model: 'Model X',
    modelYear: 2024,
    symptomText: 'Routine seasonal tire check only.',
    rawAlertsLog: '',
  });
  assert.equal(intakeOnly.matchMode, 'general_ev_intake');
  assert.equal(intakeOnly.alerts.length, 0);
  assert.ok(intakeOnly.graphPath.edges.length >= 4);
});

test('GET /energy, GET /repair, POST /api/tesla/energy/ml-audit, POST /api/tesla/repair/graphrag-diagnose, discovery & nav links work end-to-end', async () => {
  const forbidden = /39\.99|6\.99|free trial|introductory|wristcrew\.io|ig5973700|—|&mdash;|–|&ndash;/i;

  const trackedEvents = [];
  await withServer(async (base) => {
    const energyRes = await fetch(`${base}/energy`);
    assert.equal(energyRes.status, 200);
    const energyHtml = await energyRes.text();
    assert.doesNotMatch(energyHtml, forbidden);
    assert.match(energyHtml, /<script src="\/attribution\.js" defer><\/script>/);
    assert.match(energyHtml, /"@type":\s*"FAQPage"/);
    assert.match(energyHtml, /\/api\/tesla\/energy\/ml-audit/);
    assert.match(energyHtml, /action="\/waitlist"/);
    assert.match(energyHtml, /buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    for (const match of energyHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
      assert.doesNotThrow(() => new vm.Script(match[1], { filename: 'public/energy.html' }));
    }

    const repairRes = await fetch(`${base}/repair`);
    assert.equal(repairRes.status, 200);
    const repairHtml = await repairRes.text();
    assert.doesNotMatch(repairHtml, forbidden);
    assert.match(repairHtml, /<script src="\/attribution\.js" defer><\/script>/);
    assert.match(repairHtml, /"@type":\s*"FAQPage"/);
    assert.match(repairHtml, /\/api\/tesla\/repair\/graphrag-diagnose/);
    assert.match(repairHtml, /Tekmetric/);
    assert.match(repairHtml, /Shop-Ware/);
    assert.match(repairHtml, /buy\.stripe\.com\/eVq3cvgH26zccSdfSH3sJ17/);
    for (const match of repairHtml.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
      assert.doesNotThrow(() => new vm.Script(match[1], { filename: 'public/repair.html' }));
    }

    assert.ok(trackedEvents.some((e) => e.event === 'site_page_view' && e.properties?.path === '/energy'));
    assert.ok(trackedEvents.some((e) => e.event === 'site_page_view' && e.properties?.path === '/repair'));

    const energyApi = await fetch(`${base}/api/tesla/energy/ml-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ installerName: 'SunCoast Solar', region: 'TX_ERCOT', siteCount: 90 }),
    });
    assert.equal(energyApi.status, 200);
    const energyJson = await energyApi.json();
    assert.equal(energyJson.ok, true);
    assert.equal(energyJson.inputs.installerName, 'SunCoast Solar');
    assert.equal(energyJson.commercials.teslaEnergySitesApiMonthlyUsd, 0);

    const repairApi = await fetch(`${base}/api/tesla/repair/graphrag-diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ shopName: 'Coral EV Garage', rawAlertsLog: 'DI_a138_propulsionLimit PM_a032' }),
    });
    assert.equal(repairApi.status, 200);
    const repairJson = await repairApi.json();
    assert.equal(repairJson.ok, true);
    assert.equal(repairJson.alerts.length, 2);

    const badEnergyJson = await fetch(`${base}/api/tesla/energy/ml-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{broken',
    });
    assert.equal(badEnergyJson.status, 400);

    const arrayEnergy = await fetch(`${base}/api/tesla/energy/ml-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '[]',
    });
    assert.equal(arrayEnergy.status, 400);

    const bigEnergy = await fetch(`${base}/api/tesla/energy/ml-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'a'.repeat(17000) }),
    });
    assert.equal(bigEnergy.status, 413);

    const tooManySites = await fetch(`${base}/api/tesla/energy/ml-audit`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        sites: Array.from({ length: 101 }, (_, i) => ({ siteId: `S${i}`, expectedKwh: 50, actualKwh: 50 })),
      }),
    });
    assert.equal(tooManySites.status, 400);
    const tooManyJson = await tooManySites.json();
    assert.equal(tooManyJson.ok, false);
    assert.equal(tooManyJson.error, 'too_many_sites');

    const badRepairJson = await fetch(`${base}/api/tesla/repair/graphrag-diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '{broken',
    });
    assert.equal(badRepairJson.status, 400);

    const arrayRepair = await fetch(`${base}/api/tesla/repair/graphrag-diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: '[]',
    });
    assert.equal(arrayRepair.status, 400);

    const bigRepair = await fetch(`${base}/api/tesla/repair/graphrag-diagnose`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pad: 'a'.repeat(17000) }),
    });
    assert.equal(bigRepair.status, 413);

    const sitemap = await (await fetch(`${base}/sitemap.xml`)).text();
    assert.match(sitemap, /<loc>https:\/\/wristcrew\.app\/energy<\/loc>/);
    assert.match(sitemap, /<loc>https:\/\/wristcrew\.app\/repair<\/loc>/);

    const llms = await (await fetch(`${base}/llms.txt`)).text();
    assert.doesNotMatch(llms, forbidden);
    assert.match(llms, /https:\/\/wristcrew\.app\/energy/);
    assert.match(llms, /https:\/\/wristcrew\.app\/repair/);
    assert.match(llms, /\/api\/tesla\/energy\/ml-audit/);
    assert.match(llms, /\/api\/tesla\/repair\/graphrag-diagnose/);

    const openApi = await (await fetch(`${base}/openapi.json`)).json();
    assert.ok(openApi.paths['/api/tesla/energy/ml-audit']);
    assert.ok(openApi.paths['/api/tesla/repair/graphrag-diagnose']);

    const servicesHtml = await (await fetch(`${base}/services`)).text();
    assert.match(servicesHtml, /href="\/energy"/);
    assert.match(servicesHtml, /href="\/repair"/);

    const teslaHtml = await (await fetch(`${base}/tesla`)).text();
    assert.match(teslaHtml, /href="\/energy"/);
    assert.match(teslaHtml, /href="\/repair"/);

    assert.match(HOME_MARKDOWN, /https:\/\/wristcrew\.app\/energy/);
    assert.match(HOME_MARKDOWN, /https:\/\/wristcrew\.app\/repair/);
  }, {
    posthogKey: 'phc_test_key',
    track: (ev) => trackedEvents.push(ev),
  });
});
