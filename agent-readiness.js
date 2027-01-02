import {
  buildAgent402Catalog,
  buildRideshareFleetAudit,
  buildTuroTurnoverPacket,
  estimateFleetApiMonthlyCost,
  evaluateUsedTeslaAppraisal,
} from './tesla-fleet.js';
import {
  analyzePowerwallFleetMl,
  diagnoseTeslaServiceGraphRag,
} from './tesla-intelligence.js';

const SITE_MCP_TOOLS = [
  {
    name: 'get_wristcrew_beta_overview',
    description: 'Return Wristcrew Beta overview, iPhone and Mac beta status, sign-in, and waitlist URL.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_wristcrew_whats_new',
    description: 'Return recent Wristcrew Beta development updates and how far each has been tested.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'get_wristcrew_waitlist_info',
    description: 'Return how to join the Wristcrew Beta waitlist for iPhone (TestFlight) and Mac (macOS).',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'estimate_tesla_fleet_economics',
    description: 'Compute 2027 zero-wake Tesla Fleet Telemetry vs active polling monthly API costs, $10/mo free credit coverage, and net margin for 1 to 500 Teslas.',
    inputSchema: {
      type: 'object',
      properties: {
        vehicles: { type: 'integer', minimum: 1, maximum: 500, description: 'Number of Teslas in the fleet (default 10).' },
        signalsPerVehiclePerDay: { type: 'number', minimum: 0, maximum: 50000 },
        commandsPerVehiclePerDay: { type: 'number', minimum: 0, maximum: 500 },
        wakesPerVehiclePerDay: { type: 'number', minimum: 0, maximum: 100 },
      },
      additionalProperties: false,
    },
  },
  {
    name: 'build_turo_turnover_packet',
    description: 'Generate an itemized Turo 72-hour Tesla reimbursement packet (Supercharging, idle fees, tolls, EV recharge tier, mileage overage, guest message, and reconciled RFC-4180 CSV row).',
    inputSchema: {
      type: 'object',
      properties: {
        tripDays: { type: 'integer', minimum: 1, maximum: 90 },
        startSocPct: { type: 'number', minimum: 0, maximum: 100 },
        endSocPct: { type: 'number', minimum: 0, maximum: 100 },
        superchargingUsd: { type: 'number', minimum: 0, maximum: 5000 },
        idleFeeUsd: { type: 'number', minimum: 0, maximum: 1000 },
        tollUsd: { type: 'number', minimum: 0, maximum: 1000 },
        startOdometerMi: { type: 'number', minimum: 0 },
        endOdometerMi: { type: 'number', minimum: 0 },
        includedMilesPerDay: { type: 'number', minimum: 0, maximum: 1000 },
        overageRatePerMileUsd: { type: 'number', minimum: 0, maximum: 5 },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'audit_rideshare_tesla_fleet',
    description: 'Calculate Uber and Lyft weekly Tesla fleet Supercharging pass-through volume, Friday ACH leakage prevented, zero-wake API savings, commercial pricing, and reconciled Friday ACH settlement CSV.',
    inputSchema: {
      type: 'object',
      properties: {
        fleetSize: { type: 'integer', minimum: 1, maximum: 1000 },
        weeklyRentUsd: { type: 'number', minimum: 100, maximum: 5000 },
        avgWeeklySuperchargingUsd: { type: 'number', minimum: 0, maximum: 1000 },
        avgWeeklyTollsUsd: { type: 'number', minimum: 0, maximum: 500 },
        latePaymentPct: { type: 'number', minimum: 0, maximum: 50 },
        companyName: { type: 'string' },
        market: { type: 'string' },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'appraise_used_tesla_battery',
    description: 'Compute Used Tesla Battery State of Health (SoH %), remaining 8-year HV warranty, AI4/HW4 Turo $15/day FSD Extra eligibility, and Florida 2027 trade-in sales tax credit.',
    inputSchema: {
      type: 'object',
      properties: {
        modelTrim: { type: 'string', description: 'e.g. Model Y Long Range AWD' },
        modelYear: { type: 'integer', minimum: 2016, maximum: 2027 },
        odometerMi: { type: 'number', minimum: 0, maximum: 500000 },
        currentFullRangeMi: { type: 'number', minimum: 80, maximum: 500 },
        ratedRangeNewMi: { type: 'number', minimum: 150, maximum: 500 },
        fastChargePct: { type: 'number', minimum: 0, maximum: 100 },
        tradeInUsd: { type: 'number', minimum: 0, maximum: 250000 },
        askingPriceUsd: { type: 'number', minimum: 5000, maximum: 250000 },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'get_wristcrew_live_offers_and_checkout',
    description: 'Return live B2B and B2C Wristcrew Tesla Fleet SaaS, 48h Setup Sprint ($499), Pro Pass ($19/mo), Autonomous Agent & Zero-Wake Tesla Fleet Kit ($49), and HTTP 402 checkout endpoints.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
  {
    name: 'analyze_powerwall_fleet_ml',
    description: 'Run multi-site Powerwall and solar O&M ML anomaly detection (irradiance-adjusted Z-score, inverter clipping, CT miscalibration, battery RTE degradation), regional TOU/VPP arbitrage valuation, $0 Tesla energy_sites API margin math, and RFC-4180 O&M CSV export.',
    inputSchema: {
      type: 'object',
      properties: {
        installerName: { type: 'string' },
        region: { type: 'string', enum: ['FL_FPL', 'TX_ERCOT', 'CA_NEM3', 'NE_CONNECTED'] },
        siteCount: { type: 'integer', minimum: 1, maximum: 2000 },
        avgPowerwallsPerSite: { type: 'number', minimum: 1, maximum: 6 },
        avgSystemKw: { type: 'number', minimum: 2, maximum: 250 },
        monthlyTruckRollCostUsd: { type: 'number', minimum: 0, maximum: 5000 },
        sites: { type: 'array', items: { type: 'object' } },
      },
      additionalProperties: true,
    },
  },
  {
    name: 'diagnose_tesla_service_graphrag',
    description: 'Traverse Wristcrew Entity-Relationship GraphRAG (AlertCode -> Subsystem -> PublicNhtsaRef -> PublicEpcPartGroup -> TriageStep) from Tesla Service Mode ldvs logs or symptom text, returning copy-ready Tekmetric/Shop-Ware customer DVI text and shop ROI with $0 Tesla API fees.',
    inputSchema: {
      type: 'object',
      properties: {
        shopName: { type: 'string' },
        vin: { type: 'string' },
        model: { type: 'string', enum: ['Model 3', 'Model Y', 'Model S', 'Model X'] },
        modelYear: { type: 'integer', minimum: 2016, maximum: 2027 },
        odometerMi: { type: 'number', minimum: 0, maximum: 500000 },
        symptomText: { type: 'string' },
        rawAlertsLog: { type: 'string' },
        monthlyTeslaRos: { type: 'integer', minimum: 1, maximum: 500 },
        shopLaborRateUsd: { type: 'number', minimum: 50, maximum: 500 },
      },
      additionalProperties: true,
    },
  },
];

export const HOME_MARKDOWN = `# Wristcrew Beta — Ask about your projects by voice or text

> Wristcrew Beta is in active development for iPhone (TestFlight first) and Mac (macOS)—in private testing on iPhone, where it signs in with Google and asks for access to Google Drive, Gmail and Calendar.

## Platforms
- **iPhone (TestFlight first):** Voice orb, typed chat, project cards, and explicit privacy controls. Planned via Apple TestFlight before App Store launch.
- **Mac (macOS, in development):** Fast keyboard search across local project notes and conversation history, menu-bar voice talk, and AI answers.
- **Apple Watch (Planned):** Quick voice questions from the wrist; not yet promised for the first iPhone beta.

## Join the Wristcrew Beta waitlist & Live Tesla Fleet Services
- iPhone/Mac beta waitlist (free, 18+): https://wristcrew.app/#waitlist
- Live Tesla Fleet SaaS ($29/car/mo), 48h Setup Sprint ($499), Pro Founding Pass ($19/mo), and Agent Kit ($49): https://wristcrew.app/services
- Live Tesla Workbenches (no login): https://wristcrew.app/tesla | https://wristcrew.app/rideshare | https://wristcrew.app/dealer | https://wristcrew.app/energy | https://wristcrew.app/repair
- HTTP 402 Machine Catalog: https://wristcrew.app/.well-known/402.json
- Support & removal requests: igor+wristcrew@igorganapolsky.com

## Links
- What's new: https://wristcrew.app/whats-new
- Privacy Policy: https://wristcrew.app/privacy
- Terms of Use: https://wristcrew.app/terms
- Offline Swift demo: https://github.com/IgorGanapolsky/wristcrew
- Site MCP Server: https://wristcrew.app/mcp
`;

export function estimateMarkdownTokens(markdown) {
  return Math.max(1, Math.ceil(String(markdown || '').length / 4));
}

export function prefersMarkdown(req, pathname) {
  if (pathname === '/index.md') return true;
  const accept = String(req.headers.accept || '').toLowerCase();
  return accept.includes('text/markdown');
}

export function handleSiteMcpRequest(payload, env = process.env) {
  if (!payload || typeof payload !== 'object' || payload.jsonrpc !== '2.0') {
    return { status: 400, body: { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } } };
  }
  const { id = null, method, params = {} } = payload;
  if (method === 'notifications/initialized') {
    return { status: 202, body: null };
  }
  if (method === 'initialize') {
    const requested = typeof params.protocolVersion === 'string' ? params.protocolVersion : '2025-03-26';
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: requested === '2026-07-28' ? '2026-07-28' : '2025-03-26',
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: 'wristcrew-tesla-fleet-mcp', version: '1.6.0' },
          instructions: 'Public MCP server for Wristcrew Tesla Fleet, Turo 72h Supercharger packets, Commercial Uber/Lyft Friday ACH audits, Used Tesla Battery SoH appraisals, B2B Powerwall Multi-Site ML O&M, Independent Repair Shop Diagnostic GraphRAG, and HTTP 402 checkout (https://wristcrew.app).',
        },
      },
    };
  }
  if (method === 'ping') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: {} } };
  }
  if (method === 'tools/list') {
    return { status: 200, body: { jsonrpc: '2.0', id, result: { tools: SITE_MCP_TOOLS } } };
  }
  if (method === 'tools/call') {
    const name = params?.name;
    const args = params?.arguments && typeof params.arguments === 'object' && !Array.isArray(params.arguments) ? params.arguments : {};
    let data = null;
    if (name === 'get_wristcrew_beta_overview') {
      data = {
        product: 'Wristcrew Beta',
        status: 'in_development',
        platforms: {
          iphone: 'TestFlight beta planned first, then App Store',
          mac: 'macOS beta in development',
          watch: 'planned',
        },
        privacy: 'The iPhone beta signs in with Google and asks for access to Google Drive, Gmail and Calendar. Website privacy policy: https://wristcrew.app/privacy',
        pricing: 'iPhone/Mac beta waitlist is free; live Tesla Fleet SaaS ($29/car/mo), 48h Setup Sprint ($499), Pro Pass ($19/mo), and Agent Kit ($49) are available at https://wristcrew.app/services.',
        waitlistUrl: 'https://wristcrew.app/#waitlist',
        servicesUrl: 'https://wristcrew.app/services',
        demoRepo: 'https://github.com/IgorGanapolsky/wristcrew',
      };
    } else if (name === 'get_wristcrew_whats_new') {
      data = {
        url: 'https://wristcrew.app/whats-new',
        installable: false,
        highlights: [
          { date: '2027-01-02', title: 'Live Tesla Fleet MCP, Rideshare Friday ACH, and Dealer Battery SoH Tools', scope: 'Live in production at https://wristcrew.app/tesla, /rideshare, /dealer, and /mcp' },
          { date: '2026-12-30', title: 'Add a language', scope: 'Simulated iPhone; real-device voice check pending' },
          { date: '2026-12-30', title: 'Easier on the battery', scope: 'Home screen CPU fell from 1.67% to 0.01% in one iPhone measurement' },
          { date: '2026-12-29', title: 'Several photos in one message', scope: 'Simulated iPhone' },
          { date: '2026-12-29', title: "Type when you can't talk", scope: 'Simulated iPhone' },
        ],
      };
    } else if (name === 'get_wristcrew_waitlist_info') {
      data = {
        url: 'https://wristcrew.app/#waitlist',
        endpoint: 'https://wristcrew.app/waitlist',
        platforms: ['iphone', 'mac'],
        eligibility: '18 or older',
        fallbackEmail: 'igor+wristcrew@igorganapolsky.com',
      };
    } else if (name === 'estimate_tesla_fleet_economics') {
      data = estimateFleetApiMonthlyCost({
        vehicles: args.vehicles ?? 10,
        signalsPerVehiclePerDay: args.signalsPerVehiclePerDay ?? 300,
        commandsPerVehiclePerDay: args.commandsPerVehiclePerDay ?? 2,
        wakesPerVehiclePerDay: args.wakesPerVehiclePerDay ?? 0,
      });
    } else if (name === 'build_turo_turnover_packet') {
      data = buildTuroTurnoverPacket(args);
    } else if (name === 'audit_rideshare_tesla_fleet') {
      data = buildRideshareFleetAudit(args);
    } else if (name === 'appraise_used_tesla_battery') {
      data = evaluateUsedTeslaAppraisal(args);
    } else if (name === 'get_wristcrew_live_offers_and_checkout') {
      data = buildAgent402Catalog(env);
    } else if (name === 'analyze_powerwall_fleet_ml') {
      data = analyzePowerwallFleetMl(args);
    } else if (name === 'diagnose_tesla_service_graphrag') {
      data = diagnoseTeslaServiceGraphRag(args);
    } else {
      return {
        status: 200,
        body: { jsonrpc: '2.0', id, error: { code: -32602, message: `Unknown tool: ${String(name || '')}` } },
      };
    }
    return {
      status: 200,
      body: {
        jsonrpc: '2.0',
        id,
        result: {
          isError: data?.ok === false,
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
          structuredContent: data,
        },
      },
    };
  }
  return {
    status: 200,
    body: { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${String(method || '')}` } },
  };
}
