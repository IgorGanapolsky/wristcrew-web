import { maskTeslaVin } from './tesla-fleet.js';

const MAX_CUSTOM_SITES = 100;

const POWERWALL_REGIONS = Object.freeze({
  FL_FPL: Object.freeze({
    code: 'FL_FPL',
    name: 'Florida (FPL TOU & Storm Watch)',
    annualArbitragePerPowerwallUsd: 240,
    program: 'FPL Time-of-Use + Storm Watch Resilience Value',
  }),
  TX_ERCOT: Object.freeze({
    code: 'TX_ERCOT',
    name: 'Texas (ERCOT Wholesale & Tesla Electric VPP)',
    annualArbitragePerPowerwallUsd: 420,
    program: 'ERCOT Real-Time Wholesale Export + Tesla Electric VPP',
  }),
  CA_NEM3: Object.freeze({
    code: 'CA_NEM3',
    name: 'California (NEM 3.0 ACC Export & DSGS VPP)',
    annualArbitragePerPowerwallUsd: 680,
    program: 'NEM 3.0 Avoided Cost Calculator Peak Export + DSGS VPP',
  }),
  NE_CONNECTED: Object.freeze({
    code: 'NE_CONNECTED',
    name: 'New England (ConnectedSolutions VPP)',
    annualArbitragePerPowerwallUsd: 1150,
    program: 'ConnectedSolutions Summer & Winter Peak Discharge VPP',
  }),
});

const OM_ACTION_CSV_HEADER = 'site_id,site_name,installer,region,expected_kwh,actual_kwh,z_score,round_trip_eff_pct,peak_export_kw,rated_inverter_kw,ct_mismatch_pct,anomaly_risk_score,severity,flags,recommended_action';

const BASE_SAMPLE_SITES = Object.freeze([
  Object.freeze({
    siteId: 'PW-101',
    name: 'Coral Ridge Residence',
    expectedKwh: 52.0,
    actualKwh: 53.2,
    roundTripEffPct: 90.4,
    peakExportKw: 8.4,
    ratedInverterKw: 10.0,
    ctMismatchPct: 1.8,
  }),
  Object.freeze({
    siteId: 'PW-102',
    name: 'Bayview Estates',
    expectedKwh: 49.5,
    actualKwh: 50.1,
    roundTripEffPct: 89.2,
    peakExportKw: 8.1,
    ratedInverterKw: 10.0,
    ctMismatchPct: 2.4,
  }),
  Object.freeze({
    siteId: 'PW-103',
    name: 'Pinecrest Microgrid',
    expectedKwh: 54.0,
    actualKwh: 47.0,
    roundTripEffPct: 88.6,
    peakExportKw: 7.6,
    ratedInverterKw: 7.6,
    ctMismatchPct: 3.1,
  }),
  Object.freeze({
    siteId: 'PW-104',
    name: 'Lakewood Commercial',
    expectedKwh: 51.0,
    actualKwh: 49.4,
    roundTripEffPct: 81.2,
    peakExportKw: 7.9,
    ratedInverterKw: 10.0,
    ctMismatchPct: 16.8,
  }),
  Object.freeze({
    siteId: 'PW-105',
    name: 'Weston Solar Array',
    expectedKwh: 53.0,
    actualKwh: 28.5,
    roundTripEffPct: 87.5,
    peakExportKw: 5.2,
    ratedInverterKw: 10.0,
    ctMismatchPct: 2.9,
  }),
]);

const SUPPORTED_MODELS = Object.freeze(['Model 3', 'Model Y', 'Model S', 'Model X']);
const NHTSA_RECALLS_PORTAL_URL = 'https://www.nhtsa.gov/recalls';
const TESLA_EPC_URL = 'https://epc.tesla.com/';

const SUBSYSTEM_NODES = Object.freeze({
  lv_power: Object.freeze({
    id: 'sub:lv_power',
    type: 'Subsystem',
    label: 'Low-Voltage Power Distribution (12V / 16V & VCFRONT)',
    nhtsaId: 'nhtsa:electrical_lv',
    epcId: 'epc:group_17',
  }),
  hv_battery: Object.freeze({
    id: 'sub:hv_battery',
    type: 'Subsystem',
    label: 'High-Voltage Battery Pack & BMS',
    nhtsaId: 'nhtsa:propulsion_hv',
    epcId: 'epc:group_16',
  }),
  drive_unit: Object.freeze({
    id: 'sub:drive_unit',
    type: 'Subsystem',
    label: 'Drive Unit & Traction Power Inverter',
    nhtsaId: 'nhtsa:powertrain_inverter',
    epcId: 'epc:group_39',
  }),
  thermal_mgmt: Object.freeze({
    id: 'sub:thermal_mgmt',
    type: 'Subsystem',
    label: 'Heat Pump, Supermanifold & Thermal Control',
    nhtsaId: 'nhtsa:thermal_defrost',
    epcId: 'epc:group_18',
  }),
  pcs_charging: Object.freeze({
    id: 'sub:pcs_charging',
    type: 'Subsystem',
    label: 'Power Conversion System (Onboard AC Charger & DC-DC)',
    nhtsaId: 'nhtsa:electrical_pcs',
    epcId: 'epc:group_44_pcs',
  }),
  charge_port: Object.freeze({
    id: 'sub:charge_port',
    type: 'Subsystem',
    label: 'Charge Port ECU, Latch & HV Inlet',
    nhtsaId: 'nhtsa:electrical_charge_port',
    epcId: 'epc:group_44_port',
  }),
  infotainment_adas: Object.freeze({
    id: 'sub:infotainment_adas',
    type: 'Subsystem',
    label: 'Car Computer (MCU) & Exterior ADAS Cameras',
    nhtsaId: 'nhtsa:adas_visibility',
    epcId: 'epc:group_21',
  }),
  gateway_network: Object.freeze({
    id: 'sub:gateway_network',
    type: 'Subsystem',
    label: 'Central Security Gateway & CAN Bus Network',
    nhtsaId: 'nhtsa:electrical_gateway',
    epcId: 'epc:group_17_gtw',
  }),
  propulsion_controls: Object.freeze({
    id: 'sub:propulsion_controls',
    type: 'Subsystem',
    label: 'Accelerator Pedal Position & Torque Control',
    nhtsaId: 'nhtsa:speed_control',
    epcId: 'epc:group_32',
  }),
});

const NHTSA_REF_NODES = Object.freeze({
  'nhtsa:electrical_lv': Object.freeze({
    id: 'nhtsa:electrical_lv',
    type: 'PublicNhtsaRef',
    category: 'ELECTRICAL SYSTEM: 12V / 16V Low-Voltage Support & Power Distribution',
    summary: 'Cross-check public NHTSA recalls and manufacturer communications for low-voltage battery, VCFRONT eFuse, and DC-DC support drops.',
  }),
  'nhtsa:propulsion_hv': Object.freeze({
    id: 'nhtsa:propulsion_hv',
    type: 'PublicNhtsaRef',
    category: 'ELECTRICAL SYSTEM: PROPULSION SYSTEM: TRACTION BATTERY',
    summary: 'Cross-check public NHTSA traction battery TSBs, BMS calibration bulletins, and verify 8-year factory HV battery warranty eligibility.',
  }),
  'nhtsa:powertrain_inverter': Object.freeze({
    id: 'nhtsa:powertrain_inverter',
    type: 'PublicNhtsaRef',
    category: 'POWER TRAIN: ELECTRIC PROPULSION DRIVE UNIT & INVERTER',
    summary: 'Cross-check public NHTSA campaigns covering drive inverter power-loss notices, HV harness ingress, and rear/front drive unit bulletins.',
  }),
  'nhtsa:thermal_defrost': Object.freeze({
    id: 'nhtsa:thermal_defrost',
    type: 'PublicNhtsaRef',
    category: 'VISIBILITY: DEFROSTER/DEFOGGER SYSTEM & HEAT PUMP THERMAL',
    summary: 'Cross-check public NHTSA cold-weather heat pump / defrost campaigns (including public heat-pump valve and pressure-sensor bulletins).',
  }),
  'nhtsa:electrical_pcs': Object.freeze({
    id: 'nhtsa:electrical_pcs',
    type: 'PublicNhtsaRef',
    category: 'ELECTRICAL SYSTEM: ONBOARD CHARGER & DC-DC CONVERTER (PCS)',
    summary: 'Cross-check public NHTSA manufacturer communications for onboard AC charging curtailment and 12V/16V converter rail dropouts.',
  }),
  'nhtsa:electrical_charge_port': Object.freeze({
    id: 'nhtsa:electrical_charge_port',
    type: 'PublicNhtsaRef',
    category: 'ELECTRICAL SYSTEM: CHARGING INLET & PORT LATCH',
    summary: 'Cross-check public NHTSA charging port ECU, latch actuator, and NACS/J1772 thermal sensor bulletins.',
  }),
  'nhtsa:adas_visibility': Object.freeze({
    id: 'nhtsa:adas_visibility',
    type: 'PublicNhtsaRef',
    category: 'BACK OVER PREVENTION / FORWARD COLLISION AVOIDANCE: CAMERA & DISPLAY',
    summary: 'Cross-check public NHTSA rearview camera, car computer display, and software OTA recall records for the target VIN.',
  }),
  'nhtsa:electrical_gateway': Object.freeze({
    id: 'nhtsa:electrical_gateway',
    type: 'PublicNhtsaRef',
    category: 'ELECTRICAL SYSTEM: WIRING & CENTRAL GATEWAY COMMUNICATIONS',
    summary: 'Cross-check public NHTSA wiring harness chafing, water intrusion, and CAN bus communication bulletins.',
  }),
  'nhtsa:speed_control': Object.freeze({
    id: 'nhtsa:speed_control',
    type: 'PublicNhtsaRef',
    category: 'VEHICLE SPEED CONTROL: ACCELERATOR PEDAL & TORQUE MONITOR',
    summary: 'Cross-check public NHTSA accelerator pedal sensor and propulsion torque-limit safety campaigns.',
  }),
});

const EPC_GROUP_NODES = Object.freeze({
  'epc:group_17': Object.freeze({
    id: 'epc:group_17',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '17',
    groupName: 'Group 17 - Electrical (LV Battery, VCFRONT & Low-Voltage Harnesses)',
  }),
  'epc:group_16': Object.freeze({
    id: 'epc:group_16',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '16',
    groupName: 'Group 16 - High Voltage Battery System (Pack, Contactor & HV Interlock)',
  }),
  'epc:group_39': Object.freeze({
    id: 'epc:group_39',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '39',
    groupName: 'Group 39 - Drive Units (Front/Rear Inverter, Stator & HV Drive Harness)',
  }),
  'epc:group_18': Object.freeze({
    id: 'epc:group_18',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '18',
    groupName: 'Group 18 - Thermal Management (Heat Pump Compressor, Supermanifold & PT Sensors)',
  }),
  'epc:group_44_pcs': Object.freeze({
    id: 'epc:group_44_pcs',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '44',
    groupName: 'Group 44 - High Voltage Charging (Power Conversion System & HV Bus)',
  }),
  'epc:group_44_port': Object.freeze({
    id: 'epc:group_44_port',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '44',
    groupName: 'Group 44 - High Voltage Charging (Charge Port ECU, Latch & Inlet Harness)',
  }),
  'epc:group_21': Object.freeze({
    id: 'epc:group_21',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '21',
    groupName: 'Group 21 - Infotainment & ADAS (Car Computer, Display & Exterior Cameras)',
  }),
  'epc:group_17_gtw': Object.freeze({
    id: 'epc:group_17_gtw',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '17',
    groupName: 'Group 17 - Electrical (Central Security Gateway & Body CAN Harnesses)',
  }),
  'epc:group_32': Object.freeze({
    id: 'epc:group_32',
    type: 'PublicEpcPartGroup',
    epcGroupCode: '32',
    groupName: 'Group 32 - Brakes & Driver Controls (Accelerator Pedal Assembly & Sensor)',
  }),
});

const ALERT_CATALOG = Object.freeze({
  VCFRONT_a182: Object.freeze({
    code: 'VCFRONT_a182',
    title: 'Low-voltage electrical power support / battery voltage alert',
    severity: 'high',
    subsystemKey: 'lv_power',
    diagMinutesSaved: 25,
    plainEnglish: 'the vehicle low-voltage support battery or front power distribution controller reported an abnormal voltage condition',
    triageSteps: Object.freeze([
      {
        id: 'step:lv_measure_voltage',
        action: 'Measure resting 12V lead-acid or 16V Li-ion low-voltage rail and verify DC-DC PCS charging output under cabin load.',
        safetyNote: 'Verify battery chemistry (12V AGM vs 16V Li-ion) before connecting any external jump or maintainer.',
        estMinutes: 15,
      },
      {
        id: 'step:lv_inspect_grounds',
        action: 'Inspect front body controller (VCFRONT) grounds, penthouse LV feed, and parasitic sleep draw for aftermarket accessories.',
        safetyNote: 'Power down low-voltage loop cleanly before disconnecting controller connectors.',
        estMinutes: 20,
      },
    ]),
  }),
  BMS_a079: Object.freeze({
    code: 'BMS_a079',
    title: 'High-voltage battery maximum charge state reduced / brick imbalance',
    severity: 'critical',
    subsystemKey: 'hv_battery',
    diagMinutesSaved: 40,
    plainEnglish: 'the high-voltage battery management system limited maximum charging due to an internal cell-group voltage or capacity imbalance',
    triageSteps: Object.freeze([
      {
        id: 'step:hv_brick_delta',
        action: 'Capture minimum/maximum cell brick voltages, pack imbalance mV delta, and HV isolation resistance via bi-directional EV scan tool.',
        safetyNote: 'Confirm HV safety interlocks and Class 0 insulated PPE before any HV enclosure testing.',
        estMinutes: 20,
      },
      {
        id: 'step:hv_warranty_check',
        action: 'Verify 8-year / 100k-150k mile factory HV battery warranty status before quoting customer-pay pack replacement or reman work.',
        safetyNote: 'Document full-charge limit % and odometer on the intake DVI for customer transparency.',
        estMinutes: 10,
      },
    ]),
  }),
  BMS_a066: Object.freeze({
    code: 'BMS_a066',
    title: 'High-voltage battery maximum charge level degraded / pack health alert',
    severity: 'critical',
    subsystemKey: 'hv_battery',
    diagMinutesSaved: 35,
    plainEnglish: 'the high-voltage traction battery reported reduced usable capacity or charge ceiling requiring cell-balance evaluation',
    triageSteps: Object.freeze([
      {
        id: 'step:hv_soc_ceiling',
        action: 'Log active SOC charge cap, module temperature spread, and DC fast-charge history to separate cell imbalance from sensor drift.',
        safetyNote: 'Do not force-charge a pack presenting active BMS charge curtailment alerts.',
        estMinutes: 20,
      },
      {
        id: 'step:hv_coolant_check',
        action: 'Inspect battery coolant loop level and verify no secondary thermal restriction is elevating pack temperatures during charging.',
        safetyNote: 'Follow high-voltage lockout-tagout rules before inspecting underbody HV harnesses.',
        estMinutes: 15,
      },
    ]),
  }),
  DI_a138: Object.freeze({
    code: 'DI_a138',
    title: 'Drive inverter / propulsion power-limit or isolation fault',
    severity: 'critical',
    subsystemKey: 'drive_unit',
    diagMinutesSaved: 35,
    plainEnglish: 'the electric drive unit inverter detected an electrical or propulsion fault that can restrict acceleration or prevent driving',
    triageSteps: Object.freeze([
      {
        id: 'step:di_hv_harness',
        action: 'Inspect orange HV drive-unit harness, inverter seal grommets, and underbody connector pins for moisture or coolant intrusion.',
        safetyNote: 'High-voltage isolation test requires full HV depower, zero-energy verification, and Class 0 insulated gloves.',
        estMinutes: 25,
      },
      {
        id: 'step:di_isolation_check',
        action: 'Perform meg-ohm insulation resistance test across drive inverter phases and inspect drive unit fluid condition.',
        safetyNote: 'Never energize HV contactors if isolation resistance is below manufacturer safety threshold.',
        estMinutes: 25,
      },
    ]),
  }),
  THC_d0018: Object.freeze({
    code: 'THC_d0018',
    title: 'Thermal controller / heat pump or supermanifold performance fault',
    severity: 'high',
    subsystemKey: 'thermal_mgmt',
    diagMinutesSaved: 30,
    plainEnglish: 'the heat pump and thermal management system detected an abnormal refrigerant pressure, valve, or cabin-heating fault',
    triageSteps: Object.freeze([
      {
        id: 'step:thc_pt_sensors',
        action: 'Compare live refrigerant pressure/temperature sensor readings at ambient soak to identify skewed PT sensors or compressor shutdowns.',
        safetyNote: 'Verify refrigerant type (R-1234yf) and use EV-compatible non-conductive POE oil equipment only.',
        estMinutes: 20,
      },
      {
        id: 'step:thc_supermanifold',
        action: 'Run thermal system valve sweep, verify coolant reservoir level, and check supermanifold actuator positions.',
        safetyNote: 'Keep hands clear of cooling fans during active thermal actuator tests.',
        estMinutes: 20,
      },
    ]),
  }),
  PCS_a019: Object.freeze({
    code: 'PCS_a019',
    title: 'Power Conversion System AC charging / DC-DC converter fault',
    severity: 'high',
    subsystemKey: 'pcs_charging',
    diagMinutesSaved: 30,
    plainEnglish: 'the onboard Power Conversion System reported an issue converting AC wall power or supporting the low-voltage electrical rail',
    triageSteps: Object.freeze([
      {
        id: 'step:pcs_ac_vs_dc',
        action: 'Test Level 2 AC charging current per phase vs DC fast charging to isolate failed onboard AC charger stages inside the PCS.',
        safetyNote: 'Disconnect external EVSE and verify zero HV voltage before inspecting PCS bus bars.',
        estMinutes: 20,
      },
      {
        id: 'step:pcs_coolant_rail',
        action: 'Verify PCS coolant loop flow and confirm stable 12V/16V DC-DC rail output during HVAC and headlight load.',
        safetyNote: 'Watch for simultaneous VCFRONT low-voltage alerts indicating DC-DC dropout.',
        estMinutes: 15,
      },
    ]),
  }),
  CP_a051: Object.freeze({
    code: 'CP_a051',
    title: 'Charge port latch, pilot signal, or inlet communication alert',
    severity: 'medium',
    subsystemKey: 'charge_port',
    diagMinutesSaved: 22,
    plainEnglish: 'the charging port latch or communication sensor could not confirm a secure connection with the charging cable',
    triageSteps: Object.freeze([
      {
        id: 'step:cp_inspect_pins',
        action: 'Visually inspect NACS/inlet power and pilot pins for debris, bent contacts, or heat discoloration, and verify manual trunk release cable slack.',
        safetyNote: 'Do not probe HV charge inlet pins while an EVSE is connected or vehicle contactors are closed.',
        estMinutes: 15,
      },
      {
        id: 'step:cp_latch_test',
        action: 'Cycle charge port door and latch actuator in Service Mode while monitoring proximity and pilot voltage signals.',
        safetyNote: 'Confirm inlet temperature sensors read near ambient to avoid false thermal throttling.',
        estMinutes: 15,
      },
    ]),
  }),
  UI_a137: Object.freeze({
    code: 'UI_a137',
    title: 'Infotainment car computer (MCU) or ADAS camera alert',
    severity: 'medium',
    subsystemKey: 'infotainment_adas',
    diagMinutesSaved: 20,
    plainEnglish: 'the central vehicle computer or exterior driver-assistance camera feed reported an interrupted signal or calibration error',
    triageSteps: Object.freeze([
      {
        id: 'step:ui_camera_feed',
        action: 'Inspect live camera preview feeds, coaxial repeater/pillar connectors, and firmware build status in Service Mode.',
        safetyNote: 'Verify rearview camera feed operates reliably before releasing vehicle for road test.',
        estMinutes: 15,
      },
      {
        id: 'step:ui_mcu_health',
        action: 'Check MCU storage health and Ethernet/LVDS cable seating before replacing display or camera modules.',
        safetyNote: 'Back up customer driver settings notes before full power-off resets.',
        estMinutes: 15,
      },
    ]),
  }),
  GTW_w157: Object.freeze({
    code: 'GTW_w157',
    title: 'Central gateway communication or vehicle configuration warning',
    severity: 'medium',
    subsystemKey: 'gateway_network',
    diagMinutesSaved: 25,
    plainEnglish: 'the vehicle central communications gateway detected a missing or noisy signal on an internal control network',
    triageSteps: Object.freeze([
      {
        id: 'step:gtw_can_health',
        action: 'Check CAN bus termination resistance (~60 ohms), inspect missing ECU heartbeats, and scan passenger footwell harnesses for moisture.',
        safetyNote: 'Power down low-voltage bus before measuring CAN termination resistance.',
        estMinutes: 20,
      },
      {
        id: 'step:gtw_config_verify',
        action: 'Confirm no unconfigured aftermarket modules or recent body-shop replacements are disturbing gateway bus traffic.',
        safetyNote: 'Avoid blindly reflashing gateway firmware until physical CAN bus shorts are cleared.',
        estMinutes: 15,
      },
    ]),
  }),
  PM_a032: Object.freeze({
    code: 'PM_a032',
    title: 'Pedal monitor / propulsion torque correlation alert',
    severity: 'high',
    subsystemKey: 'propulsion_controls',
    diagMinutesSaved: 25,
    plainEnglish: 'the accelerator pedal sensor monitor detected an inconsistent signal and limited drive power as a safety precaution',
    triageSteps: Object.freeze([
      {
        id: 'step:pm_dual_channel',
        action: 'Graph dual-channel Hall-effect accelerator pedal voltage curves from 0% to 100% travel and check for dropouts or channel mismatch.',
        safetyNote: 'Perform stationary sensor sweeps in Park before any low-speed yard test.',
        estMinutes: 15,
      },
      {
        id: 'step:pm_connector_check',
        action: 'Inspect pedal assembly harness connector for pin fretting or floor-mat/water intrusion and verify brake switch plausibility.',
        safetyNote: 'Do not clear torque-limit alerts for road delivery without reproducing and resolving root signal loss.',
        estMinutes: 15,
      },
    ]),
  }),
});

const SYMPTOM_RULES = Object.freeze([
  Object.freeze({ code: 'THC_d0018', pattern: /\b(heat\s*pump|no\s*heat|cabin\s*heat|ac\s*blow\w*|cold\s*air|supermanifold|octovalve|defrost\w*|hvac|refrigerant)\b/i }),
  Object.freeze({ code: 'BMS_a079', pattern: /\b(max\s*charge|unable\s*to\s*charge|charge\s*limit\w*|hv\s*battery|traction\s*battery|pack\s*imbalance|brick\s*voltage|bms)\b/i }),
  Object.freeze({ code: 'BMS_a066', pattern: /\b(range\s*drop\w*|battery\s*degrad\w*|pack\s*health|won'?t\s*charge\s*past)\b/i }),
  Object.freeze({ code: 'VCFRONT_a182', pattern: /\b(12v|16v|low\s*voltage|dead\s*battery|vcfront|car\s*won'?t\s*wake|electrical\s*power\s*reduced)\b/i }),
  Object.freeze({ code: 'PCS_a019', pattern: /\b(level\s*2|ac\s*charg\w*|onboard\s*charger|wall\s*connector|pcs|dc-dc|slow\s*ac)\b/i }),
  Object.freeze({ code: 'CP_a051', pattern: /\b(charge\s*port|latch\w*|cable\s*stuck|won'?t\s*unlock\s*charger|pilot\s*signal|charge\s*door)\b/i }),
  Object.freeze({ code: 'DI_a138', pattern: /\b(drive\s*unit|inverter|reduced\s*power|won'?t\s*shift|isolation\s*fault|motor\s*fault|propulsion)\b/i }),
  Object.freeze({ code: 'UI_a137', pattern: /\b(cameras?|black\s*screen|autopilot\s*unavailable|mcu|infotainment|touchscreen|display\s*blank)\b/i }),
  Object.freeze({ code: 'GTW_w157', pattern: /\b(gateway|can\s*bus|communication\s*lost|no\s*comms|water\s*footwell|module\s*offline)\b/i }),
  Object.freeze({ code: 'PM_a032', pattern: /\b(accelerator|pedal|throttl\w*|limp\s*mode|torque\s*limit\w*)\b/i }),
]);

function round2(value) {
  return Math.round(value * 100) / 100;
}

function round1(value) {
  return Math.round(value * 10) / 10;
}

function clampNumber(raw, fallback, min, max) {
  if (raw === undefined || raw === null || raw === '' || typeof raw === 'boolean' || Array.isArray(raw)) return fallback;
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, n));
}

function sanitizeText(raw, fallback, maxLen = 80) {
  const cleaned = String(raw ?? '').replace(/[\r\n\t]+/g, ' ').trim().slice(0, maxLen);
  return cleaned || fallback;
}

export function escapeCsvFormulaSafe(value) {
  const raw = String(value ?? '');
  const trimmedStart = raw.replace(/^[\s]+/, '');
  const isPureNumber = /^-?\d+(?:\.\d+)?$/.test(trimmedStart);
  const safe = !isPureNumber && /^[=+\-@\t\r]/.test(trimmedStart) ? `'${raw}` : raw;
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

function normalizeRegion(raw) {
  const key = String(raw || '').trim().toUpperCase();
  return POWERWALL_REGIONS[key] ? key : 'TX_ERCOT';
}

function buildDefaultPowerwallSites(avgSystemKw) {
  const scale = avgSystemKw / 10.5;
  return BASE_SAMPLE_SITES.map((s) => ({
    siteId: s.siteId,
    name: s.name,
    expectedKwh: round1(s.expectedKwh * scale),
    actualKwh: round1(s.actualKwh * scale),
    roundTripEffPct: s.roundTripEffPct,
    peakExportKw: round1(s.peakExportKw * scale),
    ratedInverterKw: round1(s.ratedInverterKw * scale),
    ctMismatchPct: s.ctMismatchPct,
  }));
}

function normalizeSite(raw, idx, avgSystemKw) {
  const fallbackExpected = round1(avgSystemKw * 4.8);
  const fallbackInverter = round1(Math.max(3, avgSystemKw * 0.92));
  const expectedKwh = round1(clampNumber(raw?.expectedKwh, fallbackExpected, 0.5, 50000));
  const actualKwh = round1(clampNumber(raw?.actualKwh, expectedKwh, 0, 50000));
  const ratedInverterKw = round1(clampNumber(raw?.ratedInverterKw, fallbackInverter, 1, 5000));
  const peakExportKw = round1(clampNumber(raw?.peakExportKw, round1(ratedInverterKw * 0.8), 0, 5000));
  const roundTripEffPct = round1(clampNumber(raw?.roundTripEffPct, 89.0, 40, 100));
  const ctMismatchPct = round1(clampNumber(raw?.ctMismatchPct, 2.0, 0, 100));
  return {
    siteId: sanitizeText(raw?.siteId, `PW-${101 + idx}`, 32),
    name: sanitizeText(raw?.name, `Powerwall Site ${idx + 1}`, 80),
    expectedKwh,
    actualKwh,
    roundTripEffPct,
    peakExportKw,
    ratedInverterKw,
    ctMismatchPct,
  };
}

function classifySiteSeverity(score) {
  if (score >= 70) return 'critical';
  if (score >= 45) return 'high';
  if (score >= 20) return 'watch';
  return 'healthy';
}

function recommendSiteAction(flags) {
  if (!flags.length) return 'Healthy: keep automated TOU/VPP arbitrage dispatch active';
  const actions = [];
  if (flags.includes('underperforming_solar')) actions.push('Check PV string/MPPT outage & shading telemetry before rolling truck');
  if (flags.includes('inverter_clipping')) actions.push('Shift Powerwall DC-coupled charging window into solar noon peak');
  if (flags.includes('ct_miscalibration')) actions.push('Run remote Neurio/Tesla CT polarity & phase calibration audit');
  if (flags.includes('battery_rte_degradation')) actions.push('Inspect Powerwall thermal cooling loop & inverter efficiency log');
  return actions.join('; ');
}

export function analyzePowerwallFleetMl(input = {}) {
  const safeInput = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const installerName = sanitizeText(safeInput.installerName, 'SolarGrid O&M Partners', 80);
  const regionCode = normalizeRegion(safeInput.region);
  const regionMeta = POWERWALL_REGIONS[regionCode];
  const siteCount = Math.round(clampNumber(safeInput.siteCount, 85, 1, 2000));
  const avgPowerwallsPerSite = round1(clampNumber(safeInput.avgPowerwallsPerSite, 2, 1, 6));
  const avgSystemKw = round1(clampNumber(safeInput.avgSystemKw, 10.5, 2, 250));
  const monthlyTruckRollCostUsd = round2(clampNumber(safeInput.monthlyTruckRollCostUsd, 285, 0, 5000));

  const usingCustomSites = Array.isArray(safeInput.sites) && safeInput.sites.length > 0;
  if (usingCustomSites && safeInput.sites.length > MAX_CUSTOM_SITES) {
    return {
      ok: false,
      status: 400,
      error: 'too_many_sites',
      maxSites: MAX_CUSTOM_SITES,
      receivedSites: safeInput.sites.length,
    };
  }
  const rawSites = usingCustomSites
    ? safeInput.sites.map((s, idx) => normalizeSite(s, idx, avgSystemKw))
    : buildDefaultPowerwallSites(avgSystemKw);

  const residuals = rawSites.map((s) => s.actualKwh - s.expectedKwh);
  const residualMean = residuals.reduce((acc, r) => acc + r, 0) / residuals.length;
  const variance = residuals.reduce((acc, r) => acc + ((r - residualMean) ** 2), 0) / residuals.length;
  const residualStd = Math.sqrt(variance);
  const zDenominator = Math.max(residualStd, 1.5);

  const severityCounts = { critical: 0, high: 0, watch: 0, healthy: 0 };
  const evaluatedSites = rawSites.map((site, idx) => {
    const residualKwh = round2(residuals[idx]);
    const zScore = round2(residualKwh / zDenominator);
    const deficitPct = site.expectedKwh > 0
      ? round1(Math.max(0, ((site.expectedKwh - site.actualKwh) / site.expectedKwh) * 100))
      : 0;

    const flags = [];
    let score = 0;

    if (zScore <= -1.8) {
      flags.push('underperforming_solar');
      score += Math.min(75, Math.round(25 + Math.abs(zScore) * 14 + deficitPct * 0.45));
    }
    if (site.peakExportKw >= site.ratedInverterKw * 0.98 && site.actualKwh < site.expectedKwh * 0.9) {
      flags.push('inverter_clipping');
      score += Math.min(40, Math.round(26 + deficitPct * 0.7));
    }
    if (site.ctMismatchPct >= 12) {
      flags.push('ct_miscalibration');
      score += Math.min(38, Math.round(22 + (site.ctMismatchPct - 12) * 1.4));
    }
    if (site.roundTripEffPct < 84) {
      flags.push('battery_rte_degradation');
      score += Math.min(42, Math.round(24 + (84 - site.roundTripEffPct) * 2.8));
    }

    const anomalyRiskScore = Math.max(0, Math.min(100, Math.round(score)));
    const severity = classifySiteSeverity(anomalyRiskScore);
    severityCounts[severity] += 1;

    return {
      ...site,
      residualKwh,
      zScore,
      deficitPct,
      flags,
      anomalyRiskScore,
      severity,
      recommendedAction: recommendSiteAction(flags),
    };
  });

  evaluatedSites.sort((a, b) => b.anomalyRiskScore - a.anomalyRiskScore || a.zScore - b.zScore);

  const totalPowerwalls = Math.round(siteCount * avgPowerwallsPerSite);
  const annualArbitragePerPowerwallUsd = regionMeta.annualArbitragePerPowerwallUsd;
  const annualArbitrageValueUsd = round2(totalPowerwalls * annualArbitragePerPowerwallUsd);
  const avoidedTruckRollsPerYear = Math.max(1, Math.round(siteCount * 0.5));
  const annualTruckRollSavingsUsd = round2(avoidedTruckRollsPerYear * monthlyTruckRollCostUsd);
  const totalAnnualFleetValueUsd = round2(annualArbitrageValueUsd + annualTruckRollSavingsUsd);

  let tierCode = 'installer_core_299';
  let tierLabel = 'Installer Core (<= 75 sites)';
  let monthlyPriceUsd = 299;
  let onboardingFeeUsd = 499;
  if (siteCount > 250) {
    tierCode = 'enterprise_per_site_3';
    tierLabel = 'Enterprise Fleet (> 250 sites @ $3/site/mo)';
    monthlyPriceUsd = round2(siteCount * 3);
    onboardingFeeUsd = 1500;
  } else if (siteCount > 75) {
    tierCode = 'regional_scale_699';
    tierLabel = 'Regional O&M Scale (76-250 sites)';
    monthlyPriceUsd = 699;
    onboardingFeeUsd = 499;
  }

  const teslaEnergySitesApiMonthlyUsd = 0;
  const estimatedCloudInfraMonthlyUsd = round2(Math.max(4, siteCount * 0.08));
  const grossMarginPct = round1(((monthlyPriceUsd - teslaEnergySitesApiMonthlyUsd - estimatedCloudInfraMonthlyUsd) / monthlyPriceUsd) * 100);
  const annualSubscriptionUsd = round2(monthlyPriceUsd * 12);
  const netAnnualInstallerRoiUsd = round2(totalAnnualFleetValueUsd - annualSubscriptionUsd - onboardingFeeUsd);

  const omActionCsvRows = evaluatedSites.map((s) => [
    s.siteId,
    s.name,
    installerName,
    regionCode,
    s.expectedKwh.toFixed(1),
    s.actualKwh.toFixed(1),
    s.zScore.toFixed(2),
    s.roundTripEffPct.toFixed(1),
    s.peakExportKw.toFixed(1),
    s.ratedInverterKw.toFixed(1),
    s.ctMismatchPct.toFixed(1),
    String(s.anomalyRiskScore),
    s.severity,
    s.flags.join('|') || 'none',
    s.recommendedAction,
  ].map(escapeCsvFormulaSafe).join(','));

  return {
    ok: true,
    inputs: {
      installerName,
      region: regionCode,
      regionName: regionMeta.name,
      siteCount,
      avgPowerwallsPerSite,
      totalPowerwalls,
      avgSystemKw,
      monthlyTruckRollCostUsd,
      usedSampleSites: !usingCustomSites,
    },
    mlStats: {
      analyzedSiteCount: evaluatedSites.length,
      fleetResidualMeanKwh: round2(residualMean),
      fleetResidualStdKwh: round2(residualStd),
      zScoreDenominatorKwh: round2(zDenominator),
      anomalousSiteCount: evaluatedSites.filter((s) => s.flags.length > 0).length,
      severityCounts,
    },
    sites: evaluatedSites,
    arbitrageAndOm: {
      region: regionCode,
      program: regionMeta.program,
      annualArbitragePerPowerwallUsd,
      annualArbitrageValueUsd,
      avoidedTruckRollsPerYear,
      annualTruckRollSavingsUsd,
      totalAnnualFleetValueUsd,
    },
    commercials: {
      recommendedTier: {
        code: tierCode,
        label: tierLabel,
        monthlyPriceUsd,
        onboardingFeeUsd,
        annualSubscriptionUsd,
      },
      pricingLadder: [
        { tier: 'Installer Core', maxSites: 75, monthlyPriceUsd: 299, onboardingFeeUsd: 499 },
        { tier: 'Regional O&M Scale', maxSites: 250, monthlyPriceUsd: 699, onboardingFeeUsd: 499 },
        { tier: 'Enterprise Multi-Site', minSites: 251, perSiteMonthlyUsd: 3, onboardingFeeUsd: 1500 },
      ],
      teslaEnergySitesApiMonthlyUsd,
      estimatedCloudInfraMonthlyUsd,
      grossMarginPct,
      netAnnualInstallerRoiUsd,
      netzeroComparison: {
        netzeroConsumerSiteCap: 3,
        sitesBlockedByNetzero: Math.max(0, siteCount - 3),
        apiCostAdvantage: '$0.00/mo Tesla energy_sites API COGS with unlimited multi-site installer O&M',
      },
    },
    omActionCsvHeader: OM_ACTION_CSV_HEADER,
    omActionCsvRows,
    generatedAt: new Date().toISOString(),
  };
}

function normalizeTeslaModel(raw) {
  const s = String(raw || '').trim().toLowerCase();
  const match = SUPPORTED_MODELS.find((m) => m.toLowerCase() === s);
  if (match) return match;
  if (s.includes('3')) return 'Model 3';
  if (s.includes('s')) return 'Model S';
  if (s.includes('x')) return 'Model X';
  return 'Model Y';
}

function parseAlertCodes(rawAlertsLog, symptomText) {
  const combined = `${String(rawAlertsLog || '')}\n${String(symptomText || '')}`;
  const found = [];
  const seen = new Set();
  for (const match of combined.matchAll(/(?<![A-Za-z0-9_])([A-Za-z]{2,8})_([A-Za-z]\d{3,5})(?![A-Za-z0-9])/g)) {
    const normalized = `${match[1].toUpperCase()}_${match[2].toLowerCase()}`;
    if (!seen.has(normalized)) {
      seen.add(normalized);
      found.push(normalized);
    }
  }
  return found;
}

function buildNhtsaLookupUrl(modelYear, model) {
  return `https://www.nhtsa.gov/vehicle/${modelYear}/TESLA/${encodeURIComponent(model.toUpperCase())}`;
}

export function diagnoseTeslaServiceGraphRag(input = {}) {
  const safeInput = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const shopName = sanitizeText(safeInput.shopName, 'Independent EV Service Center', 80)
    .replace(/\b[A-HJ-NPR-Z0-9]{17}\b/gi, (m) => maskTeslaVin(m) || '***');
  const rawVin = sanitizeText(safeInput.vin, '', 32).toUpperCase();
  const vin = maskTeslaVin(rawVin) || '***412088';
  const model = normalizeTeslaModel(safeInput.model);
  const modelYear = Math.round(clampNumber(safeInput.modelYear, 2023, 2016, 2027));
  const odometerMi = Math.round(clampNumber(safeInput.odometerMi, 64500, 0, 500000));
  const symptomText = String(safeInput.symptomText || '').trim().slice(0, 1200);
  const rawAlertsLog = String(safeInput.rawAlertsLog || '').trim().slice(0, 4000);
  const monthlyTeslaRos = Math.round(clampNumber(safeInput.monthlyTeslaRos, 28, 1, 500));
  const shopLaborRateUsd = round2(clampNumber(safeInput.shopLaborRateUsd, 175, 50, 500));

  const parsedCodes = parseAlertCodes(rawAlertsLog, symptomText);
  const matchedEntries = [];
  const unmatchedCodes = [];
  const addedAlertCodes = new Set();

  for (const code of parsedCodes) {
    if (ALERT_CATALOG[code]) {
      addedAlertCodes.add(code);
      matchedEntries.push({ entry: ALERT_CATALOG[code], matchedBy: 'alert_code_log' });
    } else {
      unmatchedCodes.push(code);
    }
  }

  if (symptomText) {
    for (const rule of SYMPTOM_RULES) {
      if (rule.pattern.test(symptomText) && !addedAlertCodes.has(rule.code)) {
        addedAlertCodes.add(rule.code);
        matchedEntries.push({ entry: ALERT_CATALOG[rule.code], matchedBy: 'symptom_keyword' });
      }
    }
  }

  const matchMode = matchedEntries.length > 0
    ? (matchedEntries.some((m) => m.matchedBy === 'alert_code_log') ? 'alert_code_graph_traversal' : 'symptom_keyword_graph_traversal')
    : 'general_ev_intake';

  const graphNodesMap = new Map();
  const graphEdges = [];
  const edgeKeys = new Set();
  const addNode = (node) => {
    if (!graphNodesMap.has(node.id)) graphNodesMap.set(node.id, node);
  };
  const addEdge = (from, to, relation) => {
    const k = `${from}|${relation}|${to}`;
    if (!edgeKeys.has(k)) {
      edgeKeys.add(k);
      graphEdges.push({ from, to, relation });
    }
  };

  const alerts = [];
  const subsystemMap = new Map();
  const nhtsaMap = new Map();
  const epcMap = new Map();
  const checklistMap = new Map();

  const nhtsaLookupUrl = buildNhtsaLookupUrl(modelYear, model);

  if (matchedEntries.length > 0) {
    for (const { entry, matchedBy } of matchedEntries) {
      const alertNodeId = `alert:${entry.code}`;
      addNode({ id: alertNodeId, type: 'AlertCode', label: `${entry.code}: ${entry.title}` });
      alerts.push({
        code: entry.code,
        title: entry.title,
        severity: entry.severity,
        subsystem: entry.subsystemKey,
        matchedBy,
      });

      const sub = SUBSYSTEM_NODES[entry.subsystemKey];
      addNode({ id: sub.id, type: sub.type, label: sub.label });
      addEdge(alertNodeId, sub.id, 'AFFECTS_SUBSYSTEM');
      subsystemMap.set(sub.id, { id: sub.id, key: entry.subsystemKey, name: sub.label });

      const nhtsa = NHTSA_REF_NODES[sub.nhtsaId];
      addNode({ id: nhtsa.id, type: nhtsa.type, label: nhtsa.category });
      addEdge(sub.id, nhtsa.id, 'LINKED_TO_NHTSA_REF');
      nhtsaMap.set(nhtsa.id, {
        id: nhtsa.id,
        category: nhtsa.category,
        summary: nhtsa.summary,
        model,
        modelYear,
        publicLookupUrl: nhtsaLookupUrl,
        recallsPortalUrl: NHTSA_RECALLS_PORTAL_URL,
      });

      const epc = EPC_GROUP_NODES[sub.epcId];
      addNode({ id: epc.id, type: epc.type, label: epc.groupName });
      addEdge(sub.id, epc.id, 'MAPS_TO_EPC_GROUP');
      epcMap.set(epc.id, {
        id: epc.id,
        epcGroupCode: epc.epcGroupCode,
        groupName: epc.groupName,
        catalogUrl: TESLA_EPC_URL,
        subsystem: sub.label,
      });

      for (const step of entry.triageSteps) {
        addNode({ id: step.id, type: 'TriageStep', label: step.action });
        addEdge(alertNodeId, step.id, 'REQUIRES_TRIAGE_STEP');
        addEdge(sub.id, step.id, 'GUIDES_INSPECTION');
        if (!checklistMap.has(step.id)) {
          checklistMap.set(step.id, step);
        }
      }
    }
  } else {
    const intakeNode = { id: 'intake:general_ev', type: 'AlertCode', label: 'Intake: No known ldvs alert code supplied' };
    const sub = SUBSYSTEM_NODES.lv_power;
    const nhtsa = NHTSA_REF_NODES[sub.nhtsaId];
    const epc = EPC_GROUP_NODES[sub.epcId];
    const generalStep = {
      id: 'step:capture_service_mode_alerts',
      action: 'Export active and historical Service Mode alerts (ldvs log) and inspect 12V/16V resting rail plus public NHTSA recall status by VIN.',
      safetyNote: 'Verify vehicle is in Park with HV safety checks before touching underhood orange harnesses.',
      estMinutes: 15,
    };
    addNode(intakeNode);
    addNode({ id: sub.id, type: sub.type, label: sub.label });
    addNode({ id: nhtsa.id, type: nhtsa.type, label: nhtsa.category });
    addNode({ id: epc.id, type: epc.type, label: epc.groupName });
    addNode({ id: generalStep.id, type: 'TriageStep', label: generalStep.action });
    addEdge(intakeNode.id, sub.id, 'AFFECTS_SUBSYSTEM');
    addEdge(sub.id, nhtsa.id, 'LINKED_TO_NHTSA_REF');
    addEdge(sub.id, epc.id, 'MAPS_TO_EPC_GROUP');
    addEdge(intakeNode.id, generalStep.id, 'REQUIRES_TRIAGE_STEP');

    subsystemMap.set(sub.id, { id: sub.id, key: 'lv_power', name: sub.label });
    nhtsaMap.set(nhtsa.id, {
      id: nhtsa.id,
      category: nhtsa.category,
      summary: nhtsa.summary,
      model,
      modelYear,
      publicLookupUrl: nhtsaLookupUrl,
      recallsPortalUrl: NHTSA_RECALLS_PORTAL_URL,
    });
    epcMap.set(epc.id, {
      id: epc.id,
      epcGroupCode: epc.epcGroupCode,
      groupName: epc.groupName,
      catalogUrl: TESLA_EPC_URL,
      subsystem: sub.label,
    });
    checklistMap.set(generalStep.id, generalStep);
  }

  const diagnosticChecklist = [...checklistMap.values()].map((item, idx) => ({
    step: idx + 1,
    id: item.id,
    action: item.action,
    safetyNote: item.safetyNote,
    estMinutes: item.estMinutes,
  }));

  const rawSavedMin = matchedEntries.length > 0
    ? matchedEntries.reduce((acc, m) => acc + m.entry.diagMinutesSaved, 0)
    : 20;
  const estimatedDiagTimeSavedMin = Math.min(95, Math.max(15, rawSavedMin));

  const subsystems = [...subsystemMap.values()];
  const nhtsaReferences = [...nhtsaMap.values()];
  const epcPartCategories = [...epcMap.values()];

  const severityOrder = { critical: 3, high: 2, medium: 1 };
  const highestSeverity = alerts.reduce(
    (best, a) => ((severityOrder[a.severity] || 0) > (severityOrder[best] || 0) ? a.severity : best),
    alerts.length ? alerts[0].severity : 'info',
  );

  const plainFindings = matchedEntries.length > 0
    ? matchedEntries.map((m) => `${m.entry.code} (${m.entry.plainEnglish})`).join('; ')
    : 'an initial multi-system EV inspection is required because no specific Service Mode fault codes were attached yet';

  const safetyHeadline = highestSeverity === 'critical'
    ? 'Priority Safety Note: We recommend holding road delivery until high-voltage and propulsion checks are completed.'
    : (highestSeverity === 'high'
      ? 'Recommended Action: Complete targeted diagnostic verification before approving part replacement.'
      : 'Inspection Status: Standard bench and road-readiness verification recommended.');

  const customerDviPlainEnglish = [
    `${shopName} | Digital Vehicle Inspection Summary`,
    `Vehicle: ${modelYear} Tesla ${model} | VIN: ${vin} | Odometer: ${odometerMi.toLocaleString('en-US')} mi`,
    `What We Found: Diagnostic triage identified ${plainFindings}.`,
    `Next Step: Our technician will run ${diagnosticChecklist.length} targeted verification ${diagnosticChecklist.length === 1 ? 'check' : 'checks'} across ${subsystems.map((s) => s.name).join(' and ')}, verify public NHTSA recall/TSB status (${nhtsaLookupUrl}), and confirm any applicable factory warranty coverage before finalizing your repair estimate.`,
    safetyHeadline,
  ].join('\n');

  const wristcrewShopMonthlyUsd = 199;
  const alldataIdentifixBaselineMonthlyUsd = 429;
  const monthlyTechHoursSaved = round1((monthlyTeslaRos * estimatedDiagTimeSavedMin) / 60);
  const monthlyBillableCapacityRecoveredUsd = round2(monthlyTechHoursSaved * shopLaborRateUsd);
  const monthlySoftwareDeltaSavedUsd = round2(alldataIdentifixBaselineMonthlyUsd - wristcrewShopMonthlyUsd);
  const netMonthlyShopRoiUsd = round2(monthlyBillableCapacityRecoveredUsd - wristcrewShopMonthlyUsd);
  const annualNetShopRoiUsd = round2(netMonthlyShopRoiUsd * 12);
  const valuePerRoUsd = round2((estimatedDiagTimeSavedMin / 60) * shopLaborRateUsd);
  const paybackRos = Math.max(1, Math.ceil(wristcrewShopMonthlyUsd / Math.max(1, valuePerRoUsd)));

  return {
    ok: true,
    inputs: {
      shopName,
      vin,
      model,
      modelYear,
      odometerMi,
      monthlyTeslaRos,
      shopLaborRateUsd,
    },
    matchMode,
    highestSeverity,
    graphPath: {
      nodeCount: graphNodesMap.size,
      edgeCount: graphEdges.length,
      hops: ['AlertCode', 'Subsystem', 'PublicNhtsaRef', 'PublicEpcPartGroup', 'TriageStep'],
      nodes: [...graphNodesMap.values()],
      edges: graphEdges,
    },
    alerts,
    unmatchedCodes,
    subsystems,
    nhtsaReferences,
    epcPartCategories,
    diagnosticChecklist,
    estimatedDiagTimeSavedMin,
    customerDviPlainEnglish,
    shopRoi: {
      wristcrewShopMonthlyUsd,
      alldataIdentifixBaselineMonthlyUsd,
      monthlySoftwareDeltaSavedUsd,
      teslaApiMonthlyCostUsd: 0,
      monthlyTeslaRos,
      shopLaborRateUsd,
      monthlyTechHoursSaved,
      monthlyBillableCapacityRecoveredUsd,
      netMonthlyShopRoiUsd,
      annualNetShopRoiUsd,
      paybackRos,
    },
    complianceNote: 'Uses only user-supplied Service Mode fault codes, public NHTSA recall/TSB categories, and public epc.tesla.com part group references. Contains zero copyrighted Tesla OEM repair manual text.',
    generatedAt: new Date().toISOString(),
  };
}
