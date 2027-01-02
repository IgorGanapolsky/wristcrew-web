# Wristcrew Tesla Fleet & Turo Host Workbench

Web server and API backend for [wristcrew.app](https://wristcrew.app), powering the live [Tesla Fleet & Turo Host Workbench](https://wristcrew.app/tesla) and [Wristcrew Services](https://wristcrew.app/services).

## Live product pages

- [Tesla Fleet & Turo Host Workbench](https://wristcrew.app/tesla): Turo turnover reimbursement generator, zero-wake Fleet Telemetry calculator, Florida 2027 fleet expansion tax calculator, Co-Host Permission Bridge, and Free 1-Car Fleet Audit request.
- [Services & Plans](https://wristcrew.app/services): Tesla Fleet & Turo Autopilot ($29/vehicle/mo, zero long-term contracts), 48-Hour Setup Sprint ($499, wired end to end in 48 hours or 100% refunded), and Wristcrew Pro Founding Pass ($19/mo).
- [15.4" Tesla Supercharger Cockpit](https://wristcrew.app/app): parked Tesla Chromium browser approval deck and web app.
- [AI & Crawler Index](https://wristcrew.app/llms.txt): machine-readable site summary for LLM crawlers.

## Tesla Fleet & Turo API endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/tesla/fleet/turnover-packet` | Compute Turo Supercharging, idle fee, toll, EV recharge tier ($50 under 20%, $20 under 50%, $10 under 80%), odometer mileage overage, 72-hour claim cutoff, guest virtual key pairing (`https://tesla.com/_ak/wristcrew.app`), claim summary, guest message, and RFC-4180 CSV row. |
| `GET` | `/api/tesla/fleet/expansion-roi` | Compare zero-wake Fleet Telemetry ($0.0001/signal, $0.001/command, $0.02/wake, $10/mo free credit) against naive wake polling, plus Florida 2027 Broward County sales tax (6% state + 1.25% surtax capped at $5,000 = $62.50 max) and trade-in break-even math. |
| `GET` | `/api/tesla/fleet/economics` | Estimate monthly Tesla Fleet API spend and net margin by vehicle count. |
| `POST` | `/api/tesla/fleet/telemetry` | HMAC-verified zero-wake telemetry webhook detecting low tire PSI, wheel pressure imbalance, efficiency drops, and low unplugged SOC. |
| `GET` | `/api/tesla/oauth/start` | Start official Tesla Fleet API OAuth 2.0 flow with signed CSRF state cookie. |
| `GET` | `/api/tesla/oauth/callback` | Exchange Tesla OAuth authorization code and verify vehicle count without leaking tokens. |
| `GET` | `/api/tesla/status` | Report Fleet API domain key, OAuth, webhook, and checkout readiness. |
| `GET` | `/.well-known/appspecific/com.tesla.3p.public-key.pem` | Serve configured EC P-256 public key for Tesla partner domain registration. |

## Self-hosted zero-wake telemetry starter stack

The `deploy/tesla-fleet-telemetry/` directory contains a zero-secret starter stack for running Tesla's official Fleet Telemetry server and Vehicle Command HTTP proxy:

- `deploy/tesla-fleet-telemetry/docker-compose.yml`: wires `tesla/fleet-telemetry:latest` and `tesla/vehicle-command:latest` (`tesla-http-proxy`) with environment variable placeholders and read-only mounts for TLS certificates and your EC P-256 private key.
- `deploy/tesla-fleet-telemetry/config.json`: subscribes only to 9 low-frequency fields (`Odometer`, `ChargeState`, `Soc`, `TpmsPressureFl`, `TpmsPressureFr`, `TpmsPressureRl`, `TpmsPressureRr`, `Location`, `Locked`) and forwards alerts to `https://wristcrew.app/api/tesla/fleet/telemetry`.

Pair fleet vehicles with the Wristcrew virtual key at `https://tesla.com/_ak/wristcrew.app`.

## Local development and tests

Requires Node.js 20 or newer.

```sh
npm test
npm start
```

`npm test` runs the full `node:test` suite covering HTTP routes, Tesla Fleet calculations, OAuth CSRF state handling, HMAC webhook verification, waitlist validation, and page invariants.
