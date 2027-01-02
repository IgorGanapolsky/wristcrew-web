# AGENTS.md

Repository guidance for Linear Code cloud agents and coding agents working on `IgorGanapolsky/wristcrew-web`.

## Stack & Commands

- **Base branch:** `antigravity/initial-site`
- **Runtime:** Node.js `>=20` ESM (`"type": "module"`), plain `node:http` server, static HTML/JS under `public/`, zero frontend build step, zero devDependencies, minimal runtime dependencies (`@sentry/node`, `aws4fetch` — avoid adding new external dependencies).
- **Default port:** `3000` (overridable via `PORT`).
- **Install:** `npm ci`
- **Test:** `npm test` (`node --test tests/*.test.js`)
- **Run locally:** `node server.js` (or `npm start`)
- **Docker parity:** Any new local `.js` module imported by `server.js` must also be listed in `Dockerfile` (enforced by test).

## Hard Guardrails

- **Never alter live Stripe checkout URLs:**
  - `$29/car/mo` Fleet Pilot: `https://buy.stripe.com/bJe7sLeyU7DgaK5eOD3sJ15`
  - `$499` 48h Setup Sprint: `https://buy.stripe.com/eVq3cvgH26zccSdfSH3sJ17`
  - `$19/mo` Pro Founding Pass: `https://buy.stripe.com/3cI28r4Yk7Dg7xTcGv3sJ16`
- **Never print, log, commit, or leak secrets or OAuth tokens** (`access_token`, `refresh_token`, `TESLA_CLIENT_SECRET`, `TESLA_WEBHOOK_SECRET`, `WRISTCREW_ADMIN_TOKEN`, or full 17-char VINs in cookies/URLs/responses).
- **Never bypass branch protection** (no `--admin`, no `--force` on shared branches, no self-approving PRs).
- **Zero-wake Tesla Fleet invariant:** Never call Tesla `/wake_up` (`$0.02/wake`) during read or audit flows. Use `GET /api/1/vehicles`, `GET /api/1/vehicles/{vin}/vehicle_data_cached`, or Fleet Telemetry push only.
- **Public HTML invariants (tested):** Avoid em-dashes (`—`), en-dashes (`–`), `free trial`, `introductory`, `wristcrew.io`, and `ig5973700` in public pages. Keep inline `<script>` syntax valid under `vm.Script`.

## File Map

- `server.js` — HTTP server (`createServer`), routing, signed OAuth state & audit-session cookies, `/api/tesla/*` endpoints, static page delivery.
- `tesla-fleet.js` — Pure domain helpers for Tesla Fleet OAuth, zero-wake audit summary (`buildLiveOauthAuditSummary`), Turo turnover packets, Florida 2027 expansion ROI, guest concierge, SunPass CSV matching, and used Tesla dealer appraisals.
- `public/tesla.html` — Tesla Fleet & Turo Host Workbench, live 60s zero-wake OAuth audit card, turnover packet generator, and ROI calculator.
- `public/guest.html` — Turo Guest EV Portal, check-in receipt generator, and AI EV concierge.
- `public/dealer.html` — Used EV Dealership Battery Health & Appraisal PDF generator and live 60s zero-wake OAuth audit card.
- `tests/tesla-webapp.test.js` — Unit and end-to-end HTTP integration tests for Tesla Fleet routes, OAuth zero-wake flow, HTML invariants, and inline script parsing.
