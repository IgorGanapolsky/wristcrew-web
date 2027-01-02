# Review guide

Nits are capped at 3 per review.

## Important for Wristcrew Web

- **Live Stripe checkout immutability:** Never alter or break the live Stripe Payment Links in `server.js` or `public/*.html` (`$29/car/mo` Fleet Pilot, `$499` Setup Sprint, `$19/mo` Pro Founding Pass).
- **Zero-wake Tesla Fleet invariant:** Never invoke Tesla `/wake_up` during read/audit/status flows; use cached endpoints or Fleet Telemetry webhooks only.
- **No secret or VIN leaks:** Never leak `access_token`, `refresh_token`, `TESLA_CLIENT_SECRET`, `TESLA_WEBHOOK_SECRET`, `WRISTCREW_ADMIN_TOKEN`, or full 17-char VINs in cookies, query strings, logs, or responses.
- **Public copy & test invariants:** Never introduce em/en dashes (`—`, `–`, `&mdash;`, `&ndash;`), invented revenue/testimonials, `Sign in with Apple`, `wristcrew.io`, or `ig5973700` into public pages or `server.js`.
- **Docker parity:** Every new local `.js` module imported by `server.js` must be copied in `Dockerfile`.
- **Zero corporate overlap:** Never reference Microsoft Teams, Outlook, or employer repos/paths.
