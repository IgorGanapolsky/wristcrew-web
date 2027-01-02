---
name: wristcrew-web-linear-code
description: Build, test, and ship changes in IgorGanapolsky/wristcrew-web cleanly under Linear Code / Workbench Local ($0 credits).
---

# Wristcrew Web — Linear Code Playbook

1. **Base branch:** `antigravity/initial-site`. Always branch in a fresh `~/tmp/` worktree (never `~/workspace/`).
2. **Test before pushing:**
   ```bash
   npm ci --no-audit --no-fund
   npm test
   ```
3. **Check invariants:** Confirm `tests/server.test.js`, `tests/tesla-webapp.test.js`, and `tests/conversion-upgrades.test.js` all pass (no em/en dashes on conversion pages, no retired beta / `Sign in with Apple` strings, valid inline `<script>` syntax, Docker file copy parity).
4. **Verify live after merge:** Confirm Railway rolls out the exact merge SHA on `https://wristcrew.app/health` (`release: "wristcrew-web@<short-sha>"`) and inspect affected routes live.
