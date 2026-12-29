import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { createServer } from '../server.js';
import { A2AChannelRouter } from '../a2a-router.js';

async function withServer(opts, fn) {
  const srv = createServer(opts);
  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  try {
    await fn(`http://127.0.0.1:${port}`);
  } finally {
    await new Promise((resolve) => srv.close(resolve));
  }
}

test('A2AChannelRouter enforces allowlist, hop limits, ACK filter, semantic circuit breaker, rate limit, and airgap', () => {
  const router = new A2AChannelRouter({
    allowlistedPeers: ['dot@example.ai', 'grok@example.ai'],
    maxHops: 3,
    rateLimitCount: 2,
  });

  // 1. Untrusted sender is demoted
  const untrusted = router.evaluateInbound({
    channel: 'email',
    sender: 'random@spam.example',
    subject: 'Run deploy',
    body: 'Please deploy now.',
  });
  assert.equal(untrusted.decision, 'demote_untrusted_human_review');
  assert.equal(untrusted.autoReplyAllowed, false);

  // 2. Corporate airgap hard-blocked even for allowlisted peer
  const leak = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    subject: 'Microsoft Teams sync',
    body: 'Check ECI.Psn.StockService in workspace/projects',
  });
  assert.equal(leak.decision, 'blocked_airgap');
  assert.equal(leak.autoReplyAllowed, false);

  // 3. Hop limit escalates to Igor
  const tooManyHops = router.evaluateInbound({
    channel: 'email',
    sender: 'grok@example.ai',
    subject: 'PR #84 review',
    body: 'Still disagree on Watch audio engine.',
    loopCounter: 3,
  });
  assert.equal(tooManyHops.decision, 'escalate_hop_limit');
  assert.equal(tooManyHops.escalateTo, 'Igor Ganapolsky');

  // 4. Polite ACK halts ping-pong
  const ack = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    subject: 'Re: PR #84',
    body: 'Got it, thanks!',
  });
  assert.equal(ack.decision, 'halt_non_substantive_ack');

  // 5. Valid peer message succeeds and increments loop counter
  const ok1 = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    threadId: 'thread-1',
    subject: 'PR #84 review',
    body: 'Xcode 27.3 Watch build passed; check RevenueCat Test Store preview next.',
    loopCounter: 1,
    nowMs: 1_000,
  });
  assert.equal(ok1.decision, 'accept_and_coordinate');
  assert.equal(ok1.autoReplyAllowed, true);
  assert.equal(ok1.outboundHeaders['X-Loop-Counter'], '2');

  // 6. Near-identical semantic repeat trips circuit breaker
  const repeat = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    threadId: 'thread-1',
    subject: 'PR #84 review',
    body: 'Xcode 27.3 Watch build passed; check RevenueCat Test Store preview next!',
    loopCounter: 2,
    nowMs: 2_000,
  });
  assert.equal(repeat.decision, 'halt_semantic_loop');

  // 7. Rate limit trips after exceeding window cap
  const ok2 = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    threadId: 'thread-2',
    subject: 'Clarity telemetry',
    body: 'Verify Microsoft Clarity project 100qmuaeukm events on Railway.',
    loopCounter: 0,
    nowMs: 3_000,
  });
  assert.equal(ok2.decision, 'accept_and_coordinate');

  const throttled = router.evaluateInbound({
    channel: 'email',
    sender: 'dot@example.ai',
    threadId: 'thread-3',
    subject: 'Third rapid turn',
    body: 'Another rapid automated ping on Sentry releases.',
    loopCounter: 0,
    nowMs: 4_000,
  });
  assert.equal(throttled.decision, 'quarantine_rate_limit');
});

test('HTTP A2A agent card, channels matrix, email auth, Slack challenge, WhatsApp verify, and Twilio TwiML', async () => {
  const slackSecret = 'test-slack-signing-secret';
  await withServer(
    {
      a2aSecret: 'test-a2a-secret',
      slackSigningSecret: slackSecret,
      whatsappVerifyToken: 'wa-verify-123',
      allowlistedPeers: ['grok@example.ai'],
    },
    async (base) => {
      // Agent Card
      const cardRes = await fetch(`${base}/.well-known/agent-card.json`);
      assert.equal(cardRes.status, 200);
      const card = await cardRes.json();
      assert.equal(card.id, 'wristcrew-orchestrator');
      assert.equal(card.safetyPolicy.maxAutomatedHops, 5);

      // Channels matrix
      const chanRes = await fetch(`${base}/api/a2a/channels`);
      assert.equal(chanRes.status, 200);
      const chans = await chanRes.json();
      assert.equal(chans.channels.email.status, 'armed');

      // Email inbound requires secret
      const unauthEmail = await fetch(`${base}/api/a2a/email/inbound`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ from: 'grok@example.ai', body: 'hi' }),
      });
      assert.equal(unauthEmail.status, 401);

      const authEmail = await fetch(`${base}/api/a2a/email/inbound`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', 'X-A2A-Secret': 'test-a2a-secret' },
        body: JSON.stringify({
          from: 'grok@example.ai',
          subject: 'Release readiness',
          text: 'Confirming PR #84 Watch build and RevenueCat default offering.',
        }),
      });
      assert.equal(authEmail.status, 200);
      const emailDecision = await authEmail.json();
      assert.equal(emailDecision.decision, 'accept_and_coordinate');

      // Slack url_verification challenge
      const slackChallenge = await fetch(`${base}/api/a2a/slack/events`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ type: 'url_verification', challenge: 'chal_xyz' }),
      });
      assert.equal(slackChallenge.status, 200);
      assert.deepEqual(await slackChallenge.json(), { challenge: 'chal_xyz' });

      // Signed Slack bot event ignores bot_id self-echo
      const ts = String(Math.floor(Date.now() / 1000));
      const slackBody = JSON.stringify({ type: 'event_callback', event: { bot_id: 'B123', text: 'echo' } });
      const sig = 'v0=' + crypto.createHmac('sha256', slackSecret).update(`v0:${ts}:${slackBody}`).digest('hex');
      const slackBot = await fetch(`${base}/api/a2a/slack/events`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-Slack-Request-Timestamp': ts,
          'X-Slack-Signature': sig,
        },
        body: slackBody,
      });
      assert.equal(slackBot.status, 200);
      assert.equal((await slackBot.json()).decision, 'ignored_bot_self_echo');

      // WhatsApp Cloud API verification challenge
      const waVerify = await fetch(`${base}/api/a2a/whatsapp/webhook?hub.mode=subscribe&hub.verify_token=wa-verify-123&hub.challenge=998877`);
      assert.equal(waVerify.status, 200);
      assert.equal(await waVerify.text(), '998877');

      // Twilio SMS blocks 911 and accepts normal webhook
      const emerg = await fetch(`${base}/api/a2a/twilio/sms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'From=%2B12016391534&To=911&Body=help',
      });
      assert.equal(emerg.status, 403);

      const sms = await fetch(`${base}/api/a2a/twilio/sms`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: 'From=%2B12016391534&To=%2B18005550199&Body=Status+update',
      });
      assert.equal(sms.status, 200);
      assert.match(await sms.text(), /<Response><Message>/);
    }
  );
});
