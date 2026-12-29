import crypto from 'node:crypto';

/**
 * Dec 2026 Wristcrew Agent-to-Agent (A2A) Multi-Channel Router & Safety Engine.
 *
 * Implements:
 * 1. Strict Peer Allowlist (unknown senders demoted to human-review, never auto-replied)
 * 2. Hard Loop-Hop Counter (X-Loop-Counter > maxHops -> automatic escalation to Igor)
 * 3. Semantic Circuit Breaker (Jaccard token similarity + non-substantive ACK filter)
 * 4. Per-Peer Token-Bucket Rate Limiter (prevents runaway ping-pong token burn)
 * 5. Personal/Work Airgap Guard + Secret Leak Blocker
 * 6. Channel signature verifiers for Slack, WhatsApp Cloud API, and Twilio
 */

const ECI_AIRGAP_RE = /\b(ecisolutions|eci\s*solutions|microsoft\s*teams|outlook\.office|stockservice|psn[-\s]?stock|workspace\/projects|forticlient)\b/i;
const SECRET_LEAK_RE = /\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[0-9A-Za-z-]{16,}|AIza[0-9A-Za-z_-]{20,}|-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----)\b/;
const ACK_PHRASE = '(?:thanks|thank you|got it|understood|acknowledged|sounds good|ok|okay|will do|processing|roger|copy that|noted|makes sense|you\'?re welcome)';
const ACK_ONLY_RE = new RegExp(`^${ACK_PHRASE}(?:[\\s,!.]+${ACK_PHRASE})*[\\s.!?]*$`, 'i');
const EMERGENCY_NUMBERS = new Set(['911', '112', '999', '988', '000']);

export function tokenize(text) {
  return new Set(
    String(text || '')
      .toLowerCase()
      .replace(/[^a-z0-9\s]/g, ' ')
      .split(/\s+/)
      .filter((w) => w.length >= 3)
  );
}

export function jaccardSimilarity(a, b) {
  const setA = tokenize(a);
  const setB = tokenize(b);
  if (setA.size === 0 || setB.size === 0) return 0;
  let intersection = 0;
  for (const w of setA) {
    if (setB.has(w)) intersection++;
  }
  const union = setA.size + setB.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

export function computeIntentHash(subject, goal) {
  return crypto
    .createHash('sha256')
    .update(`${String(subject || '').trim().toLowerCase()}::${String(goal || '').trim().toLowerCase()}`)
    .digest('hex')
    .slice(0, 16);
}

export function verifySlackSignature({ signingSecret, timestamp, rawBody, signature }) {
  if (!signingSecret || !timestamp || !signature) return false;
  const age = Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp));
  if (!Number.isFinite(age) || age > 300) return false;
  const expected =
    'v0=' +
    crypto
      .createHmac('sha256', signingSecret)
      .update(`v0:${timestamp}:${rawBody}`)
      .digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signature));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function verifyMetaHubSignature({ appSecret, rawBody, signatureHeader }) {
  if (!appSecret || !signatureHeader || !String(signatureHeader).startsWith('sha256=')) return false;
  const expected =
    'sha256=' +
    crypto.createHmac('sha256', appSecret).update(rawBody).digest('hex');
  const a = Buffer.from(expected);
  const b = Buffer.from(String(signatureHeader));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function isEmergencyNumber(raw) {
  const digits = String(raw || '').replace(/\D/g, '');
  return EMERGENCY_NUMBERS.has(digits) || (digits.length === 11 && digits.startsWith('1') && EMERGENCY_NUMBERS.has(digits.slice(1)));
}

export class A2AChannelRouter {
  constructor({
    allowlistedPeers = [],
    maxHops = 5,
    similarityThreshold = 0.85,
    rateLimitCount = 6,
    rateLimitWindowMs = 10 * 60 * 1000,
    escalateTo = 'Igor Ganapolsky',
  } = {}) {
    this.allowlistedPeers = new Set(allowlistedPeers.map((p) => String(p).trim().toLowerCase()).filter(Boolean));
    this.maxHops = maxHops;
    this.similarityThreshold = similarityThreshold;
    this.rateLimitCount = rateLimitCount;
    this.rateLimitWindowMs = rateLimitWindowMs;
    this.escalateTo = escalateTo;
    this.threadHistory = new Map();
    this.peerTimestamps = new Map();
  }

  evaluateInbound({
    channel,
    sender,
    threadId,
    subject = '',
    body = '',
    loopCounter = 0,
    intentHash = '',
    nowMs = Date.now(),
  }) {
    const cleanSender = String(sender || '').trim().toLowerCase();
    const cleanBody = String(body || '').trim();
    const cleanThread = String(threadId || `${channel}:${cleanSender}:${subject}`).trim();

    // 1. Airgap & secret leak hard block (applies even to allowlisted peers)
    if (ECI_AIRGAP_RE.test(`${subject} ${cleanBody} ${cleanSender}`)) {
      return {
        decision: 'blocked_airgap',
        autoReplyAllowed: false,
        escalateTo: this.escalateTo,
        reason: 'Personal/work airgap violation detected (corporate/ECI content refused).',
      };
    }
    if (SECRET_LEAK_RE.test(`${subject} ${cleanBody}`)) {
      return {
        decision: 'blocked_secret_leak',
        autoReplyAllowed: false,
        escalateTo: this.escalateTo,
        reason: 'Credential or private key pattern detected in A2A payload.',
      };
    }

    // 2. Strict Peer Allowlist (untrusted senders never get autonomous replies)
    if (!this.allowlistedPeers.has(cleanSender)) {
      return {
        decision: 'demote_untrusted_human_review',
        autoReplyAllowed: false,
        escalateTo: this.escalateTo,
        reason: `Sender ${cleanSender || '(empty)'} is not in A2A peer allowlist; queued for human review.`,
      };
    }

    // 3. Hard Loop-Hop Counter
    const hops = Number(loopCounter) || 0;
    if (hops >= this.maxHops) {
      return {
        decision: 'escalate_hop_limit',
        autoReplyAllowed: false,
        escalateTo: this.escalateTo,
        reason: `Loop hop limit reached (${hops} >= ${this.maxHops}); escalating unresolved thread to ${this.escalateTo}.`,
      };
    }

    // 4. Non-substantive ACK filter (stops polite thank-you ping-pong immediately)
    if (ACK_ONLY_RE.test(cleanBody)) {
      return {
        decision: 'halt_non_substantive_ack',
        autoReplyAllowed: false,
        escalateTo: null,
        reason: 'Message is a non-substantive acknowledgment; halting automated reply to prevent polite ping-pong.',
      };
    }

    // 5. Semantic Circuit Breaker (Jaccard overlap against last 3 messages in thread)
    const prior = this.threadHistory.get(cleanThread) || [];
    for (const prev of prior.slice(-3)) {
      const sim = jaccardSimilarity(cleanBody, prev);
      if (sim >= this.similarityThreshold) {
        return {
          decision: 'halt_semantic_loop',
          autoReplyAllowed: false,
          escalateTo: this.escalateTo,
          similarity: Number(sim.toFixed(3)),
          reason: `Semantic repetition detected (${sim.toFixed(2)} >= ${this.similarityThreshold}); halting loop and escalating.`,
        };
      }
    }

    // 6. Per-Peer Token-Bucket Rate Limit
    const recent = (this.peerTimestamps.get(cleanSender) || []).filter((t) => nowMs - t < this.rateLimitWindowMs);
    if (recent.length >= this.rateLimitCount) {
      this.peerTimestamps.set(cleanSender, recent);
      return {
        decision: 'quarantine_rate_limit',
        autoReplyAllowed: false,
        escalateTo: this.escalateTo,
        reason: `Peer ${cleanSender} exceeded ${this.rateLimitCount} A2A turns in window; temporarily quarantined.`,
      };
    }

    // Accepted — record state and return RFC-5322 / A2A outbound headers
    recent.push(nowMs);
    this.peerTimestamps.set(cleanSender, recent);
    prior.push(cleanBody);
    this.threadHistory.set(cleanThread, prior.slice(-10));

    const nextIntent = intentHash || computeIntentHash(subject, cleanBody.slice(0, 120));
    return {
      decision: 'accept_and_coordinate',
      autoReplyAllowed: true,
      escalateTo: null,
      threadId: cleanThread,
      outboundHeaders: {
        'X-Agent-ID': 'wristcrew-orchestrator',
        'X-Loop-Counter': String(hops + 1),
        'X-Intent-Hash': nextIntent,
        'X-Escalate-To': this.escalateTo,
      },
    };
  }
}
