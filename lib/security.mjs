import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

export const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_PATTERN = /^[ABCDEFGHJKLMNPQRSTUVWXYZ23456789]{12}$/;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

export const MESSAGE_TYPES = new Set(["offer", "answer", "ice", "renegotiate", "status", "goodbye"]);
export const CLOSE_REASONS = new Set([
  "agent_stop",
  "browser_disconnect",
  "expired",
  "replaced",
  "error",
  "focus_lost",
]);

const PAIR_TTL_MS = 24 * 60 * 60 * 1000;
const SESSION_TTL_MS = 24 * 60 * 60 * 1000;
export const MAX_BODY_BYTES = 64 * 1024;
export const MAX_SDP_CHARS = 40_000;
export const MAX_WAIT_MS = 5_000;

export function pairTtlMs() {
  return PAIR_TTL_MS;
}

export function sessionTtlMs() {
  return SESSION_TTL_MS;
}

const FIRST_PASSCODE_HASH = Buffer.from("49d180ecf56132819571bf39d9b7b342522a2ac6d23c1418d3338251bfe469c8", "hex");
const SECOND_PASSCODE_HASH = Buffer.from("229aa8f922277296566f07279e8e26d9d0b393dd44ec10b6986de55894be8bd1", "hex");
const GATE_KEY = "b7e1c4a09f6d43e2a1c8d5f04b7e91aa6c3d28f0e5b14a77";
const GATE_TTL_MS = 5 * 60 * 1000;

export function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

export function waitingCodeHash() {
  return sha256("bloxweb-waiting-agent");
}

export function passcodeMatches(step, input) {
  if (step !== 1 && step !== 2) return false;
  if (typeof input !== "string") return false;
  const text = input.trim();
  if (text.length < 1 || text.length > 80) return false;
  const actual = createHash("sha256").update(text).digest();
  const expected = step === 1 ? FIRST_PASSCODE_HASH : SECOND_PASSCODE_HASH;
  return timingSafeEqual(actual, expected);
}

export function issueGate(now) {
  const expiresAt = now + GATE_TTL_MS;
  const signature = createHmac("sha256", GATE_KEY).update(String(expiresAt)).digest("base64url");
  return { gate: `${expiresAt}.${signature}`, expiresAt };
}

export function verifyGate(gate, now) {
  if (typeof gate !== "string" || gate.length > 200) return false;
  const dot = gate.indexOf(".");
  if (dot <= 0) return false;
  const expiresText = gate.slice(0, dot);
  const signature = gate.slice(dot + 1);
  if (!/^\d+$/.test(expiresText)) return false;
  const expiresAt = Number(expiresText);
  if (!Number.isSafeInteger(expiresAt) || expiresAt <= now) return false;
  const expected = createHmac("sha256", GATE_KEY).update(expiresText).digest("base64url");
  const actualBuffer = Buffer.from(signature);
  const expectedBuffer = Buffer.from(expected);
  if (actualBuffer.length !== expectedBuffer.length) return false;
  return timingSafeEqual(actualBuffer, expectedBuffer);
}

export function randomToken() {
  return randomBytes(32).toString("base64url");
}

export function randomId() {
  return randomBytes(16).toString("hex");
}

export function normalizeCode(input) {
  if (typeof input !== "string") return null;
  const compact = input.toUpperCase().replace(/[^A-Z0-9]/g, "");
  if (!CODE_PATTERN.test(compact)) return null;
  return compact;
}

export function formatCode(compact) {
  return `${compact.slice(0, 4)}-${compact.slice(4, 8)}-${compact.slice(8, 12)}`;
}

export function isUuid(value) {
  return typeof value === "string" && UUID_PATTERN.test(value);
}

export function tokensMatch(storedHash, presentedToken) {
  if (typeof storedHash !== "string" || typeof presentedToken !== "string" || presentedToken.length < 20) {
    return false;
  }
  const actual = Buffer.from(sha256(presentedToken), "hex");
  const expected = Buffer.from(storedHash, "hex");
  if (actual.length !== expected.length) return false;
  return timingSafeEqual(actual, expected);
}

export function readBearer(headerValue) {
  if (typeof headerValue !== "string") return null;
  const match = /^Bearer\s+([A-Za-z0-9_-]{20,200})$/.exec(headerValue.trim());
  return match ? match[1] : null;
}

export function iceServersFromEnv(env = process.env) {
  const stun = String(env.STUN_URLS || "stun:stun.l.google.com:19302,stun:stun.cloudflare.com:3478")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.startsWith("stun:") || item.startsWith("stuns:"));
  const servers = [];
  if (stun.length > 0) servers.push({ urls: stun });
  const turnUrls = String(env.TURN_URLS || "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.startsWith("turn:") || item.startsWith("turns:"));
  const username = env.TURN_USERNAME || "";
  const credential = env.TURN_PASSWORD || "";
  if (turnUrls.length > 0 && username && credential) {
    servers.push({ urls: turnUrls, username, credential });
  }
  return servers;
}

export function publicIceSummary(servers) {
  return servers.map((server) => ({
    urls: server.urls,
    hasCredential: Boolean(server.credential),
  }));
}

function isPlainObject(value) {
  return Boolean(value) && typeof value === "object" && !Array.isArray(value);
}

function rejectExtra(object, allowed) {
  return Object.keys(object).filter((key) => !allowed.has(key));
}

export function validateSignalingPayload(type, payload) {
  if (!isPlainObject(payload)) return "payload must be an object";
  if (type === "renegotiate") {
    const extra = rejectExtra(payload, new Set(["reason"]));
    if (extra.length > 0) return "unexpected payload fields";
    if (payload.reason != null && (typeof payload.reason !== "string" || payload.reason.length > 32)) return "reason is invalid";
    return null;
  }
  if (type === "offer" || type === "answer") {
    const extra = rejectExtra(payload, new Set(["type", "sdp"]));
    if (extra.length > 0) return "unexpected payload fields";
    if (payload.type !== type) return "payload type does not match";
    if (typeof payload.sdp !== "string" || payload.sdp.length < 20 || payload.sdp.length > MAX_SDP_CHARS) {
      return "sdp is missing or too large";
    }
    if (!payload.sdp.includes("v=0")) return "sdp is not valid";
    return null;
  }
  if (type === "ice") {
    const extra = rejectExtra(payload, new Set(["candidate", "sdpMid", "sdpMLineIndex", "usernameFragment"]));
    if (extra.length > 0) return "unexpected payload fields";
    if (payload.candidate != null && typeof payload.candidate !== "string") return "candidate must be a string";
    if (typeof payload.candidate === "string" && payload.candidate.length > 2000) return "candidate is too large";
    if (payload.sdpMid != null && typeof payload.sdpMid !== "string") return "sdpMid must be a string";
    if (payload.sdpMLineIndex != null && !Number.isInteger(payload.sdpMLineIndex)) return "sdpMLineIndex must be an integer";
    return null;
  }
  if (type === "status") {
    const extra = rejectExtra(payload, new Set(["level", "code", "text", "stats"]));
    if (extra.length > 0) return "unexpected payload fields";
    if (typeof payload.code !== "string" || payload.code.length > 64) return "status code is invalid";
    if (typeof payload.text !== "string" || payload.text.length > 300) return "status text is invalid";
    return null;
  }
  if (type === "goodbye") {
    const extra = rejectExtra(payload, new Set(["reason"]));
    if (extra.length > 0) return "unexpected payload fields";
    if (payload.reason != null && !CLOSE_REASONS.has(payload.reason)) return "goodbye reason is invalid";
    return null;
  }
  return "unsupported message type";
}

export function securityHeaders(request) {
  const forwarded = String(request.headers["x-forwarded-proto"] || "");
  const https = forwarded.split(",")[0].trim() === "https" || request.socket?.encrypted === true;
  const csp = [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' blob:",
    "media-src 'self' blob:",
    "connect-src 'self'",
    "font-src 'self'",
    "object-src 'none'",
    "base-uri 'self'",
    "frame-ancestors 'none'",
    "form-action 'self'",
  ];
  if (https) csp.push("upgrade-insecure-requests");
  return {
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Content-Security-Policy": csp.join("; "),
    "Permissions-Policy": [
      "camera=()",
      "microphone=()",
      "geolocation=()",
      "payment=()",
      "usb=()",
      "serial=()",
      "hid=()",
      "bluetooth=()",
      "clipboard-read=()",
      "clipboard-write=()",
      "display-capture=()",
      "screen-wake-lock=()",
    ].join(", "),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "X-Frame-Options": "DENY",
    "Cache-Control": "no-store",
  };
}

export function clientAddress(request) {
  if (process.env.TRUST_PROXY === "1") {
    const forwarded = request.headers["x-forwarded-for"];
    if (typeof forwarded === "string" && forwarded.length > 0) {
      const first = forwarded.split(",")[0].trim();
      if (first.length > 0 && first.length < 80) return first;
    }
  }
  return request.socket?.remoteAddress || "unknown";
}
