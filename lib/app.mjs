import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { createServer } from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  CLOSE_REASONS,
  MAX_BODY_BYTES,
  MAX_WAIT_MS,
  MESSAGE_TYPES,
  clientAddress,
  iceServersFromEnv,
  isUuid,
  issueGate,
  pairTtlMs,
  passcodeMatches,
  publicIceSummary,
  randomId,
  randomToken,
  readBearer,
  securityHeaders,
  sessionTtlMs,
  sha256,
  validateSignalingPayload,
  verifyGate,
  waitingCodeHash,
} from "./security.mjs";

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml",
  ".webmanifest": "application/manifest+json",
  ".txt": "text/plain; charset=utf-8",
};

const defaultPublicDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "public");

export function createApp(options) {
  const store = options.store;
  const publicDir = options.publicDir || defaultPublicDir;
  const now = options.now || (() => Date.now());
  const sleep = options.sleep || ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const iceServers = options.iceServers || iceServersFromEnv();
  const requireShared = options.requireShared === true || process.env.REQUIRE_SHARED_STORE === "1";

  return async function handle(request, response) {
    const started = now();
    try {
      applyHeaders(request, response);
      if (request.method === "OPTIONS") {
        response.writeHead(204);
        response.end();
        return;
      }
      const url = new URL(request.url || "/", "http://127.0.0.1");
      if (request.method === "GET" && url.pathname === "/healthz") {
        await sendHealth(response, store, requireShared, now);
        return;
      }
      if (requireShared && !store.shared) {
        sendJson(response, 503, {
          error: "unsupported_store",
          message: "This deployment requires the shared Postgres session store.",
        });
        return;
      }
      if (url.pathname.startsWith("/api/")) {
        await routeApi(request, response, url, { store, now, sleep, iceServers });
        return;
      }
      if (request.method === "GET" || request.method === "HEAD") {
        await sendStatic(request, response, publicDir, url.pathname);
        return;
      }
      sendJson(response, 405, { error: "method_not_allowed", message: "Method not allowed." });
    } catch (error) {
      const status = error.status || 500;
      const code = error.code || "internal_error";
      if (status >= 500) console.error(`request failed status=${status} code=${code}`);
      if (!response.headersSent) {
        sendJson(response, status, {
          error: code,
          message: status >= 500 ? "The signaling server hit an unexpected error." : error.publicMessage || "Request rejected.",
        });
      } else {
        response.end();
      }
    } finally {
      response.elapsedMs = now() - started;
    }
  };
}

export function listen(handle, port, host = "0.0.0.0") {
  const server = createServer((request, response) => {
    handle(request, response).catch((error) => {
      console.error("unhandled request error", error && error.code ? error.code : "error");
      if (!response.headersSent) response.writeHead(500);
      response.end();
    });
  });
  server.requestTimeout = 20_000;
  server.headersTimeout = 10_000;
  return new Promise((resolve) => {
    server.listen(port, host, () => resolve(server));
  });
}

async function routeApi(request, response, url, ctx) {
  const { pathname } = url;
  if (request.method === "POST" && pathname === "/api/pair") {
    await postPair(request, response, ctx);
    return;
  }
  if (request.method === "GET" && pathname === "/api/pair/poll") {
    await pollPair(request, response, ctx);
    return;
  }
  if (request.method === "POST" && pathname === "/api/pair/revoke") {
    await postRevoke(request, response, ctx);
    return;
  }
  if (request.method === "POST" && pathname === "/api/gate") {
    await postGate(request, response, ctx);
    return;
  }
  if (request.method === "POST" && pathname === "/api/session/create") {
    await postSession(request, response, ctx);
    return;
  }
  if (request.method === "GET" && pathname === "/api/session/poll") {
    await pollSession(request, response, url, ctx);
    return;
  }
  if (request.method === "POST" && pathname === "/api/session/message") {
    await postMessage(request, response, ctx);
    return;
  }
  if (request.method === "POST" && pathname === "/api/session/close") {
    await postClose(request, response, ctx);
    return;
  }
  sendJson(response, 404, { error: "not_found", message: "Unknown API route." });
}

async function postPair(request, response, ctx) {
  const ip = clientAddress(request);
  const limited = await ctx.store.hitLimit(`pair:${ip}`, 10, 10 * 60 * 1000, ctx.now());
  if (!limited.allowed) return sendRateLimit(response, limited.retryAfterMs);
  const body = await readJson(request);
  if (!exactKeys(body, ["passcode1", "passcode2", "agentPublicId"])) return badRequest(response, "Unexpected pair fields.");
  if (!passcodeMatches(1, body.passcode1) || !passcodeMatches(2, body.passcode2) || !isUuid(body.agentPublicId)) {
    sendJson(response, 401, { error: "invalid_passcode", message: "The passcodes are not valid." });
    return;
  }
  const agentToken = randomToken();
  const pairId = randomId();
  const expiresAt = ctx.now() + pairTtlMs();
  await ctx.store.insertPair({
    pairId,
    codeHash: waitingCodeHash(),
    agentTokenHash: sha256(agentToken),
    agentPublicId: body.agentPublicId,
    expiresAt,
  });
  sendJson(response, 201, { pairId, agentToken, expiresAt });
}

async function postGate(request, response, ctx) {
  const ip = clientAddress(request);
  const limited = await ctx.store.hitLimit(`gate:${ip}`, 8, 10 * 60 * 1000, ctx.now());
  if (!limited.allowed) return sendRateLimit(response, limited.retryAfterMs);
  const body = await readJson(request);
  if (!exactKeys(body, ["passcode"])) return badRequest(response, "Unexpected passcode fields.");
  if (!passcodeMatches(1, body.passcode)) {
    sendJson(response, 401, { error: "invalid_passcode", message: "That passcode is not valid." });
    return;
  }
  sendJson(response, 200, issueGate(ctx.now()));
}

async function pollPair(request, response, ctx) {
  const token = readBearer(request.headers.authorization);
  if (!token) return unauthorized(response);
  const limited = await ctx.store.hitLimit(`poll:${sha256(token).slice(0, 16)}`, 120, 60 * 1000, ctx.now());
  if (!limited.allowed) return sendRateLimit(response, limited.retryAfterMs);
  const waitMs = boundedWait(request);
  let record = await ctx.store.sessionForToken(sha256(token), ctx.now());
  const steps = Math.ceil(waitMs / 200);
  for (let index = 0; index < steps && record && record.waiting; index += 1) {
    await ctx.sleep(200);
    record = await ctx.store.sessionForToken(sha256(token), ctx.now());
  }
  if (!record || record.role !== "agent") return unauthorized(response);
  if (record.waiting) {
    sendJson(response, 200, { status: "waiting", expiresAt: record.expiresAt });
    return;
  }
  sendJson(response, 200, {
    status: "claimed",
    sessionId: record.sessionId,
    expiresAt: record.expiresAt,
    iceServers: ctx.iceServers,
  });
}

async function postRevoke(request, response, ctx) {
  const token = readBearer(request.headers.authorization);
  if (!token) return unauthorized(response);
  const body = await readJson(request);
  if (!exactKeys(body, [])) return badRequest(response, "Unexpected revoke fields.");
  const record = await ctx.store.sessionForToken(sha256(token), ctx.now());
  if (!record || record.role !== "agent") return unauthorized(response);
  const revoked = await ctx.store.revokePair(sha256(token), ctx.now());
  if (!revoked) return unauthorized(response);
  sendJson(response, 200, { revoked: true });
}

async function postSession(request, response, ctx) {
  const ip = clientAddress(request);
  const now = ctx.now();
  const perIp = await ctx.store.hitLimit(`claim:${ip}`, 8, 10 * 60 * 1000, now);
  if (!perIp.allowed) return sendRateLimit(response, perIp.retryAfterMs);
  const global = await ctx.store.hitLimit("claim:global", 300, 10 * 60 * 1000, now);
  if (!global.allowed) return sendRateLimit(response, global.retryAfterMs);
  const body = await readJson(request);
  if (!exactKeys(body, ["gate", "passcode"])) return badRequest(response, "Unexpected session fields.");
  if (!verifyGate(body.gate, now) || !passcodeMatches(2, body.passcode)) {
    sendJson(response, 401, { error: "invalid_passcode", message: "That passcode is not valid." });
    return;
  }
  const browserToken = randomToken();
  const sessionId = randomId();
  const claimed = await ctx.store.claimCode({
    codeHash: waitingCodeHash(),
    now,
    session: {
      sessionId,
      browserTokenHash: sha256(browserToken),
      createdAt: now,
      expiresAt: now + sessionTtlMs(),
    },
  });
  if (!claimed) {
    sendJson(response, 409, { error: "pc_not_waiting", message: "The computer is not waiting. Start roblox-stream on that PC." });
    return;
  }
  sendJson(response, 201, {
    sessionId,
    browserToken,
    expiresAt: now + sessionTtlMs(),
    iceServers: ctx.iceServers,
  });
}

async function pollSession(request, response, url, ctx) {
  const access = await authorizeSession(request, response, url.searchParams.get("sessionId"), ctx);
  if (!access) return;
  const waitMs = boundedWait(request);
  let messages = [];
  const steps = Math.ceil(waitMs / 200);
  for (let index = 0; index <= steps; index += 1) {
    const current = await ctx.store.sessionForToken(sha256(access.token), ctx.now(), access.record.sessionId);
    if (!current || current.sessionId !== access.record.sessionId) return unauthorized(response);
    if (current.closedAt) {
      sendJson(response, 200, { status: "closed", reason: current.closeReason || "closed", messages: [] });
      return;
    }
    messages = await ctx.store.takeMessages(access.record.sessionId, access.record.role, 50);
    if (messages.length > 0 || index === steps) break;
    await ctx.sleep(200);
  }
  sendJson(response, 200, { status: "open", messages, iceServers: ctx.iceServers });
}

async function postMessage(request, response, ctx) {
  const body = await readJson(request);
  if (!exactKeys(body, ["sessionId", "type", "payload"])) return badRequest(response, "Unexpected message fields.");
  const access = await authorizeSession(request, response, body.sessionId, ctx);
  if (!access) return;
  if (access.record.closedAt) {
    sendJson(response, 409, { error: "session_closed", message: "The session is closed." });
    return;
  }
  if (!MESSAGE_TYPES.has(body.type)) return badRequest(response, "Unsupported signaling message.");
  const problem = validateSignalingPayload(body.type, body.payload);
  if (problem) return badRequest(response, problem);
  const limited = await ctx.store.hitLimit(`msg:${access.record.sessionId}`, 40, 10_000, ctx.now());
  if (!limited.allowed) return sendRateLimit(response, limited.retryAfterMs);
  await ctx.store.appendMessage({
    sessionId: access.record.sessionId,
    sender: access.record.role,
    type: body.type,
    payload: body.payload,
    createdAt: ctx.now(),
  });
  sendJson(response, 202, { accepted: true });
}

async function postClose(request, response, ctx) {
  const body = await readJson(request);
  if (!exactKeys(body, ["sessionId", "reason"])) return badRequest(response, "Unexpected close fields.");
  const access = await authorizeSession(request, response, body.sessionId, ctx);
  if (!access) return;
  if (!CLOSE_REASONS.has(body.reason)) return badRequest(response, "Unsupported close reason.");
  await ctx.store.closeSession(access.record.sessionId, ctx.now(), body.reason);
  sendJson(response, 200, { closed: true });
}

async function authorizeSession(request, response, sessionId, ctx) {
  const token = readBearer(request.headers.authorization);
  if (!token || !isUuid(sessionId) && !/^[0-9a-f]{32}$/i.test(sessionId || "")) {
    unauthorized(response);
    return null;
  }
  const limited = await ctx.store.hitLimit(`auth:${sha256(token).slice(0, 16)}`, 180, 60_000, ctx.now());
  if (!limited.allowed) {
    sendRateLimit(response, limited.retryAfterMs);
    return null;
  }
  const record = await ctx.store.sessionForToken(sha256(token), ctx.now(), sessionId);
  if (!record || record.waiting || record.sessionId !== sessionId) {
    unauthorized(response);
    return null;
  }
  return { token, record };
}

async function sendHealth(response, store, requireShared, now) {
  const sharedOk = !requireShared || store.shared;
  sendJson(response, sharedOk ? 200 : 503, {
    ok: sharedOk,
    store: store.name,
    storeShared: store.shared,
    databaseTls: store.databaseTls,
    turnConfigured: Boolean(process.env.TURN_URLS && process.env.TURN_USERNAME && process.env.TURN_PASSWORD),
    ice: publicIceSummary(iceServersFromEnv()),
    time: new Date(now()).toISOString(),
  });
}

async function sendStatic(request, response, publicDir, pathname) {
  const relative = pathname === "/" ? "index.html" : pathname === "/diagnostics" ? "diagnostics.html" : pathname.slice(1);
  if (relative.includes("\0")) {
    sendJson(response, 400, { error: "invalid_request", message: "Bad path." });
    return;
  }
  const root = path.resolve(publicDir);
  const target = path.resolve(root, relative);
  if (target !== root && !target.startsWith(root + path.sep)) {
    sendJson(response, 403, { error: "forbidden", message: "Path is outside the website." });
    return;
  }
  const extension = path.extname(target).toLowerCase();
  const type = MIME[extension];
  if (!type) {
    sendJson(response, 404, { error: "not_found", message: "Not found." });
    return;
  }
  let info;
  try {
    info = await stat(target);
  } catch {
    sendJson(response, 404, { error: "not_found", message: "Not found." });
    return;
  }
  if (!info.isFile()) {
    sendJson(response, 404, { error: "not_found", message: "Not found." });
    return;
  }
  response.setHeader("Content-Type", type);
  response.setHeader("Content-Length", info.size);
  response.writeHead(request.method === "HEAD" ? 200 : 200);
  if (request.method === "HEAD") {
    response.end();
    return;
  }
  createReadStream(target).pipe(response);
}

function applyHeaders(request, response) {
  const headers = securityHeaders(request);
  for (const [key, value] of Object.entries(headers)) response.setHeader(key, value);
}

function sendJson(response, status, body) {
  const payload = JSON.stringify(body);
  response.statusCode = status;
  response.setHeader("Content-Type", "application/json; charset=utf-8");
  response.setHeader("Content-Length", Buffer.byteLength(payload));
  response.end(payload);
}

function sendRateLimit(response, retryAfterMs) {
  response.setHeader("Retry-After", String(Math.ceil(retryAfterMs / 1000)));
  sendJson(response, 429, { error: "rate_limited", message: "Too many requests.", retryAfterMs });
}

function badRequest(response, message) {
  sendJson(response, 400, { error: "invalid_request", message });
}

function unauthorized(response) {
  sendJson(response, 401, { error: "unauthorized", message: "Authorization failed." });
}

function boundedWait(request) {
  const url = new URL(request.url || "/", "http://127.0.0.1");
  const requested = Number(url.searchParams.get("waitMs") || "0");
  if (!Number.isFinite(requested)) return 0;
  return Math.max(0, Math.min(MAX_WAIT_MS, requested));
}

function exactKeys(body, keys) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return false;
  const actual = Object.keys(body);
  return actual.length === keys.length && keys.every((key) => actual.includes(key));
}

async function readJson(request) {
  if (request.method !== "POST") {
    throw Object.assign(new Error("method"), { status: 405, code: "method_not_allowed", publicMessage: "Method not allowed." });
  }
  const declared = request.headers["content-length"];
  if (declared == null) {
    throw Object.assign(new Error("length"), { status: 411, code: "invalid_request", publicMessage: "Content-Length is required." });
  }
  const length = Number(declared);
  if (!Number.isInteger(length) || length < 0 || length > MAX_BODY_BYTES) {
    throw Object.assign(new Error("size"), { status: 413, code: "payload_too_large", publicMessage: "Request body is too large." });
  }
  const raw = await readBody(request, length);
  try {
    return JSON.parse(raw || "{}");
  } catch {
    throw Object.assign(new Error("json"), { status: 400, code: "invalid_json", publicMessage: "Request body is not JSON." });
  }
}

function readBody(request, expectedLength) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    request.on("data", (chunk) => {
      total += chunk.length;
      if (total > expectedLength || total > MAX_BODY_BYTES) {
        reject(Object.assign(new Error("size"), { status: 413, code: "payload_too_large", publicMessage: "Request body is too large." }));
        request.destroy();
        return;
      }
      chunks.push(chunk);
    });
    request.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    request.on("error", () => {
      reject(Object.assign(new Error("read"), { status: 400, code: "invalid_request", publicMessage: "The request body could not be read." }));
    });
  });
}
