export function createState() {
  return {
    pairs: [],
    sessions: [],
    messages: [],
    limits: [],
    nextMessageId: 1,
  };
}

export function hitLimit(state, key, limit, windowMs, now) {
  let bucket = state.limits.find((item) => item.key === key);
  if (!bucket || bucket.windowStart + windowMs <= now) {
    if (!bucket) {
      bucket = { key, hits: 0, windowStart: now };
      state.limits.push(bucket);
    }
    bucket.hits = 1;
    bucket.windowStart = now;
    return { allowed: true, retryAfterMs: 0 };
  }
  if (bucket.hits >= limit) {
    return { allowed: false, retryAfterMs: bucket.windowStart + windowMs - now };
  }
  bucket.hits += 1;
  return { allowed: true, retryAfterMs: 0 };
}

export function insertPair(state, row) {
  state.pairs.push({ ...row, usedAt: null, sessionId: null });
}

export function revokePair(state, tokenHash, now) {
  const pair = state.pairs.find((item) => item.agentTokenHash === tokenHash && item.expiresAt > now);
  if (!pair) return false;
  pair.expiresAt = now;
  for (const session of state.sessions) {
    if (session.agentTokenHash === tokenHash && !session.closedAt) {
      session.closedAt = now;
      session.closeReason = "agent_stop";
    }
  }
  return true;
}

export function claimCode(state, { codeHash, now, session }) {
  const pair = state.pairs
    .filter((item) => item.codeHash === codeHash && item.expiresAt > now)
    .sort((left, right) => right.expiresAt - left.expiresAt)[0];
  if (!pair) return null;
  for (const existing of state.sessions) {
    if (existing.agentTokenHash === pair.agentTokenHash && !existing.closedAt) {
      existing.closedAt = now;
      existing.closeReason = "replaced";
    }
  }
  if (!pair.usedAt) pair.usedAt = now;
  pair.sessionId = session.sessionId;
  state.sessions.push({
    ...session,
    agentTokenHash: pair.agentTokenHash,
    closedAt: null,
    closeReason: null,
  });
  return { pairId: pair.pairId, agentTokenHash: pair.agentTokenHash };
}

function sessionRecord(session, tokenHash) {
  return {
    sessionId: session.sessionId,
    role: session.agentTokenHash === tokenHash ? "agent" : "browser",
    expiresAt: session.expiresAt,
    closedAt: session.closedAt,
    closeReason: session.closeReason,
  };
}

export function sessionForToken(state, tokenHash, now, sessionId = null) {
  if (sessionId) {
    const session = state.sessions.find(
      (item) =>
        item.sessionId === sessionId &&
        item.expiresAt > now &&
        (item.agentTokenHash === tokenHash || item.browserTokenHash === tokenHash),
    );
    return session ? sessionRecord(session, tokenHash) : null;
  }
  for (let index = state.sessions.length - 1; index >= 0; index -= 1) {
    const session = state.sessions[index];
    if (session.expiresAt <= now || session.closedAt) continue;
    if (session.agentTokenHash !== tokenHash && session.browserTokenHash !== tokenHash) continue;
    return sessionRecord(session, tokenHash);
  }
  for (const pair of state.pairs) {
    if (pair.agentTokenHash !== tokenHash || pair.expiresAt <= now) continue;
    return {
      sessionId: null,
      role: "agent",
      pairId: pair.pairId,
      expiresAt: pair.expiresAt,
      waiting: true,
    };
  }
  return null;
}

export function closeSession(state, sessionId, now, reason) {
  const session = state.sessions.find((item) => item.sessionId === sessionId);
  if (!session || session.closedAt) return false;
  session.closedAt = now;
  session.closeReason = reason;
  return true;
}

export function appendMessage(state, message) {
  state.messages.push({
    id: state.nextMessageId++,
    takenAgent: false,
    takenBrowser: false,
    ...message,
  });
}

export function takeMessages(state, sessionId, role, limit) {
  const field = role === "agent" ? "takenAgent" : "takenBrowser";
  const sender = role === "agent" ? "browser" : "agent";
  const selected = state.messages
    .filter((item) => item.sessionId === sessionId && item.sender === sender && item[field] === false)
    .slice(0, limit);
  for (const item of selected) item[field] = true;
  return selected.map((item) => ({
    id: item.id,
    sessionId: item.sessionId,
    sender: item.sender,
    type: item.type,
    payload: item.payload,
    createdAt: item.createdAt,
  }));
}

export function cleanup(state, now) {
  state.pairs = state.pairs.filter((pair) => pair.expiresAt + 60 * 60 * 1000 >= now);
  state.sessions = state.sessions.filter(
    (session) =>
      session.expiresAt + 60 * 60 * 1000 >= now &&
      (!session.closedAt || session.closedAt + 60 * 60 * 1000 >= now),
  );
  state.messages = state.messages.filter((item) => item.createdAt + 10 * 60 * 1000 >= now);
  state.limits = state.limits.filter((bucket) => bucket.windowStart + 60 * 60 * 1000 >= now);
}
