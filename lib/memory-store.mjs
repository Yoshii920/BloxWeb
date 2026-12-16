import {
  appendMessage,
  claimCode,
  cleanup,
  closeSession,
  createState,
  hitLimit,
  insertPair,
  revokePair,
  sessionForToken,
  takeMessages,
} from "./state.mjs";

export function createMemoryStore() {
  const state = createState();
  let chain = Promise.resolve();
  const locked = (work) => {
    const run = chain.then(() => work(state));
    chain = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
  return {
    name: "memory",
    shared: false,
    databaseTls: "not-used",
    async init() {},
    async close() {},
    hitLimit: (key, limit, windowMs, now) => locked((current) => hitLimit(current, key, limit, windowMs, now)),
    insertPair: (row) => locked((current) => insertPair(current, row)),
    revokePair: (tokenHash, now) => locked((current) => revokePair(current, tokenHash, now)),
    claimCode: (args) => locked((current) => claimCode(current, args)),
    sessionForToken: (tokenHash, now, sessionId = null) => locked((current) => sessionForToken(current, tokenHash, now, sessionId)),
    closeSession: (sessionId, now, reason) => locked((current) => closeSession(current, sessionId, now, reason)),
    appendMessage: (message) => locked((current) => appendMessage(current, message)),
    takeMessages: (sessionId, role, limit) => locked((current) => takeMessages(current, sessionId, role, limit)),
    cleanup: (now) => locked((current) => cleanup(current, now)),
  };
}
