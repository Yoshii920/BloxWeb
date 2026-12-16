import { mkdir, open, readFile, rename, rm, stat, writeFile } from "node:fs/promises";
import path from "node:path";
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

export function createFileStore(directory) {
  const statePath = path.join(directory, "state.json");
  const lockPath = path.join(directory, "state.lock");

  async function mutate(work) {
    await mkdir(directory, { recursive: true });
    const release = await acquireLock(lockPath);
    try {
      const state = await readState(statePath);
      const result = work(state);
      const tempPath = `${statePath}.${process.pid}.tmp`;
      await writeFile(tempPath, JSON.stringify(state), "utf8");
      await rename(tempPath, statePath);
      return result;
    } finally {
      await release();
    }
  }

  return {
    name: "file",
    shared: true,
    databaseTls: "not-used",
    async init() {
      await mkdir(directory, { recursive: true });
    },
    async close() {},
    hitLimit: (key, limit, windowMs, now) => mutate((state) => hitLimit(state, key, limit, windowMs, now)),
    insertPair: (row) => mutate((state) => insertPair(state, row)),
    revokePair: (tokenHash, now) => mutate((state) => revokePair(state, tokenHash, now)),
    claimCode: (args) => mutate((state) => claimCode(state, args)),
    sessionForToken: (tokenHash, now, sessionId = null) => mutate((state) => sessionForToken(state, tokenHash, now, sessionId)),
    closeSession: (sessionId, now, reason) => mutate((state) => closeSession(state, sessionId, now, reason)),
    appendMessage: (message) => mutate((state) => appendMessage(state, message)),
    takeMessages: (sessionId, role, limit) => mutate((state) => takeMessages(state, sessionId, role, limit)),
    cleanup: (now) => mutate((state) => cleanup(state, now)),
  };
}

async function readState(statePath) {
  try {
    const raw = await readFile(statePath, "utf8");
    const parsed = JSON.parse(raw);
    return {
      pairs: Array.isArray(parsed.pairs) ? parsed.pairs : [],
      sessions: Array.isArray(parsed.sessions) ? parsed.sessions : [],
      messages: Array.isArray(parsed.messages) ? parsed.messages : [],
      limits: Array.isArray(parsed.limits) ? parsed.limits : [],
      nextMessageId: Number.isInteger(parsed.nextMessageId) ? parsed.nextMessageId : 1,
    };
  } catch (error) {
    if (error.code === "ENOENT") return createState();
    throw error;
  }
}

async function acquireLock(lockPath) {
  const started = Date.now();
  for (;;) {
    try {
      const handle = await open(lockPath, "wx");
      await handle.writeFile(JSON.stringify({ pid: process.pid, at: Date.now() }));
      return async () => {
        await handle.close();
        await rm(lockPath, { force: true });
      };
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      try {
        const info = await stat(lockPath);
        if (Date.now() - info.mtimeMs > 10_000) await rm(lockPath, { force: true });
      } catch {
        // Another process released the lock.
      }
      if (Date.now() - started > 8_000) throw new Error("Timed out waiting for the signaling store lock.");
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
}
