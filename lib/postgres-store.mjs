import { readFileSync } from "node:fs";
import pg from "pg";

const SCHEMA = `
CREATE TABLE IF NOT EXISTS rws_pairs (
  pair_id TEXT PRIMARY KEY,
  code_hash TEXT NOT NULL,
  agent_token_hash TEXT NOT NULL UNIQUE,
  agent_public_id TEXT NOT NULL,
  expires_at BIGINT NOT NULL,
  used_at BIGINT,
  session_id TEXT
);
CREATE INDEX IF NOT EXISTS rws_pairs_code ON rws_pairs (code_hash);
CREATE TABLE IF NOT EXISTS rws_sessions (
  session_id TEXT PRIMARY KEY,
  pair_id TEXT NOT NULL,
  agent_token_hash TEXT NOT NULL,
  browser_token_hash TEXT NOT NULL UNIQUE,
  created_at BIGINT NOT NULL,
  expires_at BIGINT NOT NULL,
  closed_at BIGINT,
  close_reason TEXT
);
CREATE TABLE IF NOT EXISTS rws_messages (
  id BIGSERIAL PRIMARY KEY,
  session_id TEXT NOT NULL,
  sender TEXT NOT NULL,
  type TEXT NOT NULL,
  payload TEXT NOT NULL,
  created_at BIGINT NOT NULL,
  taken_agent BOOLEAN NOT NULL DEFAULT FALSE,
  taken_browser BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS rws_messages_session ON rws_messages (session_id, id);
CREATE TABLE IF NOT EXISTS rws_limits (
  bucket_key TEXT PRIMARY KEY,
  hits INTEGER NOT NULL,
  window_start BIGINT NOT NULL
);
`;

function sessionRow(row, tokenHash) {
  return {
    sessionId: row.session_id,
    role: row.agent_token_hash === tokenHash ? "agent" : "browser",
    expiresAt: Number(row.expires_at),
    closedAt: row.closed_at == null ? null : Number(row.closed_at),
    closeReason: row.close_reason,
  };
}

export function createPostgresStore(env = process.env) {
  const caPath = env.DB_CA_CERT || env.DB_SSL_CA || "";
  let databaseTls = "encrypted-private-ca";
  const ssl = { rejectUnauthorized: false };
  if (caPath) {
    ssl.rejectUnauthorized = true;
    ssl.ca = readFileSync(caPath, "utf8");
    databaseTls = "verified";
  }
  const pool = new pg.Pool({
    host: env.DB_HOST,
    port: Number(env.DB_PORT),
    database: env.DB_NAME,
    user: env.DB_USERNAME,
    password: env.DB_PASSWORD,
    ssl,
    max: 4,
    connectionTimeoutMillis: 8_000,
  });

  return {
    name: "postgres",
    shared: true,
    databaseTls,
    async init() {
      await pool.query(SCHEMA);
    },
    async close() {
      await pool.end();
    },
    async hitLimit(key, limit, windowMs, now) {
      const result = await pool.query(
        `INSERT INTO rws_limits (bucket_key, hits, window_start)
         VALUES ($1, 1, $2)
         ON CONFLICT (bucket_key) DO UPDATE
         SET hits = CASE WHEN rws_limits.window_start + $3 <= $2 THEN 1 ELSE rws_limits.hits + 1 END,
             window_start = CASE WHEN rws_limits.window_start + $3 <= $2 THEN $2 ELSE rws_limits.window_start END
         RETURNING hits, window_start`,
        [key, now, windowMs],
      );
      const row = result.rows[0];
      if (row.hits > limit) {
        return { allowed: false, retryAfterMs: Number(row.window_start) + windowMs - now };
      }
      return { allowed: true, retryAfterMs: 0 };
    },
    async insertPair(row) {
      await pool.query(
        `INSERT INTO rws_pairs (pair_id, code_hash, agent_token_hash, agent_public_id, expires_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [row.pairId, row.codeHash, row.agentTokenHash, row.agentPublicId, row.expiresAt],
      );
    },
    async revokePair(tokenHash, now) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const result = await client.query(
          `UPDATE rws_pairs
           SET expires_at = $2
           WHERE agent_token_hash = $1 AND expires_at > $2
           RETURNING pair_id`,
          [tokenHash, now],
        );
        if (result.rowCount !== 1) {
          await client.query("ROLLBACK");
          return false;
        }
        await client.query(
          `UPDATE rws_sessions
           SET closed_at = $2, close_reason = 'agent_stop'
           WHERE agent_token_hash = $1 AND closed_at IS NULL`,
          [tokenHash, now],
        );
        await client.query("COMMIT");
        return true;
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    },
    async claimCode({ codeHash, now, session }) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const found = await client.query(
          `SELECT pair_id, agent_token_hash, expires_at
           FROM rws_pairs
           WHERE code_hash = $1 AND expires_at > $2
           ORDER BY expires_at DESC
           LIMIT 1
           FOR UPDATE`,
          [codeHash, now],
        );
        const pair = found.rows[0];
        if (!pair) {
          await client.query("ROLLBACK");
          return null;
        }
        await client.query(
          `UPDATE rws_sessions
           SET closed_at = $2, close_reason = 'replaced'
           WHERE agent_token_hash = $1 AND closed_at IS NULL`,
          [pair.agent_token_hash, now],
        );
        const updated = await client.query(
          `UPDATE rws_pairs
           SET used_at = COALESCE(used_at, $2), session_id = $3
           WHERE pair_id = $1 AND expires_at > $2
           RETURNING pair_id`,
          [pair.pair_id, now, session.sessionId],
        );
        if (updated.rowCount !== 1) {
          await client.query("ROLLBACK");
          return null;
        }
        await client.query(
          `INSERT INTO rws_sessions
             (session_id, pair_id, agent_token_hash, browser_token_hash, created_at, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6)`,
          [
            session.sessionId,
            pair.pair_id,
            pair.agent_token_hash,
            session.browserTokenHash,
            session.createdAt,
            session.expiresAt,
          ],
        );
        await client.query("COMMIT");
        return { pairId: pair.pair_id, agentTokenHash: pair.agent_token_hash };
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    },
    async sessionForToken(tokenHash, now, sessionId = null) {
      if (sessionId) {
        const exact = await pool.query(
          `SELECT session_id, agent_token_hash, expires_at, closed_at, close_reason
           FROM rws_sessions
           WHERE session_id = $1
             AND (agent_token_hash = $2 OR browser_token_hash = $2)
             AND expires_at > $3
           LIMIT 1`,
          [sessionId, tokenHash, now],
        );
        return exact.rows[0] ? sessionRow(exact.rows[0], tokenHash) : null;
      }
      const open = await pool.query(
        `SELECT session_id, agent_token_hash, expires_at, closed_at, close_reason
         FROM rws_sessions
         WHERE (agent_token_hash = $1 OR browser_token_hash = $1)
           AND expires_at > $2
           AND closed_at IS NULL
         ORDER BY created_at DESC
         LIMIT 1`,
        [tokenHash, now],
      );
      if (open.rows[0]) return sessionRow(open.rows[0], tokenHash);
      const pair = await pool.query(
        `SELECT pair_id, expires_at
         FROM rws_pairs
         WHERE agent_token_hash = $1 AND expires_at > $2
         LIMIT 1`,
        [tokenHash, now],
      );
      if (!pair.rows[0]) return null;
      return {
        sessionId: null,
        role: "agent",
        pairId: pair.rows[0].pair_id,
        expiresAt: Number(pair.rows[0].expires_at),
        waiting: true,
      };
    },
    async closeSession(sessionId, now, reason) {
      const result = await pool.query(
        `UPDATE rws_sessions
         SET closed_at = $2, close_reason = $3
         WHERE session_id = $1 AND closed_at IS NULL`,
        [sessionId, now, reason],
      );
      return result.rowCount === 1;
    },
    async appendMessage(message) {
      await pool.query(
        `INSERT INTO rws_messages (session_id, sender, type, payload, created_at)
         VALUES ($1, $2, $3, $4, $5)`,
        [message.sessionId, message.sender, message.type, JSON.stringify(message.payload), message.createdAt],
      );
    },
    async takeMessages(sessionId, role, limit) {
      const field = role === "agent" ? "taken_agent" : "taken_browser";
      const sender = role === "agent" ? "browser" : "agent";
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        const selected = await client.query(
          `SELECT id, session_id, sender, type, payload, created_at
           FROM rws_messages
           WHERE session_id = $1 AND sender = $2 AND ${field} = FALSE
           ORDER BY id
           LIMIT $3
           FOR UPDATE`,
          [sessionId, sender, limit],
        );
        const ids = selected.rows.map((row) => row.id);
        if (ids.length > 0) {
          await client.query(`UPDATE rws_messages SET ${field} = TRUE WHERE id = ANY($1::bigint[])`, [ids]);
        }
        await client.query("COMMIT");
        return selected.rows.map((row) => ({
          id: Number(row.id),
          sessionId: row.session_id,
          sender: row.sender,
          type: row.type,
          payload: typeof row.payload === "string" ? JSON.parse(row.payload) : row.payload,
          createdAt: Number(row.created_at),
        }));
      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }
    },
    async cleanup(now) {
      await pool.query("DELETE FROM rws_pairs WHERE expires_at + 3600000 < $1", [now]);
      await pool.query(
        "DELETE FROM rws_sessions WHERE expires_at + 3600000 < $1 OR (closed_at IS NOT NULL AND closed_at + 3600000 < $1)",
        [now],
      );
      await pool.query("DELETE FROM rws_messages WHERE created_at + 600000 < $1", [now]);
      await pool.query("DELETE FROM rws_limits WHERE window_start + 3600000 < $1", [now]);
    },
  };
}
