import { createFileStore } from "./file-store.mjs";
import { createMemoryStore } from "./memory-store.mjs";
import { createPostgresStore } from "./postgres-store.mjs";

export async function createStore(env = process.env) {
  if (env.DB_HOST && env.DB_NAME && env.DB_USERNAME) {
    const store = createPostgresStore(env);
    await store.init();
    return store;
  }
  if (env.SESSION_STORE === "file") {
    const directory = env.SESSION_STORE_DIR || "/tmp/roblox-window-streamer";
    const store = createFileStore(directory);
    await store.init();
    return store;
  }
  if (env.REQUIRE_SHARED_STORE === "1") {
    const error = new Error(
      "Wasmer Edge instances do not share process memory. Set the managed Postgres variables DB_HOST, DB_PORT, DB_NAME, DB_USERNAME, and DB_PASSWORD.",
    );
    error.code = "SHARED_STORE_REQUIRED";
    throw error;
  }
  const store = createMemoryStore();
  await store.init();
  return store;
}
