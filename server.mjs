import { createApp, listen } from "./lib/app.mjs";
import { createStore } from "./lib/create-store.mjs";

const port = Number(process.env.PORT || 8080);
const host = process.env.HOST || "0.0.0.0";

const store = await createStore(process.env);
const app = createApp({ store, requireShared: process.env.REQUIRE_SHARED_STORE === "1" });
const server = await listen(app, port, host);
const cleanupTimer = setInterval(() => {
  store.cleanup(Date.now()).catch((error) => {
    console.error("cleanup failed", error && error.code ? error.code : "error");
  });
}, 30_000);
cleanupTimer.unref?.();

console.log(
  JSON.stringify({
    event: "listening",
    port,
    store: store.name,
    storeShared: store.shared,
    databaseTls: store.databaseTls,
  }),
);

async function shutdown() {
  clearInterval(cleanupTimer);
  server.close();
  await store.close();
}

process.on("SIGTERM", () => {
  shutdown().finally(() => process.exit(0));
});
process.on("SIGINT", () => {
  shutdown().finally(() => process.exit(0));
});
