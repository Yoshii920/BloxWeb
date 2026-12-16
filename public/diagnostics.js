const root = document.querySelector("#checks");

const checks = [
  check("Cross-origin isolation", crossOriginIsolation),
  check("SharedArrayBuffer", sharedArrayBuffer),
  check("WebRTC API", webRtcApi),
  check("Security headers", securityHeaders),
  check("Signaling health", signalingHealth),
  check("Rejected pairing code", rejectedCode),
  check("STUN candidate", stunCandidate),
  check("TURN candidate", turnCandidate),
];

for (const item of checks) render(item, "untested", "Running");
for (const item of checks) {
  try {
    const result = await item.run();
    render(item, result.state, result.detail);
  } catch (error) {
    render(item, "fail", error.message);
  }
}

function check(name, run) {
  return { name, run };
}

function render(item, state, detail) {
  let row = root.querySelector(`[data-name="${cssEscape(item.name)}"]`);
  if (!row) {
    row = document.createElement("article");
    row.className = "check";
    row.dataset.name = item.name;
    row.innerHTML = "<strong></strong><p></p>";
    root.append(row);
  }
  row.dataset.state = state;
  row.querySelector("strong").textContent = `${state}: ${item.name}`;
  row.querySelector("p").textContent = detail;
}

async function crossOriginIsolation() {
  if (window.crossOriginIsolated) return { state: "pass", detail: "This page is cross-origin isolated." };
  return { state: "fail", detail: "window.crossOriginIsolated is false. COOP and COEP headers are missing or a resource opted out." };
}

function sharedArrayBuffer() {
  if (typeof SharedArrayBuffer === "function") return { state: "pass", detail: "SharedArrayBuffer is available in this page." };
  return { state: "fail", detail: "SharedArrayBuffer is missing. Chrome hides it unless the page is cross-origin isolated." };
}

function webRtcApi() {
  if (typeof RTCPeerConnection === "function") return { state: "pass", detail: "RTCPeerConnection is available." };
  return { state: "fail", detail: "This browser does not expose WebRTC." };
}

async function securityHeaders() {
  const response = await fetch("/healthz", { cache: "no-store" });
  const required = {
    "cross-origin-opener-policy": "same-origin",
    "cross-origin-embedder-policy": "require-corp",
    "cross-origin-resource-policy": "same-origin",
  };
  const missing = Object.entries(required).filter(([name, value]) => response.headers.get(name) !== value);
  if (missing.length) return { state: "fail", detail: `Missing or wrong headers: ${missing.map(([name]) => name).join(", ")}` };
  const policy = response.headers.get("content-security-policy") || "";
  if (!policy.includes("default-src 'self'")) return { state: "fail", detail: "Content Security Policy is missing." };
  return { state: "pass", detail: "COOP, COEP, CORP, and Content Security Policy are present on /healthz." };
}

async function signalingHealth() {
  const response = await fetch("/healthz", { cache: "no-store" });
  const body = await response.json();
  if (!response.ok || !body.ok) return { state: "fail", detail: `Health check returned ${response.status}. Store: ${body.store || "unknown"}.` };
  return { state: "pass", detail: `Store ${body.store}, shared=${body.storeShared}, database TLS ${body.databaseTls}.` };
}

async function rejectedCode() {
  const response = await fetch("/api/session/create", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code: "ZZZZ-ZZZZ-ZZZZ" }),
  });
  if (response.status === 401) return { state: "pass", detail: "An unknown pairing code was rejected." };
  return { state: "fail", detail: `Expected HTTP 401, received ${response.status}.` };
}

async function stunCandidate() {
  const found = await gather(["stun:stun.l.google.com:19302"], 4000);
  if (found.types.has("srflx")) return { state: "pass", detail: "A server-reflexive ICE candidate arrived from STUN." };
  if (found.types.has("host")) return { state: "fail", detail: "Only a host candidate arrived. STUN did not produce a server-reflexive candidate." };
  return { state: "fail", detail: "No ICE candidates arrived." };
}

async function turnCandidate() {
  const health = await fetch("/healthz", { cache: "no-store" }).then((response) => response.json());
  if (!health.turnConfigured) return { state: "untested", detail: "No TURN server is configured. Direct WebRTC may still work. Wasmer does not provide TURN." };
  return { state: "untested", detail: "TURN is configured, but this page does not fetch relay credentials. Check the connected stream for a relay candidate." };
}

function gather(urls, timeoutMs) {
  const pc = new RTCPeerConnection({ iceServers: [{ urls }] });
  const types = new Set();
  return new Promise((resolve) => {
    const finish = () => {
      pc.close();
      resolve({ types });
    };
    const timer = setTimeout(finish, timeoutMs);
    pc.onicecandidate = (event) => {
      if (!event.candidate) {
        clearTimeout(timer);
        finish();
        return;
      }
      const match = / typ ([a-z]+)/.exec(event.candidate.candidate);
      if (match) types.add(match[1]);
      if (types.has("srflx")) {
        clearTimeout(timer);
        finish();
      }
    };
    pc.createDataChannel("diag");
    pc.createOffer().then((offer) => pc.setLocalDescription(offer)).catch(() => {
      clearTimeout(timer);
      finish();
    });
  });
}

function cssEscape(value) {
  return value.replaceAll('"', "");
}
