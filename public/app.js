const stage = document.querySelector("#stage");
const video = document.querySelector("#remote");
const overlay = document.querySelector("#disconnected");
const warning = document.querySelector("#warning");
const firstForm = document.querySelector("#first-form");
const secondForm = document.querySelector("#second-form");
const firstInput = document.querySelector("#passcode-first");
const secondInput = document.querySelector("#passcode-second");
const backButton = document.querySelector("#back");
const formError = document.querySelector("#form-error");
const pill = document.querySelector("#connection-pill");
const quality = document.querySelector("#quality");
const connectButton = document.querySelector("#connect");
const reconnectButton = document.querySelector("#reconnect");
const disconnectButton = document.querySelector("#disconnect");
const fullscreenButton = document.querySelector("#fullscreen");
const lockButton = document.querySelector("#lock-mouse");

const HARD_BLOCKED = new Set([
  "AltLeft",
  "AltRight",
  "MetaLeft",
  "MetaRight",
  "OSLeft",
  "OSRight",
  "ControlLeft",
  "ControlRight",
]);

const state = {
  sessionId: null,
  browserToken: null,
  iceServers: [{ urls: ["stun:stun.l.google.com:19302", "stun:stun.cloudflare.com:3478"] }],
  pc: null,
  channel: null,
  polling: false,
  pointerLocked: false,
  remoteDescriptionSet: false,
  pendingIce: [],
  sequence: 0,
  queue: [],
  flushTimer: 0,
  reconnecting: false,
  gate: null,
  frameWidth: 0,
  frameHeight: 0,
};

firstForm.addEventListener("submit", (event) => {
  event.preventDefault();
  unlockFirst().catch((error) => showError(error.message));
});

secondForm.addEventListener("submit", (event) => {
  event.preventDefault();
  connect(secondInput.value).catch((error) => showError(error.message));
});

backButton.addEventListener("click", () => {
  state.gate = null;
  secondInput.value = "";
  secondForm.hidden = true;
  firstForm.hidden = false;
  showError("");
  firstInput.focus();
});

reconnectButton.addEventListener("click", () => {
  if (!state.sessionId) {
    resetPasscodes();
    return;
  }
  renegotiate().catch((error) => showError(error.message));
});

disconnectButton.addEventListener("click", () => disconnect("browser_disconnect"));
fullscreenButton.addEventListener("click", () => {
  if (document.fullscreenElement) document.exitFullscreen();
  else stage.requestFullscreen().catch(() => showError("Fullscreen was blocked by the browser."));
});
lockButton.addEventListener("click", () => {
  if (document.pointerLockElement === stage) document.exitPointerLock();
  else stage.requestPointerLock();
});

document.addEventListener("pointerlockchange", () => {
  state.pointerLocked = document.pointerLockElement === stage;
  lockButton.textContent = state.pointerLocked ? "Unlock mouse" : "Lock mouse";
});

function eventIsPasscodeEntry(event) {
  const target = event.target;
  return target instanceof Element && Boolean(target.closest("#disconnected, input, textarea, button"));
}

stage.addEventListener("pointerdown", (event) => {
  if (eventIsPasscodeEntry(event)) return;
  stage.focus();
  if (event.button !== 0 && event.button !== 2) return;
  const point = framePoint(event);
  if (!point.inside) return;
  queueEvent({ t: "md", b: event.button === 2 ? 1 : 0, x: point.x, y: point.y });
});

stage.addEventListener("pointerup", (event) => {
  if (eventIsPasscodeEntry(event)) return;
  if (event.button !== 0 && event.button !== 2) return;
  const point = framePoint(event);
  queueEvent({ t: "mu", b: event.button === 2 ? 1 : 0, x: clamp01(point.x), y: clamp01(point.y) });
});

stage.addEventListener("pointermove", (event) => {
  if (eventIsPasscodeEntry(event)) return;
  if (state.pointerLocked) {
    const painted = paintedFrame();
    const scaleX = painted ? painted.frameWidth / Math.max(painted.width, 1) : 1;
    const scaleY = painted ? painted.frameHeight / Math.max(painted.height, 1) : 1;
    queueEvent({
      t: "mr",
      dx: clamp(Math.round(event.movementX * scaleX), -200, 200),
      dy: clamp(Math.round(event.movementY * scaleY), -200, 200),
    });
    return;
  }
  const point = framePoint(event);
  if (!point.inside) return;
  queueEvent({ t: "mm", x: point.x, y: point.y });
});

stage.addEventListener("wheel", (event) => {
  if (eventIsPasscodeEntry(event)) return;
  event.preventDefault();
  const point = framePoint(event);
  const notches = clamp(Math.trunc(event.deltaY / 100) || (event.deltaY > 0 ? 1 : -1), -3, 3);
  queueEvent({ t: "wh", d: notches, x: clamp01(point.x), y: clamp01(point.y) });
}, { passive: false });

stage.addEventListener("contextmenu", (event) => {
  if (eventIsPasscodeEntry(event)) return;
  event.preventDefault();
});

stage.addEventListener("keydown", (event) => onKey(event, "kd"));
stage.addEventListener("keyup", (event) => onKey(event, "ku"));

window.addEventListener("blur", () => {
  queueEvent({ t: "release" });
  flush();
});

setStatus("disconnected", "Disconnected");

async function unlockFirst() {
  showError("");
  setStatus("connecting", "Checking the first passcode");
  const opened = await postJson("/api/gate", { passcode: firstInput.value.trim() });
  state.gate = opened.gate;
  firstForm.hidden = true;
  secondForm.hidden = false;
  secondInput.focus();
  setStatus("disconnected", "Enter the second passcode");
}

async function connect(secondPasscode) {
  showError("");
  setStatus("connecting", "Checking the second passcode");
  const created = await postJson("/api/session/create", { gate: state.gate, passcode: secondPasscode.trim() });
  state.sessionId = created.sessionId;
  state.browserToken = created.browserToken;
  state.iceServers = created.iceServers || state.iceServers;
  sessionStorage.setItem("rws-session", JSON.stringify({
    sessionId: state.sessionId,
    browserToken: state.browserToken,
    iceServers: state.iceServers,
  }));
  reconnectButton.hidden = false;
  await startPeer();
  pollLoop();
}

async function renegotiate() {
  if (!state.sessionId) throw new Error("Pair again. This browser has no session.");
  state.reconnecting = true;
  await startPeer();
  await postJson("/api/session/message", {
    sessionId: state.sessionId,
    type: "renegotiate",
    payload: { reason: "user" },
  });
  setStatus("connecting", "Asking the PC to renegotiate");
}

async function startPeer() {
  closePeer();
  const pc = new RTCPeerConnection({ iceServers: state.iceServers });
  state.pc = pc;
  state.remoteDescriptionSet = false;
  state.pendingIce = [];
  pc.ontrack = (event) => {
    video.srcObject = event.streams[0] || new MediaStream([event.track]);
    overlay.hidden = true;
    setStatus("connected", "Connected");
  };
  pc.ondatachannel = (event) => {
    state.channel = event.channel;
    state.channel.onopen = () => flush();
    state.channel.onmessage = (message) => handleAgentMessage(message.data);
    state.channel.onclose = () => setWarning("The control channel closed.");
  };
  pc.onicecandidate = (event) => {
    if (!event.candidate) return;
    postJson("/api/session/message", {
      sessionId: state.sessionId,
      type: "ice",
      payload: {
      candidate: event.candidate.candidate,
      sdpMid: event.candidate.sdpMid,
      sdpMLineIndex: event.candidate.sdpMLineIndex,
    },
    }).catch(() => {});
  };
  pc.onconnectionstatechange = () => {
    const value = pc.connectionState;
    if (value === "connected") setStatus("connected", "Connected");
    if (value === "failed") setStatus("failed", "Connection failed");
    if (value === "disconnected") setStatus("connecting", "Reconnecting");
    if (value === "closed") setStatus("disconnected", "Disconnected");
  };
  pc.oniceconnectionstatechange = () => {
    quality.textContent = `ICE ${pc.iceConnectionState}`;
  };
}

async function pollLoop() {
  if (state.polling) return;
  state.polling = true;
  while (state.sessionId) {
    try {
      const response = await fetch(`/api/session/poll?sessionId=${encodeURIComponent(state.sessionId)}&waitMs=4000`, {
        headers: { Authorization: `Bearer ${state.browserToken}` },
      });
      const body = await response.json();
      if (response.status === 401) {
        showDisconnected("That session ended. Enter both passcodes again.");
        break;
      }
      if (!response.ok) throw new Error(body.message || "Signaling poll failed.");
      if (body.status === "closed") {
        showDisconnected(disconnectMessage(body.reason));
        break;
      }
      for (const message of body.messages || []) await handleSignal(message);
    } catch (error) {
      showError(error.message);
      await delay(1000);
    }
  }
  state.polling = false;
}

async function handleSignal(message) {
  if (!state.pc) return;
  if (message.type === "offer" || message.type === "renegotiate") {
    const description = message.payload;
    if (!description.sdp || !description.sdp.includes("m=")) return;
    await state.pc.setRemoteDescription(description);
    state.remoteDescriptionSet = true;
    const answer = await state.pc.createAnswer();
    await state.pc.setLocalDescription(answer);
    await postJson("/api/session/message", {
      sessionId: state.sessionId,
      type: "answer",
      payload: { type: "answer", sdp: state.pc.localDescription.sdp },
    });
    for (const candidate of state.pendingIce) await state.pc.addIceCandidate(candidate);
    state.pendingIce = [];
    return;
  }
  if (message.type === "ice" && message.payload) {
    if (!state.remoteDescriptionSet) state.pendingIce.push(message.payload);
    else await state.pc.addIceCandidate(message.payload);
    return;
  }
  if (message.type === "status") setWarning(message.payload.text || message.payload.code || "");
}

function handleAgentMessage(raw) {
  const text = typeof raw === "string" ? raw : "";
  if (!text) return;
  let message;
  try { message = JSON.parse(text); } catch { return; }
  if (message.t === "status") {
    if (message.width > 0 && message.height > 0) {
      state.frameWidth = message.width;
      state.frameHeight = message.height;
    }
    if (message.input === "blocked") setWarning(message.reason || "Controls are paused.");
    else warning.hidden = true;
    const parts = [
      message.codec || "video",
      message.hardware ? "hardware" : "software",
      message.width && message.height ? `${message.width}x${message.height}` : "",
      message.fps ? `${message.fps} fps` : "",
      message.bitrateKbps ? `${message.bitrateKbps} kbps` : "",
    ].filter(Boolean);
    if (parts.length) quality.textContent = parts.join(" · ");
  }
}

function queueEvent(event) {
  if (!state.channel || state.channel.readyState !== "open") return;
  state.queue.push(event);
  if (state.queue.length >= 20) flush();
  else if (!state.flushTimer) state.flushTimer = window.setTimeout(flush, 16);
}

function flush() {
  window.clearTimeout(state.flushTimer);
  state.flushTimer = 0;
  if (!state.channel || state.channel.readyState !== "open") {
    if (state.queue.length > 60) state.queue.splice(0, state.queue.length - 60);
    return;
  }
  if (state.queue.length === 0) return;
  const events = state.queue.splice(0, 30);
  const payload = JSON.stringify({ t: "batch", seq: ++state.sequence, events });
  if (payload.length <= 4096) state.channel.send(payload);
}

function onKey(event, type) {
  if (eventIsPasscodeEntry(event)) return;
  if (event.repeat && type === "kd") return;
  if (event.ctrlKey || event.altKey || event.metaKey || HARD_BLOCKED.has(event.code)) return;
  if (!/^(Key[A-Z]|Digit[0-9]|Numpad[0-9]|Space|Shift(Left|Right)|Arrow(Up|Down|Left|Right)|F([1-9]|1[0-2]))$/.test(event.code)) return;
  event.preventDefault();
  queueEvent({ t: type, c: event.code });
}

async function disconnect(reason) {
  if (state.sessionId) {
    await postJson("/api/session/close", { sessionId: state.sessionId, reason }).catch(() => {});
  }
  showDisconnected(disconnectMessage(reason));
}

function disconnectMessage(reason) {
  if (reason === "replaced") return "Someone else connected. Enter both passcodes again to take the stream back.";
  if (reason === "agent_stop") return "The PC stopped the stream. Start roblox-stream again, then enter both passcodes.";
  if (reason === "expired") return "That session expired. Enter both passcodes again.";
  return "Disconnected. Enter both passcodes again.";
}

function showDisconnected(text) {
  closePeer();
  forgetSession();
  resetPasscodes();
  overlay.hidden = false;
  warning.hidden = true;
  video.srcObject = null;
  setStatus("disconnected", "Disconnected");
  quality.textContent = "No stream";
  if (text) showError(text);
}

function closePeer() {
  state.channel = null;
  if (state.pc) state.pc.close();
  state.pc = null;
}

function resetPasscodes() {
  state.gate = null;
  if (firstInput) firstInput.value = "";
  if (secondInput) secondInput.value = "";
  if (firstForm) firstForm.hidden = false;
  if (secondForm) secondForm.hidden = true;
}

function forgetSession() {
  state.sessionId = null;
  state.browserToken = null;
  sessionStorage.removeItem("rws-session");
}

function paintedFrame() {
  const rect = video.getBoundingClientRect();
  const frameWidth = video.videoWidth || state.frameWidth || 0;
  const frameHeight = video.videoHeight || state.frameHeight || 0;
  if (rect.width <= 0 || rect.height <= 0) return null;
  let width = rect.width;
  let height = rect.height;
  let offsetX = 0;
  let offsetY = 0;
  if (frameWidth > 0 && frameHeight > 0) {
    const fit = getComputedStyle(video).objectFit || "contain";
    const elementRatio = rect.width / rect.height;
    const frameRatio = frameWidth / frameHeight;
    if (fit === "contain" || fit === "scale-down") {
      if (elementRatio > frameRatio) {
        width = rect.height * frameRatio;
        offsetX = (rect.width - width) / 2;
      } else {
        height = rect.width / frameRatio;
        offsetY = (rect.height - height) / 2;
      }
    } else if (fit === "cover") {
      if (elementRatio > frameRatio) {
        height = rect.width / frameRatio;
        offsetY = (rect.height - height) / 2;
      } else {
        width = rect.height * frameRatio;
        offsetX = (rect.width - width) / 2;
      }
    }
  }
  return {
    left: rect.left + offsetX,
    top: rect.top + offsetY,
    width: Math.max(width, 1),
    height: Math.max(height, 1),
    frameWidth: frameWidth || Math.round(width),
    frameHeight: frameHeight || Math.round(height),
  };
}

function framePoint(event) {
  const painted = paintedFrame();
  if (!painted) return { x: 0, y: 0, inside: false };
  const x = (event.clientX - painted.left) / painted.width;
  const y = (event.clientY - painted.top) / painted.height;
  return { x: round(x), y: round(y), inside: x >= 0 && x <= 1 && y >= 0 && y <= 1 };
}

function setStatus(stateName, text) {
  pill.dataset.state = stateName;
  pill.textContent = text;
}

function setWarning(text) {
  if (!text) {
    warning.hidden = true;
    return;
  }
  warning.hidden = false;
  warning.textContent = text;
}

function showError(text) {
  formError.textContent = text || "";
}

async function postJson(url, body) {
  const headers = { "Content-Type": "application/json" };
  if (state.browserToken) headers.Authorization = `Bearer ${state.browserToken}`;
  const response = await fetch(url, { method: "POST", headers, body: JSON.stringify(body) });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(payload.message || "Request failed.");
  return payload;
}

function clamp(value, min, max) { return Math.max(min, Math.min(max, value)); }
function clamp01(value) { return clamp(value, 0, 1); }
function round(value) { return Math.round(value * 10000) / 10000; }
function delay(ms) { return new Promise((resolve) => setTimeout(resolve, ms)); }

setInterval(async () => {
  if (!state.pc || state.pc.connectionState !== "connected") return;
  const stats = await state.pc.getStats();
  let text = quality.textContent;
  stats.forEach((report) => {
    if (report.type === "inbound-rtp" && report.kind === "video") {
      const loss = report.packetsLost || 0;
      const fps = report.framesPerSecond ? `${Math.round(report.framesPerSecond)} fps` : "";
      text = [fps, report.frameWidth ? `${report.frameWidth}x${report.frameHeight}` : "", `${loss} lost`].filter(Boolean).join(" · ");
    }
    if (report.type === "candidate-pair" && report.state === "succeeded" && report.nominated) {
      text += text ? ` · RTT ${Math.round((report.currentRoundTripTime || 0) * 1000)} ms` : text;
    }
  });
  quality.textContent = text || "Connected";
}, 1000);

const saved = sessionStorage.getItem("rws-session");
if (saved) {
  try {
    const parsed = JSON.parse(saved);
    state.sessionId = parsed.sessionId;
    state.browserToken = parsed.browserToken;
    state.iceServers = parsed.iceServers || state.iceServers;
    reconnectButton.hidden = false;
    startPeer().then(pollLoop);
  } catch {
    sessionStorage.removeItem("rws-session");
  }
}
