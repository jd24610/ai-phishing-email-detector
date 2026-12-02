// Background service worker: the traffic cop.
//
// Gmail tab (content.js) --raw email--> here --> detector --> verdict back.
//
// Two detectors are possible:
//   "builtin" (default): Python running inside Chrome via Pyodide.
//                        Nothing to install, nothing leaves the computer.
//   "server":            the local server (python3 server.py) on 127.0.0.1.
//                        Optional, mostly for development.

importScripts("ai.js");      // PhishAI: optional on-device "Ask AI" explanations
importScripts("memory.js");  // SenderMemory: who normally emails you (fingerprints only)

const memory = SenderMemory.create();

const API = "http://127.0.0.1:8765";
const SERVER_ORIGIN = "http://127.0.0.1:8765/*";
const MAX_EMAIL_SIZE = 10 * 1024 * 1024;

async function getEngine() {
  const { engine } = await chrome.storage.local.get({ engine: "builtin" });
  return engine === "server" ? "server" : "builtin";
}

// ---------- built-in detector ----------

let creating = null;
async function ensureOffscreen() {
  const existing = await chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] });
  if (existing.length) return;
  creating ||= chrome.offscreen.createDocument({
    url: "offscreen.html",
    reasons: ["WORKERS"],
    justification: "Runs the phishing detector (Python compiled to WebAssembly) in a worker, entirely on this computer.",
  }).finally(() => { creating = null; });
  await creating;
}

async function builtinAsk(message) {
  await ensureOffscreen();
  const answer = await chrome.runtime.sendMessage({ target: "offscreen", ...message });
  return answer || { ok: false, error: "The built-in detector didn't answer." };
}

// One email, built-in detector:
//   1. prepare: find the sender, read QR codes in the email's pictures
//   2. look the sender up in memory (if sender memory is on)
//   3. analyze with that context
//   4. learn the sender, but only if the result is "Low risk"
async function builtinAnalyze(raw) {
  const { memoryEnabled } = await chrome.storage.local.get({ memoryEnabled: true });
  const context = {};
  const prep = await builtinAsk({ type: "prepare", raw });
  if (prep.ok) {
    if (Array.isArray(prep.qr_codes) && prep.qr_codes.length) context.qr_codes = prep.qr_codes;
    if (memoryEnabled) {
      try {
        const found = await memory.lookup(prep.sender);
        if (found) context.sender_memory = found;
      } catch (err) {
        console.warn("[Phishing Detector] sender memory lookup failed", err);
      }
    }
  }
  const result = await builtinAsk({ type: "analyze", raw, context: JSON.stringify(context) });
  if (result.ok && memoryEnabled && prep.ok && result.report?.verdict === "Low risk") {
    memory.learn(prep.sender).catch(() => {});
  }
  return result;
}

// ---------- optional local server ----------

async function serverHealth() {
  try {
    const res = await fetch(`${API}/api/health`, { cache: "no-store" });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

async function serverAnalyze(raw) {
  if (!(await chrome.permissions.contains({ origins: [SERVER_ORIGIN] }))) {
    return { ok: false, error: "Local server mode needs permission. Turn it on again from the toolbar icon." };
  }
  try {
    const res = await fetch(`${API}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "message/rfc822" },
      body: raw,
    });
    const data = await res.json();
    if (!res.ok) return { ok: false, error: data.error || "The detector couldn't read this email." };
    return { ok: true, report: data };
  } catch {
    return { ok: false, offline: true, error: "The local server isn't running. Start it with: python3 server.py" };
  }
}

// ---------- messages ----------

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  // Only listen to our own extension's scripts, and never to offscreen traffic.
  if (sender.id !== chrome.runtime.id || !msg || typeof msg !== "object" || msg.target) return;

  if (msg.type === "status") {
    (async () => {
      const engine = await getEngine();
      if (engine === "server") return { engine, ...(await serverHealth()) };
      const s = await builtinAsk({ type: "status" });
      return { engine, ok: s.ok && s.status !== "failed", status: s.status, loadMs: s.loadMs };
    })().then(sendResponse);
    return true;
  }

  if (msg.type === "warmup") {
    // Gmail opened: start loading the built-in detector early so the
    // first email is fast.
    getEngine().then((engine) => engine === "builtin" && ensureOffscreen());
    return;
  }

  if (msg.type === "memory-count") {
    memory.count().then((count) => sendResponse({ count }), () => sendResponse({ count: 0 }));
    return true;
  }

  if (msg.type === "memory-forget") {
    // Only our popup page may erase memory (never a Gmail page or content script).
    if (sender.url !== chrome.runtime.getURL("popup.html")) return;
    memory.forget().then(() => sendResponse({ ok: true }), () => sendResponse({ ok: false }));
    return true;
  }

  if (msg.type === "ai-status") {
    (async () => {
      const { aiEnabled } = await chrome.storage.local.get({ aiEnabled: false });
      return { enabled: aiEnabled, availability: await PhishAI.availability() };
    })().then(sendResponse);
    return true;
  }

  if (msg.type === "ask") {
    // Questions about a scan must come from a Gmail tab, with a sane question
    // and a report that looks like one of ours.
    if (!sender.url || !sender.url.startsWith("https://mail.google.com/")) return;
    const q = typeof msg.question === "string" ? msg.question.trim() : "";
    const r = msg.report;
    if (!q || q.length > PhishAI.MAX_QUESTION || !r || typeof r !== "object"
        || typeof r.verdict !== "string" || !Array.isArray(r.categories)) {
      sendResponse({ ok: false, error: "That question couldn't be sent." });
      return;
    }
    chrome.storage.local.get({ aiEnabled: false }).then(({ aiEnabled }) =>
      aiEnabled ? PhishAI.ask(r, q) : { ok: false, error: "Ask AI is turned off." }
    ).then(sendResponse);
    return true;
  }

  if (msg.type === "analyze") {
    // Analyze requests must come from a Gmail tab, and must be a sane size.
    if (!sender.url || !sender.url.startsWith("https://mail.google.com/")) return;
    if (typeof msg.raw !== "string" || msg.raw.length === 0 || msg.raw.length > MAX_EMAIL_SIZE) {
      sendResponse({ ok: false, error: "That email is empty or over the 10 MB limit." });
      return;
    }
    getEngine()
      .then((engine) => (engine === "server" ? serverAnalyze(msg.raw) : builtinAnalyze(msg.raw)))
      .then(sendResponse);
    return true;
  }
});
