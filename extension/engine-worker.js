// The built-in detector: runs our Python code inside Chrome with Pyodide.
//
// Pyodide is Python compiled to WebAssembly. It's bundled inside the
// extension (extension/pyodide/), so nothing is downloaded at run time
// and no email ever leaves this computer.
//
// This runs in a Web Worker, so the heavy work never slows down Gmail.
//
// Each email takes two steps:
//   "prepare": Python finds the sender and the pictures inside the email.
//              This worker reads any QR codes in those pictures with jsQR.
//   "analyze": Python runs every check, with the QR text and the sender
//              memory lookup (done by background.js) passed in as context.

import { loadPyodide } from "./pyodide/pyodide.mjs";
import "./vendor/jsqr/jsQR.js"; // defines self.jsQR (QR reader, Apache-2.0)

const here = (path) => new URL(path, import.meta.url).href;

// Limits for reading pictures. A hostile email could carry huge images.
const MAX_PIXELS = 16_000_000;   // skip anything bigger than ~4000x4000
const MAX_SIDE = 1200;           // shrink big pictures first; QR codes stay readable
const MAX_QR_TEXT = 2000;

// Start loading right away. The first load takes a couple of seconds;
// after that, each email takes a fraction of a second.
const ready = (async () => {
  const started = performance.now();
  const pyodide = await loadPyodide({ indexURL: here("./pyodide/") });

  // Copy our detector's Python files into Pyodide's in-memory file system.
  const files = await (await fetch(here("./py/files.json"))).json();
  for (const { path } of files) {
    const data = new Uint8Array(await (await fetch(here(`./py/${path}`))).arrayBuffer());
    pyodide.FS.mkdirTree("/app/" + path.split("/").slice(0, -1).join("/"));
    pyodide.FS.writeFile("/app/" + path, data);
  }
  pyodide.runPython(`
import sys
sys.path.insert(0, "/app")
from detector.report import analyze_raw_to_json, prepare_raw_to_json
`);
  return {
    analyze: pyodide.globals.get("analyze_raw_to_json"),
    prepare: pyodide.globals.get("prepare_raw_to_json"),
    loadMs: Math.round(performance.now() - started),
  };
})();

let status = "loading";
ready.then(() => { status = "ready"; }, () => { status = "failed"; });

function base64ToBytes(b64) {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// Read QR codes from one picture. Returns the decoded text, or "".
async function readQR({ type, b64 }) {
  if (typeof self.jsQR !== "function") return "";
  let bitmap;
  try {
    bitmap = await createImageBitmap(new Blob([base64ToBytes(b64)], { type }));
    if (!bitmap.width || !bitmap.height || bitmap.width * bitmap.height > MAX_PIXELS) return "";
    const scale = Math.min(1, MAX_SIDE / Math.max(bitmap.width, bitmap.height));
    const w = Math.max(1, Math.round(bitmap.width * scale));
    const h = Math.max(1, Math.round(bitmap.height * scale));
    const canvas = new OffscreenCanvas(w, h);
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.fillStyle = "#fff";            // transparent PNGs: give the code a white background
    ctx.fillRect(0, 0, w, h);
    ctx.drawImage(bitmap, 0, 0, w, h);
    const { data } = ctx.getImageData(0, 0, w, h);
    const code = self.jsQR(data, w, h, { inversionAttempts: "attemptBoth" });
    return code && typeof code.data === "string" ? code.data.slice(0, MAX_QR_TEXT) : "";
  } catch {
    return "";  // not a picture we can read; that's fine
  } finally {
    bitmap?.close?.();
  }
}

self.onmessage = async (event) => {
  const { id, type, raw, context } = event.data || {};
  try {
    if (type === "status") {
      const info = status === "ready" ? await ready : null;
      return self.postMessage({ id, ok: true, status, loadMs: info?.loadMs });
    }
    if (type === "prepare") {
      const { prepare } = await ready;
      const data = JSON.parse(prepare(raw));
      if (data.error) return self.postMessage({ id, ok: false, error: data.error });
      const qr = [];
      for (const image of data.images || []) {
        const text = await readQR(image);
        if (text && !qr.includes(text)) qr.push(text);
      }
      // Only the sender and the QR text go back. Pictures stay here.
      return self.postMessage({ id, ok: true, sender: data.sender, qr_codes: qr });
    }
    if (type === "analyze") {
      const { analyze } = await ready;
      const json = analyze(raw, typeof context === "string" ? context : null);
      const report = JSON.parse(json);
      if (report.error) return self.postMessage({ id, ok: false, error: report.error });
      return self.postMessage({ id, ok: true, report });
    }
    self.postMessage({ id, ok: false, error: "Unknown request." });
  } catch (err) {
    // Python errors can include file paths; keep the message short.
    console.error("[Phishing Detector] engine error", err);
    self.postMessage({ id, ok: false, error: "The built-in detector hit an error on this email." });
  }
};
