// Popup: detector status, the auto-scan switch, sender memory, Ask AI,
// and (advanced) local server mode.

const statusEl = document.getElementById("status");
const help = document.getElementById("help");
const auto = document.getElementById("auto");
const server = document.getElementById("server");
const SERVER_ORIGIN = "http://127.0.0.1:8765/*";

function show(text, state, helpText = "") {
  statusEl.textContent = text;
  statusEl.className = `pill ${state}`;
  help.textContent = helpText;
  help.hidden = !helpText;
}

function refresh() {
  chrome.runtime.sendMessage({ type: "status" }, (res) => {
    if (!res) return show("Error", "down");
    if (res.engine === "server") {
      return res.ok
        ? show("Local server", "up")
        : show("Server not running", "down", "Start it on your computer: python3 server.py");
    }
    if (res.status === "ready") return show("Built-in, ready", "up");
    if (res.status === "loading") {
      show("Starting...", "", "Loading the built-in detector. This takes a few seconds the first time.");
      return setTimeout(refresh, 1000);
    }
    show("Built-in failed", "down", "The built-in detector couldn't start. Try reloading the extension.");
  });
}

chrome.storage.local.get({ autoScan: true, engine: "builtin" }, (s) => {
  auto.checked = s.autoScan;
  server.checked = s.engine === "server";
  refresh();
});

auto.addEventListener("change", () => chrome.storage.local.set({ autoScan: auto.checked }));

server.addEventListener("change", async () => {
  if (server.checked) {
    // Ask Chrome for permission to reach 127.0.0.1 only when it's needed.
    const granted = await chrome.permissions.request({ origins: [SERVER_ORIGIN] });
    if (!granted) { server.checked = false; return; }
  } else {
    await chrome.permissions.remove({ origins: [SERVER_ORIGIN] });
  }
  await chrome.storage.local.set({ engine: server.checked ? "server" : "builtin" });
  refresh();
});

// ---------- Ask AI (Chrome's built-in AI, runs on this computer) ----------

const aiStatus = document.getElementById("aiStatus");
const aiHelp = document.getElementById("aiHelp");
const aiDownload = document.getElementById("aiDownload");
const aiToggleRow = document.getElementById("aiToggleRow");
const aiToggle = document.getElementById("aiToggle");

function aiShow(text, state, help = "") {
  aiStatus.textContent = text;
  aiStatus.className = `pill ${state}`;
  aiHelp.textContent = help;
  aiHelp.hidden = !help;
}

async function refreshAi() {
  const availability = await PhishAI.availability();
  const { aiEnabled } = await chrome.storage.local.get({ aiEnabled: false });
  aiDownload.hidden = true;
  aiToggleRow.hidden = true;

  if (availability === "available") {
    aiShow(aiEnabled ? "On" : "Off", aiEnabled ? "up" : "");
    aiToggle.checked = aiEnabled;
    aiToggleRow.hidden = false;
  } else if (availability === "downloadable") {
    aiShow("Not set up", "", "Chrome needs to download its built-in AI model once. It's free and runs " +
      "on this computer. It's a large download, so use Wi-Fi.");
    aiDownload.hidden = false;
  } else if (availability === "downloading") {
    aiShow("Downloading...", "", "Chrome is downloading its AI model. You can close this and keep using Gmail.");
    aiDownload.hidden = false;
    aiDownload.textContent = "Show progress";
  } else {
    aiShow("Not available", "down", "This computer can't run Chrome's built-in AI. It needs a recent " +
      "Chrome, about 22 GB of free space, and 16 GB of memory or a graphics card with more than 4 GB. " +
      "Everything else still works.");
  }
}

aiDownload.addEventListener("click", async () => {
  // Starting the download needs a click, which is why it lives here in the popup.
  aiDownload.disabled = true;
  aiShow("Downloading...", "");
  try {
    await PhishAI.download((loaded) => {
      aiShow(`Downloading ${Math.round((loaded || 0) * 100)}%`, "");
    });
    await chrome.storage.local.set({ aiEnabled: true });
  } catch {
    aiShow("Download failed", "down", "Chrome couldn't download the AI model. Check your connection and try again.");
    aiDownload.disabled = false;
    return;
  }
  aiDownload.disabled = false;
  refreshAi();
});

aiToggle.addEventListener("change", async () => {
  await chrome.storage.local.set({ aiEnabled: aiToggle.checked });
  refreshAi();
});

refreshAi();

// ---------- Sender memory ----------

const memoryToggle = document.getElementById("memoryToggle");
const memoryInfo = document.getElementById("memoryInfo");
const memoryForget = document.getElementById("memoryForget");

function refreshMemory() {
  chrome.storage.local.get({ memoryEnabled: true }, ({ memoryEnabled }) => {
    memoryToggle.checked = memoryEnabled;
    chrome.runtime.sendMessage({ type: "memory-count" }, (res) => {
      const count = res?.count || 0;
      memoryForget.hidden = count === 0;
      memoryInfo.textContent = !memoryEnabled
        ? "Off. Nothing new is remembered."
        : count === 0
          ? "Warns when a known name writes from a new address."
          : `Knows ${count} sender${count === 1 ? "" : "s"}. Stored as fingerprints on this computer only.`;
    });
  });
}

memoryToggle.addEventListener("change", async () => {
  await chrome.storage.local.set({ memoryEnabled: memoryToggle.checked });
  refreshMemory();
});

memoryForget.addEventListener("click", () => {
  memoryForget.disabled = true;
  chrome.runtime.sendMessage({ type: "memory-forget" }, () => {
    memoryForget.disabled = false;
    refreshMemory();
  });
});

refreshMemory();
