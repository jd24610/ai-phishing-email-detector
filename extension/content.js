// Runs inside Gmail. Watches for emails you open, scans each one once,
// and shows a banner above it.
//
// Safety rules in this file:
// - Every piece of email text goes in with textContent, never innerHTML,
//   so a scam email can't inject code into the banner.
// - The banner lives in a CLOSED shadow root: Gmail's page (or anything
//   injected into it) can't reach in and change what we show you.
// - Nothing from the email is ever turned into a clickable link.
// - The raw email goes to our background worker, which checks it with the
//   built-in detector (or, if you chose it, the server on 127.0.0.1).
//   It never goes anywhere else.
// - "Ask AI" (optional) sends only the scan REPORT and your question to
//   Chrome's built-in AI on this computer. Its answers are plain text too.

(() => {
  const results = new Map();   // message ID -> report (so we don't re-scan)
  const inFlight = new Set();  // message IDs being scanned right now
  let autoScan = true;
  let aiReady = false;         // Ask AI turned on AND the computer can run it
  const asked = new WeakMap(); // report -> how many questions asked
  const MAX_QUESTIONS = 10;

  // Tell the extension Gmail is open, so the built-in detector can start
  // loading before the first email is opened.
  chrome.runtime.sendMessage({ type: "warmup" });

  // ---------- settings ----------

  chrome.storage.local.get({ autoScan: true }, (s) => {
    autoScan = s.autoScan;
    if (autoScan) scheduleScan();
  });
  chrome.storage.onChanged.addListener((changes) => {
    if (changes.autoScan) {
      autoScan = changes.autoScan.newValue;
      if (autoScan) scheduleScan();
    }
    if (changes.aiEnabled) refreshAi();
  });

  // Is "Ask AI" on, and can this computer run Chrome's built-in AI?
  function refreshAi() {
    chrome.runtime.sendMessage({ type: "ai-status" }, (res) => {
      const ready = Boolean(res && res.enabled && res.availability === "available");
      if (ready === aiReady) return;
      aiReady = ready;
      // Redraw banners already on screen so the button appears or disappears.
      for (const { el, id } of PhishGmail.openMessages()) {
        if (results.has(id) && el.querySelector("phish-detector-banner")) {
          showBanner(el, renderReport(results.get(id)));
        }
      }
    });
  }
  refreshAi();

  // ---------- watching Gmail ----------

  // Gmail is a single-page app: opening an email doesn't load a new page,
  // it just changes the page. So we watch for changes, and wait a moment
  // for Gmail to finish (a "debounce") before looking.
  let timer = null;
  function scheduleScan() {
    clearTimeout(timer);
    timer = setTimeout(scanOpenMessages, 400);
  }
  new MutationObserver(() => autoScan && scheduleScan())
    .observe(document.body, { childList: true, subtree: true });

  function scanOpenMessages() {
    for (const { el, id } of PhishGmail.openMessages()) {
      if (el.querySelector("phish-detector-banner")) continue; // already showing
      if (results.has(id)) {
        showBanner(el, renderReport(results.get(id)));
      } else if (!inFlight.has(id)) {
        scan(el, id);
      }
    }
  }

  async function scan(el, id) {
    inFlight.add(id);
    showBanner(el, renderStatus("Checking this email for phishing..."));
    try {
      const { raw, tried } = await fetchOriginal(id);
      if (!raw) {
        // Show what we tried (formats and status codes only, never email content),
        // so a real-Gmail failure can be fixed without guessing.
        const summary = tried.map((t) => `${t.name}: ${t.result}`).join(" | ");
        console.warn("[Phishing Detector] Couldn't get the original email.", tried);
        return showBanner(el, renderStatus(
          `Couldn't read this email's original source. Tried: ${summary}`, true));
      }
      const answer = await chrome.runtime.sendMessage({ type: "analyze", raw });
      if (!answer || !answer.ok) {
        return showBanner(el, renderStatus(answer?.error || "Something went wrong.", true));
      }
      results.set(id, answer.report);
      showBanner(el, renderReport(answer.report));
    } catch {
      showBanner(el, renderStatus("Something went wrong while checking this email.", true));
    } finally {
      inFlight.delete(id);
    }
  }

  // Ask Gmail for the raw email, the same way its "Show original" menu does.
  // Same-site request, so your normal Gmail login is used. Nothing new is shared.
  // We try each known address format until one gives back a real email.
  let ik; // Gmail's account key, looked up once per page
  async function fetchOriginal(id) {
    if (ik === undefined) ik = PhishGmail.findIk();
    const tried = [];
    for (const { name, url } of PhishGmail.originalUrls(location.pathname, id, ik)) {
      try {
        const res = await fetch(url, { credentials: "same-origin" });
        const type = res.headers.get("content-type") || "";
        if (!res.ok) { tried.push({ name, result: `HTTP ${res.status}` }); continue; }
        if (!res.url.startsWith("https://mail.google.com/")) {
          tried.push({ name, result: "redirected away" }); continue;
        }
        const raw = PhishGmail.extractRaw(await res.text(), type);
        if (raw) return { raw, tried };
        tried.push({ name, result: `200 ${type.split(";")[0] || "?"}, no email found` });
      } catch {
        tried.push({ name, result: "network error" });
      }
    }
    if (!ik) tried.push({ name: "ik", result: "not found on page" });
    return { raw: null, tried };
  }

  // ---------- the banner ----------

  // Small helper: make an element with plain text in it.
  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function showBanner(messageEl, content) {
    let host = messageEl.querySelector("phish-detector-banner");
    if (!host) {
      host = document.createElement("phish-detector-banner");
      host._root = host.attachShadow({ mode: "closed" });
      const anchor = PhishGmail.bannerAnchor(messageEl);
      anchor.parentElement.insertBefore(host, anchor);
    }
    const style = el("style", BANNER_CSS);
    host._root.replaceChildren(style, content);
  }

  function closeButton(box) {
    const btn = el("button", "×", "close");
    btn.title = "Hide";
    btn.setAttribute("aria-label", "Hide this banner");
    btn.addEventListener("click", () => { box.hidden = true; });
    return btn;
  }

  function renderStatus(message, isError = false) {
    const box = el("div", undefined, `box status ${isError ? "error" : ""}`);
    box.append(el("span", message), closeButton(box));
    return box;
  }

  function renderReport(r) {
    const level = { "Low risk": "low", "Suspicious": "mid", "Likely phishing": "high" }[r.verdict] || "mid";
    const box = el("div", undefined, `box ${level}`);

    const top = el("div", undefined, "top");
    const title = el("div");
    title.append(el("strong", r.verdict), el("span", ` · risk ${r.score}/100`, "score"));
    top.append(title, closeButton(box));
    box.append(top);

    if (level !== "low") {
      const list = el("ul");
      for (const f of r.top_reasons) list.append(el("li", f.message));
      box.append(list, el("p", r.advice, "advice"));
    } else {
      box.append(el("p", "No strong warning signs. Still double-check any request for money or passwords.", "advice"));
    }

    // Every finding, folded away until you want it.
    const more = el("details");
    more.append(el("summary", "All findings"));
    for (const cat of r.categories) {
      if (!cat.findings.length) continue;
      more.append(el("p", `${cat.name} (${cat.points} pts)`, "cat"));
      const ul = el("ul");
      for (const f of cat.findings) {
        const li = el("li");
        li.append(el("span", f.severity.toUpperCase(), `sev ${f.severity}`), el("span", f.message));
        ul.append(li);
      }
      more.append(ul);
    }
    box.append(more);
    if (aiReady) box.append(renderAsk(r));
    box.append(el("p", "Checked on your computer. This email was not sent anywhere.", "foot"));
    return box;
  }

  // ---------- Ask AI ----------

  function renderAsk(report) {
    const wrap = el("div", undefined, "ai");
    const open = el("button", undefined, "askbtn");
    open.type = "button";
    const sparkle = el("span", "✨ ");
    sparkle.setAttribute("aria-hidden", "true"); // decorative: screen readers skip it
    open.append(sparkle, "Ask AI about this email");
    const panel = el("div", undefined, "aipanel");
    panel.hidden = true;
    open.addEventListener("click", () => { panel.hidden = false; open.hidden = true; input.focus(); });

    const chips = el("div", undefined, "chips");
    const suggestions = report.verdict === "Low risk"
      ? ["Is there anything to watch out for?", "Explain this result simply"]
      : ["Why was this flagged?", "What should I do?", "Explain it simply"];
    for (const q of suggestions) {
      const chip = el("button", q, "chip");
      chip.type = "button";
      chip.addEventListener("click", () => send(q));
      chips.append(chip);
    }

    const form = el("form", undefined, "askform");
    const input = document.createElement("input");
    input.type = "text";
    input.maxLength = 300;
    input.placeholder = "Ask about this scan...";
    input.setAttribute("aria-label", "Your question about this scan");
    const go = el("button", "Ask", "go");
    go.type = "submit";
    form.append(input, go);
    form.addEventListener("submit", (e) => { e.preventDefault(); send(input.value); });

    const log = el("div", undefined, "log");
    panel.append(chips, form, log,
      el("p", "The AI runs on this computer and only sees the scan results. It explains them, " +
              "can be wrong, and never changes the verdict.", "ainote"));
    wrap.append(open, panel);

    async function send(question) {
      question = (question || "").trim();
      if (!question) return;
      const count = asked.get(report) || 0;
      if (count >= MAX_QUESTIONS) {
        log.append(el("p", "That's the limit for this email.", "aierr"));
        return;
      }
      asked.set(report, count + 1);
      input.value = "";
      setBusy(true);
      log.append(el("p", question, "q"));
      const thinking = el("p", "Thinking...", "a pending");
      log.append(thinking);
      try {
        const res = await chrome.runtime.sendMessage({ type: "ask", report, question });
        thinking.className = res && res.ok ? "a" : "aierr";
        thinking.textContent = res && res.ok ? res.answer : (res?.error || "Something went wrong.");
      } catch {
        thinking.className = "aierr";
        thinking.textContent = "Something went wrong.";
      } finally {
        setBusy(false);
      }
    }

    function setBusy(busy) {
      for (const b of wrap.querySelectorAll("button")) b.disabled = busy;
      input.disabled = busy;
    }
    return wrap;
  }

  const BANNER_CSS = `
    :host { all: initial; display: block; margin: 8px 0 12px; }
    .box { font: 14px/1.45 Roboto, Arial, sans-serif; border-radius: 10px; padding: 12px 14px;
           border: 1px solid; color: #1c2430; }
    .low  { background: #e8f6ee; border-color: #b8e3c8; }
    .mid  { background: #fff4e0; border-color: #f2d39a; }
    .high { background: #fdecec; border-color: #f3b9b9; }
    .status { background: #f1f3f4; border-color: #dadce0; display: flex;
              justify-content: space-between; align-items: center; }
    .status.error { background: #fdecec; border-color: #f3b9b9; }
    .top { display: flex; justify-content: space-between; align-items: center; }
    .low strong { color: #1f8a4c; } .mid strong { color: #b26a00; } .high strong { color: #c62828; }
    strong { font-size: 15px; }
    .score { color: #5d6878; }
    ul { margin: 8px 0 4px; padding-left: 20px; } li { margin: 3px 0; }
    .advice { margin: 6px 0 0; }
    details { margin-top: 8px; } summary { cursor: pointer; color: #2f5bd3; }
    .cat { margin: 8px 0 0; font-weight: 600; }
    details ul { list-style: none; padding-left: 0; }
    details li { display: flex; gap: 8px; align-items: baseline; }
    .sev { flex: none; min-width: 58px; text-align: center; font-size: 10px; font-weight: 700;
           border-radius: 4px; padding: 1px 4px; background: #eef1f5; color: #5d6878; }
    .sev.high { background: #f9d6d6; color: #c62828; } .sev.medium { background: #fbe5bf; color: #8a5200; }
    .sev.info { background: #e3ebfb; color: #2f5bd3; }
    .foot { margin: 8px 0 0; font-size: 12px; color: #5d6878; }
    .ai { margin-top: 10px; }
    .askbtn, .go, .chip { font: 13px Roboto, Arial, sans-serif; cursor: pointer; border-radius: 16px; }
    .askbtn { border: 1px solid #2f5bd3; background: #fff; color: #2f5bd3; padding: 5px 12px; }
    .aipanel { margin-top: 8px; padding: 10px; background: rgba(255,255,255,.75); border-radius: 8px;
               border: 1px solid rgba(0,0,0,.08); }
    .chips { display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 8px; }
    .chip { border: 1px solid #cfd6e4; background: #fff; color: #1c2430; padding: 3px 10px; }
    .askform { display: flex; gap: 6px; }
    .askform input { flex: 1; font: 13px Roboto, Arial, sans-serif; padding: 6px 10px;
                     border: 1px solid #cfd6e4; border-radius: 16px; }
    .go { border: 0; background: #2f5bd3; color: #fff; padding: 5px 14px; }
    button:disabled, input:disabled { opacity: .6; cursor: default; }
    .log p { margin: 8px 0 0; white-space: pre-wrap; }
    .q { font-weight: 600; }
    .a { padding: 6px 10px; background: #f1f3f7; border-radius: 8px; }
    .pending { color: #5d6878; font-style: italic; }
    .aierr { padding: 6px 10px; background: #fff4e0; border-radius: 8px; color: #8a5200; }
    .ainote { margin: 8px 0 0; font-size: 11.5px; color: #5d6878; }
    .close { border: 0; background: none; font-size: 20px; line-height: 1; cursor: pointer;
             color: #5d6878; padding: 0 2px; }
  `;
})();
