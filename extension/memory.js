// Sender memory: remembers who normally emails you, on THIS computer only.
//
// Why: a scammer can copy a name you trust ("Mom", "Dana from Accounting")
// and write from a brand-new address. Each email on its own looks fine.
// Only memory of past emails shows the address is new for that name.
//
// Privacy:
// - Nothing leaves the computer. It lives in chrome.storage.local.
// - Names and addresses are never stored. Only salted SHA-256 fingerprints
//   are. The salt is random per install, so the fingerprints can't be
//   matched against a list of common addresses made on another computer.
// - It only learns from emails that scored "Low risk".
// - The popup can turn it off and erase it.
//
// The Python side (detector/sender_memory.py) turns a lookup into findings.

(function (root) {
  const KEY = "senderMemory";
  const MAX_ADDRESSES = 5000;
  const MAX_NAMES = 3000;
  const MAX_ADDRESSES_PER_NAME = 10;
  const MAX_MESSAGES = 1000;     // fingerprints of emails already counted

  // Storage is passed in, so tests can use a plain object instead of Chrome's.
  function chromeStore() {
    return {
      get: async () => (await chrome.storage.local.get({ [KEY]: null }))[KEY],
      set: (value) => chrome.storage.local.set({ [KEY]: value }),
      remove: () => chrome.storage.local.remove(KEY),
    };
  }

  function emptyMemory() {
    const salt = new Uint8Array(16);
    crypto.getRandomValues(salt);
    return {
      v: 1,
      salt: Array.from(salt, (b) => b.toString(16).padStart(2, "0")).join(""),
      names: {},   // name fingerprint -> [address fingerprints]
      addrs: {},   // address fingerprint -> { n: emails counted, t: last seen, f: free mail? }
      msgs: [],    // message fingerprints already counted
    };
  }

  function valid(mem) {
    return mem && mem.v === 1 && typeof mem.salt === "string" && mem.names && mem.addrs
      && Array.isArray(mem.msgs);
  }

  async function fingerprint(salt, kind, value) {
    const data = new TextEncoder().encode(`${salt}|${kind}|${value}`);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", data));
    return Array.from(hash.slice(0, 16), (b) => b.toString(16).padStart(2, "0")).join("");
  }

  function cleanSender(sender) {
    if (!sender || typeof sender !== "object") return null;
    const address = typeof sender.address === "string" ? sender.address.trim().toLowerCase() : "";
    if (!address || address.length > 320 || !address.includes("@")) return null;
    const name = typeof sender.name === "string" ? sender.name.slice(0, 200) : "";
    const message = typeof sender.message === "string" ? sender.message.slice(0, 64) : "";
    return { address, name, message, free: sender.free_mail === true };
  }

  function create(store = chromeStore()) {
    // One operation at a time, so two Gmail tabs can't overwrite each other's update.
    let queue = Promise.resolve();
    const serial = (fn) => (queue = queue.then(fn, fn));

    async function load() {
      const mem = await store.get();
      return valid(mem) ? mem : emptyMemory();
    }

    // What memory knows about this sender. Shape matches detector/sender_memory.py.
    function lookup(rawSender) {
      return serial(async () => {
        const sender = cleanSender(rawSender);
        if (!sender) return null;
        const mem = await load();
        const a = await fingerprint(mem.salt, "a", sender.address);
        const n = sender.name ? await fingerprint(mem.salt, "n", sender.name) : "";
        const known = n ? mem.names[n] || [] : [];
        const others = known.filter((x) => x !== a);
        return {
          enabled: true,
          learned_senders: Object.keys(mem.addrs).length,
          address_seen: mem.addrs[a]?.n || 0,
          name_known: known.length > 0,
          other_addresses_for_name: others.length,
          name_used_free_mail: others.some((x) => mem.addrs[x]?.f === true),
        };
      });
    }

    // Remember this sender. Call only after a "Low risk" result.
    function learn(rawSender, now = Date.now()) {
      return serial(async () => {
        const sender = cleanSender(rawSender);
        if (!sender) return false;
        const mem = await load();
        const a = await fingerprint(mem.salt, "a", sender.address);
        const m = sender.message ? await fingerprint(mem.salt, "m", sender.message) : "";
        if (m && mem.msgs.includes(m)) return false;   // this email was already counted
        if (m) {
          mem.msgs.push(m);
          if (mem.msgs.length > MAX_MESSAGES) mem.msgs.splice(0, mem.msgs.length - MAX_MESSAGES);
        }
        const entry = mem.addrs[a] || { n: 0, t: 0, f: sender.free };
        mem.addrs[a] = { n: entry.n + 1, t: now, f: sender.free };

        if (sender.name) {
          const n = await fingerprint(mem.salt, "n", sender.name);
          const list = (mem.names[n] || []).filter((x) => x !== a);
          list.push(a);
          delete mem.names[n];      // re-insert, so the newest names are last
          mem.names[n] = list.slice(-MAX_ADDRESSES_PER_NAME);
        }

        // Size limits: forget the oldest senders first.
        const addrKeys = Object.keys(mem.addrs);
        if (addrKeys.length > MAX_ADDRESSES) {
          addrKeys.sort((x, y) => mem.addrs[x].t - mem.addrs[y].t);
          for (const k of addrKeys.slice(0, addrKeys.length - MAX_ADDRESSES)) delete mem.addrs[k];
        }
        const nameKeys = Object.keys(mem.names);
        for (const k of nameKeys.slice(0, Math.max(0, nameKeys.length - MAX_NAMES))) delete mem.names[k];

        await store.set(mem);
        return true;
      });
    }

    function count() {
      return serial(async () => Object.keys((await load()).addrs).length);
    }

    function forget() {
      return serial(() => store.remove());
    }

    return { lookup, learn, count, forget };
  }

  const api = { create, MAX_ADDRESSES, MAX_ADDRESSES_PER_NAME };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  else root.SenderMemory = api;
})(typeof self !== "undefined" ? self : globalThis);
