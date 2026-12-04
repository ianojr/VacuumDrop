/* VacuumDrop interface client.
 *
 * Plain JavaScript with no build step and no dependencies. The binary serves it
 * from memory, so the interface works with no network at all.
 *
 * Every action posts to the local server, which runs the same `Session` code the
 * command line runs. The browser never decides what is valid: address and name
 * rules live in Rust, so this file cannot drift from them.
 */

(() => {
  "use strict";

  const POLL_MS = 700;
  const THEME_KEY = "vacuumdrop.theme";
  const NAME_KEY = "vacuumdrop.deviceName";
  const DEFAULT_PORT = "9000";
  const chipTemplate = $("chip-template");

  const token = location.hash.replace(/^#/, "");
  const $ = (id) => document.getElementById(id);

  const el = {
    statusPill: $("status-pill"),
    statusText: $("status-text"),
    stopBtn: $("stop-btn"),
    themeToggle: $("theme-toggle"),
    offlineBanner: $("offline-banner"),
    offlineText: $("offline-text"),
    deviceName: $("device-name"),
    nameState: $("name-state"),
    nameSummary: $("name-summary"),
    resetName: $("reset-name"),
    peerAddr: $("peer-addr"),
    bindAddr: $("bind-addr"),
    addrList: $("addr-list"),
    addrNote: $("addr-note"),
    listeningPanel: $("listening-panel"),
    listenHint: $("listen-hint"),
    deviceId: $("device-id"),
    wifiTag: $("wifi-tag"),
    sessionTag: $("session-tag"),
    sessionEmpty: $("session-empty"),
    sessionFields: $("session-fields"),
    sPeer: $("s-peer"),
    sVersion: $("s-version"),
    sChunk: $("s-chunk"),
    sTransport: $("s-transport"),
    sId: $("s-id"),
    log: $("log"),
    logEmpty: $("log-empty"),
    copyLog: $("copy-log"),
    clearLog: $("clear-log"),
    toasts: $("toasts"),
    buildLine: $("build-line"),
    overlay: $("overlay"),
    expectedUrl: $("expected-url"),
  };

  /* ---------- small helpers ---------- */

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes <= 0) return "0 bytes";
    if (bytes >= 1024 * 1024) {
      const mib = bytes / (1024 * 1024);
      return `${Number.isInteger(mib) ? mib : mib.toFixed(1)} MiB`;
    }
    if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    return `${bytes} bytes`;
  }

  function toast(text, tone = "info", ms = 6000) {
    const node = document.createElement("div");
    node.className = "toast";
    node.dataset.tone = tone;
    node.textContent = text;
    el.toasts.appendChild(node);
    setTimeout(() => node.remove(), ms);
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      /* Older or restricted browsers: fall back to a hidden selection. */
    }

    try {
      const field = document.createElement("textarea");
      field.value = text;
      field.setAttribute("readonly", "");
      field.style.position = "fixed";
      field.style.opacity = "0";
      document.body.appendChild(field);
      field.select();
      const copied = document.execCommand("copy");
      field.remove();
      return copied;
    } catch {
      return false;
    }
  }

  function readStorage(key) {
    try {
      return localStorage.getItem(key);
    } catch {
      return null;
    }
  }

  function writeStorage(key, value) {
    try {
      if (value === null) localStorage.removeItem(key);
      else localStorage.setItem(key, value);
    } catch {
      /* Private mode: the value simply will not persist. */
    }
  }

  /* ---------- theme ---------- */

  function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    writeStorage(THEME_KEY, theme);
  }

  (function initTheme() {
    const saved = readStorage(THEME_KEY);
    if (saved === "light" || saved === "dark") {
      applyTheme(saved);
      return;
    }
    const prefersLight =
      window.matchMedia &&
      window.matchMedia("(prefers-color-scheme: light)").matches;
    applyTheme(prefersLight ? "light" : "dark");
  })();

  el.themeToggle.addEventListener("click", () => {
    applyTheme(
      document.documentElement.dataset.theme === "light" ? "dark" : "light"
    );
  });

  /* ---------- device name ---------- */

  let serverDeviceName = "";

  (function initName() {
    const saved = readStorage(NAME_KEY);
    if (saved) el.deviceName.value = saved;
    renderNameSummary();
  })();

  function currentName() {
    return el.deviceName.value.trim() || serverDeviceName;
  }

  function renderNameSummary() {
    const name = el.deviceName.value.trim() || serverDeviceName || "loading…";
    el.nameSummary.textContent = name;
    el.nameSummary.title = name;
  }

  el.deviceName.addEventListener("input", () => {
    el.deviceName.classList.remove("invalid");
    writeStorage(NAME_KEY, el.deviceName.value);
    el.nameState.textContent = "Saved locally";
    renderNameSummary();
  });

  el.resetName.addEventListener("click", () => {
    el.deviceName.value = serverDeviceName;
    el.deviceName.classList.remove("invalid");
    writeStorage(NAME_KEY, null);
    el.nameState.textContent = "Using this machine's host name";
    renderNameSummary();
  });

  el.deviceName.addEventListener("keydown", (event) => {
    if (event.key === "Enter") {
      event.preventDefault();
      el.deviceName.blur();
    }
  });

  /* ---------- addresses ---------- */

  let knownAddresses = [];
  let addressesKey = "";

  function listenEndpoint() {
    const raw = el.bindAddr.value.trim();
    const match = raw.match(/:(\d{1,5})$/);
    const port = match ? match[1] : DEFAULT_PORT;
    const loopback = /^127\./.test(raw) || /^localhost/i.test(raw);
    return { port, loopback };
  }

  function hostList() {
    const { loopback } = listenEndpoint();
    if (loopback) return ["127.0.0.1"];
    return knownAddresses.length > 0 ? knownAddresses : ["127.0.0.1"];
  }

  function renderAddresses() {
    const { loopback, port } = listenEndpoint();
    const hosts = hostList();
    const key = `${hosts.join(",")}|${port}|${loopback}`;
    if (key === addressesKey) return;
    addressesKey = key;

    el.addrList.replaceChildren();

    for (const host of hosts) {
      const address = `${host}:${port}`;
      const chip = chipTemplate.content.firstElementChild.cloneNode(true);
      chip.querySelector(".chip-addr").textContent = address;
      chip.title = `Copy ${address}`;
      chip.setAttribute("aria-label", `Copy address ${address}`);
      chip.addEventListener("click", async () => {
        const copied = await copyText(address);
        toast(
          copied ? `Copied ${address}` : "Could not copy; select it manually.",
          copied ? "ok" : "warn",
          2600
        );
      });
      el.addrList.appendChild(chip);
    }

    if (loopback) {
      el.addrNote.textContent =
        "Listening on loopback only: another device cannot reach this address. Use 0.0.0.0 to share.";
    } else if (knownAddresses.length === 0) {
      el.addrNote.textContent =
        "No network address was found. Another device may not be able to reach this machine.";
    } else {
      el.addrNote.textContent =
        "Only devices on the same network can reach these addresses.";
    }
  }

  el.bindAddr.addEventListener("input", renderAddresses);

  /* ---------- server calls ---------- */

  const stateUrl = `/api/state?token=${encodeURIComponent(token)}`;
  const commandUrl = `/api/command?token=${encodeURIComponent(token)}`;

  async function fetchState() {
    const res = await fetch(stateUrl, { cache: "no-store" });
    if (res.status === 403) throw new Error("token");
    if (!res.ok) throw new Error(`state request failed (${res.status})`);
    return res.json();
  }

  async function sendCommand(action, fields) {
    const body = new URLSearchParams({ action, name: currentName() });
    for (const [key, value] of Object.entries(fields || {})) {
      body.set(key, value);
    }

    const res = await fetch(commandUrl, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });

    let payload = null;
    try {
      payload = await res.json();
    } catch {
      /* A failed parse is reported by the status below. */
    }

    if (res.status === 403) throw new Error("token");
    if (!res.ok) {
      throw new Error((payload && payload.error) || `request failed (${res.status})`);
    }
  }

  /* ---------- rendering ---------- */

  let renderedSeq = 0;
  let clearedSeq = 0;
  let lastBusy = null;
  let unreachable = false;

  function renderStatus(state) {
    const busy = state.busy;
    el.statusPill.dataset.state = busy ? "busy" : "idle";
    el.statusText.textContent = busy ? `${busy}…` : "Ready";

    for (const button of document.querySelectorAll("[data-action]")) {
      button.disabled = Boolean(busy);
    }

    el.stopBtn.hidden = !busy;

    const listening = busy === "Listening";
    el.listeningPanel.hidden = !listening;
    el.listenHint.textContent = listening
      ? "Listening now. Press Stop to close the door."
      : "Waits up to 2 minutes for one peer.";

    if (busy && busy !== lastBusy) {
      el.nameState.textContent = "";
    }
    lastBusy = busy;
  }

  function renderSession(session) {
    if (!session) {
      el.sessionEmpty.hidden = false;
      el.sessionFields.hidden = true;
      el.sessionTag.textContent = "none";
      el.sessionTag.removeAttribute("data-tone");
      return;
    }

    el.sessionEmpty.hidden = true;
    el.sessionFields.hidden = false;

    el.sPeer.textContent = session.peer;
    el.sVersion.textContent = session.version;
    el.sChunk.textContent = formatBytes(session.chunkSize);
    el.sTransport.textContent = session.transport;
    el.sId.textContent = session.id;

    const state = session.state || "established";
    el.sessionTag.textContent = state;
    el.sessionTag.dataset.tone = state === "closed" ? "warn" : "ok";
  }

  function renderLog(entries) {
    if (!Array.isArray(entries)) return;

    let appended = false;
    for (const entry of entries) {
      if (!entry || typeof entry.seq !== "number") continue;
      if (entry.seq <= renderedSeq || entry.seq <= clearedSeq) continue;

      const item = document.createElement("li");
      item.dataset.level = entry.level || "info";

      const level = document.createElement("span");
      level.className = "lvl";
      level.textContent = entry.level || "info";

      const text = document.createElement("span");
      text.textContent = entry.text;

      item.append(level, text);
      el.log.appendChild(item);

      appended = true;
      if (entry.seq > renderedSeq) renderedSeq = entry.seq;
    }

    if (appended) {
      // Follow the tail only when the reader has not scrolled away from it.
      const nearBottom =
        el.log.scrollHeight - el.log.scrollTop - el.log.clientHeight < 48;
      if (nearBottom) el.log.scrollTop = el.log.scrollHeight;
    }

    el.logEmpty.hidden = el.log.childElementCount > 0;
  }

  function renderWifi(wifi) {
    const available = Boolean(wifi && wifi.available);
    el.wifiTag.textContent = available ? "available" : "unavailable";
    el.wifiTag.dataset.tone = available ? "ok" : "warn";
    el.wifiTag.title = available
      ? "This build includes the Windows Wi-Fi Direct adapter"
      : "This build was compiled without the wifi-direct feature";
  }

  function render(state) {
    if (state.deviceName && state.deviceName !== serverDeviceName) {
      serverDeviceName = state.deviceName;
      if (!el.deviceName.value) el.deviceName.value = serverDeviceName;
      renderNameSummary();
    }
    if (state.version) {
      el.buildLine.textContent = `p2p ${state.version} · protocol ${state.protocol}`;
    }
    if (Array.isArray(state.addresses)) {
      knownAddresses = state.addresses.filter(
        (value) => typeof value === "string" && value.length > 0
      );
    }

    renderStatus(state);
    renderAddresses();
    renderSession(state.session);
    renderWifi(state.wifi);
    renderLog(state.log);
  }

  /* ---------- polling ---------- */

  let pollTimer = null;

  function setOffline(text) {
    el.offlineText.textContent = text;
    el.offlineBanner.hidden = false;
    el.statusPill.dataset.state = "bad";
    el.statusText.textContent = "Disconnected";
  }

  async function poll() {
    try {
      const state = await fetchState();
      if (unreachable) {
        unreachable = false;
        el.offlineBanner.hidden = true;
        toast("Reconnected to the local service.", "ok", 2600);
      }
      render(state);
    } catch (error) {
      if (error.message === "token") {
        showOverlay();
        return;
      }
      if (!unreachable) {
        unreachable = true;
        setOffline(
          "Lost the connection to the local service. It may have been closed; restart VacuumDrop."
        );
        toast("Lost the connection to the local interface.", "error");
      }
    } finally {
      pollTimer = setTimeout(poll, POLL_MS);
    }
  }

  function showOverlay() {
    if (el.overlay && el.expectedUrl) {
      el.expectedUrl.textContent = `${location.origin}/#<token>`;
      el.overlay.hidden = false;
    }
    if (pollTimer) clearTimeout(pollTimer);
  }

  /* ---------- actions ---------- */

  const FIELDS = [el.peerAddr, el.bindAddr, el.deviceId];

  function addressOr(field, label) {
    const value = field.value.trim();
    if (!value) {
      field.classList.add("invalid");
      throw new Error(`${label} is required`);
    }
    return value;
  }

  async function runAction(button) {
    const action = button.dataset.action;
    let fields = {};

    try {
      switch (action) {
        case "connect":
        case "ping":
          fields = { addr: addressOr(el.peerAddr, "Peer address") };
          break;
        case "listen":
          fields = { addr: addressOr(el.bindAddr, "Listen address") };
          break;
        case "wifi-connect":
          fields = { id: addressOr(el.deviceId, "Device id") };
          break;
        default:
          break;
      }
    } catch (error) {
      toast(error.message, "error");
      return;
    }

    for (const field of FIELDS) {
      field.classList.remove("invalid");
    }

    button.disabled = true;
    try {
      await sendCommand(action, fields);
    } catch (error) {
      if (error.message === "token") {
        showOverlay();
        return;
      }
      toast(error.message, "error");
    } finally {
      button.disabled = false;
    }
  }

  for (const button of document.querySelectorAll("[data-action]")) {
    button.addEventListener("click", () => runAction(button));
  }

  el.stopBtn.addEventListener("click", async () => {
    el.stopBtn.disabled = true;
    try {
      await sendCommand("cancel");
    } catch (error) {
      if (error.message === "token") {
        showOverlay();
        return;
      }
      toast(error.message, "warn", 3500);
    } finally {
      el.stopBtn.disabled = false;
    }
  });

  /* Enter runs the obvious action for the focused field. */
  el.peerAddr.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    document.querySelector('[data-action="connect"]').click();
  });

  el.bindAddr.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    document.querySelector('[data-action="listen"]').click();
  });

  el.deviceId.addEventListener("keydown", (event) => {
    if (event.key !== "Enter") return;
    event.preventDefault();
    document.querySelector('[data-action="wifi-connect"]').click();
  });

  /* ---------- log controls ---------- */

  el.clearLog.addEventListener("click", () => {
    el.log.replaceChildren();
    clearedSeq = renderedSeq;
    el.logEmpty.hidden = false;
  });

  el.copyLog.addEventListener("click", async () => {
    const lines = Array.from(el.log.children).map((item) =>
      item.textContent.replace(/\s+/g, " ").trim()
    );
    if (lines.length === 0) {
      toast("There is nothing to copy yet.", "info", 2500);
      return;
    }
    const copied = await copyText(lines.join("\n"));
    toast(
      copied ? "Activity copied to the clipboard." : "This browser refused clipboard access.",
      copied ? "ok" : "error",
      2500
    );
  });

  /* ---------- start ---------- */

  if (!token) {
    showOverlay();
  } else {
    renderAddresses();
    poll();
  }
})();
