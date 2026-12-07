// WITCHER command centre. All server data is rendered with textContent (never innerHTML).
(() => {
  "use strict";
  const TOKEN_KEY = "witcher.deviceToken";
  const $ = (id) => document.getElementById(id);
  const VERDICT_ORDER = ["HIGH_RISK", "SUSPICIOUS", "UNCLEAR", "NO_KNOWN_WARNING"];
  const VERDICT_LABEL = {
    HIGH_RISK: "High risk", SUSPICIOUS: "Suspicious", UNCLEAR: "Unclear", NO_KNOWN_WARNING: "No known warning found",
  };

  function el(tag, props = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "class") e.className = v; else if (k === "text") e.textContent = v; else e.setAttribute(k, v);
    }
    for (const c of children) if (c != null) e.append(c instanceof Node ? c : document.createTextNode(String(c)));
    return e;
  }

  const token = () => localStorage.getItem(TOKEN_KEY);

  async function api(path, opts = {}) {
    const headers = { "Content-Type": "application/json" };
    if (token()) headers.Authorization = "Bearer " + token();
    const res = await fetch(path, { ...opts, headers });
    if (res.status === 401 && token()) { localStorage.removeItem(TOKEN_KEY); show(); throw new Error("Session expired. Register again."); }
    const body = res.headers.get("content-type")?.includes("json") ? await res.json() : null;
    if (!res.ok) throw new Error(body?.detail || ("Request failed (" + res.status + ")"));
    return body;
  }

  function fmtTime(iso) { return new Date(iso).toLocaleString(); }

  function renderResult(r, target) {
    target.replaceChildren();
    const box = el("div", { class: "verdict v-" + r.verdict },
      el("h3", { text: r.label }),
      el("p", { text: r.guidance }),
      el("p", { class: "small muted", text: "Risk score " + r.score + "/100 (a prioritisation aid, not proof)" }));
    target.append(box);
    if (r.signals.length) {
      const ul = el("ul", { class: "signals" });
      for (const s of r.signals) {
        ul.append(el("li", {},
          el("div", { text: s.description }),
          s.evidence ? el("div", { class: "meta" }, "Evidence: ", el("code", { text: s.evidence })) : null,
          el("div", { class: "meta", text: s.category + " · weight " + s.weight + " · confidence " + s.confidence.toLowerCase() + " · " + s.provenance })));
      }
      target.append(ul);
    }
    if (r.hosts?.length) target.append(el("p", { class: "small muted" }, "Domains found: ", el("code", { text: r.hosts.join(", ") })));

    const c = r.containment;
    if (c && c.actions.length) {
      const box = el("div", { class: "contain" }, el("h4", { text: "🛡️ " + c.headline }));
      if (c.blockedHosts.length) {
        box.append(el("p", { class: "small" }, "Blocked locally: ", el("code", { text: c.blockedHosts.join(", ") }),
          " — ", el("a", { href: "/api/v1/blocklist", text: "download blocklist" })));
      }
      const ul = el("ul", { class: "actions" });
      const MODE = { AUTOMATIC_LOCAL: "Auto · this device", NEEDS_CONFIRMATION: "Needs your OK", GUIDANCE: "Do this" };
      for (const a of c.actions) {
        ul.append(el("li", {},
          el("div", {}, el("span", { class: "amode m-" + a.mode, text: MODE[a.mode] || a.mode }), el("strong", { text: " " + a.title })),
          el("div", { class: "small", text: a.detail }),
          el("div", { class: "meta", text: "Scope: " + a.scope })));
      }
      box.append(ul);
      box.append(el("p", { class: "meta boundary", text: c.boundary }));
      target.append(box);
    }
    const lim = el("ul", { class: "limits" });
    r.limitations.forEach((l) => lim.append(el("li", { text: l })));
    target.append(lim);
    target.classList.remove("hidden");
  }

  async function loadDashboard() {
    const d = await api("/api/v1/dashboard");
    $("device-pill").textContent = d.device.name + " · " + d.device.platform;
    $("device-pill").classList.remove("hidden");

    $("counts").replaceChildren(...VERDICT_ORDER.map((v) =>
      el("div", { class: "stat" }, el("div", { class: "n", text: d.verdictCounts[v] ?? 0 }), el("div", { class: "l", text: VERDICT_LABEL[v] }))));

    const hist = $("history");
    hist.replaceChildren();
    if (!d.recent.length) hist.append(el("li", { class: "muted small", text: "No saved scans yet." }));
    for (const s of d.recent) {
      const li = el("li", {},
        el("span", { class: "badge v-" + s.verdict, text: s.label }),
        el("span", { class: "small muted", text: fmtTime(s.analyzedAt) + " · " + s.inputType }),
        el("div", { class: "small" }, el("code", { text: s.redactedExcerpt || "" })));
      li.style.cursor = "pointer";
      li.addEventListener("click", () => { renderResult(s, $("result")); $("result").scrollIntoView({ behavior: "smooth" }); });
      hist.append(li);
    }

    $("modules").replaceChildren(...d.modules.map((m) =>
      el("li", {}, el("div", { text: m.module }), el("div", { class: "status", text: m.status + " · " + m.note }))));
    $("timeline").replaceChildren(...d.timeline.map((t) =>
      el("li", { class: "muted", text: fmtTime(t.at) + " · " + t.action + (t.detail ? " · " + t.detail : "") })));
  }

  async function loadGuidance() {
    try {
      const lists = await fetch("/api/v1/guidance/emergency").then((r) => r.json());
      const wrap = $("checklists");
      wrap.replaceChildren();
      lists.forEach((c, i) => {
        const ol = el("ol");
        for (const s of c.steps) {
          const li = el("li", {}, el("strong", { text: s.title }), el("div", { class: "small", text: s.detail }));
          if (s.link && /^(https:\/\/|tel:)/.test(s.link)) {
            li.append(el("a", { href: s.link, rel: "noopener noreferrer", target: "_blank", text: s.link.replace("tel:", "Call ") }));
          }
          ol.append(li);
        }
        const det = el("details", {}, el("summary", { text: c.title }), el("p", { class: "small muted", text: c.disclaimer }), ol);
        if (i === 0) det.open = true;
        wrap.append(det);
      });
    } catch { /* offline: static text below the fold is still visible */ }
  }

  function show() {
    const has = !!token();
    $("register").classList.toggle("hidden", has);
    $("app").classList.toggle("hidden", !has);
    $("device-pill").classList.toggle("hidden", !has);
    if (has) loadDashboard().catch((e) => { $("scan-error").textContent = e.message; });
  }

  $("register-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("register-error").textContent = "";
    try {
      const r = await api("/api/v1/devices", { method: "POST", body: JSON.stringify({ name: $("device-name").value.trim(), platform: "WEB" }) });
      localStorage.setItem(TOKEN_KEY, r.deviceToken);
      show();
    } catch (e) { $("register-error").textContent = e.message; }
  });

  const SWORD_LINES = ["Unsheathing the blade…", "Tracking the threat…", "Reading the signs…", "Striking down the scam…"];
  let swordTimer = null;
  function sword(on) {
    const box = $("sword");
    box.classList.toggle("hidden", !on);
    if (on) {
      let i = 0;
      $("sword-text").textContent = SWORD_LINES[0];
      swordTimer = setInterval(() => { i = (i + 1) % SWORD_LINES.length; $("sword-text").textContent = SWORD_LINES[i]; }, 650);
    } else if (swordTimer) { clearInterval(swordTimer); swordTimer = null; }
  }

  $("scan-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    $("scan-error").textContent = "";
    const btn = $("scan-btn");
    btn.disabled = true;
    $("result").classList.add("hidden");
    sword(true);
    const started = Date.now();
    try {
      const type = document.querySelector("input[name=type]:checked").value;
      const r = await api("/api/v1/scans", { method: "POST", body: JSON.stringify({ type, content: $("content").value, storeHistory: $("store").checked }) });
      // Let the sword complete at least one full swing so the animation reads as deliberate.
      const wait = Math.max(0, 900 - (Date.now() - started));
      await new Promise((res) => setTimeout(res, wait));
      renderResult(r, $("result"));
      loadDashboard();
    } catch (e) { $("scan-error").textContent = e.message; } finally { sword(false); btn.disabled = false; }
  });

  $("delete-history").addEventListener("click", async () => {
    if (!confirm("Delete all saved scans for this device?")) return;
    await api("/api/v1/scans", { method: "DELETE" });
    $("result").classList.add("hidden");
    loadDashboard();
  });

  $("forget").addEventListener("click", (ev) => {
    ev.preventDefault();
    if (confirm("Remove this device's token from the browser?")) { localStorage.removeItem(TOKEN_KEY); show(); }
  });

  show();
  loadGuidance();
})();
