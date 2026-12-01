/* Look & Feel kit · picker and persistence (vanilla JS, no dependencies, CSP-safe).
   Load in <head> WITHOUT defer/async so the saved look applies before first paint:
     <script src="lookfeel/lookfeel.js" data-key="myapp-ui"></script>
   Markup it wires automatically (on DOMContentLoaded), inside a position:relative parent:
     <button id="lf-button" class="btn ghost" type="button" aria-haspopup="dialog" aria-expanded="false" aria-controls="lf-pop">
       <span class="lf-ic">Aa</span><span class="lf-t">Look &amp; Feel</span></button>
     <div id="lf-pop" class="lf-pop" role="dialog" aria-label="Look and feel" hidden></div>
   Optional quick toggle: any element with data-lf-toggle-theme flips light/dark.
   API: LookFeel.LOOKS, .apply(id), .setMode("light"|"dark"|"system"), .look(), .mode(), .toggleTheme()
   Event: document "lookfeel:change" {detail:{look, mode}} — redraw canvas/SVG charts that read CSS vars. */
(function () {
  "use strict";
  const LOOKS = [
    { id: "original", name: "Original", desc: "The classic look · system font", font: "system-ui, sans-serif",
      dark: ["#0d0d0d", "#1a1a19", "#f0efec", "#3987e5", "#199e70"], light: ["#f9f9f7", "#fcfcfb", "#0b0b0b", "#2a78d6", "#1baf7a"] },
    { id: "clarity", name: "Clarity", desc: "Easiest to read · Atkinson Hyperlegible, larger text, top contrast", font: '"LF Atkinson", sans-serif',
      dark: ["#0e1116", "#171b22", "#f4f6f9", "#3987e5", "#199e70"], light: ["#f3f5f8", "#ffffff", "#0d1421", "#2a78d6", "#1baf7a"] },
    { id: "nordic", name: "Nordic", desc: "Cool slate, soft depth · Inter", font: '"LF Inter", sans-serif',
      dark: ["#10161f", "#18212d", "#e9eef5", "#3987e5", "#199e70"], light: ["#edf1f6", "#fbfcfe", "#142030", "#2a78d6", "#1baf7a"] },
    { id: "paper", name: "Paper", desc: "Warm and calm, serif headings · Source Sans + Noto Serif", font: '"LF Noto Serif", serif',
      dark: ["#16120e", "#201b15", "#f3ebdf", "#3987e5", "#199e70"], light: ["#f4efe4", "#fffdf8", "#2a2118", "#2a78d6", "#1baf7a"] },
    { id: "aurora", name: "Aurora", desc: "Deep night blue with a soft glow · Manrope", font: '"LF Manrope", sans-serif',
      dark: ["#0a1020", "#111a2e", "#eaf0fb", "#3987e5", "#199e70"], light: ["#f1f4fb", "#ffffff", "#0d1530", "#2a78d6", "#1baf7a"] },
    { id: "blueprint", name: "Blueprint", desc: "Cobalt ink, square ruled lines · Iosevka mono", font: '"LF Iosevka", monospace',
      dark: ["#0b1020", "#0f1628", "#dbe5fb", "#4c86f0", "#199e70"], light: ["#f5f8fe", "#fefeff", "#0032a0", "#1f5fe0", "#1baf7a"] },
  ];
  const KEY = (document.currentScript && document.currentScript.dataset.key) || "lookfeel";
  const root = document.documentElement;
  let state = {};
  try { state = JSON.parse(localStorage.getItem(KEY) || "{}") || {}; } catch (e) { state = {}; }
  const save = () => { try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { } };
  const mode = () => root.dataset.theme || (matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark");
  const look = () => (LOOKS.some(l => l.id === state.look) ? state.look : "original");
  const fire = () => document.dispatchEvent(new CustomEvent("lookfeel:change", { detail: { look: look(), mode: mode() } }));

  function apply(id, persist = true) {
    if (!LOOKS.some(l => l.id === id)) id = "original";
    if (id === "original") delete root.dataset.look; else root.dataset.look = id;
    if (persist) { state.look = id; save(); }
    return id;
  }
  function setMode(m) {
    if (m === "light" || m === "dark") { root.dataset.theme = m; state.theme = m; }
    else { delete root.dataset.theme; state.theme = null; }
    save();
  }
  // apply immediately (before first paint)
  apply(state.look, false);
  if (state.theme === "light" || state.theme === "dark") root.dataset.theme = state.theme;

  const $ = s => document.getElementById(s);
  const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };

  function render() {
    const pop = $("lf-pop"); if (!pop) return;
    const cur = look(), m = mode(), pref = state.theme || "system";
    pop.replaceChildren();
    pop.append(el("h3", null, "Look & Feel"),
      el("p", "lf-sub", "Colours, fonts and shapes. Only how things are shown changes. Saved in this browser."));
    const group = el("div"); group.setAttribute("role", "radiogroup"); group.setAttribute("aria-label", "Look");
    for (const l of LOOKS) {
      const [pg, sf, ink, a1, a2] = l[m];
      const b = el("button", "lf-opt"); b.type = "button"; b.setAttribute("role", "radio");
      b.setAttribute("aria-checked", String(l.id === cur)); b.dataset.lookId = l.id; b.tabIndex = l.id === cur ? 0 : -1;
      const sw = el("span", "lf-sw", "Aa"); // styles via CSSOM, allowed under a strict CSP
      sw.style.background = sf; sw.style.color = ink; sw.style.fontFamily = l.font; sw.style.boxShadow = `inset 0 0 0 6px ${pg}`;
      const bar = el("i"); bar.style.background = `linear-gradient(90deg,${a1} 0 55%,${a2} 55%)`; sw.append(bar);
      const txt = el("span"), nm = el("span", "lf-name", l.name); nm.style.fontFamily = l.font;
      txt.append(nm, el("span", "lf-desc", l.desc));
      const tick = el("span", "lf-tick", l.id === cur ? "✓" : ""); tick.setAttribute("aria-hidden", "true");
      b.append(sw, txt, tick); group.append(b);
    }
    const row = el("div", "lf-mode"), seg = el("div", "seg");
    seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Light or dark");
    for (const v of ["light", "dark", "system"]) {
      const b = el("button", null, v[0].toUpperCase() + v.slice(1)); b.type = "button"; b.dataset.mode = v;
      b.setAttribute("aria-pressed", String(pref === v)); seg.append(b);
    }
    row.append(el("span", null, "Mode"), seg);
    pop.append(group, row);
  }
  function open(on) {
    const pop = $("lf-pop"), btn = $("lf-button"); if (!pop || !btn) return;
    if (on) render();
    pop.hidden = !on; btn.setAttribute("aria-expanded", String(on)); btn.classList.toggle("on", on);
    if (on) pop.querySelector('[aria-checked="true"]')?.focus();
  }
  function toggleTheme() { setMode(mode() === "dark" ? "light" : "dark"); if ($("lf-pop") && !$("lf-pop").hidden) render(); fire(); }

  function wire() {
    const btn = $("lf-button"), pop = $("lf-pop");
    document.querySelectorAll("[data-lf-toggle-theme]").forEach(b => b.addEventListener("click", toggleTheme));
    matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => { if (!state.theme) { if (pop && !pop.hidden) render(); fire(); } });
    if (!btn || !pop) return;
    btn.addEventListener("click", e => { e.stopPropagation(); open(pop.hidden); });
    pop.addEventListener("click", e => {
      e.stopPropagation();
      const o = e.target.closest("[data-look-id]");
      if (o) { apply(o.dataset.lookId); render(); pop.querySelector(`[data-look-id="${o.dataset.lookId}"]`)?.focus(); fire(); return; }
      const m = e.target.closest("[data-mode]");
      if (m) { setMode(m.dataset.mode); render(); pop.querySelector(`[data-mode="${m.dataset.mode}"]`)?.focus(); fire(); }
    });
    document.addEventListener("click", () => { if (!pop.hidden) open(false); });
    document.addEventListener("keydown", e => {
      if (e.key === "Escape" && !pop.hidden) { open(false); btn.focus(); return; }
      const opt = e.target.closest && e.target.closest(".lf-opt");
      if (opt && /^Arrow(Up|Down)$/.test(e.key)) {
        e.preventDefault(); const all = [...pop.querySelectorAll(".lf-opt")], i = all.indexOf(opt);
        all[(i + (e.key === "ArrowDown" ? 1 : all.length - 1)) % all.length].focus();
      }
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", wire); else wire();

  window.LookFeel = { LOOKS, apply: id => { const r = apply(id); fire(); return r; }, setMode: m => { setMode(m); fire(); }, look, mode, toggleTheme };
})();
