/* Veneto - single-page UI (vanilla JS, no build step). Every string from the API goes through esc(). */
"use strict";
const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const app = $("#app");
const when = ts => ts ? new Date(ts * 1000).toLocaleString([], { year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit" }) : "-";
const dur = s => s == null ? "-" : s < 90 ? `${Math.round(s)} s` : `${Math.floor(s / 60)} min ${Math.round(s % 60)} s`;
const PLAT = { instagram: "Instagram", linkedin: "LinkedIn", x: "X (Twitter)", facebook: "Facebook", youtube: "YouTube", tiktok: "TikTok" };
const CAT = { owned: "Company-registered", related: "Related / assigned", isp: "ISP pool", provider: "Cloud / CDN / hosting" };
let pollTimer = null, statusTimer = null;

async function api(path, body) {
  const opt = body === undefined ? {} : { method: "POST", headers: { "Content-Type": "application/json", "X-Requested-With": "veneto" }, body: JSON.stringify(body) };
  const r = await fetch(path, { credentials: "same-origin", ...opt });
  if (r.status === 401) { location.href = "/login"; throw new Error("signed out"); }
  const j = await r.json().catch(() => ({ error: `HTTP ${r.status}` }));
  if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
  return j;
}
function toast(msg, ms = 3200) {
  const t = $("#toast"); t.textContent = msg; t.hidden = false;
  clearTimeout(toast.t); toast.t = setTimeout(() => (t.hidden = true), ms);
}
const srcChips = list => `<span class="srcs">${(list || []).map(s => `<span class="src">${esc(s)}</span>`).join("")}</span>`;
const newBadge = f => f && f.is_new ? `<span class="new" title="Not in the previous search">NEW</span>` : "";
const st = s => `<span class="st ${esc(s)}">${esc(s)}</span>`;

// ── status pill (is a search running?) ──────────────────────────────────────
async function refreshBusy() {
  try {
    const s = await api("/api/status");
    const b = $("#busy");
    if (s.active.length) {
      b.hidden = false;
      b.innerHTML = `<span class="dot"></span><a href="#/live/${s.active[0].run_id}">Searching ${esc(s.active[0].domain)}</a>`;
    } else b.hidden = true;
    return s;
  } catch { return null; }
}

// ── router ────────────────────────────────────────────────────────────────────
async function route() {
  clearTimeout(pollTimer);
  const h = location.hash.replace(/^#/, "") || "/";
  const parts = h.split("/").filter(Boolean);
  $$("#nav a").forEach(a => a.classList.toggle("on", a.dataset.nav === (parts[0] === "org" || parts[0] === "live" || !parts[0] ? "search" : parts[0])));
  try {
    if (!parts.length) return await viewSearch();
    if (parts[0] === "org") return await viewOrg(decodeURIComponent(parts[1]), parts[2], parts[3]);
    if (parts[0] === "live") return await viewLive(+parts[1]);
    if (parts[0] === "sources") return await viewSources();
    if (parts[0] === "settings") return await viewSettings();
    if (parts[0] === "about") return await viewAbout();
    app.innerHTML = `<div class="card">Page not found. <a href="#/">Back to search</a></div>`;
  } catch (e) {
    app.innerHTML = `<div class="card err-box">Could not load this page: ${esc(e.message)}</div>`;
  }
}
window.addEventListener("hashchange", route);

// ── search page ─────────────────────────────────────────────────────────────────
async function viewSearch() {
  const [d] = await Promise.all([api("/api/orgs"), refreshBusy()]);
  const running = d.active[0];
  app.innerHTML = `
  <section class="card hero">
    <h1>Discover a company's internet footprint</h1>
    <p>Type <b>only the primary domain</b>. Veneto queries certificate logs, passive DNS, web archives, search engines, DNS,
      RDAP/WHOIS, BGP data and Wikidata, then reports secondary domains, subdomains, external IP blocks, countries, brands,
      social accounts, the main web page and the business segment, ready to export as seeds for FortiRecon.</p>
    <form class="searchbar" id="sf" autocomplete="off">
      <input id="dom" name="domain" placeholder="company.com" aria-label="Primary domain" required spellcheck="false" ${running ? "disabled" : ""}>
      <button class="btn primary" type="submit" ${running ? "disabled" : ""}>Search</button>
    </form>
    <details class="gbox" id="gbox"><summary>Add Google results <span class="muted small">(optional — you search, Veneto reads what you paste)</span></summary>
      <p class="small ink2">Google blocks scripts, so Veneto never searches google.com itself. Open these searches in your browser,
        select the whole results page (<kbd>Ctrl</kbd>+<kbd>A</kbd>, <kbd>Ctrl</kbd>+<kbd>C</kbd>) and paste it below. Paste as many
        result pages as you like, one after another. Host names under the domain become subdomains, the company's social pages
        become social accounts, other domains with the company name become leads, and the snippets help the business segment.</p>
      <div class="glinks" id="glinks"><span class="muted small">Type the domain above to get the search links.</span></div>
      <textarea id="gp" rows="5" placeholder="Paste Google result pages here…" aria-label="Pasted Google results" ${running ? "disabled" : ""}></textarea>
      <div class="small muted" id="gpc" aria-live="polite"></div>
    </details>
    <div class="hint">${running ? `A search is running for <b>${esc(running.domain)}</b> — <a href="#/live/${running.run_id}">watch it</a>. One search at a time.`
      : "Passive only: no port scans, no vulnerability checks. Nothing runs until you press Search. A typical search takes 1–3 minutes."}</div>
    <div id="serr"></div>
  </section>
  <section class="card">
    <div class="card-h"><h2>Saved organizations<span class="count">${d.orgs.length}</span></h2>
      <div class="tools"><input class="filter" id="of" placeholder="Filter…" aria-label="Filter organizations"></div></div>
    ${d.orgs.length ? `<div class="tbl-wrap"><table id="ot"><thead><tr><th>Organization</th><th>Domain</th><th class="num">Searches</th>
      <th>Last search</th><th class="num">Sec. domains</th><th class="num">Subdomains</th><th class="num">IP blocks</th><th class="num">Countries</th><th class="num">Coverage <button type="button" class="info-btn" id="covinfo" aria-label="What is Coverage?" aria-expanded="false" aria-controls="covpop">i</button></th><th></th></tr></thead><tbody>
      ${d.orgs.map(o => `<tr data-q="${esc((o.name || "") + " " + o.domain).toLowerCase()}">
        <td><a href="#/org/${encodeURIComponent(o.domain)}">${esc(o.name || o.domain)}</a></td><td class="mono">${esc(o.domain)}</td>
        <td class="num">${o.runs}</td><td>${when(o.last_run)} ${o.last_status && o.last_status !== "done" ? st(o.last_status) : ""}</td>
        <td class="num">${o.counts.secondary ?? "-"}</td><td class="num">${o.counts.subdomains ?? "-"}</td>
        <td class="num">${o.counts.netblocks ?? "-"}</td><td class="num">${o.counts.countries ?? "-"}</td>
        <td class="num">${o.counts.health != null ? `<span class="hpill ${healthBand(o.counts.health)}">${o.counts.health}</span>` : `<span class="muted" title="Not scored yet">-</span>`}</td>
        <td class="num"><div class="row-actions"><button class="btn" data-research="${esc(o.domain)}" ${running ? "disabled" : ""}>Search again</button>
          <button class="btn danger" data-del="${esc(o.domain)}" data-runs="${o.runs}" aria-label="Delete ${esc(o.domain)}"
            ${running && running.domain === o.domain ? "disabled title='A search for this organization is running'" : ""}>Delete</button></div></td></tr>`).join("")}
      </tbody></table></div>` : `<p class="empty">No organization yet. Results of every search are saved here for later.</p>`}
  </section>`;
  $("#sf").onsubmit = async ev => { ev.preventDefault(); await go($("#dom").value, $("#gp").value); };
  const googleHelp = () => {
    const dom = ($("#dom").value || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").replace(/^www\./, "").split("/")[0];
    const ok = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(dom);
    const label = ok ? dom.split(".")[0] : "";
    $("#glinks").innerHTML = ok ? [
      [`site:${dom} -site:www.${dom}`, "subdomains"], [`site:*.${dom}`, "more subdomains"],
      [`Who is ${label} company?`, "who is the company"], [`${label} linkedin OR instagram OR twitter`, "social accounts"],
      [`"${label}" -site:${dom}`, "other domains"],
    ].map(([q, what]) => `<a class="glink" href="https://www.google.com/search?q=${encodeURIComponent(q)}&num=100" target="_blank" rel="noopener noreferrer"
      title="Opens Google in a new tab">${esc(q)}<span>${what}</span></a>`).join("")
      : `<span class="muted small">Type the domain above to get the search links.</span>`;
    const t = $("#gp").value;
    if (!t.trim()) { $("#gpc").textContent = ""; return; }
    const esc_ = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const hosts = ok ? new Set((t.toLowerCase().match(new RegExp(`[a-z0-9_.-]*\\.${esc_(dom)}(?![a-z0-9-]|\\.[a-z0-9])`, "g")) || [])) : new Set();
    $("#gpc").textContent = `${t.length.toLocaleString()} characters pasted${ok ? ` · ${hosts.size} host name(s) under ${dom}` : ""}` +
      (t.length > 300000 ? " · only the first 300,000 characters are used" : "");
  };
  $("#dom").oninput = googleHelp; $("#gp").oninput = googleHelp;
  $$("[data-research]").forEach(b => b.onclick = () => go(b.dataset.research));
  const ci = $("#covinfo");
  if (ci) ci.onclick = ev => { ev.stopPropagation(); coverageInfo(ci); };
  $$("[data-del]").forEach(b => b.onclick = async () => {
    const d = b.dataset.del, n = b.dataset.runs;
    if (!confirm(`Delete ${d}?\n\nThis permanently removes the organization and all ${n} saved search(es) from the database: ` +
      `findings, source statistics and logs. It cannot be undone. A new search for ${d} will be its first search.`)) return;
    b.disabled = true;
    try { await api("/api/org/delete", { domain: d }); toast(`${d} deleted`); await viewSearch(); }
    catch (e) { b.disabled = false; toast(e.message); }
  });
  const of = $("#of");
  if (of) of.oninput = () => $$("#ot tbody tr").forEach(tr => tr.hidden = !tr.dataset.q.includes(of.value.toLowerCase()));
  if (!running) $("#dom").focus();
}
async function go(domain, google_paste = "") {
  try {
    const r = await api("/api/search", { domain, google_paste: google_paste.slice(0, 300000) });
    location.hash = `#/live/${r.run_id}`;
  } catch (e) {
    const box = $("#serr");
    if (box) box.innerHTML = `<div class="err-box">${esc(e.message)}</div>`; else toast(e.message);
  }
}

// ── live progress ───────────────────────────────────────────────────────────────
const PHASES = [["discover", "Discover"], ["validate", "Validate domains"], ["resolve", "Resolve hosts"], ["ip", "IP geo / ISP"],
  ["ip2", "IP ownership"], ["correlate", "Correlate"], ["done", "Done"]];
async function viewLive(runId) {
  app.innerHTML = `<section class="card"><div class="card-h"><h2 id="lh">Search #${runId}</h2>
    <div class="tools"><span class="muted" id="el"></span><button class="btn" id="stop">Stop search</button></div></div>
    <div class="steps" id="steps"></div><div class="kpis" id="lk"></div>
    <div class="sub-h">Sources</div><div class="srcgrid" id="sg"></div>
    <div class="sub-h">Activity</div><div class="log" id="lg" aria-live="off"></div></section>`;
  let since = 0, seen = new Set();
  $("#stop").onclick = async () => { if (!confirm("Stop this search? What was found so far is kept.")) return; await api("/api/cancel", { run_id: runId }); toast("Stopping…"); };
  const tick = async () => {
    let d;
    try { d = await api(`/api/run/${runId}/live?since=${since}`); } catch (e) { $("#lg").insertAdjacentHTML("beforeend", `<div class="error">${esc(e.message)}</div>`); return; }
    if (!d.running) {
      refreshBusy();
      const run = await api(`/api/run/${runId}`).catch(() => null);
      if (run) { location.hash = `#/org/${encodeURIComponent(run.domain)}/run/${runId}`; toast(`Search ${d.status || "finished"}`); }
      else app.innerHTML = `<div class="card">Search #${runId} is not running.</div>`;
      return;
    }
    refreshBusy();
    $("#lh").textContent = `Searching ${d.domain} · #${runId}`;
    $("#el").textContent = `elapsed ${dur(d.elapsed)}`;
    const idx = PHASES.findIndex(p => p[0] === d.phase);
    $("#steps").innerHTML = PHASES.map((p, i) => `<span class="step ${i < idx ? "done" : i === idx ? "on" : ""}">${p[1]}</span>`).join("");
    const c = d.counts;
    $("#lk").innerHTML = [["Subdomains", c.subdomains], ["Domain leads", c.candidates], ["IPs", c.ips], ["IP blocks", c.netblocks], ["Social", c.social], ["Brands", c.brands]]
      .map(([k, v]) => `<div class="card kpi"><div class="kpi-label">${k}</div><div class="kpi-value">${v}</div></div>`).join("");
    $("#sg").innerHTML = d.sources.map(s => { const x = d.stats[s.id];
      return `<div title="${esc(x?.message || "")}"><span>${esc(s.name)}</span>${x ? st(x.status) : `<span class="st">waiting</span>`}</div>`; }).join("");
    const lg = $("#lg"), atEnd = lg.scrollHeight - lg.scrollTop - lg.clientHeight < 40;
    lg.insertAdjacentHTML("beforeend", d.events.map(e => `<div class="${esc(e.level)}"><span class="t">${new Date(e.ts * 1000).toLocaleTimeString()}</span> ${esc(e.msg)}</div>`).join(""));
    if (atEnd) lg.scrollTop = lg.scrollHeight;
    since = d.next;
    pollTimer = setTimeout(tick, 1200);
  };
  tick();
}

// ── organization report ───────────────────────────────────────────────────────────
async function viewOrg(domain, mode, runId) {
  const o = await api(`/api/org/${encodeURIComponent(domain)}`);
  const runs = o.runs;
  if (o.active.length && !runId) { location.hash = `#/live/${o.active[0]}`; return; }
  const finished = runs.filter(r => ["done", "cancelled"].includes(r.status));
  let m;
  if (mode === "all") m = await api(`/api/org/${encodeURIComponent(domain)}/merged`);
  else {
    const id = runId || (finished[0] || runs[0] || {}).id;
    if (!id) { app.innerHTML = `<div class="card">No search for ${esc(domain)} yet.</div>`; return; }
    m = await api(`/api/run/${id}`);
  }
  const busy = await refreshBusy();
  const running = busy && busy.active.length;
  const key = mode === "all" ? `merged-${domain}` : m.run_id;
  const c = m.counts, nc = m.new_counts || {};
  const name = m.org_names[0] || domain;
  const nu = k => (nc[k] ? ` <small>+${nc[k]} new</small>` : "");
  const prof = m.profile || {};
  app.innerHTML = `
  <section class="card">
    <div class="org-head">
      <div style="min-width:0;flex:1 1 380px">
        <div class="muted small"><a href="#/">Organizations</a> › ${esc(domain)}</div>
        <h1>${esc(name)}</h1>
        <dl class="org-meta">
          <dt>Primary domain</dt><dd class="mono">${esc(domain)} ${m.health ? `<span class="hpill ${esc(m.health.band)}" title="Collection and analysis health">${m.health.score}/100</span>` : ""}</dd>
          ${m.org_names.length > 1 ? `<dt>Also known as</dt><dd>${m.org_names.slice(1).map(esc).join(" · ")}</dd>` : ""}
          <dt>Main web page</dt><dd><a href="${esc(m.website)}" target="_blank" rel="noopener noreferrer">${esc(m.website)}</a>${m.website_note ? ` <span class="muted">(${esc(m.website_note)})</span>` : ""}</dd>
          <dt>Business segment</dt><dd>${m.segment ? `<b>${esc(m.segment.label)}</b> <span class="conf ${esc(m.segment.confidence)}">${esc(m.segment.confidence)}</span> <span class="muted">${esc(m.segment.method || "")}${m.segment.keywords ? " · " + esc(m.segment.keywords.join(", ")) : ""}</span>` : `<span class="muted">not determined</span>`}</dd>
          ${prof.description || prof.wikidata_description ? `<dt>Description</dt><dd>${esc((prof.description || prof.wikidata_description).slice(0, 300))}</dd>` : ""}
          ${prof.headquarters ? `<dt>Headquarters</dt><dd>${esc(prof.headquarters)}</dd>` : ""}
          ${prof.parent_org ? `<dt>Parent organization</dt><dd>${esc(prof.parent_org)}</dd>` : ""}
          <dt>Search</dt><dd>${mode === "all" ? `all ${finished.length} finished searches merged` : `#${m.run_id} · ${when(m.started)} · ${dur(m.seconds)} · ${st(m.status)}${m.previous_run ? ` · compared with #${m.previous_run}` : " · first search"}`}</dd>
        </dl>
      </div>
      ${healthCard(m.health)}
      <div class="org-actions">
        <button class="btn primary" id="again" ${running ? "disabled title='A search is running'" : ""}>Search again</button>
        <div class="row"><a class="btn" href="/api/export/${esc(key)}.txt">Export TXT</a><a class="btn" href="/api/export/${esc(key)}.pdf">Export PDF</a></div>
        <label class="small muted">Results from
          <select id="runsel">
            ${finished.length > 1 ? `<option value="all" ${mode === "all" ? "selected" : ""}>All searches (merged)</option>` : ""}
            ${runs.map(r => `<option value="${r.id}" ${mode !== "all" && r.id === m.run_id ? "selected" : ""}>#${r.id} · ${when(r.started)} · ${esc(r.status)}</option>`).join("")}
          </select></label>
        <button class="btn ghost small" id="delorg">Delete organization</button>
      </div>
    </div>
    ${m.error ? `<div class="err-box">${esc(m.error)}</div>` : ""}
  </section>
  <div class="kpis">
    ${[["Secondary domains", c.secondary, "domain", "sec"], ["Subdomains", c.subdomains, "subdomain", "subs"], ["IP blocks", c.netblocks, "netblock", "nets"],
      ["Countries", c.countries, "country", "ctry"], ["Brands", c.brands, "brand", "brands"], ["Social accounts", c.social, "social", "soc"]]
      .map(([k, v, kind, id]) => `<a class="card kpi" href="#sec-${id}" data-jump="${id}"><div class="kpi-label">${k}</div><div class="kpi-value">${v}</div>${nu(kind)}</a>`).join("")}
  </div>
  <div class="stack">
    <section class="card" id="sec-sec"><div class="card-h"><h2>Secondary domains<span class="count">${m.secondary.length}</span></h2>
      <div class="tools muted small">scored from certificates, DNS, redirects, registrant and links</div></div>
      ${m.secondary.length ? table(["Domain", "Confidence", "Evidence", "Found by"], m.secondary.map(d =>
        `<tr><td class="mono">${esc(d.domain)}${newBadge(d)}</td><td><span class="conf ${esc(d.confidence)}">${esc(d.confidence)} · ${d.score}</span></td>
         <td class="small">${d.why.map(esc).join("<br>")}</td><td>${srcChips(d.sources)}</td></tr>`)) : `<p class="empty">No secondary domain confirmed${m.leads.length ? " — see the leads below" : ""}.</p>`}
      ${m.leads.length ? `<details><summary class="sub-h" style="cursor:pointer">Leads to review (${m.leads.length}, low confidence — not exported as secondary domains)</summary>
        ${table(["Domain", "Signals", "Found by"], m.leads.map(d => `<tr><td class="mono">${esc(d.domain)}${newBadge(d)}</td><td class="small">${d.why.map(esc).join("<br>")}</td><td>${srcChips(d.sources)}</td></tr>`))}</details>` : ""}
    </section>
    <section class="card" id="sec-subs"><div class="card-h"><h2>Subdomains<span class="count">${m.subdomains.length}${m.secondary_hosts.length ? ` + ${m.secondary_hosts.length} under secondary domains` : ""}</span></h2>
      <div class="tools"><label class="small"><input type="checkbox" id="onlyres"> resolving only</label><label class="small"><input type="checkbox" id="onlynew"> new only</label>
      <input class="filter" id="sf2" placeholder="Filter hosts…" aria-label="Filter subdomains"></div></div>
      <div class="tbl-wrap tall">${table(["Host", "IPs", "Found by"], [...m.subdomains, ...m.secondary_hosts].map(s => {
        const ips = s.ips; const res = ips && ips.length;
        return `<tr data-h="${esc(s.host)}" data-r="${res ? 1 : 0}" data-n="${s.is_new ? 1 : 0}"><td class="mono">${esc(s.host)}${newBadge(s)}${s.parent ? ` <span class="muted">(${esc(s.parent)})</span>` : ""}${s.wildcard ? ` <span class="muted" title="Only resolves to the wildcard address">wildcard</span>` : ""}</td>
          <td class="mono small">${ips == null ? `<span class="muted">not resolved</span>` : res ? ips.slice(0, 4).map(esc).join(", ") + (ips.length > 4 ? ` +${ips.length - 4}` : "") : `<span class="muted">no DNS answer</span>`}</td>
          <td>${srcChips(s.sources)}</td></tr>`; }), "subt")}</div>
    </section>
    <section class="card" id="sec-nets"><div class="card-h"><h2>External IP blocks<span class="count">${m.netblocks_seed.length}</span></h2>
      <div class="tools muted small">company-registered and related (non-cloud) networks — the FortiRecon seeds</div></div>
      ${m.netblocks_seed.length ? netTable(m.netblocks_seed) : `<p class="empty">No company-registered or related block: every discovered IP is on cloud/CDN/hosting or ISP networks.</p>`}
      ${m.netblocks_context.length ? `<details><summary class="sub-h" style="cursor:pointer">Third-party networks hosting company assets (${m.netblocks_context.length}) — context, not exported as company blocks</summary>${netTable(m.netblocks_context)}</details>` : ""}
      ${ipTable(m.ips)}
    </section>
    <div class="cols">
      <section class="card" id="sec-ctry"><h2>Countries with assets<span class="count">${m.countries.length}</span></h2>
        <div class="legend"><span><i style="background:var(--s3)"></i>IPs on company / non-cloud networks</span><span><i style="background:var(--s1)"></i>IPs at cloud / CDN</span></div>
        ${m.countries.length ? countries(m.countries) : `<p class="empty">None.</p>`}</section>
      <section class="card" id="sec-brands"><h2>Brands and names<span class="count">${m.brands.length}</span></h2>
        ${m.brands.length ? `<div class="brands">${m.brands.map(b => `<span class="brand-chip" title="${esc(b.reason)} — ${esc(b.sources.join(", "))}">${esc(b.name)}${newBadge(b)}<small>${esc(b.reason)}</small></span>`).join("")}</div>` : `<p class="empty">None found.</p>`}</section>
      <section class="card" id="sec-soc"><h2>Social networks<span class="count">${c.social}</span></h2>
        ${c.social ? `<ul class="social">${Object.entries(m.social).flatMap(([p, l]) => l.map(s => `<li><span class="plat">${esc(PLAT[p] || p)}</span><a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">${esc(s.url.replace(/^https:\/\/(www\.)?/, ""))}</a>${newBadge(s)}<span class="spacer"></span>${srcChips(s.sources)}</li>`)).join("")}</ul>` : `<p class="empty">None found.</p>`}</section>
    </div>
    ${m.stats && m.stats.length ? `<section class="card"><div class="card-h"><h2>Sources in this search<span class="count">${m.stats.length}</span></h2><div class="tools"><a class="small" href="#/sources">all-time ranking →</a></div></div>
      ${table(["Source", "Status", "Found", "Unique", "Breakdown", "Time", "Note"], m.stats.map(s => `<tr><td>${esc(s.name)}</td><td>${st(s.status)}</td>
        <td class="num">${s.items}</td><td class="num">${s.unique_items}</td><td class="small">${Object.entries(s.by_kind || {}).map(([k, v]) => `${esc(k)} ${v}`).join(", ")}</td>
        <td class="num">${(s.seconds || 0).toFixed(1)} s</td><td class="small muted">${esc(s.message || "")}</td></tr>`))}</section>` : ""}
    ${Object.keys(m.facts || {}).length ? `<details class="card"><summary>Supporting evidence (DNS records, registration)</summary>
      ${table(["Type", "Value"], Object.entries(m.facts).flatMap(([k, vs]) => vs.map(v => `<tr><td>${esc(k)}</td><td class="mono small">${esc(v)}</td></tr>`)))}</details>` : ""}
    ${mode !== "all" ? `<details class="card" id="logd"><summary>Search log</summary><div class="log" id="slog">Loading…</div></details>` : ""}
  </div>`;
  $("#runsel").onchange = e => location.hash = e.target.value === "all" ? `#/org/${encodeURIComponent(domain)}/all` : `#/org/${encodeURIComponent(domain)}/run/${e.target.value}`;
  $("#again").onclick = () => go(domain);
  $("#delorg").onclick = async () => {
    if (!confirm(`Delete ${domain} and all ${runs.length} saved search(es)? This cannot be undone.`)) return;
    try { await api("/api/org/delete", { domain }); toast("Deleted"); location.hash = "#/"; } catch (e) { toast(e.message); }
  };
  $$("[data-jump]").forEach(a => a.onclick = ev => { ev.preventDefault(); $("#sec-" + a.dataset.jump)?.scrollIntoView({ behavior: "smooth" }); });
  const flt = () => { const q = $("#sf2").value.toLowerCase(), r = $("#onlyres").checked, n = $("#onlynew").checked;
    $$("#subt tbody tr").forEach(tr => tr.hidden = !(tr.dataset.h.includes(q) && (!r || tr.dataset.r === "1") && (!n || tr.dataset.n === "1"))); };
  ["#sf2", "#onlyres", "#onlynew"].forEach(s => $(s).addEventListener("input", flt));
  const ld = $("#logd");
  if (ld) ld.addEventListener("toggle", async () => {
    if (!ld.open || ld.dataset.ok) return; ld.dataset.ok = 1;
    const ev = await api(`/api/run/${m.run_id}/events`);
    $("#slog").innerHTML = ev.filter(e => e.level !== "debug").map(e => `<div class="${esc(e.level)}"><span class="t">${new Date(e.ts * 1000).toLocaleTimeString()}</span> ${esc(e.msg)}</div>`).join("") || "No log saved.";
  });
}
// ── collection and analysis health ──────────────────────────────────────────────────
function coverageInfo(btn) {
  infoPop(btn, "covpop", "Coverage", `<b>Coverage: the amount of information collected</b>
    <p>A 0–100 score (the <i>collection and analysis health</i>) of how complete the latest search's report is: secondary
      domains, subdomains, external IP blocks, social networks, countries, brands, business segment, main web page and
      organization name. Each item earns points when it was found; finding everything scores 90–100.</p>
    <p><span class="hpill green">≥ 70</span> a lot was found and compiled<br>
      <span class="hpill amber">40–69</span> part of the picture is missing<br>
      <span class="hpill red">&lt; 40</span> almost nothing was collected</p>
    <p class="muted small">Open an organization to see which items are missing. A low score usually means the company has a small
      public footprint, or that free sources were blocked or out of quota during the search.</p>`);
}
// one explanation popup at a time, next to its "i" button; closes on Esc, a click outside, scroll or the button again
let closeInfo = null;
function infoPop(btn, id, label, html) {
  const same = $("#" + id);
  if (closeInfo) closeInfo();
  if (same) return;
  const p = document.createElement("div");
  p.id = id; p.className = "info-pop"; p.setAttribute("role", "dialog"); p.setAttribute("aria-label", label);
  p.innerHTML = html;
  document.body.appendChild(p);
  const r = btn.getBoundingClientRect(), w = Math.min(340, innerWidth - 32);
  p.style.width = w + "px";
  p.style.left = Math.max(16, Math.min(r.right - w / 2, innerWidth - w - 16)) + "px";
  p.style.top = (r.bottom + 8) + "px";
  btn.setAttribute("aria-expanded", "true");
  const events = ["click", "keydown", "scroll", "hashchange"];
  const done = refocus => {
    p.remove(); btn.setAttribute("aria-expanded", "false");
    events.forEach(t => window.removeEventListener(t, close, true));
    closeInfo = null;
    if (refocus) btn.focus();
  };
  const close = ev => {
    if (ev.type === "keydown" && ev.key !== "Escape") return;
    if (ev.type === "click" && (p.contains(ev.target) || btn.contains(ev.target))) return;
    done(ev.type === "keydown");
  };
  events.forEach(t => window.addEventListener(t, close, true));
  closeInfo = () => done(false);
}
function healthBand(n) { return n >= 70 ? "green" : n >= 40 ? "amber" : "red"; }
function healthCard(h) {
  if (!h) return "";
  return `<div class="health ${esc(h.band)}" role="group" aria-label="Collection and analysis health">
    <div class="health-top"><div class="health-score"><b>${h.score}</b><span>/100</span></div>
      <div><div class="health-title">Collection and analysis health</div><div class="health-label">${esc(h.label)}</div></div></div>
    <div class="health-bar" aria-hidden="true"><i style="width:${Math.max(2, h.score)}%"></i></div>
    <ul class="health-items">${h.items.map(i => `<li class="${i.points >= i.max ? "full" : i.points ? "part" : "none"}" title="${esc(i.note)}">
      <span>${esc(i.item)}</span><span class="num">${i.points}/${i.max}</span></li>`).join("")}</ul>
    ${h.sources_total ? `<div class="small muted">${h.sources_ok} of ${h.sources_total} sources answered</div>` : ""}
  </div>`;
}
function table(heads, rows, id) {
  const th = h => typeof h === "string" ? `<th>${esc(h)}</th>`
    : `<th>${esc(h.h)} <button type="button" class="info-btn" data-info="${esc(h.key)}" aria-label="What is ${esc(h.h)}?" aria-expanded="false">i</button></th>`;
  return `<div class="tbl-wrap"><table ${id ? `id="${id}"` : ""}><thead><tr>${heads.map(th).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table></div>`;
}
function netTable(list) {
  return table(["Block", "Type", "Owner / registrant", "ASN", "CC", "IPs", "Why", "Found by"], list.map(b => `<tr>
    <td class="mono">${esc(b.cidr)}${newBadge(b)}${b.more_specific.length ? `<div class="muted small" title="${esc(b.more_specific.join(", "))}">+${b.more_specific.length} more specific</div>` : ""}</td>
    <td><span class="cat ${esc(b.category)}">${esc(CAT[b.category] || b.category)}</span></td><td>${esc(b.org || b.as_name || "?")}${b.netname ? ` <span class="muted small">${esc(b.netname)}</span>` : ""}</td>
    <td class="mono small">${b.asn ? "AS" + esc(b.asn) : ""}</td><td>${esc(b.country)}</td><td class="num">${b.ips}</td><td class="small">${esc(b.why)}</td><td>${srcChips(b.sources)}</td></tr>`));
}
function ipTable(ips) {
  const list = Object.entries(ips || {});
  if (!list.length) return "";
  list.sort((a, b) => (a[1].provider ? 1 : 0) - (b[1].provider ? 1 : 0) || (b[1].hosts || []).length - (a[1].hosts || []).length);
  return `<details><summary class="sub-h" style="cursor:pointer">All resolved IPs (${list.length})</summary>${table(["IP", "Country", "Network", "Provider", "Hosts"],
    list.map(([ip, i]) => `<tr><td class="mono">${esc(ip)}</td><td>${esc(i.country || "")}</td><td class="small">${esc(i.registrant || i.org || i.isp || "")}${i.as_name ? ` <span class="muted">${esc(i.as_name)}</span>` : ""}${i.ptr ? `<div class="muted mono">PTR ${esc(i.ptr)}</div>` : ""}</td>
      <td class="small">${i.provider ? esc(i.provider) : `<span class="cat related">non-cloud</span>`}</td><td class="mono small">${(i.hosts || []).slice(0, 5).map(esc).join(", ")}${(i.hosts || []).length > 5 ? ` +${i.hosts.length - 5}` : ""}</td></tr>`))}</details>`;
}
function countries(list) {
  const max = Math.max(1, ...list.map(c => c.ips_owned + c.ips_hosted));
  return list.map(c => `<div class="country"><span class="cc">${esc(c.cc)}</span><span>${esc(c.name)}${newBadge(c)}</span>
    <div>${c.ips_owned + c.ips_hosted ? `<div class="cbar" title="${c.ips_owned} on company/non-cloud, ${c.ips_hosted} at cloud/CDN"><i class="o" style="width:${100 * c.ips_owned / max}%"></i><i class="h" style="width:${100 * c.ips_hosted / max}%"></i></div>` : ""}
    <div class="why">${c.reasons.map(esc).join(" · ")}</div></div></div>`).join("");
}

// ── sources ────────────────────────────────────────────────────────────────────────
const SRC_INFO = {
  rank: ["#", `<b>Rank</b><p>Position in the all-time ranking, ordered by <i>Score</i>. A source that has not run yet, or was skipped in
    every search (switched off, no API key, nothing pasted), has no rank (–) and is listed at the end.</p>`],
  on: ["On", `<b>On / off</b><p>Whether the source is used. A switched-off source is skipped by the next searches; its history
    and ranking are kept. Switching does not run anything: sources only run inside a search you start.</p>`],
  source: ["Source", `<b>Source</b><p>Name and origin: <i>built-in</i>, <i>custom</i> (added without code) or <i>plugin</i> (a Python
    file). Below it: what the source gives, its cost or limits (free, daily quota, requests per search), whether it needs an API
    key and if that key is set, and a link to the service.</p>`],
  category: ["Category", `<b>Category and phase</b><p>The kind of data the source looks for:</p><p class="small">
    <b>subdomains</b> host names (CT logs, passive DNS, archives) · <b>search</b> search-engine dorks and pasted Google results · <b>dns</b> DNS records and
    zone transfer · <b>domains</b> other domains (TLD sweep) · <b>web</b> the company website · <b>registry</b> RDAP registration ·
    <b>profile</b> Wikidata and Google Knowledge Graph company profile · <b>ip</b> IP ownership, BGP, reverse DNS, reverse IP and Shodan</p>
    <p>The <i>phase</i> says when it runs: <b>discover</b> first, from the primary domain only; <b>ip</b> and <b>ip2</b> later,
    on the IPs the search resolved.</p>`],
  score: ["Score", `<b>Score</b><p>Average results per search the source actually ran: (found + 2 × unique) ÷ searches, leaving
    out searches where it was skipped. Unique findings count triple, because no other source returned them. The bar compares
    it with the best source.</p>`],
  found: ["Found", `<b>Found</b><p>Total findings (host names, domains, IP blocks, accounts…) the source returned in all finished
    searches, including those other sources also found.</p>`],
  unique: ["Unique", `<b>Unique</b><p>Findings that only this source returned. A source with many unique findings is hard to replace,
    even if its total is small.</p>`],
  searches: ["Searches", `<b>Searches</b><p>How many finished (or stopped) searches included this source, skipped ones included.</p>`],
  success: ["Success", `<b>Success rate</b><p>Share of the searches it actually ran in which it answered <i>ok</i>. Blocked, error and
    timeout count as failures; skipped (switched off, no API key, nothing to check) is left out.</p>`],
  avg: ["Avg time", `<b>Average time</b><p>Mean seconds the source took per search, skipped runs left out. In the discover phase each
    source has a 150 s limit; slow sources make the whole search slower.</p>`],
  last: ["Last status", `<b>Last status</b><p>The result in the most recent search:</p><p class="small"><b>ok</b> answered (even with
    0 results) · <b>blocked</b> refused by the service (CAPTCHA, quota, rate limit) · <b>error</b> unexpected failure ·
    <b>timeout</b> no answer in time, results discarded · <b>skipped</b> not run (off, missing key, nothing to check)</p>
    <p>The line below gives the service's message.</p>`],
};
async function viewSources() {
  const d = await api("/api/sources");
  const maxScore = Math.max(1, ...d.sources.map(s => s.ranking?.score || 0));
  app.innerHTML = `
  <section class="card"><div class="card-h"><h2>Sources and ranking<span class="count">${d.sources.length}</span></h2>
    <div class="tools muted small">Ranked by results per search (unique findings count triple). New sources are used by the next search.</div></div>
    ${d.errors.length ? `<div class="err-box">Not loaded: ${d.errors.map(e => `<b>${esc(e.file)}</b> <pre class="mono small">${esc(e.error)}</pre>`).join("")}</div>` : ""}
    ${table([...Object.entries(SRC_INFO).map(([key, [h]]) => ({ h, key })), ""], d.sources.map(s => { const r = s.ranking || {};
      return `<tr><td class="num">${r.rank ?? "–"}</td>
      <td><label class="switch" title="${s.enabled ? "Used in searches" : "Not used"}"><input type="checkbox" data-tog="${esc(s.id)}" ${s.enabled ? "checked" : ""} aria-label="Use ${esc(s.name)}"><span></span></label></td>
      <td><b>${esc(s.name)}</b> <span class="muted small">${esc(s.origin)}${s.file ? " · " + esc(s.file) : ""}</span><div class="small ink2">${esc(s.description)}</div>
        <div class="small muted">${esc(s.cost || "")}${s.needs ? ` · key ${s.key_set ? "set" : "<b>not set</b>"}` : ""}${s.url && s.url.startsWith("http") ? ` · <a href="${esc(s.url)}" target="_blank" rel="noopener noreferrer">site</a>` : ""}</div></td>
      <td>${esc(s.category)}<div class="muted small">phase ${esc(s.phase)}</div></td>
      <td style="min-width:90px">${r.score != null ? `<div class="rank-bar"><i style="width:${100 * r.score / maxScore}%"></i></div><span class="small">${r.score}</span>` : "–"}</td>
      <td class="num">${r.items ?? "–"}</td><td class="num">${r.unique_items ?? "–"}</td><td class="num">${r.runs ?? 0}</td>
      <td class="num">${r.success_rate != null ? r.success_rate + "%" : "–"}</td><td class="num">${r.avg_seconds != null ? r.avg_seconds + " s" : "–"}</td>
      <td>${r.last_status ? st(r.last_status) : ""}<div class="small muted">${esc(r.last_message || "")}</div></td>
      <td>${s.phase === "discover" ? `<button class="btn small" data-test="${esc(s.id)}">Test</button>` : ""}
        ${s.origin === "custom" ? `<button class="btn ghost small" data-delc="${esc(s.id)}">Remove</button>` : ""}
        ${s.origin === "plugin" ? `<button class="btn ghost small" data-delp="${esc(s.file)}">Remove</button>` : ""}</td></tr>`; }))}
  </section>
  <section class="card" id="testbox" hidden></section>
  <div class="cols">
    <section class="card"><h2>Add a source (no code)</h2>
      <p class="small ink2">An HTTP GET to a URL template; Veneto extracts host names under the domain from the answer (or the first group of your regex).
        <code>{domain}</code> is replaced by the primary domain and <code>{label}</code> by its name without the TLD.</p>
      <form id="cf" class="form">
        <label for="c1">Name</label><input id="c1" name="name" type="text" required maxlength="60" placeholder="My subdomain API">
        <label for="c2">URL template</label><div><input id="c2" name="url" type="text" required placeholder="https://api.example.org/subdomains?q={domain}"><div class="help">Must contain {domain} or {label}.</div></div>
        <label for="c3">Returns</label><select id="c3" name="kind"><option value="subdomains">Subdomains / host names</option><option value="domains">Other domains (secondary-domain leads)</option><option value="social">Social network URLs</option></select>
        <label for="c4">Regex (optional)</label><div><input id="c4" name="regex" type="text" placeholder='"hostname":"([^"]+)"'><div class="help">Leave empty to auto-extract host names.</div></div>
        <label for="c5">Headers (optional)</label><textarea id="c5" name="headers" placeholder="Authorization: Bearer …"></textarea>
        <span></span><div><button class="btn primary" type="submit">Add source</button></div>
      </form></section>
    <section class="card"><h2>Install a Python plugin</h2>
      <p class="small ink2">For anything more complex. Plugins live in <code>${esc(d.plugin_dir)}</code> (you can also copy files there). Installed: ${d.plugins.length ? d.plugins.map(p => `<code>${esc(p)}</code>`).join(" ") : "none"}.</p>
      <form id="pf" class="stack">
        <input id="p1" type="text" placeholder="my_source.py" required pattern="[a-z0-9_]{2,40}\\.py" aria-label="File name">
        <textarea id="p2" class="code" spellcheck="false" aria-label="Plugin code">${esc(PLUGIN_EXAMPLE)}</textarea>
        <div class="row"><button class="btn primary" type="submit">Install plugin</button><span class="small muted">Checked and loaded before it is saved. Plugins run with the app's permissions — install only code you trust.</span></div>
      </form></section>
  </div>`;
  $$("[data-info]").forEach(b => b.onclick = ev => { ev.stopPropagation(); const [h, html] = SRC_INFO[b.dataset.info]; infoPop(b, "srcinfo-" + b.dataset.info, h, html); });
  $$("[data-tog]").forEach(i => i.onchange = async () => { await api("/api/sources/toggle", { id: i.dataset.tog, enabled: i.checked }); toast(`${i.checked ? "Enabled" : "Disabled"} for next searches`); });
  $$("[data-delc]").forEach(b => b.onclick = async () => { if (confirm("Remove this source?")) { await api("/api/sources/custom/delete", { id: b.dataset.delc }); viewSources(); } });
  $$("[data-delp]").forEach(b => b.onclick = async () => { if (confirm(`Delete plugin ${b.dataset.delp}?`)) { await api("/api/sources/plugin/delete", { filename: b.dataset.delp }); viewSources(); } });
  $$("[data-test]").forEach(b => b.onclick = () => testSource(b.dataset.test));
  $("#cf").onsubmit = async ev => { ev.preventDefault(); const f = Object.fromEntries(new FormData(ev.target));
    try { await api("/api/sources/custom", f); toast("Source added — it will be used in the next search"); viewSources(); } catch (e) { toast(e.message, 6000); } };
  $("#pf").onsubmit = async ev => { ev.preventDefault();
    try { await api("/api/sources/plugin", { filename: $("#p1").value, code: $("#p2").value }); toast("Plugin installed"); viewSources(); } catch (e) { alert(e.message); } };
}
async function testSource(id) {
  const domain = prompt("Test this source on which domain?", "example.com");
  if (!domain) return;
  const box = $("#testbox"); box.hidden = false;
  box.innerHTML = `<h2>Testing ${esc(id)} on ${esc(domain)}…</h2><p class="muted">Up to 90 s.</p>`;
  box.scrollIntoView({ behavior: "smooth" });
  try {
    const r = await api("/api/sources/test", { id, domain });
    if (r.error) throw new Error(r.error);
    box.innerHTML = `<div class="card-h"><h2>Test: ${esc(id)} on ${esc(domain)}</h2><div class="tools">${st(r.status.status)} <span class="small muted">${esc(r.status.message || "")} · ${r.status.seconds} s</span></div></div>
      ${Object.entries(r.found).map(([k, v]) => `<div class="sub-h">${esc(k)} (${v.length})</div><div class="mono small">${v.map(esc).join(" · ")}</div>`).join("") || `<p class="empty">Nothing found.</p>`}
      ${r.candidates.length ? `<div class="sub-h">Domain leads (${r.candidates.length})</div><div class="mono small">${r.candidates.map(esc).join(" · ")}</div>` : ""}
      <div class="sub-h">Log</div><div class="log">${r.events.map(esc).join("\n")}</div>`;
  } catch (e) { box.innerHTML = `<div class="err-box">${esc(e.message)}</div>`; }
}
const PLUGIN_EXAMPLE = `# Example Veneto plugin. Every @source function gets a ctx object:
#   ctx.domain, ctx.label, ctx.setting(key), ctx.log(msg)
#   ctx.http(url) -> response (.status .ok .text .json()), ctx.json(url), ctx.dig(name, "MX")
#   ctx.host(name)            any host name (subdomain or lead for another domain)
#   ctx.subdomain(name)       ctx.candidate_domain(domain, reason, weight)
#   ctx.social_url(url)       ctx.brand(name, reason)      ctx.netblock("192.0.2.0/24", org="...")
#   raise ctx.Blocked("...") / ctx.Skipped("...") to report why nothing came back
from registry import source


@source(id="my-source", name="My source", category="subdomains",
        description="What it queries", url="https://example.org", cost="free")
def run(ctx):
    r = ctx.http(f"https://example.org/api?domain={ctx.domain}")
    if not r.ok:
        raise ctx.Blocked(f"HTTP {r.status}")
    for host in ctx.hosts_in(r.text):
        ctx.subdomain(host)
`;

// ── settings ───────────────────────────────────────────────────────────────────────
const SETTINGS = [
  ["API keys", [
    ["shodan_api_key", "Shodan API key", "secret", "Used by the Shodan source. The free 'oss' plan works through facet counts (no query credits). /dns/domain needs a membership; a refusal is remembered for 24 h."],
    ["shodan_max_calls", "Shodan calls per search", "number", "Hard cap per search: 1 = host-name facets, 2 = + the company's own organisation, 3 = + /dns/domain (paid plans). 0 turns Shodan off."],
    ["google_kg_key", "Google Knowledge Graph API key", "secret", "Free: in Google Cloud Console create a project, enable the Knowledge Graph Search API and create an API key (restrict it to that API). One request per search answers \"who is this company?\". For Google site: results, paste them on the Search page (Add Google results)."],
    ["otx_api_key", "AlienVault OTX API key", "secret", "Optional; without it OTX often answers HTTP 429."],
    ["urlscan_api_key", "urlscan.io API key", "secret", "Optional; raises the search limits."]]],
  ["Search behaviour", [
    ["search_pages", "Search-engine pages", "number", "How many result pages the Google/Bing/DuckDuckGo dork sources try to read (the brief asks for 5)."],
    ["bruteforce", "DNS brute force", "select:off,small,medium", "small ≈ 240 names, medium ≈ 420 names."],
    ["tld_sweep", "TLD sweep", "bool", "Check brand.<tld> for ~55 TLDs as secondary-domain leads."],
    ["tlds", "TLD list", "text", "Space-separated; empty = built-in list."],
    ["dns_server", "DNS server for dig", "text", "Empty = the container's resolver. Example: 1.1.1.1"]]],
  ["Limits", [
    ["source_timeout", "Source timeout (s)", "number", "A source that has not answered by then is marked timeout and its late results are discarded."],
    ["http_timeout", "HTTP timeout (s)", "number", ""],
    ["concurrency", "Sources in parallel", "number", ""],
    ["max_resolve", "Max host names resolved", "number", ""],
    ["max_ip_enrich", "Max IPs geolocated", "number", "ip-api.com batches of 100."],
    ["max_rdap", "Max RDAP lookups per search", "number", "One per registered block; IPs in a known block reuse it."],
    ["max_internetdb", "Max Shodan InternetDB lookups", "number", ""],
    ["max_reverse_ip", "Max reverse-IP lookups", "number", "Each uses the shared HackerTarget quota (50/day)."],
    ["max_candidates", "Max secondary-domain candidates validated", "number", ""]]],
];
async function viewSettings() {
  const d = await api("/api/settings");
  const v = d.values;
  const field = ([k, label, type, help]) => {
    let input;
    if (type === "bool") input = `<label class="switch"><input type="checkbox" name="${k}" ${v[k] ? "checked" : ""}><span></span></label>`;
    else if (type.startsWith("select:")) input = `<select name="${k}" id="s_${k}">${type.slice(7).split(",").map(o => `<option ${v[k] === o ? "selected" : ""}>${o}</option>`).join("")}</select>`;
    else { const lim = d.limits[k]; input = `<input id="s_${k}" name="${k}" type="${type === "secret" ? "password" : type}" value="${esc(v[k])}" ${lim ? `min="${lim[0]}" max="${lim[1]}"` : ""} autocomplete="off" spellcheck="false">`; }
    return `<label for="s_${k}">${esc(label)}</label><div>${input}${help ? `<div class="help">${esc(help)}${d.defaults[k] !== undefined && d.defaults[k] !== "" ? ` Default: ${esc(String(d.defaults[k]))}.` : ""}</div>` : ""}</div>`;
  };
  app.innerHTML = `<form id="setf" class="stack">${SETTINGS.map(([title, fields]) => `<section class="card"><h2>${esc(title)}</h2><div class="form">${fields.map(field).join("")}</div></section>`).join("")}
    <section class="card"><div class="row"><button class="btn primary" type="submit">Save settings</button><span class="small muted">Applies to the next search. Secrets are stored in data/settings.json (mode 600) and shown masked; leave a masked value as it is to keep it.</span></div>
    <p class="small muted">The sign-in password is changed with <code>docker compose exec -it veneto python3 set_password.py</code>. Sources are switched on and off on the <a href="#/sources">Sources</a> page.</p></section></form>`;
  $("#setf").onsubmit = async ev => {
    ev.preventDefault();
    const body = {};
    SETTINGS.flatMap(s => s[1]).forEach(([k, , type]) => { const el = ev.target.elements[k]; body[k] = type === "bool" ? el.checked : type === "number" ? +el.value : el.value; });
    try { await api("/api/settings", body); toast("Settings saved"); viewSettings(); } catch (e) { toast(e.message); }
  };
}

// ── about ───────────────────────────────────────────────────────────────────────────
const TECH = ["Python 3 · standard library only", "http.server (threaded)", "SQLite (WAL)", "dig / dnsutils", "whois", "RDAP",
  "Certificate Transparency (crt.sh, Cert Spotter)", "Passive DNS (HackerTarget, OTX, Anubis, RapidDNS)", "Wayback CDX", "Common Crawl", "urlscan.io",
  "RIPEstat BGP API", "ip-api.com", "Shodan API (free facet counts) + InternetDB", "Wikidata SPARQL", "Google Knowledge Graph API", "Pasted Google results (no scraping)", "Search-engine dorking", "Hand-written PDF 1.4 writer", "Collection and analysis health score",
  "Vanilla JS SPA", "Look & Feel kit (6 looks)", "PBKDF2 + HMAC sessions", "Strict CSP", "Docker Compose"];
async function viewAbout() {
  const a = await api("/api/about");
  app.innerHTML = `<div class="cols-2">
    <section class="card"><h2>Veneto ${esc(a.version)}</h2>
      <p class="ink2">Passive OSINT discovery for one company, starting from its primary domain only. The output (secondary domains,
        subdomains, external IP blocks, countries, brands, social accounts, main web page, business segment) is meant as the seed list for
        <b>FortiRecon</b>. No ports, vulnerabilities, technologies or certificate details are collected or shown.</p>
      <div class="tech">${TECH.map(t => `<span class="chip">${esc(t)}</span>`).join("")}</div>
      <dl class="org-meta">
        <dt>How it works</dt><dd>Phases: discover (all enabled sources in parallel) → validate secondary-domain candidates (DNS, SOA, MX, redirects,
          registrant, page title) → resolve every host → IP geolocation/ISP → IP ownership (RDAP, BGP, reverse DNS) → correlate (block categories,
          countries, brands, segment). Each finding keeps the list of sources that reported it; that is what the ranking counts.</dd>
        <dt>Collection and analysis health</dt><dd>Every search gets a 0–100 score of how complete its report is. Points per item:
          secondary domains 15, subdomains 15, external IP blocks 15, social networks 15 (Instagram, LinkedIn, X 4 each, others 3),
          countries 10, brands 10, business segment 10, main web page 5, organization name 5.
          <span class="hpill green">≥ 70</span> a lot was found and compiled · <span class="hpill amber">40–69</span> part of the picture
          is missing · <span class="hpill red">&lt; 40</span> almost nothing was collected.</dd>
        <dt>Background work</dt><dd>None. The server is idle until someone presses Search; there is no scheduler.</dd>
        <dt>Backend</dt><dd>Python ${esc(a.python)} · SQLite ${esc(a.sqlite)} · dig ${a.dig ? "available" : "missing (DNS-over-HTTPS fallback)"}</dd>
        <dt>Sources loaded</dt><dd>${a.sources}${a.plugin_errors.length ? ` · <span style="color:var(--critical)">${a.plugin_errors.length} plugin error(s)</span>` : ""}</dd>
        <dt>Database</dt><dd>${(a.db_bytes / 1e6).toFixed(2)} MB in ${esc(a.data_dir)}</dd>
        <dt>Plugins folder</dt><dd class="mono">${esc(a.plugin_dir)}</dd>
        <dt>Up since</dt><dd>${when(a.started)} (${dur(a.uptime)})</dd>
        <dt>Platform</dt><dd class="small">${esc(a.platform)}</dd>
      </dl></section>
    <section class="card"><h2>Release notes</h2><div class="notes">${md(a.release_notes)}</div></section>
  </div>
  <section class="card" style="margin-top:16px"><div class="card-h"><h2>Application log<span class="count">last ${a.log.length} lines of data/veneto.log</span></h2>
    <div class="tools"><input class="filter" id="lf" placeholder="Filter log…" aria-label="Filter log"><button class="btn" id="lr">Reload</button></div></div>
    <div class="log" id="alog">${a.log.map(l => `<div class="${/ ERROR /.test(l) ? "error" : / WARNING /.test(l) ? "warn" : ""}">${esc(l)}</div>`).join("") || "Empty."}</div></section>`;
  const lg = $("#alog"); lg.scrollTop = lg.scrollHeight;
  $("#lr").onclick = viewAbout;
  $("#lf").oninput = e => $$("#alog div").forEach(d => d.hidden = !d.textContent.toLowerCase().includes(e.target.value.toLowerCase()));
}
function md(text) {   // tiny, safe Markdown subset for the release notes
  const out = []; let inList = false;
  for (const raw of (text || "").split("\n")) {
    let l = esc(raw).replace(/\*\*(.+?)\*\*/g, "<b>$1</b>").replace(/`([^`]+)`/g, "<code>$1</code>");
    const m = l.match(/^(#{1,3}) (.*)/), li = l.match(/^\s*[-*] (.*)/);
    if (!li && inList) { out.push("</ul>"); inList = false; }
    if (m) out.push(`<h${m[1].length + 1}>${m[2]}</h${m[1].length + 1}>`);
    else if (li) { if (!inList) { out.push("<ul>"); inList = true; } out.push(`<li>${li[1]}</li>`); }
    else if (l.trim()) out.push(`<p>${l}</p>`);
  }
  if (inList) out.push("</ul>");
  return out.join("");
}

route();
statusTimer = setInterval(() => { if (!document.hidden) refreshBusy(); }, 15000);
