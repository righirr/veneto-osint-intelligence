"""Turns stored findings into the seed report: one model used by the GUI, the TXT export and the
PDF export, so all three always say the same thing."""
import re
import time

import health
import pdf
from countries import COUNTRY_NAMES

BRAND_JUNK = re.compile(r"direitos|rights|reserved|reservados|desenvolvido|developed|powered|cookies?|política|privacy|"
                        r"todos os|all right|login|entrar|menu|search|buscar|copyright|^home$|^início$|^inicio$", re.I)
PLATFORM_ORDER = ["instagram", "linkedin", "x", "facebook", "youtube", "tiktok"]
PLATFORM_LABEL = {"instagram": "Instagram", "linkedin": "LinkedIn", "x": "X (Twitter)", "facebook": "Facebook",
                  "youtube": "YouTube", "tiktok": "TikTok"}
CAT_LABEL = {"owned": "Company-registered", "related": "Related / assigned (non-cloud)",
             "isp": "ISP address pool", "provider": "Cloud / CDN / hosting"}


def _ipkey(cidr):
    import ipaddress
    n = ipaddress.ip_network(cidr)
    return (n.version, int(n.network_address))


def model(org, run, findings, ips=None, stats=None):
    by = {}
    for f in findings:
        by.setdefault(f["kind"], []).append(f)
    domain = org["domain"]
    m = {"domain": domain, "run_id": run.get("id") if run else None,
         "started": run.get("started") if run else None, "seconds": run.get("seconds") if run else None,
         "status": run.get("status") if run else None, "profile": (run or {}).get("profile", {})}
    # organisation names (longest first, deduplicated)
    names = []
    for f in sorted(by.get("org", []), key=lambda f: (-len(f["sources"]), -len(f["value"]))):
        if f["value"].lower() not in [n.lower() for n in names] and not BRAND_JUNK.search(f["value"]):
            names.append(f["value"])
    m["org_names"] = names[:6]
    ws = by.get("website", [])
    ws.sort(key=lambda f: (0 if f["data"].get("status") else 1 if f["data"].get("via") else 2))
    m["website"] = ws[0]["value"] if ws else f"https://{domain}/"
    m["website_note"] = (ws[0]["data"].get("via") or ws[0]["data"].get("note") or "") if ws else ""
    m["website_ok"] = bool(ws) and "not reachable" not in (ws[0]["data"].get("note") or "")
    seg = by.get("segment", [])
    m["segment"] = ({"label": seg[0]["value"], **seg[0]["data"]} if seg else None)
    doms = [{"domain": f["value"], "confidence": f["data"].get("confidence", "low"), "score": f["data"].get("score", 0),
             "why": f["data"].get("why", []), "sources": f["sources"], "is_new": f.get("is_new", False)}
            for f in by.get("domain", [])]
    doms.sort(key=lambda d: (-d["score"], d["domain"]))
    m["secondary"] = [d for d in doms if d["confidence"] in ("high", "medium")]
    m["leads"] = [d for d in doms if d["confidence"] == "low"]
    subs, sec_hosts = [], []
    for f in by.get("subdomain", []):
        row = {"host": f["value"], "ips": f["data"].get("ips"), "sources": f["sources"], "is_new": f.get("is_new", False),
               "wildcard": f["data"].get("wildcard", False), "parent": f["data"].get("parent")}
        (sec_hosts if row["parent"] else subs).append(row)
    keyf = lambda r: tuple(reversed(r["host"].split(".")))
    m["subdomains"] = sorted(subs, key=keyf)
    m["secondary_hosts"] = sorted(sec_hosts, key=keyf)
    blocks = []
    for f in by.get("netblock", []):
        d = f["data"]
        blocks.append({"cidr": f["value"], "category": d.get("category", "isp"), "why": d.get("why", ""),
                       "org": d.get("org") or "", "asn": d.get("asn") or "", "as_name": d.get("as_name") or "",
                       "country": d.get("country") or "", "netname": d.get("netname") or "", "ips": d.get("ips", 0),
                       "evidence": d.get("evidence", []), "more_specific": d.get("more_specific", []),
                       "sources": f["sources"], "is_new": f.get("is_new", False)})
    blocks.sort(key=lambda b: _ipkey(b["cidr"]))
    order = {"owned": 0, "related": 1, "isp": 2, "provider": 3}
    m["netblocks_seed"] = sorted([b for b in blocks if b["category"] in ("owned", "related")], key=lambda b: order[b["category"]])
    m["netblocks_context"] = sorted([b for b in blocks if b["category"] in ("isp", "provider")], key=lambda b: order[b["category"]])
    cs = []
    for f in by.get("country", []):
        d = f["data"]
        cs.append({"cc": f["value"], "name": d.get("name") or COUNTRY_NAMES.get(f["value"], f["value"]),
                   "ips_owned": d.get("ips_owned", 0), "ips_hosted": d.get("ips_hosted", 0),
                   "reasons": d.get("reasons", []), "sources": f["sources"], "is_new": f.get("is_new", False)})
    cs.sort(key=lambda c: (-(c["ips_owned"] * 3 + c["ips_hosted"] + 2 * len([r for r in c["reasons"] if "IP" not in r])), c["name"]))
    m["countries"] = cs
    brands, seen = [], set()
    for f in sorted(by.get("brand", []), key=lambda f: (-len(f["sources"]), len(f["value"]))):
        v = f["value"].strip()
        k = re.sub(r"[^a-z0-9]", "", v.lower())
        if not k or len(k) < 2 or k in seen or BRAND_JUNK.search(v) or re.search(r'[<>"=]', v) or k == re.sub(r"[^a-z0-9]", "", domain.lower()):
            continue
        seen.add(k)
        brands.append({"name": v, "reason": f["data"].get("reason", ""), "sources": f["sources"], "is_new": f.get("is_new", False)})
    m["brands"] = brands
    social = {}
    for f in by.get("social", []):
        p = f["data"].get("platform", "other")
        social.setdefault(p, []).append({"url": f["value"], "handle": f["data"].get("handle", ""), "sources": f["sources"],
                                          "is_new": f.get("is_new", False)})
    for p in social:
        social[p].sort(key=lambda s: (-len(s["sources"]), s["url"]))
    m["social"] = {p: social[p] for p in sorted(social, key=lambda p: PLATFORM_ORDER.index(p) if p in PLATFORM_ORDER else 99)}
    facts = {}
    for k, lst in by.items():
        if k.startswith("fact:"):
            facts[k[5:]] = sorted(f["value"] for f in lst)
    m["facts"] = facts
    m["stats"] = stats or []
    m["counts"] = counts(m)
    m["health"] = health.score(m)
    m["counts"]["health"] = m["health"]["score"]
    return m


def counts(m):
    return {"secondary": len(m["secondary"]), "subdomains": len(m["subdomains"]) + len(m["secondary_hosts"]),
            "netblocks": len(m["netblocks_seed"]), "countries": len(m["countries"]), "brands": len(m["brands"]),
            "social": sum(len(v) for v in m["social"].values()), "leads": len(m["leads"])}


def _when(ts):
    return time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "-"


def txt(m, version):
    L = []
    w = L.append
    title = m["org_names"][0] if m["org_names"] else m["domain"]
    w("VENETO - OSINT seed report")
    w("=" * 72)
    w(f"Organization     : {title}")
    if len(m["org_names"]) > 1:
        w(f"Also known as    : {'; '.join(m['org_names'][1:])}")
    w(f"Primary domain   : {m['domain']}")
    h = m["health"]
    w(f"Collection and analysis health : {h['score']}/100  [{h['band'].upper()} - {h['label']}]")
    w(f"Main web page    : {m['website']}" + (f"  ({m['website_note']})" if m["website_note"] else ""))
    if m["segment"]:
        s = m["segment"]
        w(f"Business segment : {s['label']}  (confidence {s.get('confidence', '?')}; {s.get('method', '')})")
    else:
        w("Business segment : not determined")
    w(f"Countries        : {', '.join(c['name'] for c in m['countries']) or '-'}")
    w(f"Search           : #{m['run_id']} on {_when(m['started'])}, {m['seconds'] or 0:.0f} s, status {m['status']}")
    w(f"Generated by     : Veneto {version} on {_when(time.time())}")
    w("")

    def section(name, n):
        w("")
        w(f"## {name} ({n})")
        w("-" * 72)

    section("COLLECTION AND ANALYSIS HEALTH", f"{h['score']}/100")
    for i in h["items"]:
        w(f"{i['item']:<20} {i['points']:>2}/{i['max']:<3} {i['note']}")
    if h["sources_total"]:
        w(f"Sources that answered: {h['sources_ok']} of {h['sources_total']}")
    w("Bands: green >= 70 (a lot compiled), amber 40-69 (partial), red < 40 (almost nothing collected)")
    section("SECONDARY DOMAINS", len(m["secondary"]))
    for d in m["secondary"]:
        w(f"{d['domain']:<40} confidence {d['confidence']}")
    if not m["secondary"]:
        w("(none confirmed - see 'Domain leads to review' at the end)")
    section("SUBDOMAINS", len(m["subdomains"]))
    for s in m["subdomains"]:
        w(s["host"])
    if m["secondary_hosts"]:
        section("HOSTS UNDER SECONDARY DOMAINS", len(m["secondary_hosts"]))
        for s in m["secondary_hosts"]:
            w(s["host"])
    section("EXTERNAL IP BLOCKS (company / related networks)", len(m["netblocks_seed"]))
    for b in m["netblocks_seed"]:
        owner = b["org"] or b["as_name"] or "?"
        asn = f"AS{b['asn']}" if b["asn"] else ""
        w(f"{b['cidr']:<20} {CAT_LABEL[b['category']]:<32} {asn:<9} {b['country']:<3} {owner}")
    if not m["netblocks_seed"]:
        w("(none - every discovered IP is on cloud/CDN/hosting or ISP networks)")
    if m["netblocks_context"]:
        section("THIRD-PARTY NETWORKS HOSTING COMPANY ASSETS (context, not company-owned)", len(m["netblocks_context"]))
        for b in m["netblocks_context"]:
            owner = b["org"] or b["as_name"] or "?"
            w(f"{b['cidr']:<20} {CAT_LABEL[b['category']]:<24} {owner}")
    section("COUNTRIES WITH ASSETS", len(m["countries"]))
    for c in m["countries"]:
        w(f"{c['cc']}  {c['name']:<24} " + "; ".join(c["reasons"]))
    section("BRANDS", len(m["brands"]))
    for b in m["brands"]:
        w(b["name"])
    section("SOCIAL NETWORKS", sum(len(v) for v in m["social"].values()))
    for p, lst in m["social"].items():
        for s in lst:
            w(f"{PLATFORM_LABEL.get(p, p):<12} {s['url']}")
    if m["leads"]:
        section("DOMAIN LEADS TO REVIEW (low confidence - not confirmed as the company's)", len(m["leads"]))
        for d in m["leads"]:
            w(f"{d['domain']:<40} " + "; ".join(d["why"])[:90])
    if m["stats"]:
        section("SOURCES USED IN THIS SEARCH", len(m["stats"]))
        for s in m["stats"]:
            w(f"{s['name'][:38]:<40} {s['status']:<8} {s['items']:>5} found  {s['unique_items']:>4} unique")
    w("")
    return "\n".join(L) + "\n"


def build_pdf(m, version):
    title = m["org_names"][0] if m["org_names"] else m["domain"]
    doc = pdf.Doc(title=f"Veneto OSINT seed report - {m['domain']}",
                  footer=f"Veneto {version} - passive OSINT - search #{m['run_id']} - {_when(m['started'])}")
    doc.banner(title[:60], f"OSINT seed report for {m['domain']}",
               f"Search #{m['run_id']} on {_when(m['started'])}  |  {m['seconds'] or 0:.0f} s  |  generated {_when(time.time())}")
    c = m["counts"]
    h = m["health"]
    # collection and analysis health, first thing under the banner
    top = doc.y + 6
    doc.rect(doc.margin, top - 58, doc.cw, 62, "#f6f8fb")
    doc.rect(doc.margin, top - 58, 6, 62, h["color"])
    doc.rect(doc.margin + 18, top - 48, 74, 42, h["color"])
    sc = str(h["score"])
    doc.text(doc.margin + 55 - pdf.width(sc, "F2", 22) / 2, top - 32, sc, "F2", 22, "#ffffff")
    doc.text(doc.margin + 55 - pdf.width("/ 100", "F1", 7.5) / 2, top - 43, "/ 100", "F1", 7.5, "#ffffff")
    doc.text(doc.margin + 106, top - 18, "Collection and analysis health", "F2", 12, "#14213d")
    doc.text(doc.margin + 106, top - 33, f"{h['label']} ({h['band']})  |  primary domain {m['domain']}", "F1", 9.5, h["color"])
    weak = "; ".join(f"{i['item']} {i['points']}/{i['max']}" for i in h["items"] if i["points"] < i["max"])
    doc.text(doc.margin + 106, top - 47, ("Gaps: " + weak if weak else "Every report item was found.")[:120], "F1", 7.6, "#555555")
    doc.y = top - 84
    # KPI strip
    kpis = [("Secondary domains", c["secondary"]), ("Subdomains", c["subdomains"]), ("IP blocks", c["netblocks"]),
            ("Countries", c["countries"]), ("Brands", c["brands"]), ("Social", c["social"])]
    bw = doc.cw / len(kpis)
    for i, (k, v) in enumerate(kpis):
        x = doc.margin + i * bw
        doc.rect(x + 2, doc.y - 30, bw - 4, 40, "#f1f4f9")
        doc.text(x + 10, doc.y - 4, str(v), "F2", 16, "#14213d")
        doc.text(x + 10, doc.y - 22, k, "F1", 7.8, "#555555")
    doc.y -= 52
    doc.heading("Organization")
    doc.kv("Name", title)
    if len(m["org_names"]) > 1:
        doc.kv("Also known as", "; ".join(m["org_names"][1:]))
    doc.kv("Primary domain", m["domain"])
    doc.kv("Main web page", m["website"] + (f"  ({m['website_note']})" if m["website_note"] else ""))
    if m["segment"]:
        s = m["segment"]
        doc.kv("Business segment", f"{s['label']} (confidence {s.get('confidence')}; {s.get('method', '')})")
    else:
        doc.kv("Business segment", "not determined")
    desc = (m["profile"] or {}).get("description") or (m["profile"] or {}).get("wikidata_description")
    if desc:
        doc.kv("Description", desc[:400])
    doc.heading("Collection and analysis health", f"{h['score']}/100")
    doc.table(["Report item", "Points", "Result"], [(i["item"], f"{i['points']} / {i['max']}", i["note"]) for i in h["items"]],
              [0.26, 0.12, 0.62])
    doc.para(f"Green >= 70: a lot was found and compiled. Amber 40-69: part of the picture is missing. Red < 40: almost nothing "
             f"was collected." + (f" Sources that answered: {h['sources_ok']} of {h['sources_total']}." if h["sources_total"] else ""),
             size=8, color="#666666")
    doc.heading("Secondary domains", len(m["secondary"]))
    if m["secondary"]:
        doc.table(["Domain", "Confidence", "Evidence"],
                  [(d["domain"], d["confidence"], "; ".join(x.split(" (+")[0] for x in d["why"])[:260]) for d in m["secondary"]],
                  [0.3, 0.12, 0.58])
    else:
        doc.para("None confirmed. Low-confidence leads are listed at the end of the report.", color="#666666")
    doc.heading("Subdomains", len(m["subdomains"]))
    doc.columns([s["host"] for s in m["subdomains"]], cols=2 if max([len(s["host"]) for s in m["subdomains"]] or [0]) > 38 else 3)
    if m["secondary_hosts"]:
        doc.sub(f"Hosts under secondary domains ({len(m['secondary_hosts'])})")
        doc.columns([s["host"] for s in m["secondary_hosts"]], cols=2)
    doc.heading("External IP blocks", len(m["netblocks_seed"]))
    if m["netblocks_seed"]:
        doc.table(["Block", "Type", "Owner / registrant", "ASN", "CC", "Why"],
                  [(b["cidr"], CAT_LABEL[b["category"]], b["org"] or b["as_name"], f"AS{b['asn']}" if b["asn"] else "",
                    b["country"], b["why"]) for b in m["netblocks_seed"]], [0.17, 0.16, 0.25, 0.09, 0.05, 0.28])
    else:
        doc.para("No company-registered or related block: every discovered IP is on cloud/CDN/hosting or ISP networks.", color="#666666")
    if m["netblocks_context"]:
        doc.sub(f"Third-party networks hosting company assets ({len(m['netblocks_context'])}) - context, not company-owned")
        doc.table(["Block", "Type", "Operator", "IPs"],
                  [(b["cidr"], CAT_LABEL[b["category"]], b["org"] or b["as_name"], b["ips"]) for b in m["netblocks_context"]],
                  [0.22, 0.22, 0.46, 0.1])
    doc.heading("Countries with assets", len(m["countries"]))
    doc.table(["Country", "Evidence"], [(f"{c['name']} ({c['cc']})", "; ".join(c["reasons"])) for c in m["countries"]], [0.28, 0.72])
    doc.heading("Brands", len(m["brands"]))
    doc.table(["Brand / name", "Where it was found"], [(b["name"], b["reason"]) for b in m["brands"]], [0.5, 0.5]) if m["brands"] \
        else doc.para("None found.", color="#666666")
    doc.heading("Social networks", sum(len(v) for v in m["social"].values()))
    rows = [(PLATFORM_LABEL.get(p, p), s["url"]) for p, lst in m["social"].items() for s in lst]
    doc.table(["Network", "Account"], rows, [0.2, 0.8]) if rows else doc.para("None found.", color="#666666")
    if m["leads"]:
        doc.heading("Domain leads to review", len(m["leads"]))
        doc.para("Low confidence: found by a single weak signal (TLD sweep, reverse IP ...). Not confirmed as the company's.",
                 size=8.5, color="#666666")
        doc.table(["Domain", "Signals"], [(d["domain"], "; ".join(d["why"])) for d in m["leads"]], [0.3, 0.7], size=7.8)
    if m["stats"]:
        doc.heading("Sources used in this search", len(m["stats"]))
        doc.table(["Source", "Status", "Found", "Unique", "Time"],
                  [(s["name"], s["status"], s["items"], s["unique_items"], f"{s['seconds'] or 0:.1f} s") for s in m["stats"]],
                  [0.46, 0.14, 0.13, 0.13, 0.14], size=7.8)
    return doc.bytes()
