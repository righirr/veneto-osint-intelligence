"""Collection and analysis health: one 0-100 score that says how complete a search's report is.

Every item the report is asked to deliver earns points, and the points add up to 100:

  Secondary domains   15    Subdomains        15    External IP blocks  15
  Social networks     15    Countries         10    Brands              10
  Business segment    10    Main web page      5    Organization name    5

A report that delivers everything scores 90-100. The colour bands are:
  green  >= 70   a lot was found and compiled
  amber  40-69   part of the picture is missing
  red    <  40   almost nothing was collected
"""

BANDS = [(70, "green", "Good", "#1f9d55"), (40, "amber", "Partial", "#e0a100"), (0, "red", "Poor", "#d03b3b")]


def _step(n, steps):
    """steps: [(minimum count, points)] in ascending order; returns the points of the highest step reached."""
    pts = 0
    for need, p in steps:
        if n >= need:
            pts = p
    return pts


def band(score):
    for low, key, label, color in BANDS:
        if score >= low:
            return key, label, color
    return BANDS[-1][1:]


def score(m):
    c = m["counts"]
    items = []

    def add(name, got, of, found, missing):
        items.append({"item": name, "points": got, "max": of, "note": found if got else missing})

    n = c["secondary"]
    add("Secondary domains", _step(n, [(1, 8), (3, 12), (6, 15)]), 15,
        f"{n} confirmed", "none confirmed" + (f" ({c['leads']} low-confidence leads)" if c.get("leads") else ""))
    n = c["subdomains"]
    add("Subdomains", _step(n, [(1, 5), (5, 10), (20, 15)]), 15, f"{n} found", "none found")
    n = c["netblocks"]
    ctx = len(m.get("netblocks_context", []))
    pts = _step(n, [(1, 12), (2, 15)]) or (6 if ctx else 0)
    add("External IP blocks", pts, 15,
        f"{n} company/related block(s)" if n else f"only third-party networks ({ctx}) host the assets",
        "no IP block identified")
    plats = set(m.get("social", {}))
    pts = min(15, sum(4 for p in ("instagram", "linkedin", "x") if p in plats) + (3 if plats - {"instagram", "linkedin", "x"} else 0))
    miss = [lbl for p, lbl in (("instagram", "Instagram"), ("linkedin", "LinkedIn"), ("x", "X")) if p not in plats]
    add("Social networks", pts, 15, f"{c['social']} account(s)" + (f"; missing {', '.join(miss)}" if miss else ""), "no account found")
    n = c["countries"]
    add("Countries", _step(n, [(1, 7), (2, 10)]), 10, f"{n} countr{'y' if n == 1 else 'ies'}", "no country identified")
    n = c["brands"]
    add("Brands", _step(n, [(1, 6), (3, 10)]), 10, f"{n} found", "none found")
    seg = m.get("segment")
    pts = {"high": 10, "medium": 7, "low": 4}.get((seg or {}).get("confidence"), 0)
    add("Business segment", pts, 10, f"{seg['label']} ({seg.get('confidence')} confidence)" if seg else "", "not determined")
    add("Main web page", 5 if m.get("website_ok") else 0, 5, m.get("website", ""), "not reached; only the default URL is shown")
    add("Organization name", 5 if m.get("org_names") else 0, 5, (m.get("org_names") or [""])[0], "not identified")

    total = sum(i["points"] for i in items)
    key, label, color = band(total)
    stats = m.get("stats") or []
    answered = sum(1 for s in stats if s.get("status") == "ok")
    return {"score": total, "band": key, "label": label, "color": color, "items": items,
            "sources_ok": answered, "sources_total": len(stats),
            "missing": [i["item"] for i in items if i["points"] < i["max"] / 2]}
