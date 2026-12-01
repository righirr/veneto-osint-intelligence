"""Registration data: RDAP (the JSON successor of WHOIS) for the domain, and Wikidata for the
organisation behind the official website (industry, country, social accounts, brands)."""
import json
import re
import urllib.parse

import net
from engine import rdap_registrant, vcard
from registry import source


@source(id="rdap-domain", name="RDAP / WHOIS (domain)", category="registry",
        description="Registration data of the domain through rdap.org (registrar, registrant organisation and country "
                    "when not redacted, name servers, dates). Falls back to the whois command.",
        url="https://rdap.org/", cost="free, no key")
def rdap_domain(ctx):
    r = ctx.http(f"https://rdap.org/domain/{ctx.domain}", browser=False)
    if r.status == 404:
        ctx.log("no RDAP service for this TLD")
        return
    if r.status == 429:
        raise ctx.Blocked("rate limited")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    j = r.json()
    for e in j.get("entities", []) or []:
        roles = e.get("roles") or []
        v = vcard(e)
        if "registrar" in roles and v.get("fn"):
            ctx.fact("registrar", v["fn"])
        if "registrant" in roles:
            org = v.get("org") or v.get("fn") or ""
            if org:
                ctx.fact("registrant", org)
                ctx.profile("registrant_org", org)
                if not re.search(r"redact|privacy|proxy|protect|whois|domains by|withheld|not disclosed", org, re.I):
                    ctx.org_name(org, "domain registrant (RDAP)")
            cc = v.get("country", "")
            if len(cc) == 2:
                ctx.country(cc, "domain registrant country (RDAP)")
        for sub in e.get("entities", []) or []:
            if "registrant" in (sub.get("roles") or []):
                sv = vcard(sub)
                if sv.get("org"):
                    ctx.profile("registrant_org", sv["org"])
    for ev in j.get("events", []) or []:
        if ev.get("eventAction") in ("registration", "expiration"):
            ctx.fact(ev["eventAction"], ev.get("eventDate", "")[:10])
    for ns in j.get("nameservers", []) or []:
        if ns.get("ldhName"):
            ctx.fact("ns_registry", ns["ldhName"].lower())


WD_PROPS = """
SELECT ?item ?itemLabel ?itemDescription ?industryLabel ?countryLabel ?ccode ?hqLabel ?insta ?li ?tw ?fb ?yt ?site ?ownsLabel ?brandLabel ?subLabel ?parentLabel WHERE {
  VALUES ?w { %s }
  ?item wdt:P856 ?w .
  OPTIONAL { ?item wdt:P452 ?industry }
  OPTIONAL { ?item wdt:P17 ?country . OPTIONAL { ?country wdt:P297 ?ccode } }
  OPTIONAL { ?item wdt:P159 ?hq }
  OPTIONAL { ?item wdt:P2003 ?insta }
  OPTIONAL { ?item wdt:P4264 ?li }
  OPTIONAL { ?item wdt:P2002 ?tw }
  OPTIONAL { ?item wdt:P2013 ?fb }
  OPTIONAL { ?item wdt:P2397 ?yt }
  OPTIONAL { ?item wdt:P856 ?site }
  OPTIONAL { ?item wdt:P1830 ?owns }
  OPTIONAL { ?item wdt:P1716 ?brand }
  OPTIONAL { ?item wdt:P355 ?sub }
  OPTIONAL { ?item wdt:P749 ?parent }
  SERVICE wikibase:label { bd:serviceParam wikibase:language "en,pt,es,fr,de" }
} LIMIT 400"""


@source(id="wikidata", name="Wikidata", category="profile",
        description="Finds the Wikidata item whose official website is the domain: name, industry (business segment), "
                    "country, headquarters, Instagram/LinkedIn/X/Facebook/YouTube ids, other official websites, brands and subsidiaries.",
        url="https://query.wikidata.org/", cost="free, no key")
def wikidata(ctx):
    d = ctx.domain
    uris = []
    for scheme in ("https", "http"):
        for host in (d, "www." + d):
            for tail in ("/", ""):
                uris.append(f"<{scheme}://{host}{tail}>")
    q = WD_PROPS % " ".join(uris)
    r = ctx.http("https://query.wikidata.org/sparql?format=json&query=" + urllib.parse.quote(q), browser=False,
                 headers={"Accept": "application/sparql-results+json"}, timeout=45)
    if r.status == 429:
        raise ctx.Blocked("rate limited")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    rows = r.json().get("results", {}).get("bindings", [])
    if not rows:
        ctx.log("no Wikidata item has this domain as its official website")
        return
    val = lambda row, k: row.get(k, {}).get("value", "")
    items = {val(x, "item") for x in rows}
    ctx.log(f"{len(items)} Wikidata item(s): " + ", ".join(sorted({val(x, 'itemLabel') for x in rows})[:4]))
    seen = set()
    for row in rows:
        def once(k):
            v = val(row, k)
            if v and (k, v) not in seen:
                seen.add((k, v))
                return v
            return ""
        if v := once("itemLabel"):
            if not re.match(r"^Q\d+$", v):
                ctx.org_name(v, "Wikidata label")
                ctx.brand(v, "Wikidata label")
        if v := once("itemDescription"):
            ctx.profile("wikidata_description", v)
        if v := once("industryLabel"):
            if not re.match(r"^Q\d+$", v):
                ctx.segment_hint(v, "Wikidata industry (P452)", 5)
        if v := once("ccode"):
            ctx.country(v, "Wikidata country (P17)")
        if v := once("hqLabel"):
            ctx.profile("headquarters", v)
        if v := once("insta"):
            ctx.social("instagram", f"https://www.instagram.com/{v}", v)
        if v := once("li"):
            ctx.social("linkedin", f"https://www.linkedin.com/company/{v}", v)
        if v := once("tw"):
            ctx.social("x", f"https://x.com/{v}", v)
        if v := once("fb"):
            ctx.social("facebook", f"https://www.facebook.com/{v}", v)
        if v := once("yt"):
            ctx.social("youtube", f"https://www.youtube.com/channel/{v}", v)
        if v := once("site"):
            h = net.clean_host(v)
            reg = net.registrable(h)
            if reg != d and net.valid_host(reg):
                ctx.candidate_domain(reg, "another official website in Wikidata (P856)", 4, host=h)
        for k, why in (("ownsLabel", "owned by the company (Wikidata P1830)"), ("brandLabel", "brand (Wikidata P1716)"),
                       ("subLabel", "subsidiary (Wikidata P355)")):
            if v := once(k):
                if not re.match(r"^Q\d+$", v):
                    ctx.brand(v, why)
        if v := once("parentLabel"):
            ctx.profile("parent_org", v)
