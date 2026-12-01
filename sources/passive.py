"""Passive DNS and web-archive datasets that list host names seen under a domain."""
import json
import re

import net
from registry import source


@source(id="hackertarget", name="HackerTarget host search", category="subdomains",
        description="HackerTarget's passive host search (DNS data sets): host,IP pairs under the domain.",
        url="https://hackertarget.com/find-dns-host-records/", cost="free, no key: 50 queries/day per IP")
def hackertarget(ctx):
    r = ctx.http(f"https://api.hackertarget.com/hostsearch/?q={ctx.domain}", browser=False)
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    t = r.text.strip()
    if "API count exceeded" in t or "increase quota" in t.lower():
        raise ctx.Blocked("daily free quota used up (50/day)")
    if t.startswith("error"):
        raise RuntimeError(t[:120])
    for line in t.splitlines():
        host = line.split(",")[0]
        ctx.host(host)


@source(id="otx", name="AlienVault OTX passive DNS", category="subdomains",
        description="AT&T AlienVault Open Threat Exchange passive DNS for the domain (optional free API key in Settings).",
        url="https://otx.alienvault.com/", cost="free; without a key it is often rate limited")
def otx(ctx):
    key = ctx.setting("otx_api_key")
    headers = {"X-OTX-API-KEY": key} if key else {}
    j = ctx.json(f"https://otx.alienvault.com/api/v1/indicators/domain/{ctx.domain}/passive_dns", headers=headers,
                 browser=False, timeout=40)
    for row in j.get("passive_dns", []):
        ctx.host(row.get("hostname", ""))


@source(id="urlscan", name="urlscan.io search", category="subdomains",
        description="Public urlscan.io scans whose page or links were on the domain (optional API key in Settings).",
        url="https://urlscan.io/docs/search/", cost="free; public search without a key is limited")
def urlscan(ctx):
    key = ctx.setting("urlscan_api_key")
    headers = {"API-Key": key} if key else {}
    j = ctx.json(f"https://urlscan.io/api/v1/search/?q=domain:{ctx.domain}&size=1000", headers=headers, browser=False)
    for res in j.get("results", []):
        for k in ("page", "task"):
            d = (res.get(k) or {}).get("domain") or ""
            ctx.host(d) if net.under(net.clean_host(d), ctx.domain) else None
        for h in ctx.hosts_in(json.dumps(res)):
            ctx.subdomain(h)


@source(id="anubis", name="Anubis-DB (jldc.me)", category="subdomains",
        description="Anubis subdomain database (aggregated from scans and passive sources).",
        url="https://jldc.me/anubis/", cost="free, no key")
def anubis(ctx):
    r = ctx.http(f"https://jldc.me/anubis/subdomains/{ctx.domain}", browser=False)
    if r.status in (403, 429, 503):
        raise ctx.Blocked(f"HTTP {r.status} (Cloudflare challenge)")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    for h in r.json() or []:
        ctx.host(h)


@source(id="rapiddns", name="RapidDNS", category="subdomains",
        description="RapidDNS.io subdomain listing (HTML table of names seen in DNS data).",
        url="https://rapiddns.io/", cost="free, no key")
def rapiddns(ctx):
    r = ctx.http(f"https://rapiddns.io/subdomain/{ctx.domain}?full=1")
    if r.status in (403, 429):
        raise ctx.Blocked(f"HTTP {r.status}")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    for h in ctx.hosts_in(r.text):
        ctx.subdomain(h)


@source(id="wayback", name="Wayback Machine (CDX)", category="subdomains",
        description="Internet Archive CDX index: every archived URL under *.domain, reduced to host names.",
        url="https://web.archive.org/", cost="free, no key; can be slow")
def wayback(ctx):
    r = ctx.http(f"https://web.archive.org/cdx/search/cdx?url=*.{ctx.domain}&fl=original&collapse=urlkey&limit=50000",
                 timeout=90, browser=False)
    if r.status in (429, 503):
        raise ctx.Blocked(f"HTTP {r.status}")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    n = 0
    for line in r.text.splitlines():
        m = re.match(r"^[a-z]+://([^/:?#]+)", line.strip(), re.I)
        if m:
            n += 1
            ctx.host(m.group(1))
    ctx.log(f"{n} archived URLs")


@source(id="commoncrawl", name="Common Crawl index", category="subdomains",
        description="The latest Common Crawl URL index, queried for *.domain and reduced to host names.",
        url="https://index.commoncrawl.org/", cost="free, no key; slow")
def commoncrawl(ctx):
    info = ctx.json("https://index.commoncrawl.org/collinfo.json", browser=False, timeout=30)
    if not info:
        raise RuntimeError("no Common Crawl index list")
    api = info[0]["cdx-api"]
    r = ctx.http(f"{api}?url=*.{ctx.domain}&output=json&fl=url&limit=20000", timeout=90, browser=False)
    if r.status == 404:
        ctx.log(f"no captures in {info[0]['id']}")
        return
    if r.status in (429, 503):
        raise ctx.Blocked(f"HTTP {r.status}")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    for line in r.text.splitlines():
        m = re.search(r'"url":\s*"[a-z]+://([^/:?#"]+)', line)
        if m:
            ctx.host(m.group(1))
