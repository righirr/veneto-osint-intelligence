"""IP intelligence: who operates each discovered IP, which registered block / BGP prefix it
belongs to, where it is, and other names hosted on the company's own IPs.

phase "ip"  : ip-api.com batch geolocation + ISP/ASN for every IP (marks cloud/CDN providers)
phase "ip2" : RDAP per IP (registered block + registrant), RIPEstat (BGP prefix, origin ASN,
              ASN expansion for company-owned ASNs), reverse DNS, Shodan InternetDB host
              names, HackerTarget reverse IP. These only look at non-provider IPs.
"""
import ipaddress
import json
import re
import time

import net
from engine import vcard
from registry import source


def _non_provider(ctx, limit=None):
    ips = [ip for ip, i in ctx.ips.items() if not i.get("provider")]
    # most-referenced first (an IP used by many company hosts says more)
    ips.sort(key=lambda ip: -len(ctx.ips[ip].get("hosts", ())))
    return ips[:limit] if limit else ips


@source(id="ip-api", name="ip-api.com (geo + ISP)", category="ip", phase="ip",
        description="Batch geolocation of every discovered IP: country, ISP, organisation and ASN. Marks IPs on cloud/CDN/hosting providers.",
        url="https://ip-api.com/docs/api:batch", cost="free, no key: 15 batches (1,500 IPs) per minute")
def ip_api(ctx):
    ips = sorted(ctx.ips)[: int(ctx.setting("max_ip_enrich", 400))]
    if not ips:
        raise ctx.Skipped("no IPs to look up")
    for i in range(0, len(ips), 100):
        chunk = ips[i:i + 100]
        r = ctx.http("http://ip-api.com/batch?fields=status,query,country,countryCode,isp,org,as,asname,hosting",
                     data=chunk, method="POST", browser=False)
        if r.status == 429:
            raise ctx.Blocked("rate limited (15 batches/minute)")
        if not r.ok:
            raise RuntimeError(r.error or f"HTTP {r.status}")
        for row in r.json():
            if row.get("status") != "success":
                continue
            asn = (row.get("as") or "").split(" ")[0].replace("AS", "")
            prov = net.is_provider(row.get("isp"), row.get("org"), row.get("as"), row.get("asname"))
            ctx.ip_info(row["query"], country=row.get("countryCode"), isp=row.get("isp"), org=row.get("org"),
                        asn=asn, as_name=row.get("asname") or row.get("as"), provider=prov or "",
                        hosting=row.get("hosting"))
        if i + 100 < len(ips):
            time.sleep(4.1)
    ctx.log(f"{len(ips)} IP(s) located; {sum(1 for x in ctx.ips.values() if x.get('provider'))} on cloud/CDN providers")


@source(id="rdap-ip", name="RDAP / WHOIS (IP blocks)", category="ip", phase="ip2",
        description="Registered block (inetnum/NetRange), its name and the registrant organisation for each non-provider IP, "
                    "from the regional registry (ARIN, RIPE, LACNIC, APNIC, AFRINIC) through rdap.org.",
        url="https://rdap.org/", cost="free, no key; one request per block")
def rdap_ip(ctx):
    ips = _non_provider(ctx)
    cap = int(ctx.setting("max_rdap", 60))
    ranges, calls = [], 0
    for ip in ips:
        if ctx.cancelled or calls >= cap:
            break
        a = ipaddress.ip_address(ip)
        hit = next((rg for rg in ranges if rg[0].version == a.version and rg[0] <= a <= rg[1]), None)
        if hit:
            ctx.ip_info(ip, registrant=hit[2], netname=hit[3])
            continue
        calls += 1
        r = ctx.http(f"https://rdap.org/ip/{ip}", browser=False, timeout=20)
        if r.status == 429:
            ctx.log("rate limited, stopping", "warn")
            break
        if not r.ok:
            continue
        try:
            j = r.json()
        except ValueError:
            continue
        start, end = j.get("startAddress"), j.get("endAddress")
        org = ""
        for e in j.get("entities", []) or []:
            if "registrant" in (e.get("roles") or []) or (not org and vcard(e).get("kind") == "org"):
                v = vcard(e)
                org = v.get("org") or v.get("fn") or org
                if "registrant" in (e.get("roles") or []):
                    break
        name = j.get("name") or ""
        cc = j.get("country") or ""
        if start and end:
            try:
                ranges.append((ipaddress.ip_address(start), ipaddress.ip_address(end), org, name))
            except ValueError:
                pass
            for cidr in net.range_to_cidrs(start, end):
                n = ipaddress.ip_network(cidr)
                if n.version == 4 and n.prefixlen < 12:
                    continue       # a whole RIR/ISP allocation, not a company block
                ctx.netblock(cidr, org=org, netname=name, country=cc, evidence=f"RDAP for {ip}")
        ctx.ip_info(ip, registrant=org, netname=name)
        time.sleep(0.3)
    ctx.log(f"{calls} RDAP lookups for {len(ips)} non-provider IP(s)")


@source(id="ripestat", name="RIPEstat (BGP prefix, ASN)", category="ip", phase="ip2",
        description="RIPE NCC's RIPEstat API (worldwide BGP data): announced prefix and origin ASN of each non-provider IP; "
                    "for ASNs whose holder matches the company, every prefix that ASN announces (like bgp.he.net).",
        url="https://stat.ripe.net/docs/data_api", cost="free, no key")
def ripestat(ctx):
    ips = _non_provider(ctx, int(ctx.setting("max_rdap", 60)) * 2)
    if not ips:
        raise ctx.Skipped("no non-provider IPs")
    seen_pfx, asns, todo = set(), {}, []
    for ip in ips:
        a = ipaddress.ip_address(ip)
        key = ipaddress.ip_network(f"{ip}/{24 if a.version == 4 else 48}", strict=False)
        if key not in seen_pfx:
            seen_pfx.add(key)
            todo.append(ip)

    def overview(ip):
        if ctx.cancelled:
            return ip, {}
        try:
            return ip, ctx.json(f"https://stat.ripe.net/data/prefix-overview/data.json?resource={ip}&sourceapp=veneto",
                                browser=False, timeout=40).get("data", {})
        except (RuntimeError, ctx.Blocked) as e:
            ctx.log(f"{ip}: {e}", "warn")
            return ip, {}
    import concurrent.futures as cf
    with cf.ThreadPoolExecutor(max_workers=6) as ex:      # RIPEstat asks for moderate parallelism
        for ip, d in ex.map(overview, todo):
            if not d.get("announced"):
                continue
            pfx = d.get("resource")
            for asn in d.get("asns", []):
                holder = asn.get("holder", "")
                num = str(asn.get("asn"))
                asns[num] = holder
                ctx.netblock(pfx, asn=num, as_name=holder, evidence=f"BGP prefix of {ip}")
                ctx.ip_info(ip, bgp_prefix=pfx, asn=num, as_name=holder)
    tokens = ctx.company_tokens()
    for num, holder in asns.items():
        if ctx.cancelled:
            break
        if net.is_provider(holder):
            continue
        j = ctx.json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{num}&sourceapp=veneto",
                     browser=False, timeout=40)
        prefixes = [p["prefix"] for p in j.get("data", {}).get("prefixes", [])]
        own = bool(tokens & net.tokens(holder))
        for cidr, nb in list(ctx.e.netblocks.items()):
            if nb.get("asn") == num:
                nb["asn_prefixes"] = len(prefixes)
        if own:
            ctx.log(f"AS{num} ({holder}) matches the company: {len(prefixes)} announced prefix(es)")
            for p in prefixes[:300]:
                ctx.netblock(p, asn=num, as_name=holder, evidence=f"announced by AS{num}")
        else:
            ctx.log(f"AS{num} ({holder}) announces {len(prefixes)} prefix(es); not expanded (holder is not the company)")


@source(id="reverse-dns", name="Reverse DNS (PTR)", category="ip", phase="ip2",
        description="PTR record of each non-provider IP. A PTR inside the company's domain is ownership evidence and may reveal new host names.",
        url="local dig", cost="free, local")
def reverse_dns(ctx):
    import concurrent.futures as cf
    ips = _non_provider(ctx, 300)
    if not ips:
        raise ctx.Skipped("no non-provider IPs")

    def ptr(ip):
        return ip, net.dig(ipaddress.ip_address(ip).reverse_pointer, "PTR")
    with cf.ThreadPoolExecutor(max_workers=24) as ex:
        for ip, names in ex.map(ptr, ips):
            for n in names:
                h = net.clean_host(n)
                ctx.ip_info(ip, ptr=h)
                if net.under(h, ctx.domain) or (len(ctx.label) >= 4 and ctx.label in h):
                    ctx.ip_info(ip, ptr_company=True)
                ctx.host(h) if net.under(h, ctx.domain) else None


@source(id="internetdb", name="Shodan InternetDB", category="ip", phase="ip2",
        description="Shodan's free InternetDB (no key, no credits): host names Shodan has seen on each non-provider IP.",
        url="https://internetdb.shodan.io/", cost="free, no key")
def internetdb(ctx):
    ips = _non_provider(ctx, int(ctx.setting("max_internetdb", 25)))
    if not ips:
        raise ctx.Skipped("no non-provider IPs")
    for ip in ips:
        if ctx.cancelled:
            break
        r = ctx.http(f"https://internetdb.shodan.io/{ip}", browser=False, timeout=15)
        if r.status == 404:
            continue
        if r.status == 429:
            raise ctx.Blocked("rate limited")
        if not r.ok:
            continue
        for h in r.json().get("hostnames", []):
            h = net.clean_host(h)
            if net.under(h, ctx.domain):
                ctx.subdomain(h)
            elif len(ctx.label) >= 4 and ctx.label in h:
                ctx.candidate_domain(net.registrable(h), f"host name {h} on company IP {ip} (InternetDB)", 1, host=h)


@source(id="reverse-ip", name="HackerTarget reverse IP", category="ip", phase="ip2",
        description="Other domains hosted on the company's own (non-provider) IPs. Shared-hosting IPs with many tenants are ignored.",
        url="https://hackertarget.com/reverse-ip-lookup/", cost="free, no key: shares the 50/day HackerTarget quota")
def reverse_ip(ctx):
    cap = int(ctx.setting("max_reverse_ip", 3))
    if cap <= 0:
        raise ctx.Skipped("set to 0 in Settings")
    cands = [ip for ip in _non_provider(ctx) if ":" not in ip][:cap]
    if not cands:
        raise ctx.Skipped("no non-provider IPv4 addresses")
    for ip in cands:
        r = ctx.http(f"https://api.hackertarget.com/reverseiplookup/?q={ip}", browser=False)
        t = r.text.strip() if r.ok else ""
        if "API count exceeded" in t:
            raise ctx.Blocked("daily free quota used up")
        names = [net.clean_host(x) for x in t.splitlines() if x and "error" not in x.lower() and "No DNS" not in x]
        if len(names) > 40:
            ctx.log(f"{ip}: {len(names)} names - shared hosting, ignored")
            continue
        for h in names:
            if net.under(h, ctx.domain):
                ctx.subdomain(h)
            elif net.valid_host(h):
                ctx.candidate_domain(net.registrable(h), f"hosted on company IP {ip} (reverse IP)", 1, host=h)


SHODAN_FACETS = "org:30,asn:20,country:40,domain:60,ssl.cert.subject.cn:100"


def _shodan_count(ctx, key, query, facets):
    """/shodan/host/count: free on every plan (no query credits). Facets ip and net need a membership."""
    import urllib.parse
    time.sleep(1.1)                    # Shodan allows 1 request per second
    r = ctx.http("https://api.shodan.io/shodan/host/count?" + urllib.parse.urlencode(
        {"query": query, "facets": facets, "key": key}), browser=False, timeout=40)
    try:
        j = r.json() or {}
    except ValueError:
        j = {}
    if r.status == 401:
        raise ctx.Blocked("API key rejected")
    if r.status in (402, 403) or j.get("error"):
        raise ctx.Blocked(j.get("error") or f"HTTP {r.status}")
    if r.status == 429:
        raise ctx.Blocked("rate limited")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    return j.get("total", 0), {k: [(x["value"], x["count"]) for x in v] for k, v in (j.get("facets") or {}).items()}


SUFFIX_LIKE = {"co", "com", "net", "org", "gov", "edu", "ac", "or", "ne", "go", "gob", "mil"}


def _shodan_names(ctx, facets, why, total):
    """Certificate common names and host domains from a facet answer -> subdomains and domain leads.
    A domain without the brand in its name must be on at least a tenth of the hosts (min 3): that keeps a
    sister brand that shares the company's certificates and drops ISPs and CDNs seen on a few edge hosts."""
    for cn, n in facets.get("ssl.cert.subject.cn", []):
        h = net.clean_host(cn)
        if not net.valid_host(h) or "." not in h:
            continue
        if net.under(h, ctx.domain):
            ctx.subdomain(h)
        elif len(ctx.label) >= 4 and ctx.label in net.registrable(h):
            ctx.candidate_domain(net.registrable(h), f"TLS certificate CN {h} {why} (Shodan, {n} host(s))", 1, host=h)
    for d, n in facets.get("domain", []):
        d = net.clean_host(d)
        if d == ctx.domain or not net.valid_host(d) or net.registrable(d) != d or d.split(".")[0] in SUFFIX_LIKE:
            continue
        brand = len(ctx.label) >= 4 and ctx.label in d
        if not brand and (net.is_provider(d, re.sub(r"(technologies|technology|edge|cdn|cloud|hosting|dns)", " \\1 ", d))
                          or n < max(3, total // 10)):
            continue
        ctx.candidate_domain(d, f"host name on {n} of {total} host(s) {why} (Shodan)", 1 if brand else 0)


@source(id="shodan", name="Shodan API", category="subdomains", needs="shodan_api_key",
        description="Shodan's host index, queried with the free /shodan/host/count facets (no query credits): (1) hosts whose "
                    "name is under the domain give certificate host names, other domains on the same hosts and the "
                    "organisations that run them; (2) if one organisation is the company itself, its hosts give countries, ASNs "
                    "(company ASNs are expanded to their announced prefixes through RIPEstat) and more names. "
                    "/dns/domain is used only on a membership plan. At most 'Shodan calls per search' calls (Settings).",
        url="https://developer.shodan.io/api", cost="key required; facet counts are free on the 'oss' plan, 1 request/s")
def shodan(ctx):
    key = ctx.setting("shodan_api_key")
    if not key:
        raise ctx.Skipped("no Shodan API key in Settings")
    budget = int(ctx.setting("shodan_max_calls", 3))
    if budget <= 0:
        raise ctx.Skipped("Shodan calls per search is 0")
    calls = 0
    # 1) every host Shodan has seen with a name under the domain
    total, f = _shodan_count(ctx, key, f"hostname:{ctx.domain}", SHODAN_FACETS)
    calls += 1
    ctx.log(f"hostname:{ctx.domain} -> {total} host(s) in Shodan")
    _shodan_names(ctx, f, f"that also serve {ctx.domain}", total)
    orgs = f.get("org", [])
    if orgs:
        ctx.fact("shodan_orgs", "; ".join(f"{o} ({n})" for o, n in orgs[:12]))
    if f.get("asn"):
        ctx.fact("shodan_asns", ", ".join(f"{a.upper()} ({n})" for a, n in f["asn"][:12]))
    tokens = ctx.company_tokens()
    label = ctx.label.lower() if len(ctx.label) >= 4 else None

    def is_company(name):     # the domain label, or two distinctive words of the company's names
        t = net.tokens(name)
        if label and label in t:
            return True       # "Fortinet Inc." for fortinet.com, even though Fortinet is also a mail/cloud provider
        return not net.is_provider(name) and len(tokens & t) >= 2
    own = [(o, n) for o, n in orgs if is_company(o)]
    # 2) the company's own Shodan organisation (its registered networks)
    if own and calls < budget and not ctx.cancelled:
        org = own[0][0]
        ctx.org_name(org, "network registrant in Shodan")
        total, g = _shodan_count(ctx, key, f'org:"{org}"', "asn:10,country:40,domain:60,ssl.cert.subject.cn:100")
        calls += 1
        ctx.log(f'org:"{org}" -> {total} host(s) on the company\'s own networks')
        for cc, n in g.get("country", []):
            ctx.country(cc, f"{n} host(s) on networks registered to {org} (Shodan)")
        _shodan_names(ctx, g, f"on networks registered to {org}", total)
        for a, n in g.get("asn", [])[:3]:
            num = a.lower().lstrip("as")
            if ctx.cancelled or not num.isdigit():
                continue
            try:
                ov = ctx.json(f"https://stat.ripe.net/data/as-overview/data.json?resource=AS{num}&sourceapp=veneto",
                              browser=False, timeout=30).get("data", {})
            except (RuntimeError, ctx.Blocked):
                continue
            holder = ov.get("holder") or ""
            if not is_company(holder):
                ctx.log(f"AS{num} ({holder or '?'}) carries {n} host(s) of {org}; holder is not the company, not expanded")
                continue
            j = ctx.json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{num}&sourceapp=veneto",
                         browser=False, timeout=40)
            prefixes = [p["prefix"] for p in j.get("data", {}).get("prefixes", [])]
            ctx.log(f"AS{num} ({holder}) is the company's: {len(prefixes)} announced prefix(es)")
            for p in prefixes[:300]:
                ctx.netblock(p, asn=num, as_name=holder, org=org, evidence=f"announced by AS{num}, {org}'s ASN in Shodan")
    elif not own:
        ctx.log("no Shodan organisation matches the company (its hosts run on providers' networks)")
    # 3) /dns/domain needs a membership plan; the refusal is cached for 24 h so a free key spends nothing on it
    if calls >= budget or ctx.cancelled:
        return
    from pathlib import Path
    cache = Path(ctx.setting("_data_dir", ".")) / "shodan-plan.json"
    try:
        c = json.loads(cache.read_text())
    except (OSError, ValueError):
        c = {}
    if c.get("key_tail") == key[-4:] and time.time() - c.get("checked", 0) < 86400 and c.get("denied"):
        ctx.log(f"/dns/domain skipped: plan '{c.get('plan')}' has no access (rechecked after 24 h)")
        return
    info = ctx.http(f"https://api.shodan.io/api-info?key={key}", browser=False)     # costs nothing
    plan = info.json() if info.ok else {}
    time.sleep(1.1)
    r = ctx.http(f"https://api.shodan.io/dns/domain/{ctx.domain}?key={key}", browser=False, timeout=40)
    if r.status in (401, 402, 403):
        try:
            msg = r.json().get("error", "")
        except ValueError:
            msg = ""
        try:
            cache.write_text(json.dumps({"key_tail": key[-4:], "checked": time.time(), "plan": plan.get("plan"),
                                         "denied": True, "error": msg}))
        except OSError:
            pass
        ctx.log(f"/dns/domain refused for plan '{plan.get('plan')}': {msg or r.status}")
        return
    if not r.ok:
        ctx.log(f"/dns/domain: {r.error or r.status}", "warn")
        return
    j = r.json()
    for sub in j.get("subdomains", []):
        ctx.subdomain(f"{sub}.{ctx.domain}" if sub else ctx.domain)
    for rec in j.get("data", []):
        if rec.get("subdomain"):
            ctx.subdomain(f"{rec['subdomain']}.{ctx.domain}")
