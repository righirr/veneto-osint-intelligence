"""The Veneto search engine: runs every enabled source for one primary domain and correlates
what they return into the seed report (secondary domains, subdomains, IP blocks, countries,
brands, social accounts, main web page and business segment).

Phases
  1. discover   sources that need only the domain (CT logs, passive DNS, search engines, DNS,
                web page, RDAP, Wikidata, TLD sweep ...)
  2. validate   secondary-domain candidates are scored with DNS / web / registrant evidence
  3. resolve    every host name (subdomains + confirmed secondary domains) -> IPs
  4. ip, ip2    IP sources: geo/ISP first (ip), then ownership (ip2: RDAP, RIPEstat, InternetDB ...)
  5. correlate  IP blocks are classified, countries, brands and the segment are derived

Nothing runs unless a search was started from the GUI or the API.
"""
import concurrent.futures as cf
import ipaddress
import json
import re
import threading
import time
import traceback
import uuid

import net
from countries import COUNTRY_NAMES, CCTLD
from segment import classify_segment

SOCIAL = {
    "instagram": re.compile(r"https?://(?:www\.)?instagram\.com/([A-Za-z0-9_.]{2,30})/?(?:[?#].*)?$", re.I),
    "linkedin": re.compile(r"https?://(?:[a-z]{2,3}\.)?linkedin\.com/(company|school|showcase)/([A-Za-z0-9%_.\-]{2,100})/?", re.I),
    "x": re.compile(r"https?://(?:www\.|mobile\.)?(?:twitter|x)\.com/([A-Za-z0-9_]{1,15})/?(?:[?#].*)?$", re.I),
    "facebook": re.compile(r"https?://(?:www\.|[a-z]{2}-[a-z]{2}\.|m\.)?facebook\.com/([A-Za-z0-9.\-]{3,80})/?(?:[?#].*)?$", re.I),
    "youtube": re.compile(r"https?://(?:www\.)?youtube\.com/((?:c/|channel/|user/|@)[A-Za-z0-9_.\-]{2,80})/?", re.I),
    "tiktok": re.compile(r"https?://(?:www\.)?tiktok\.com/(@[A-Za-z0-9_.]{2,40})/?", re.I),
}
SOCIAL_SKIP = {"share", "sharer", "sharer.php", "intent", "home", "login", "p", "explore", "watch", "embed", "hashtag",
               "search", "tr", "plugins", "dialog", "legal", "privacy", "about", "help", "policies", "reel", "reels",
               "stories", "tv", "feed", "jobs", "pages", "groups", "events", "i", "settings", "signup", "accounts"}
SOCIAL_LABEL = {"instagram": "Instagram", "linkedin": "LinkedIn", "x": "X (Twitter)", "facebook": "Facebook",
                "youtube": "YouTube", "tiktok": "TikTok"}


ISP_NAME = re.compile(r"telecom|provedor|\binternet\b|broadband|\bisp\b|cable|fibra|fiber|wireless|datacenter|"
                      r"data center|hosting|telefonica|telefonia|operadora", re.I)


class Blocked(Exception):
    """The source answered but refused us (captcha, 403, rate limit, plan without access)."""


class Skipped(Exception):
    """The source was not run (missing key, setting off, nothing to do)."""


class Ctx:
    """What a source sees. Every add_* call is credited to the calling source."""
    Blocked, Skipped = Blocked, Skipped

    def __init__(self, engine, src):
        self.e, self.src = engine, src
        self.domain, self.label, self.settings = engine.domain, engine.label, engine.settings
        self.requests = 0
        self.closed = False

    # helpers ---------------------------------------------------------------
    @property
    def cancelled(self):
        return self.e.cancel.is_set() or self.closed

    def log(self, msg, level="info"):
        self.e.log(f"[{self.src.id}] {msg}", level)

    def setting(self, key, default=None):
        return self.settings.get(key, default)

    def http(self, url, timeout=None, **kw):
        if self.cancelled:
            raise Skipped("cancelled")
        self.requests += 1
        return net.http(url, timeout=timeout or self.settings.get("http_timeout", 25), **kw)

    def json(self, url, **kw):
        r = self.http(url, **kw)
        if r.status == 429:
            raise Blocked("rate limited (HTTP 429)")
        if r.status in (401, 403):
            raise Blocked(f"access refused (HTTP {r.status})")
        if not r.ok:
            raise RuntimeError(r.error or f"HTTP {r.status}")
        try:
            return r.json()
        except ValueError:
            raise RuntimeError("response is not JSON")

    def dig(self, name, rtype="A"):
        return net.dig(name, rtype, server=self.settings.get("dns_server") or None)

    def hosts_in(self, text):
        d = re.escape(self.domain)
        found = re.findall(r"(?<![a-z0-9_-])((?:[a-z0-9_*](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)*" + d + r")(?![a-z0-9-]|\.[a-z0-9])",
                           text.lower().replace("\\n", " ").replace("%2e", "."))
        return sorted({net.clean_host(h) for h in found})

    @property
    def ips(self):
        return self.e.ips

    @property
    def hosts(self):
        return self.e.hosts

    def company_tokens(self):
        return self.e.company_tokens()

    # results ---------------------------------------------------------------
    def _ok(self):
        return not self.closed

    def host(self, h):
        """Any host name: under the primary domain -> subdomain; elsewhere -> weak secondary-domain lead."""
        h = net.clean_host(h)
        if not net.valid_host(h):
            return
        if net.under(h, self.domain):
            self.subdomain(h)
        else:
            self.candidate_domain(net.registrable(h), f"host {h} reported by {self.src.name}", 0, host=h)

    def subdomain(self, h, **data):
        h = net.clean_host(h)
        if self._ok() and net.valid_host(h) and net.under(h, self.domain) and h != self.domain:
            self.e.add("subdomain", h, self.src.id, data)

    def candidate_domain(self, d, reason, weight=1, host=None):
        if self._ok():
            self.e.add_candidate(d, self.src.id, reason, weight, host)

    def social_url(self, url):
        if self._ok():
            p = parse_social(url)
            if p:
                self.e.add("social", p[1], self.src.id, {"platform": p[0], "handle": p[2]})

    def social(self, platform, url, handle=""):
        if self._ok():
            self.e.add("social", url, self.src.id, {"platform": platform, "handle": handle})

    def brand(self, name, reason=""):
        name = re.sub(r"\s+", " ", (name or "")).strip(" -|·:,")
        if self._ok() and 2 <= len(name) <= 80 and not re.search(r'[<>"={}]', name) and re.search(r"[A-Za-z]{2}", name):
            self.e.add_brand(name, self.src.id, reason)

    def org_name(self, name, reason=""):
        name = re.sub(r"\s+", " ", (name or "")).strip(" -|·:,")
        if self._ok() and 2 <= len(name) <= 120:
            self.e.add("org", name, self.src.id, {"reason": reason})

    def website(self, url, **data):
        if self._ok():
            self.e.add("website", url, self.src.id, data)

    def segment_hint(self, label, reason="", weight=1):
        if self._ok():
            self.e.add("segment_hint", label, self.src.id, {"reason": reason, "weight": weight})

    def country(self, cc, reason):
        cc = (cc or "").upper()
        if self._ok() and cc in COUNTRY_NAMES:
            self.e.add_country(cc, self.src.id, reason)

    def netblock(self, cidr, **data):
        if self._ok():
            self.e.add_netblock(cidr, self.src.id, data)

    def ip_info(self, ip, **data):
        if self._ok() and ip in self.e.ips:
            with self.e.lock:
                self.e.ips[ip].update({k: v for k, v in data.items() if v not in (None, "")})
                self.e.ips[ip].setdefault("by", set()).add(self.src.id)

    def profile(self, key, value):
        if self._ok() and value:
            with self.e.lock:
                self.e.profile.setdefault(key, value)

    def fact(self, kind, value, **data):
        """Supporting evidence (DNS records, registrar ...) - shown in the GUI, not a seed list."""
        if self._ok():
            self.e.add("fact:" + kind, str(value)[:500], self.src.id, data)


def parse_social(url):
    url = (url or "").strip().replace("\\/", "/")
    for plat, rx in SOCIAL.items():
        m = rx.match(url)
        if not m:
            continue
        handle = m.group(m.lastindex)
        if handle.lower().strip("@/") in SOCIAL_SKIP or handle.lower().endswith(".php"):
            return None
        if plat == "linkedin":
            canon = f"https://www.linkedin.com/{m.group(1).lower()}/{handle}"
        elif plat == "x":
            canon = f"https://x.com/{handle}"
        elif plat == "youtube":
            canon = f"https://www.youtube.com/{handle}"
        elif plat == "tiktok":
            canon = f"https://www.tiktok.com/{handle}"
        else:
            canon = f"https://www.{plat}.com/{handle}"
        return plat, canon.rstrip("/"), handle
    return None


class Engine:
    def __init__(self, domain, sources, settings, logger=None):
        self.domain = net.clean_host(domain)
        self.label = net.label_of(self.domain)
        self.sources = sources
        self.settings = settings
        self.lock = threading.RLock()
        self.cancel = threading.Event()
        self.findings = {}          # (kind, value) -> {"data": {}, "sources": set()}
        self.candidates = {}        # domain -> {"evidence": [(src, reason, w)], "hosts": set()}
        self.hosts = {}             # host -> [ips]
        self.ips = {}               # ip -> info dict
        self.netblocks = {}         # cidr -> {"sources": set(), ...}
        self.profile = {}
        self.stats = {}             # source id -> {"status", "seconds", "message", "requests"}
        self.events = []            # live log [(ts, level, msg)]
        self.phase = "starting"
        self.started = time.time()
        self.logger = logger
        self.wildcard_ips = set()

    # bookkeeping -------------------------------------------------------------
    def log(self, msg, level="info"):
        with self.lock:
            self.events.append((time.time(), level, msg))
            if len(self.events) > 4000:
                del self.events[:500]
        if self.logger:
            self.logger(f"{self.domain}: {msg}", level)

    def add(self, kind, value, src, data=None):
        with self.lock:
            f = self.findings.setdefault((kind, value), {"data": {}, "sources": set()})
            f["sources"].add(src)
            for k, v in (data or {}).items():
                if v not in (None, "", [], {}):
                    f["data"].setdefault(k, v)

    def add_candidate(self, d, src, reason, weight, host=None):
        d = net.registrable(net.clean_host(d))
        if not net.valid_host(d) or d == self.domain or "." not in d:
            return
        with self.lock:
            c = self.candidates.setdefault(d, {"evidence": [], "hosts": set()})
            if not any(e[0] == src and e[1] == reason for e in c["evidence"]) and len(c["evidence"]) < 40:
                c["evidence"].append((src, reason, weight))
            if host and len(c["hosts"]) < 500:
                c["hosts"].add(net.clean_host(host))

    def add_brand(self, name, src, reason):
        key = net.strip_accents(name).lower()
        with self.lock:
            for (k, v), f in self.findings.items():
                if k == "brand" and net.strip_accents(v).lower() == key:
                    f["sources"].add(src)
                    return
        self.add("brand", name, src, {"reason": reason})

    def add_country(self, cc, src, reason):
        with self.lock:
            f = self.findings.setdefault(("country", cc), {"data": {"reasons": []}, "sources": set()})
            f["sources"].add(src)
            if reason not in f["data"]["reasons"] and len(f["data"]["reasons"]) < 12:
                f["data"]["reasons"].append(reason)

    def add_netblock(self, cidr, src, data):
        try:
            net_ = ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            return
        if not net_.is_global:
            return
        cidr = str(net_)
        with self.lock:
            nb = self.netblocks.setdefault(cidr, {"sources": set(), "evidence": []})
            nb["sources"].add(src)
            for k, v in data.items():
                if k == "evidence":
                    if v not in nb["evidence"]:
                        nb["evidence"].append(v)
                elif v not in (None, ""):
                    nb.setdefault(k, v)

    def company_tokens(self):
        t = {self.label.lower()} if len(self.label) >= 3 else set()
        with self.lock:
            for (k, v), f in self.findings.items():
                if k == "org" and len(f["sources"]) >= 1:
                    t |= net.tokens(v)
            reg = self.profile.get("registrant_org")
        if reg and not re.search(r"redact|privacy|proxy|protect|whois|domains by", reg, re.I):
            t |= net.tokens(reg)
        return {x for x in t if len(x) >= 4 or x == self.label.lower()}

    # running sources -----------------------------------------------------------
    def run_phase(self, phase):
        todo = [s for s in self.sources if s.phase == phase]
        if not todo:
            return
        self.phase = phase
        self.log(f"phase {phase}: {len(todo)} source(s) - " + ", ".join(s.id for s in todo))
        timeout = float(self.settings.get("source_timeout", 120))
        ex = cf.ThreadPoolExecutor(max_workers=int(self.settings.get("concurrency", 8)), thread_name_prefix="src")
        futs = {}
        for s in todo:
            ctx = Ctx(self, s)
            with self.lock:
                self.stats[s.id] = {"status": "running", "seconds": 0, "message": "", "requests": 0, "phase": phase}
            futs[ex.submit(self._run_one, s, ctx)] = (s, ctx, time.time())
        deadline = time.time() + timeout
        pending = set(futs)
        while pending and not self.cancel.is_set():
            done, pending = cf.wait(pending, timeout=max(0.1, min(1.0, deadline - time.time())))
            if time.time() >= deadline:
                break
        for f in pending:
            s, ctx, t0 = futs[f]
            ctx.closed = True
            with self.lock:
                st = self.stats[s.id]
                if st["status"] == "running":
                    st.update(status="timeout" if not self.cancel.is_set() else "cancelled",
                              seconds=round(time.time() - t0, 1), message=f"no answer within {int(timeout)} s - results discarded")
            self.log(f"[{s.id}] stopped waiting after {int(timeout)} s", "warn")
        ex.shutdown(wait=False, cancel_futures=True)

    def _run_one(self, s, ctx):
        t0 = time.time()
        status, msg = "ok", ""
        try:
            s.fn(ctx)
        except Blocked as e:
            status, msg = "blocked", str(e)
        except Skipped as e:
            status, msg = "skipped", str(e)
        except Exception as e:
            status, msg = "error", f"{type(e).__name__}: {e}"[:300]
            self.log(f"[{s.id}] {traceback.format_exc(limit=2)[-400:]}", "debug")
        if ctx.closed:
            return
        with self.lock:
            self.stats[s.id].update(status=status, message=msg, seconds=round(time.time() - t0, 1), requests=ctx.requests)
        self.log(f"[{s.id}] {status}{(': ' + msg) if msg else ''} ({time.time() - t0:.1f} s)",
                 "info" if status in ("ok", "skipped") else "warn")

    # secondary domain validation ---------------------------------------------------
    def validate_candidates(self):
        self.phase = "validate"
        with self.lock:
            cands = list(self.candidates.items())
        # each candidate is checked once: a second pass (after the IP phase) only sees new leads
        cands = [(d, c) for d, c in cands if not net.under(d, self.domain) and not c.get("checked")]
        if not cands:
            return
        # cap: strongest evidence first
        cands.sort(key=lambda dc: -sum(w for _, _, w in dc[1]["evidence"]))
        cap = int(self.settings.get("max_candidates", 80))
        if len(cands) > cap:
            self.log(f"validate: {len(cands)} candidates, checking the strongest {cap}", "warn")
            for d, c in cands[cap:]:
                c["checked"] = "over the cap"
            cands = cands[:cap]
        for d, c in cands:
            c["checked"] = True
        self.log(f"validate: scoring {len(cands)} secondary-domain candidate(s)")
        prim_ns = {n.lower().rstrip(".") for n in net.dig(self.domain, "NS")}
        prim_mx = {m.split()[-1].lower().rstrip(".") for m in net.dig(self.domain, "MX") if m.split()}
        prim_title = (self.profile.get("title") or "").strip().lower()
        prim_reg = (self.profile.get("registrant_org") or "").strip()
        lbl = self.label.lower()

        def check(item):
            d, c = item
            if self.cancel.is_set():
                return d, None
            score, why = 0, []
            for src, reason, w in c["evidence"]:
                if w:
                    score += w
                    why.append(f"{reason} (+{w})")
            dl = net.label_of(d).lower()
            if len(lbl) >= 4 and (lbl in dl or (len(dl) >= 4 and dl in lbl)):
                score += 1
                why.append(f"name contains '{lbl}' (+1)")
            ns = {n.lower().rstrip(".") for n in net.dig(d, "NS")}
            a = net.resolve(d)
            if not ns and not a:
                return d, {"score": score, "why": why + ["does not resolve / no NS"], "exists": False}
            shared_ns = ns & prim_ns
            if shared_ns:
                own = [n for n in shared_ns if not net.is_provider(n) and "awsdns" not in n]
                w = 3 if own else 1
                score += w
                why.append(f"same name servers as {self.domain} (+{w})")
            mx = {m.split()[-1].lower().rstrip(".") for m in net.dig(d, "MX") if m.split()}
            if mx & prim_mx and any(lbl in m for m in mx & prim_mx):
                score += 2
                why.append(f"same mail exchanger as {self.domain} (+2)")
            elif any(len(lbl) >= 4 and lbl in m and not m.endswith(d) for m in mx):
                score += 1
                why.append("mail exchanger named after the company (+1)")
            soa = net.dig(d, "SOA")
            if soa and len(soa[0].split()) >= 2:
                mname, rname = soa[0].split()[0].lower(), soa[0].split()[1].lower()
                if net.under(mname.rstrip("."), self.domain) or self.domain in rname:
                    score += 3
                    why.append(f"SOA record points to {self.domain} (+3)")
            r = net.http(f"https://{d}/", timeout=12)
            if not r.ok:
                r2 = net.http(f"http://{d}/", timeout=10)
                r = r2 if r2.status else r
            final = net.clean_host(r.url) if r.status else ""
            if final and (net.under(final, self.domain)):
                score += 4
                why.append(f"website redirects to {self.domain} (+4)")
            elif r.ok and prim_title:
                m = re.search(r"<title[^>]*>(.*?)</title>", r.text[:200000], re.I | re.S)
                t = (m.group(1).strip().lower() if m else "")
                if t and (t == prim_title or (len(t) > 8 and t in prim_title) or (len(prim_title) > 8 and prim_title in t)):
                    score += 2
                    why.append("website has the same title (+2)")
            if prim_reg and not re.search(r"redact|privacy|proxy|protect", prim_reg, re.I):
                rd = net.http(f"https://rdap.org/domain/{d}", timeout=12, browser=False)
                if rd.ok:
                    try:
                        org = rdap_registrant(rd.json())
                    except ValueError:
                        org = ""
                    if org and net.tokens(org) & net.tokens(prim_reg):
                        score += 3
                        why.append(f"same registrant organisation ({org}) (+3)")
            return d, {"score": score, "why": why, "exists": True, "final_url": r.url if r.status else "",
                       "http": r.status}

        with cf.ThreadPoolExecutor(max_workers=20, thread_name_prefix="val") as ex:
            results = list(ex.map(check, cands))
        confirmed = 0
        for d, res in results:
            if not res:
                continue
            c = self.candidates[d]
            score = res["score"]
            conf = "high" if score >= 5 else "medium" if score >= 3 else "low"
            res["confidence"] = conf
            c["result"] = res
            if res["exists"] and score >= 1:
                srcs = {e[0] for e in c["evidence"]}
                self.add("domain", d, next(iter(srcs)) if srcs else "validation", {})
                with self.lock:
                    f = self.findings[("domain", d)]
                    f["sources"] |= srcs
                    f["data"].update(confidence=conf, score=score, why=res["why"])
                if conf != "low":
                    confirmed += 1
                    for h in c["hosts"]:
                        self.add("subdomain_secondary", h, next(iter(srcs)), {"parent": d})
        self.log(f"validate: {confirmed} secondary domain(s) with medium/high confidence")

    # resolution ---------------------------------------------------------------------
    def resolve_hosts(self, names):
        names = [n for n in names if n not in self.hosts]
        cap = int(self.settings.get("max_resolve", 4000))
        if len(names) > cap:
            self.log(f"resolve: {len(names)} names, resolving the first {cap}", "warn")
            names = names[:cap]
        if not names:
            return
        self.phase = "resolve"
        self.log(f"resolve: {len(names)} host name(s)")
        with cf.ThreadPoolExecutor(max_workers=48, thread_name_prefix="dns") as ex:
            for h, ips in zip(names, ex.map(net.resolve, names)):
                if self.cancel.is_set():
                    break
                ips = [i for i in ips if net.is_public_ip(i)]
                self.hosts[h] = ips
                for ip in ips:
                    with self.lock:
                        self.ips.setdefault(ip, {"hosts": set()})["hosts"].add(h)

    # correlation ---------------------------------------------------------------------
    def classify_blocks(self):
        tokens = self.company_tokens()
        ip_objs = {ip: ipaddress.ip_address(ip) for ip in self.ips}
        for cidr, nb in self.netblocks.items():
            n = ipaddress.ip_network(cidr)
            inside = [ip for ip, o in ip_objs.items() if o.version == n.version and o in n]
            nb["ips"] = len([ip for ip in inside if self.ips[ip].get("hosts") - {"(SPF record)"}])
            if not nb.get("as_name"):
                for ip in inside:
                    if self.ips[ip].get("as_name"):
                        nb["as_name"], nb["asn"] = self.ips[ip]["as_name"], self.ips[ip].get("asn")
                        break
            inside_prov = [self.ips[ip].get("provider") for ip in inside]
            if inside and all(inside_prov):
                nb.setdefault("provider_hint", inside_prov[0])
            owner = nb.get("org") or nb.get("as_name") or ""
            prov = net.is_provider(owner, nb.get("as_name"), nb.get("netname")) or nb.get("provider_hint")
            otoks = net.tokens(owner) | net.tokens(nb.get("netname", ""))
            astoks = net.tokens(nb.get("as_name", ""))
            ptr_hit = any(self.ips[ip].get("ptr_company") for ip in inside)
            if tokens & (otoks | astoks) and not prov:
                cat, why = "owned", "registrant/ASN name matches the company"
            elif nb.get("spf") and not prov:
                cat, why = "related", "declared in the company's SPF record"
            elif prov:
                cat, why = "provider", f"cloud/CDN/hosting operator ({prov})"
            elif nb.get("org") and ISP_NAME.search(net.strip_accents(nb["org"])):
                cat, why = "isp", f"registrant looks like an access/transit provider ({nb['org']})"
            elif nb.get("org") and astoks and not (net.tokens(nb.get("org")) & astoks):
                cat, why = "related", f"assigned by {nb.get('as_name')} to {nb.get('org')}"
            elif ptr_hit and n.prefixlen >= (22 if n.version == 4 else 40):
                cat, why = "related", "reverse DNS of an IP here points to the company"
            elif nb.get("asn_prefixes") is not None and nb["asn_prefixes"] <= 16 and n.prefixlen >= (19 if n.version == 4 else 32) \
                    and not ISP_NAME.search(net.strip_accents(nb.get("as_name", ""))):
                cat, why = "related", f"small network: {nb.get('as_name')} announces {nb['asn_prefixes']} prefixes"
            else:
                cat, why = "isp", "ISP address pool (registrant = transit/access provider)"
            nb["category"], nb["why"] = cat, why

        # drop more-specific blocks covered by a bigger block of the same category
        cidrs = sorted(self.netblocks, key=lambda c: ipaddress.ip_network(c).prefixlen)
        kept = []
        for c in cidrs:
            n = ipaddress.ip_network(c)
            parent = next((k for k in kept if ipaddress.ip_network(k).version == n.version
                           and n.subnet_of(ipaddress.ip_network(k))
                           and (self.netblocks[k]["category"] == self.netblocks[c]["category"]
                                or (self.netblocks[k]["category"] in ("owned", "related")
                                    and self.netblocks[c]["category"] in ("owned", "related")))), None)
            if parent:
                p = self.netblocks[parent]
                p.setdefault("more_specific", []).append(c)
                p["sources"] |= self.netblocks[c]["sources"]
                for ev in self.netblocks[c]["evidence"]:
                    if ev not in p["evidence"]:
                        p["evidence"].append(ev)
                for k in ("asn", "as_name", "org", "country", "netname"):
                    if not p.get(k) and self.netblocks[c].get(k):
                        p[k] = self.netblocks[c][k]
            else:
                kept.append(c)
        for c in kept:
            nb = self.netblocks[c]
            data = {k: v for k, v in nb.items() if k not in ("sources",)}
            self.add("netblock", c, "correlation", data)
            self.findings[("netblock", c)]["sources"] = set(nb["sources"])

    def derive(self):
        self.phase = "correlate"
        self.classify_blocks()
        # countries from IPs
        per = {}
        for ip, info in self.ips.items():
            cc = (info.get("country") or "").upper()
            if not cc:
                continue
            p = per.setdefault(cc, {"owned": 0, "hosted": 0})
            p["hosted" if info.get("provider") else "owned"] += 1
        for cc, p in per.items():
            if p["owned"]:
                self.add_country(cc, "ip-geo", f"{p['owned']} IP(s) on company/third-party non-cloud networks")
            if p["hosted"]:
                self.add_country(cc, "ip-geo", f"{p['hosted']} IP(s) hosted at cloud/CDN providers")
            for src in {s for info in self.ips.values() if (info.get('country') or '').upper() == cc for s in info.get('by', ())}:
                self.findings[("country", cc)]["sources"].add(src)
        with self.lock:
            doms = [v for (k, v), f in self.findings.items() if k == "domain" and f["data"].get("confidence") != "low"]
        for d in doms + [self.domain]:
            tld = d.rsplit(".", 1)[-1].upper()
            if tld in CCTLD:
                self.add_country(CCTLD[tld], "cctld", f"country-code domain {d}")
        for (k, v), f in list(self.findings.items()):
            if k == "country":
                f["data"]["name"] = COUNTRY_NAMES.get(v, v)
                f["data"]["ips_owned"] = per.get(v, {}).get("owned", 0)
                f["data"]["ips_hosted"] = per.get(v, {}).get("hosted", 0)
        # segment
        hints = [(v, f["data"].get("weight", 1), list(f["sources"])) for (k, v), f in self.findings.items() if k == "segment_hint"]
        seg = classify_segment(self.profile, hints)
        if seg:
            self.add("segment", seg["label"], "correlation", seg)
            self.findings[("segment", seg["label"])]["sources"] = set(seg.get("sources", [])) or {"correlation"}
        # main web page
        if not any(k == "website" for k, _ in self.findings):
            self.add("website", f"https://{self.domain}/", "correlation", {"note": "not reachable during the search"})

    # main -------------------------------------------------------------------------
    def run(self):
        self.log(f"search started for {self.domain} with {len(self.sources)} source(s)")
        self.run_phase("discover")
        if not self.cancel.is_set():
            self.validate_candidates()
        names = sorted({v for (k, v) in self.findings if k in ("subdomain", "subdomain_secondary")})
        extra = [self.domain, "www." + self.domain]
        for (k, v), f in list(self.findings.items()):
            if k == "domain" and f["data"].get("confidence") in ("high", "medium"):
                extra += [v, "www." + v]
        if not self.cancel.is_set():
            self.resolve_hosts(extra + names)
            # wildcard detection on the primary domain
            probe = f"veneto-{uuid.uuid4().hex[:10]}.{self.domain}"
            self.wildcard_ips = set(net.resolve(probe))
            if self.wildcard_ips:
                self.log(f"wildcard DNS: *.{self.domain} -> {', '.join(sorted(self.wildcard_ips))}", "warn")
        # SPF ip4/ip6 ranges: put one address of each small range through the IP sources too
        for cidr, nb in list(self.netblocks.items()):
            n = ipaddress.ip_network(cidr)
            if nb.get("spf"):     # any size: the provider check needs one address of every range
                ip = str(n.network_address if n.num_addresses <= 2 else n.network_address + 1)
                self.ips.setdefault(ip, {"hosts": set()})["hosts"].add("(SPF record)")
        if not self.cancel.is_set():
            self.run_phase("ip")
        if not self.cancel.is_set():
            self.run_phase("ip2")
        # hosts discovered by IP sources (reverse IP, InternetDB) -> resolve the new ones, validate new candidates
        if not self.cancel.is_set():
            new = sorted({v for (k, v) in self.findings if k == "subdomain" and v not in self.hosts})
            if new:
                self.resolve_hosts(new)
            fresh = {d: c for d, c in self.candidates.items() if not c.get("checked")}
            if fresh:
                self.validate_candidates()
        if not self.cancel.is_set():
            self.derive()
        self.phase = "cancelled" if self.cancel.is_set() else "done"
        self.log(f"search {'cancelled' if self.cancel.is_set() else 'finished'} in {time.time() - self.started:.0f} s")
        return self.result()

    def result(self):
        """Everything as plain JSON-able data."""
        out = []
        with self.lock:
            for (kind, value), f in self.findings.items():
                data = dict(f["data"])
                if kind in ("subdomain", "subdomain_secondary"):
                    ips = self.hosts.get(value)
                    data["ips"] = ips if ips is not None else None
                    if ips and self.wildcard_ips and set(ips) <= self.wildcard_ips and kind == "subdomain":
                        data["wildcard"] = True
                    kind = "subdomain"
                out.append({"kind": kind, "value": value, "data": _jsonable(data), "sources": sorted(f["sources"])})
            ips = {ip: _jsonable(info) for ip, info in self.ips.items()}
        return {"domain": self.domain, "findings": out, "ips": ips, "stats": self.stats,
                "profile": _jsonable(self.profile), "seconds": round(time.time() - self.started, 1),
                "wildcard": sorted(self.wildcard_ips)}


def rdap_registrant(j):
    for e in j.get("entities", []) or []:
        if "registrant" in (e.get("roles") or []):
            v = vcard(e)
            return v.get("org") or v.get("fn") or ""
    return ""


def vcard(entity):
    out = {}
    try:
        for item in entity.get("vcardArray", [None, []])[1]:
            name, _, typ, val = item[0], item[1], item[2], item[3]
            if name in ("fn", "org", "kind", "email") and isinstance(val, str):
                out[name] = val
            elif name == "adr":
                lab = (item[1] or {}).get("label") if isinstance(item[1], dict) else None
                if isinstance(val, list) and val and isinstance(val[-1], str) and val[-1]:
                    out["country"] = val[-1]
                if lab:
                    out["address"] = lab
    except (IndexError, TypeError, AttributeError):
        pass
    return out


def _jsonable(o):
    if isinstance(o, set):
        return sorted(o)
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items()}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    return o
