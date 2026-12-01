"""The company's own web site: main page, title/description, brands, social links, outbound
links to other company domains. When the live site blocks automated clients (Akamai,
Cloudflare bot walls are common), the latest Wayback Machine snapshot is read instead."""
import html as htmlmod
import json
import re
import time

import net
from registry import source

CHALLENGE = re.compile(r"Access Denied|Just a moment|cf-chl|captcha|Attention Required|Request unsuccessful|Incapsula", re.I)
COMMON = set("""google.com googleapis.com gstatic.com googletagmanager.com google-analytics.com doubleclick.net youtube.com
youtu.be facebook.com fb.com instagram.com linkedin.com twitter.com x.com t.co tiktok.com whatsapp.com wa.me apple.com
microsoft.com live.com office.com bing.com cloudflare.com jsdelivr.net unpkg.com jquery.com bootstrapcdn.com fontawesome.com
wordpress.org wordpress.com w.org gravatar.com wp.com vimeo.com spotify.com pinterest.com flickr.com github.com hotjar.com
schema.org w3.org adobe.com typekit.net cookiebot.com onetrust.com cookielaw.org hubspot.com hs-scripts.com recaptcha.net
amazonaws.com cloudfront.net akamaihd.net shopify.com wix.com squarespace.com zendesk.com intercom.io tawk.to
mailchimp.com list-manage.com addthis.com sharethis.com bit.ly goo.gl maps.google.com play.google.com apps.apple.com
creativecommons.org mozilla.org android.com""".split())


def _fetch_site(ctx):
    tried = []
    for url in (f"https://{ctx.domain}/", f"https://www.{ctx.domain}/", f"http://{ctx.domain}/"):
        r = ctx.http(url, timeout=20)
        tried.append(f"{url} -> {r.status or r.error}")
        if r.ok and not (CHALLENGE.search(r.text[:3000]) and len(r.text) < 20000):
            return r, url, "live", tried
    # fallback: newest Wayback snapshot of the home page
    # (the newest capture is often the bot wall itself, archived with its 403: walk back a year at a time)
    year = int(time.strftime("%Y"))
    for y in range(year, year - 4, -1):
        for target in (f"https://www.{ctx.domain}/", f"https://{ctx.domain}/"):
            r = ctx.http(f"https://web.archive.org/web/{y}id_/{target}", timeout=40)
            tried.append(f"wayback {y} {target} -> {r.status or r.error}")
            if r.ok and len(r.text) > 500 and not (CHALLENGE.search(r.text[:3000]) and len(r.text) < 20000):
                return r, target, "wayback", tried
    return None, None, None, tried


def _meta(html, name):
    for pat in (rf'<meta[^>]+(?:name|property)=["\']{name}["\'][^>]*content=["\']([^"\']*)',
                rf'<meta[^>]+content=["\']([^"\']*)["\'][^>]*(?:name|property)=["\']{name}["\']'):
        m = re.search(pat, html, re.I)
        if m:
            return htmlmod.unescape(m.group(1)).strip()
    return ""


@source(id="website", name="Company website (home page)", category="web",
        description="Fetches the home page (Wayback snapshot if the live site blocks bots): main URL, title, description, "
                    "social links, JSON-LD organisation data, brand names and links to other company domains.",
        url="https://<domain>/", cost="free; 1-4 requests")
def website(ctx):
    r, asked, how, tried = _fetch_site(ctx)
    if not r:
        ctx.website(f"https://{ctx.domain}/", note="blocked or unreachable during the search")
        raise ctx.Blocked("home page not reachable or blocked (" + "; ".join(tried[:3]) + ")")
    page = r.text[:3_000_000]
    if how == "wayback":
        m = re.match(r"https?://web\.archive\.org/web/(\d+)(?:id_)?/(.*)", r.url)
        final = m.group(2) if m else asked
        snap = m.group(1) if m else ""
        ctx.website(final, via="Wayback Machine snapshot " + snap[:8], note="live site blocked automated access")
        ctx.log(f"live site blocked; using Wayback snapshot {snap}")
    else:
        final = r.url
        ctx.website(final, status=r.status)
        freg = net.registrable(net.clean_host(final))
        if freg != ctx.domain:
            ctx.candidate_domain(freg, f"{ctx.domain} redirects to {freg}", 4)
    title = htmlmod.unescape(re.sub(r"\s+", " ", (re.search(r"<title[^>]*>(.*?)</title>", page, re.I | re.S) or [None, ""])[1])).strip()
    desc = _meta(page, "description")
    ogd = _meta(page, "og:description")
    site_name = _meta(page, "og:site_name") or _meta(page, "application-name")
    kw = _meta(page, "keywords")
    ctx.profile("title", title)
    ctx.profile("description", desc or ogd)
    ctx.profile("og_description", ogd)
    ctx.profile("keywords", kw)
    ctx.profile("site_name", site_name)
    ctx.profile("website_via", how)
    text = re.sub(r"(?is)<(script|style|noscript)[^>]*>.*?</\1>", " ", page)
    text = htmlmod.unescape(re.sub(r"<[^>]+>", " ", text))
    ctx.profile("text", re.sub(r"\s+", " ", text)[:30000])
    m = re.search(r'<html[^>]+lang=["\']([a-zA-Z-]{2,8})', page)
    if m:
        ctx.profile("language", m.group(1))
    if site_name:
        ctx.brand(site_name, "og:site_name of the home page")
        ctx.org_name(site_name, "og:site_name")
    if title:
        parts = [p.strip() for p in re.split(r"\s[|\-–—:·]\s", title) if p.strip()]
        for p in parts:
            if p.lower() in ("home", "início", "inicio", "homepage", "página inicial", "welcome", "bem-vindo"):
                continue
            if ctx.label.lower() in net.strip_accents(p).lower().replace(" ", "") or len(parts) == 1:
                ctx.brand(p, "home page title")
                ctx.org_name(p, "home page title")
    m = re.search(r"(?:©|&copy;|copyright)\s*(?:\d{4}\s*[-–]?\s*\d{0,4})?\s*([A-Z][^<|.]{2,60}?)(?:\.|\s+All|\s+Todos|\s*\||<|$)", page, re.I)
    if m:
        ctx.brand(m.group(1), "copyright line")
    # JSON-LD
    for block in re.findall(r'<script[^>]+application/ld\+json[^>]*>(.*?)</script>', page, re.I | re.S):
        try:
            data = json.loads(block.strip())
        except ValueError:
            continue
        stack = data if isinstance(data, list) else [data]
        while stack:
            o = stack.pop()
            if isinstance(o, list):
                stack.extend(o)
                continue
            if not isinstance(o, dict):
                continue
            stack.extend(o.get("@graph", []) if isinstance(o.get("@graph"), list) else [])
            t = o.get("@type")
            t = " ".join(t) if isinstance(t, list) else str(t or "")
            if re.search(r"Organization|Corporation|LocalBusiness|NGO|EducationalOrganization|WebSite", t):
                for k in ("name", "legalName", "alternateName"):
                    v = o.get(k)
                    for x in (v if isinstance(v, list) else [v]):
                        if isinstance(x, str) and x:
                            ctx.brand(x, f"JSON-LD {k}")
                            if k != "alternateName" and "WebSite" not in t:
                                ctx.org_name(x, f"JSON-LD {k}")
                b = o.get("brand")
                for x in (b if isinstance(b, list) else [b]):
                    if isinstance(x, dict) and x.get("name"):
                        ctx.brand(x["name"], "JSON-LD brand")
                    elif isinstance(x, str):
                        ctx.brand(x, "JSON-LD brand")
                same = o.get("sameAs") or []
                for u in (same if isinstance(same, list) else [same]):
                    if isinstance(u, str):
                        ctx.social_url(u)
                addr = o.get("address")
                if isinstance(addr, dict) and isinstance(addr.get("addressCountry"), str) and len(addr["addressCountry"]) == 2:
                    ctx.country(addr["addressCountry"], "address in the site's JSON-LD")
    # links
    hrefs = set(re.findall(r'href=["\']([^"\'#\s]+)', page, re.I))
    hrefs |= set(re.findall(r'https?:\\?/\\?/[^"\'\s<>)]+', page))
    lbl = ctx.label.lower()
    for u in hrefs:
        u = u.replace("\\/", "/")
        ctx.social_url(u)
        m = re.match(r"^(?:https?:)?//([^/:?#]+)", u, re.I)
        if not m:
            continue
        h = net.clean_host(m.group(1))
        if not net.valid_host(h) or "web.archive.org" in h:
            continue
        if net.under(h, ctx.domain):
            ctx.subdomain(h)
            continue
        reg = net.registrable(h)
        if reg in COMMON or net.is_provider(reg):
            continue
        rl = net.label_of(reg).lower()
        if len(lbl) >= 4 and (lbl in rl or rl in lbl):
            ctx.candidate_domain(reg, f"linked from the home page ({h})", 2, host=h)
        else:
            ctx.fact("outbound_link", reg)
