"""Google data without scraping google.com.

1. "Google results (pasted)": you run the Google searches yourself in your own browser (site:domain,
   "Who is <company>?", "<company> linkedin" ...), select the whole results page, copy it and paste it
   into the Search page. Veneto never contacts google.com for this source; it only reads the text you
   pasted. Nothing is automated and no bot detection is involved.
2. "Google Knowledge Graph": Google's official Knowledge Graph Search API (free key) answers
   "who is this company?": name, short description, a Wikipedia abstract and the official website.
"""
import re
import urllib.parse

import net
from engine import parse_social
from registry import source

# a URL in Google's results text, as copied from the page: "https://portal.iatec.com › login › page"
URL_RX = re.compile(r"(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,24}(?:\s*›\s*[^\s›]+)*", re.I)
SOCIAL_HOSTS = ("instagram.com", "linkedin.com", "twitter.com", "x.com", "facebook.com", "youtube.com", "tiktok.com")
NOISE = {"google.com", "gstatic.com", "googleusercontent.com", "youtube.com", "wikipedia.org", "schema.org",
         "w3.org", "googleapis.com", "goo.gl", "g.co", "google.com.br"}


def _compact(s):
    return re.sub(r"[^a-z0-9]", "", net.strip_accents(s or "").lower())


def _ours(ctx, text):
    """True when a handle or name belongs to the company: it contains the domain label (or the label contains it)."""
    t, lab = _compact(text), _compact(ctx.label)
    return len(lab) >= 3 and len(t) >= 3 and (lab in t or (t in lab and len(t) >= 4))


def parse_pasted(ctx, text):
    """Returns (hosts under the domain, social urls, other company-looking domains, snippet text)."""
    text = (text or "").replace(" ", " ")
    subs = set(ctx.hosts_in(text))
    socials, others = set(), set()
    for m in URL_RX.finditer(text):
        raw = m.group(0)
        # Google prints a result URL as "host › path › more"; turn it back into a URL
        url = re.sub(r"\s*›\s*", "/", raw)
        if not url.lower().startswith("http"):
            url = "https://" + url
        host = net.clean_host(url)
        if not net.valid_host(host) or "." not in host:
            continue
        reg = net.registrable(host)
        if any(host == s or host.endswith("." + s) for s in SOCIAL_HOSTS):
            p = parse_social(url)
            if p and _ours(ctx, p[2]):
                socials.add(p[1])
            continue
        if reg in NOISE or net.under(host, ctx.domain):
            continue
        if _ours(ctx, net.label_of(reg)):
            others.add((reg, host))
    return subs, socials, others


@source(id="google-paste", name="Google results (pasted)", category="search",
        description="Google results you copy from your own browser and paste on the Search page (site:domain, "
                    "\"Who is <company>?\", \"<company> linkedin\" ...). Host names under the domain become subdomains, "
                    "the company's social pages become social accounts, other domains with the company name become "
                    "secondary-domain leads (validated like any other), and the snippets help the business segment.",
        url="https://www.google.com/", cost="free; you run the searches, Veneto never contacts google.com")
def google_paste(ctx):
    text = ctx.setting("_google_paste") or ""
    if not text.strip():
        raise ctx.Skipped("no Google results were pasted for this search")
    subs, socials, others = parse_pasted(ctx, text)
    for h in subs:
        ctx.subdomain(h)
    for url in socials:
        ctx.social_url(url)
    for reg, host in others:
        ctx.candidate_domain(reg, f"{host} appears in the pasted Google results", 1, host=host)
    # snippets: plain text for the segment classifier (no URLs)
    ctx.profile("google_text", re.sub(r"\s+", " ", URL_RX.sub(" ", text))[:20000])
    ctx.log(f"pasted text: {len(text)} characters, {len(subs)} host name(s), {len(socials)} social page(s), "
            f"{len(others)} other domain(s) with the company name")


@source(id="google-kg", name="Google Knowledge Graph", category="profile",
        description="Google's official Knowledge Graph Search API answers \"who is this company?\": the organisation's "
                    "name, a short description, a Wikipedia abstract (used for the business segment) and its official "
                    "website. Only an entity whose website is the domain, or whose name is the domain label, is used.",
        url="https://developers.google.com/knowledge-graph", needs="google_kg_key",
        cost="free key (Google Cloud); 1 request per search")
def google_kg(ctx):
    key = ctx.setting("google_kg_key")
    if not key:
        raise ctx.Skipped("no Google Knowledge Graph API key in Settings")
    q = urllib.parse.urlencode({"query": ctx.label, "key": key, "limit": 20, "languages": "en,pt,es"})
    r = ctx.http(f"https://kgsearch.googleapis.com/v1/entities:search?{q}", browser=False)
    if r.status in (400, 401, 403):
        try:
            msg = r.json().get("error", {}).get("message", "")
        except ValueError:
            msg = ""
        raise ctx.Blocked(f"key refused (HTTP {r.status}) {msg[:120]}".strip())
    if r.status == 429:
        raise ctx.Blocked("quota exceeded (HTTP 429)")
    if not r.ok:
        raise RuntimeError(r.error or f"HTTP {r.status}")
    best = None
    for el in r.json().get("itemListElement", []):
        e = el.get("result", {})
        site = net.registrable(net.clean_host(e.get("url", ""))) if e.get("url") else ""
        if site == ctx.domain:
            match = 2           # the entity's official website is the domain
        elif not site and _compact(e.get("name")) == _compact(ctx.label):
            match = 1           # same name, no website to compare
        else:
            continue
        if not best or (match, el.get("resultScore", 0)) > best[0]:
            best = ((match, el.get("resultScore", 0)), e)
    if not best:
        ctx.log(f"no Knowledge Graph entity with website {ctx.domain} or name \"{ctx.label}\"")
        return
    (match, _), e = best
    how = "website match" if match == 2 else "name match"
    name = e.get("name", "")
    ctx.log(f"entity: {name} ({', '.join(t for t in e.get('@type', []) if t != 'Thing')}; {how})")
    if name:
        ctx.org_name(name, f"Google Knowledge Graph ({how})")
        ctx.brand(name, "Google Knowledge Graph name")
    if e.get("description"):
        ctx.profile("kg_description", e["description"])
    dd = e.get("detailedDescription") or {}
    if dd.get("articleBody"):
        ctx.profile("kg_article", dd["articleBody"])
        ctx.fact("knowledge_graph", dd["articleBody"][:400], url=dd.get("url", ""))
