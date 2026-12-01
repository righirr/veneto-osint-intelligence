"""Search-engine dorking ("site:domain"), the Sublist3r technique: read up to N result pages and
collect host names, excluding the names already found so each page surfaces new ones.

Google, Bing and DuckDuckGo usually answer automated clients with a JavaScript or CAPTCHA
challenge. Veneto never tries to solve or bypass those: the source stops and is marked
"blocked". The Google Programmable Search JSON API (free key, 100 queries/day) is the
reliable way to get Google results - add the key and engine id in Settings."""
import re
import time
import urllib.parse

from registry import source

CHALLENGE = re.compile(r"unusual traffic|captcha|/sorry/|enablejs|please enable javascript|challenge-form|"
                       r"anomaly-modal|detected unusual|are you a robot|cf-chl", re.I)


def _query(ctx, found):
    excl = " ".join(f"-site:{h}" for h in sorted(found)[:12])
    return f"site:{ctx.domain} -site:www.{ctx.domain} {excl}".strip()


def _result_hosts(ctx, page, url):
    """Host names from result links and <cite> only. The query itself is echoed all over the
    page (search box, title, "-site:" exclusions), so it is removed first."""
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query).get("q", [""])[0]
    for echo in {q, urllib.parse.quote(q), urllib.parse.quote_plus(q), q.replace(" ", "+")}:
        if echo:
            page = page.replace(echo, " ")
    page = re.sub(r"-site:[^\s\"'&<]+", " ", page)
    bits = re.findall(r'href="([^"]+)"', page) + re.findall(r"<cite[^>]*>(.*?)</cite>", page, re.S)
    text = " ".join(urllib.parse.unquote(urllib.parse.unquote(re.sub(r"<[^>]+>", "", b))) for b in bits)
    return ctx.hosts_in(text.replace("&amp;", "&"))


def _dork(ctx, name, build_url, pages):
    found, total_new = set(), 0
    for page in range(pages):
        if ctx.cancelled:
            break
        # Sublist3r style: each new page excludes the names already seen; once the exclusion list
        # is full (query length), fall back to plain pagination.
        url = build_url(_query(ctx, found) if found else f"site:{ctx.domain}", page if len(found) > 12 else 0)
        r = ctx.http(url, headers={"Accept-Language": "en-US,en;q=0.8"})
        if r.status in (403, 429, 202) or (r.ok and CHALLENGE.search(r.text[:60000]) and not _result_hosts(ctx, r.text, url)):
            if page == 0:
                raise ctx.Blocked(f"{name} answered with a bot challenge (HTTP {r.status}); not bypassed")
            ctx.log(f"challenge on page {page + 1}, stopping", "warn")
            break
        if not r.ok:
            raise RuntimeError(r.error or f"HTTP {r.status}")
        hosts = set(_result_hosts(ctx, r.text, url)) - found
        for h in hosts:
            ctx.subdomain(h)
        found |= hosts
        total_new += len(hosts)
        ctx.log(f"page {page + 1}: {len(hosts)} new host(s)")
        if not hosts:
            break
        time.sleep(2.5)
    if not found:
        ctx.log("no host names in the results")


@source(id="google", name="Google search (site: dork)", category="search",
        description="Google web search for site:domain, up to N pages (Settings). Google usually blocks automated clients.",
        url="https://www.google.com/", cost="free; often blocked by a JavaScript/CAPTCHA wall")
def google(ctx):
    _dork(ctx, "Google", lambda q, p: f"https://www.google.com/search?q={urllib.parse.quote(q)}&num=100&hl=en&filter=0&start={p * 100}",
          int(ctx.setting("search_pages", 5)))


@source(id="bing", name="Bing search (site: dork)", category="search",
        description="Bing web search for site:domain, up to N pages (Settings).",
        url="https://www.bing.com/", cost="free; often returns a challenge to scripts")
def bing(ctx):
    _dork(ctx, "Bing", lambda q, p: f"https://www.bing.com/search?q={urllib.parse.quote(q)}&count=50&first={p * 50 + 1}&setlang=en",
          int(ctx.setting("search_pages", 5)))


@source(id="duckduckgo", name="DuckDuckGo (site: dork)", category="search",
        description="DuckDuckGo HTML endpoint for site:domain.",
        url="https://duckduckgo.com/", cost="free; often answers HTTP 202 (anomaly check) to scripts")
def duckduckgo(ctx):
    _dork(ctx, "DuckDuckGo", lambda q, p: f"https://html.duckduckgo.com/html/?q={urllib.parse.quote(q)}&s={p * 30}",
          min(int(ctx.setting("search_pages", 5)), 3))


@source(id="google-cse", name="Google Programmable Search API", category="search",
        description="Official Google Custom Search JSON API: site:domain over up to N×10 results. Needs a free API key and engine id (cx).",
        url="https://developers.google.com/custom-search/v1/overview", needs="google_cse_key",
        cost="free key: 100 queries/day")
def google_cse(ctx):
    key, cx = ctx.setting("google_cse_key"), ctx.setting("google_cse_cx")
    if not key or not cx:
        raise ctx.Skipped("no Google API key / engine id (cx) in Settings")
    found = set()
    for page in range(int(ctx.setting("search_pages", 5))):
        q = _query(ctx, found) if found else f"site:{ctx.domain}"
        r = ctx.http(f"https://www.googleapis.com/customsearch/v1?key={key}&cx={cx}&num=10&start={page * 10 + 1}"
                     f"&q={urllib.parse.quote(q)}", browser=False)
        if r.status in (403, 429):
            raise ctx.Blocked(f"HTTP {r.status}: {r.text[:120]}")
        if not r.ok:
            raise RuntimeError(r.error or f"HTTP {r.status}")
        items = r.json().get("items", [])
        hosts = {h for it in items for h in ctx.hosts_in(it.get("link", "") + " " + it.get("displayLink", ""))} - found
        for h in hosts:
            ctx.subdomain(h)
        found |= hosts
        if not items:
            break
