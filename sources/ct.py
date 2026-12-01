"""Certificate Transparency logs: every public TLS certificate lists its host names.
Used here only to discover names (subdomains, and other domains sharing a certificate),
not to report certificate details."""
import time

import net
from registry import source


def _san_leads(ctx, certs, src_name):
    """Other registrable domains that share a certificate with the primary domain."""
    for names in certs:
        regs = {net.registrable(n) for n in names if net.valid_host(net.clean_host(n))}
        others = regs - {ctx.domain}
        if not others or len(regs) > 20:      # big shared/CDN certificates say nothing about ownership
            continue
        for d in others:
            ctx.candidate_domain(d, f"shares a TLS certificate with {ctx.domain} ({src_name})", 2,
                                 host=next((n for n in names if net.registrable(n) == d), None))


@source(id="crtsh", name="crt.sh (Certificate Transparency)", category="subdomains",
        description="Sectigo's crt.sh search over all CT logs: host names in certificates issued for *.domain.",
        url="https://crt.sh/", cost="free, no key; slow for big domains")
def crtsh(ctx):
    data = None
    for attempt in range(3):
        r = ctx.http(f"https://crt.sh/?q=%25.{ctx.domain}&output=json", timeout=90, browser=False)
        if r.ok:
            try:
                data = r.json()
                break
            except ValueError:
                pass
        if r.status == 429:
            raise ctx.Blocked("rate limited (HTTP 429)")
        ctx.log(f"attempt {attempt + 1} failed: {r.error or r.status}", "warn")
        time.sleep(4)
    if data is None:
        raise RuntimeError("crt.sh did not answer (it is often overloaded)")
    certs = {}
    for row in data:
        names = set()
        for n in (row.get("name_value", "") + "\n" + row.get("common_name", "")).split("\n"):
            n = net.clean_host(n)
            if n and net.valid_host(n):
                names.add(n)
        certs.setdefault(row.get("id"), set()).update(names)
        for n in names:
            if net.under(n, ctx.domain):
                ctx.subdomain(n)
    _san_leads(ctx, certs.values(), "crt.sh")
    ctx.log(f"{len(data)} certificate entries")


@source(id="certspotter", name="Cert Spotter (SSLMate)", category="subdomains",
        description="SSLMate's CT monitor API: DNS names of unexpired certificates for the domain and its subdomains.",
        url="https://sslmate.com/certspotter/api/", cost="free, no key: ~100 requests/hour per IP")
def certspotter(ctx):
    after, pages, certs = None, 0, []
    while pages < 6 and not ctx.cancelled:
        url = (f"https://api.certspotter.com/v1/issuances?domain={ctx.domain}&include_subdomains=true"
               f"&expand=dns_names" + (f"&after={after}" if after else ""))
        r = ctx.http(url, browser=False)
        if r.status == 429:
            if pages:
                break
            raise ctx.Blocked("rate limited (HTTP 429, free tier ~100 requests/hour)")
        if not r.ok:
            raise RuntimeError(r.error or f"HTTP {r.status}")
        rows = r.json()
        if not rows:
            break
        for row in rows:
            names = {net.clean_host(n) for n in row.get("dns_names", [])}
            certs.append(names)
            for n in names:
                ctx.host(n) if net.under(n, ctx.domain) else None
        after = rows[-1].get("id")
        pages += 1
        if len(rows) < 100:
            break
    _san_leads(ctx, certs, "Cert Spotter")
    ctx.log(f"{len(certs)} certificates in {pages} page(s)")
