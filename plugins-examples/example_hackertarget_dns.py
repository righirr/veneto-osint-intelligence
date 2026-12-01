"""Example Veneto plugin: copy it into data/plugins/ (or paste it on the Sources page) and the
next search uses it. It asks HackerTarget's DNS lookup for the domain's MX/NS host names.

Every @source function receives a ctx object:
  ctx.domain, ctx.label, ctx.setting(key), ctx.log(msg)
  ctx.http(url) -> response (.status .ok .text .json()), ctx.json(url), ctx.dig(name, "MX")
  ctx.host(name)        any host name: a subdomain, or a lead for another domain
  ctx.subdomain(name)   ctx.candidate_domain(domain, reason, weight)
  ctx.social_url(url)   ctx.brand(name, reason)   ctx.netblock("192.0.2.0/24", org="...")
  raise ctx.Blocked("...") or ctx.Skipped("...") to say why nothing came back
"""
from registry import source


@source(id="ht-dnslookup", name="HackerTarget DNS lookup (example plugin)", category="dns",
        description="All record types HackerTarget returns for the domain; host names become subdomains.",
        url="https://hackertarget.com/dns-lookup/", cost="free: shares the 50/day HackerTarget quota")
def run(ctx):
    r = ctx.http(f"https://api.hackertarget.com/dnslookup/?q={ctx.domain}", browser=False)
    if not r.ok or "API count exceeded" in r.text:
        raise ctx.Blocked(r.error or "quota exceeded")
    for host in ctx.hosts_in(r.text):
        ctx.host(host)
