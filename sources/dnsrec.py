"""DNS: the domain's own records (NS, MX, SOA, TXT/SPF, DMARC), a zone-transfer attempt, a
small dictionary brute force (Sublist3r/subbrute style) and a TLD sweep of the brand name."""
import concurrent.futures as cf
import ipaddress
import re
import uuid

import net
from registry import source

WORDS_SMALL = """www mail webmail smtp pop imap mx mx1 mx2 ns ns1 ns2 ns3 dns dns1 dns2 vpn vpn1 vpn2 remote ra sslvpn
portal intranet extranet admin api api2 apis app apps dev develop development test testing qa uat hml homolog homologacao
stage staging stg prod beta demo sandbox old new legacy blog shop store loja ecommerce pay payment pagamento checkout cdn
static assets img images media files download downloads upload ftp sftp git gitlab github jenkins ci jira confluence wiki
docs doc help support suporte helpdesk servicedesk ticket tickets status monitor monitoring grafana kibana zabbix nagios
auth sso login id identity accounts account adfs owa exchange autodiscover lyncdiscover sip meet teams lync crm erp sap
hr rh rh-online portalrh careers carreiras jobs vagas trabalhe-conosco news noticias events eventos m mobile wap
cloud backup bkp db sql mysql mssql oracle redis mongo elastic search proxy gw gateway fw firewall waf lb edge
secure security cert pki ca radius ldap ad dc dc1 dc2 time ntp print fax voip pbx crm2 bi data analytics report
reports relatorios dashboard painel cpanel webdisk whm plesk direct origin www2 www3 web web1 web2 server srv srv1
host mail1 mail2 mail3 email correio newsletter mkt marketing lp promo forms survey ead lms moodle aluno alunos
portaldoaluno academico biblioteca library cliente clientes customer customers partner partners parceiros fornecedores
supplier suppliers b2b b2c franquia franquias ir investidores investor investors ri en es pt br us uk eu latam
""".split()
WORDS_MEDIUM_EXTRA = """a b c d e dev1 dev2 test1 test2 qa1 qa2 stage1 api-dev api-test api-hml api-qa app-dev app-test
admin2 owa2 mail4 mail5 smtp1 smtp2 smtp3 relay mta mx3 mx4 imap1 pop3 vpn3 vpn-ssl citrix rdp rdweb rds ts
storefront xenapp horizon view vdi gp globalprotect fortigate forti fortimail sophos paloalto checkpoint
wifi guest captive nac ise radius1 radius2 ldap1 ldaps ad1 ad2 adfs2 sts fs federation oauth openid keycloak okta
apigw api-gateway graphql ws wss socket chat bot whatsapp sms push notifications callback webhook webhooks hooks
k8s kubernetes rancher docker registry harbor nexus artifactory sonar sonarqube vault consul prometheus alertmanager
elk logstash splunk siem soc graylog sentry apm newrelic datadog uptime health ping
office o365 sharepoint onedrive teams2 zoom webex meet2 calendar agenda
erp2 totvs protheus rm senior sankhya oracleebs ebs peoplesoft workday successfactors salesforce sfdc
shop2 store2 cart produtos catalogo catalog marketplace seller sellers vendedor
m2 mobileapi android ios app2 apps2 play
""".split()
TLDS_DEFAULT = ("com net org info biz co io us ca mx br com.br net.br org.br ar com.ar cl co com.co pe com.pe uy com.uy "
                "py com.py ec com.ec bo com.bo ve uk co.uk de fr es it pt nl be ch at ie se no dk fi pl eu "
                "au com.au nz jp cn com.cn in co.in sg hk za co.za ae sa tr ru").split()


@source(id="dns-records", name="DNS records (dig)", category="dns",
        description="NS, MX, SOA, TXT/SPF, DMARC and CAA of the domain with dig (like host -t ns/mx/soa, nslookup, "
                    "MXToolbox, DNSChecker). SPF ip4/ip6 ranges become IP-block leads; record targets become host names.",
        url="local dig", cost="free, local")
def dns_records(ctx):
    d = ctx.domain
    ns = [n.rstrip(".") for n in ctx.dig(d, "NS")]
    mx = [m.split()[-1].rstrip(".") for m in ctx.dig(d, "MX") if m.split()]
    soa = ctx.dig(d, "SOA")
    txt = [t.strip('"') for t in ctx.dig(d, "TXT")]
    dmarc = [t.strip('"') for t in ctx.dig("_dmarc." + d, "TXT")]
    if not ns and not net.resolve(d):
        raise RuntimeError(f"{d} has no NS records and does not resolve")
    for n in ns:
        ctx.fact("ns", n)
        ctx.host(n)
        reg = net.registrable(n)
        if reg != d and not net.is_provider(n) and not re.search(r"awsdns|azure-dns|domaincontrol|cloudflare|registrar|dns\.|nsone|ultradns|dnsmadeeasy|akam", n):
            ctx.candidate_domain(reg, f"name server {n} of {d}", 1, host=n)
    for m in mx:
        ctx.fact("mx", m)
        ctx.host(m) if net.under(m, d) else None
    for s in soa:
        ctx.fact("soa", s)
    for t in txt:
        ctx.fact("txt", t)
    for t in dmarc:
        ctx.fact("dmarc", t)
        for addr in re.findall(r"mailto:[^@\s;,]+@([a-z0-9.-]+)", t, re.I):
            if not net.under(addr, d) and ctx.label in addr.lower():
                ctx.candidate_domain(addr, f"DMARC report address on {addr}", 1)
    for c in ctx.dig(d, "CAA"):
        ctx.fact("caa", c)
    # SPF: follow includes that belong to the company (not mail providers) for ip4/ip6 ranges
    seen = set()

    def spf(name, depth):
        if name in seen or depth > 4:
            return
        seen.add(name)
        recs = [t.strip('"').replace('" "', "") for t in ctx.dig(name, "TXT")]
        for rec in recs:
            if not rec.lower().startswith("v=spf1"):
                continue
            if name != d:
                ctx.fact("spf", f"{name}: {rec}")
            else:
                ctx.fact("spf", rec)
            for mech in rec.split():
                m = re.match(r"^[+?~-]?(ip4|ip6):(\S+)$", mech, re.I)
                if m:
                    try:
                        n_ = ipaddress.ip_network(m.group(2), strict=False)
                    except ValueError:
                        continue
                    ctx.netblock(str(n_), spf=True, evidence=f"SPF of {name}")
                    continue
                m = re.match(r"^[+?~-]?(include|redirect)[:=](\S+)$", mech, re.I)
                if m:
                    inc = net.clean_host(m.group(2))
                    if net.under(inc, d) or (ctx.label in inc and not net.is_provider(inc)):
                        if net.under(inc, d):
                            ctx.host(inc)
                        else:
                            ctx.candidate_domain(net.registrable(inc), f"SPF include {inc}", 1, host=inc)
                        spf(inc, depth + 1)
    spf(d, 0)


@source(id="axfr", name="DNS zone transfer (AXFR)", category="dns",
        description="Asks each authoritative name server for a full zone transfer. Almost always refused, but a misconfigured server gives every name.",
        url="local dig", cost="free, local")
def axfr(ctx):
    ns = [n.rstrip(".") for n in ctx.dig(ctx.domain, "NS")]
    if not ns:
        raise ctx.Skipped("no name servers")
    got = 0
    for n in ns[:6]:
        names = net.axfr(ctx.domain, n)
        if names:
            got += len(names)
            ctx.log(f"zone transfer ALLOWED by {n}: {len(names)} names", "warn")
            for h in names:
                ctx.host(h)
    if not got:
        ctx.log(f"refused by all {len(ns[:6])} name servers (expected)")


@source(id="dns-bruteforce", name="DNS brute force (wordlist)", category="subdomains",
        description="Resolves common subdomain names (wordlist size in Settings) with wildcard detection, like subbrute in Sublist3r.",
        url="local resolver", cost="free, local; a few hundred DNS queries")
def bruteforce(ctx):
    mode = ctx.setting("bruteforce", "small")
    if mode == "off":
        raise ctx.Skipped("turned off in Settings")
    words = WORDS_SMALL + (WORDS_MEDIUM_EXTRA if mode == "medium" else [])
    words = list(dict.fromkeys(words))
    wild = set(net.resolve(f"veneto-{uuid.uuid4().hex[:12]}.{ctx.domain}"))
    if wild:
        ctx.log(f"wildcard DNS detected ({', '.join(sorted(wild))}); names resolving only to it are ignored", "warn")
    names = [f"{w}.{ctx.domain}" for w in words]
    hits = 0
    with cf.ThreadPoolExecutor(max_workers=32) as ex:
        for name, ips in zip(names, ex.map(net.resolve, names)):
            if ctx.cancelled:
                break
            if ips and not (wild and set(ips) <= wild):
                hits += 1
                ctx.subdomain(name)
    ctx.log(f"{hits} of {len(names)} names resolve")


@source(id="tld-sweep", name="TLD sweep (brand × TLDs)", category="domains",
        description="Checks whether the brand name exists under other TLDs (e.g. brand.com.br, brand.net). Each hit is only a lead; "
                    "the validation step decides whether it belongs to the company.",
        url="local dig", cost="free, local")
def tld_sweep(ctx):
    if not ctx.setting("tld_sweep", True):
        raise ctx.Skipped("turned off in Settings")
    tlds = (ctx.setting("tlds") or " ".join(TLDS_DEFAULT)).replace(",", " ").split()
    names = [f"{ctx.label}.{t.strip('.')}" for t in tlds if f"{ctx.label}.{t.strip('.')}" != ctx.domain]
    with cf.ThreadPoolExecutor(max_workers=16) as ex:
        for name, ns in zip(names, ex.map(lambda n: net.dig(n, "NS"), names)):
            if ns:
                ctx.candidate_domain(name, "brand name registered under another TLD", 0)
