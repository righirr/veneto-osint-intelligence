"""Network helpers for Veneto: HTTP(S) fetches, DNS lookups and domain/IP utilities.

Python standard library only. DNS uses the `dig` binary (dnsutils, installed in the image)
when it is available, and falls back to DNS-over-HTTPS (dns.google JSON API) otherwise.
"""
import gzip
import ipaddress
import json
import re
import shutil
import socket
import ssl
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import zlib

BROWSER_UA = ("Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) "
              "Chrome/131.0 Safari/537.36")
TOOL_UA = "Veneto-OSINT/1.0 (passive reconnaissance; contact: local admin)"
MAX_BYTES = 12 * 1024 * 1024
HOST_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,62}$")

# Multi-label public suffixes we care about. Not the whole Public Suffix List (no pip, no
# download), but it covers the common country second levels. Anything else = last 2 labels.
MULTI_SUFFIXES = set("""
com.br net.br org.br gov.br edu.br ind.br art.br adv.br eng.br med.br tur.br app.br dev.br log.br srv.br tec.br
co.uk org.uk ac.uk gov.uk me.uk ltd.uk plc.uk net.uk
com.au net.au org.au edu.au gov.au co.nz org.nz net.nz govt.nz ac.nz
com.ar net.ar org.ar gob.ar com.mx org.mx gob.mx net.mx com.co net.co org.co gov.co com.pe org.pe gob.pe
com.uy org.uy com.py com.bo com.ec com.ve com.gt com.sv com.hn com.ni com.pa com.do com.cu
co.za org.za gov.za net.za co.ke co.ng com.ng com.eg co.ma
co.jp ne.jp or.jp ac.jp go.jp com.cn net.cn org.cn gov.cn com.hk org.hk com.tw org.tw com.sg org.sg gov.sg
co.kr or.kr go.kr co.in net.in org.in gov.in ac.in co.id or.id go.id com.my org.my gov.my com.ph com.vn com.pk
com.tr org.tr gov.tr com.sa org.sa gov.sa com.qa ae.org co.il org.il gov.il ac.il
com.pt org.pt gov.pt com.es org.es gob.es com.pl net.pl org.pl com.ua co.at or.at gv.at co.hu com.gr com.ro
com.ru org.ru net.ru com.de com.fr co.it
""".split())

# Hosting, CDN, cloud and SaaS operators. An IP whose ISP/org/ASN holder matches one of these is
# "third-party infrastructure", not an IP block the company owns.
PROVIDERS = [
    "amazon", "aws", "cloudfront", "cloudflare", "akamai", "microsoft", "azure", "google", "fastly",
    "digitalocean", "digital ocean", "ovh", "hetzner", "linode", "incapsula", "imperva", "oracle", "alibaba",
    "tencent", "godaddy", "wix", "squarespace", "shopify", "salesforce", "zendesk", "hubspot", "github",
    "heroku", "vercel", "netlify", "automattic", "wordpress", "rackspace", "softlayer", "ibm cloud",
    "leaseweb", "contabo", "hostgator", "locaweb", "kinghost", "umbler", "hostinger", "cdn77", "stackpath",
    "edgecast", "edgio", "limelight", "sucuri", "vultr", "choopa", "scaleway", "online s.a.s", "ionos",
    "1&1", "strato", "bluehost", "unified layer", "newfold", "a2 hosting", "dreamhost", "namecheap",
    "hostdime", "sendgrid", "mailchimp", "mailgun", "zoho", "proofpoint", "mimecast", "fortinet",
    "zscaler", "netskope", "apple", "meta platforms", "facebook", "twitter", "yahoo", "yandex",
    "bunny", "gcore", "g-core", "render", "fly.io", "railway", "webflow", "framer", "hostgator",
    "sitelock", "pantheon", "wpengine", "wp engine", "kinsta", "cloudways", "siteground", "liquid web",
    "equinix", "cogent", "hurricane electric", "lumen", "level 3", "zenlayer", "servers.com", "m247",
    "gandi", "exacttarget", "acoustic", "twilio", "sparkpost", "messagebird", "postmark", "amazon ses", "salesforce", "marketo", "pardot",
    "ascenty", "uol diveo", "uolhost", "tivit", "mandic", "brasil cloud", "magalu cloud", "redehost",
]


class Resp:
    def __init__(self, status, headers, body, url, error=None):
        self.status, self.headers, self.body, self.url, self.error = status, headers, body, url, error

    @property
    def text(self):
        ctype = (self.headers or {}).get("content-type", "")
        m = re.search(r"charset=([\w-]+)", ctype)
        try:
            return self.body.decode(m.group(1) if m else "utf-8", "replace")
        except LookupError:
            return self.body.decode("utf-8", "replace")

    def json(self):
        return json.loads(self.text)

    @property
    def ok(self):
        return self.status is not None and 200 <= self.status < 300


def _decode(body, enc):
    enc = (enc or "").lower()
    try:
        if "gzip" in enc or body[:2] == b"\x1f\x8b":
            return gzip.decompress(body)
        if "deflate" in enc:
            return zlib.decompress(body, -zlib.MAX_WBITS)
    except (OSError, zlib.error, EOFError):
        pass
    return body


def http(url, timeout=25, headers=None, data=None, method=None, browser=True, max_bytes=MAX_BYTES):
    """GET/POST a URL. Never raises: errors come back as Resp(status=None or HTTP code, error=...)."""
    h = {"User-Agent": BROWSER_UA if browser else TOOL_UA, "Accept-Encoding": "gzip, deflate",
         "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
         "Accept-Language": "en-US,en;q=0.9"}
    h.update(headers or {})
    if isinstance(data, (dict, list)):
        data = json.dumps(data).encode()
        h.setdefault("Content-Type", "application/json")
    elif isinstance(data, str):
        data = data.encode()
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
            body = r.read(max_bytes)
            hdrs = {k.lower(): v for k, v in r.headers.items()}
            return Resp(r.status, hdrs, _decode(body, hdrs.get("content-encoding")), r.geturl())
    except urllib.error.HTTPError as e:
        try:
            body = e.read(max_bytes)
        except Exception:
            body = b""
        hdrs = {k.lower(): v for k, v in (e.headers or {}).items()}
        return Resp(e.code, hdrs, _decode(body, hdrs.get("content-encoding")), url, error=f"HTTP {e.code}")
    except Exception as e:  # timeouts, DNS failures, TLS errors, resets
        return Resp(None, {}, b"", url, error=f"{type(e).__name__}: {e}"[:200])


# ── domains ──────────────────────────────────────────────────────────────────
def clean_host(h):
    h = (h or "").strip().lower().rstrip(".")
    h = re.sub(r"^[a-z]+://", "", h).split("/")[0].split(":")[0]
    while h.startswith("*.") or h.startswith("."):
        h = h[2:] if h.startswith("*.") else h[1:]
    return h


def valid_host(h):
    return bool(HOST_RE.match(h or ""))


def registrable(host):
    """example.co.uk for www.shop.example.co.uk (with the curated multi-label suffix list)."""
    host = clean_host(host)
    parts = host.split(".")
    if len(parts) < 2:
        return host
    if len(parts) >= 3 and ".".join(parts[-2:]) in MULTI_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def label_of(domain):
    """The registrable label: 'iatec' for iatec.com.br."""
    reg = registrable(domain)
    suffix_len = 2 if ".".join(reg.split(".")[-2:]) in MULTI_SUFFIXES else 1
    return ".".join(reg.split(".")[:-suffix_len])


def under(host, domain):
    host = clean_host(host)
    return host == domain or host.endswith("." + domain)


def is_provider(*names):
    text = " ".join(n for n in names if n).lower()
    for p in PROVIDERS:
        if re.search(r"(?<![a-z])" + re.escape(p) + r"(?![a-z])", text):
            return p
    return None


def is_public_ip(ip):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.is_global


# ── DNS ──────────────────────────────────────────────────────────────────────
HAVE_DIG = shutil.which("dig") is not None
DOH_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257, "SRV": 33}


def dig(name, rtype="A", server=None, timeout=5):
    """Return the answer strings for one record type ([] when none or on error)."""
    if HAVE_DIG:
        cmd = ["dig", "+short", "+time=%d" % timeout, "+tries=2", rtype, name]
        if server:
            cmd.insert(1, "@" + server)
        try:
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout * 3).stdout
        except (subprocess.SubprocessError, OSError):
            return []
        lines = [l.strip() for l in out.splitlines() if l.strip() and not l.startswith(";")]
        if rtype not in ("CNAME",):
            # +short prints a CNAME chain before the final answers; keep only matching records
            if rtype == "A":
                lines = [l for l in lines if re.match(r"^\d+\.\d+\.\d+\.\d+$", l)]
            elif rtype == "AAAA":
                lines = [l for l in lines if ":" in l and " " not in l]
        return lines
    r = http("https://dns.google/resolve?name=%s&type=%s" % (urllib.parse.quote(name), rtype), timeout=timeout + 5, browser=False)
    if not r.ok:
        return []
    try:
        ans = r.json().get("Answer", [])
    except ValueError:
        return []
    want = DOH_TYPES.get(rtype)
    return [a["data"] for a in ans if a.get("type") == want]


def axfr(domain, ns, timeout=8):
    """Try a zone transfer. Almost always refused; returns host names on success."""
    if not HAVE_DIG:
        return []
    try:
        out = subprocess.run(["dig", "@" + ns, domain, "AXFR", "+time=%d" % timeout, "+tries=1"],
                             capture_output=True, text=True, timeout=timeout * 2).stdout
    except (subprocess.SubprocessError, OSError):
        return []
    if "Transfer failed" in out or "XFR size" not in out:
        return []
    names = set()
    for line in out.splitlines():
        if line and not line.startswith(";"):
            names.add(clean_host(line.split()[0]))
    return sorted(names)


def resolve(host):
    """IPv4 + IPv6 addresses for a host name via the system resolver."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (socket.gaierror, UnicodeError, OSError):
        return []
    return sorted({i[4][0] for i in infos})


def range_to_cidrs(start, end):
    try:
        return [str(n) for n in ipaddress.summarize_address_range(ipaddress.ip_address(start), ipaddress.ip_address(end))]
    except (ValueError, TypeError):
        return []


def tokens(text):
    """Distinctive lowercase words of an organisation name, for fuzzy owner matching."""
    stop = {"the", "inc", "ltd", "llc", "sa", "s.a", "ltda", "corp", "corporation", "company", "co", "de", "da",
            "do", "dos", "das", "e", "and", "of", "group", "grupo", "limited", "gmbh", "ag", "plc", "bv", "nv",
            "srl", "spa", "sas", "comercio", "industria", "servicos", "services", "brasil", "brazil", "holding",
            "holdings", "international", "global", "tecnologia", "technology", "technologies", "network", "networks",
            "telecom", "comunicacao", "comunicacoes", "internet", "solutions", "solucoes", "systems", "sistemas"}
    t = re.sub(r"[^a-z0-9 ]", " ", strip_accents(text or "").lower())
    return {w for w in t.split() if len(w) >= 3 and w not in stop}


def strip_accents(s):
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFKD", s or "") if not unicodedata.combining(c))
