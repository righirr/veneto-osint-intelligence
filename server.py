"""Veneto - OSINT seed discovery for a company's primary domain.

Web server + JSON API (Python standard library only). Everything is behind a sign-in
(PBKDF2 + HMAC-signed cookie). Nothing runs in the background: a search starts only when
someone presses Search (or POSTs /api/search), and it stops when it is done.
"""
import hashlib
import hmac
import html
import json
import logging
import logging.handlers
import os
import platform
import re
import secrets
import sqlite3
import sys
import threading
import time
import traceback
from collections import deque
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit, quote

import engine as engine_mod
import net
import registry
import report
from store import Store, OUTPUT_KINDS, SECRET_KEYS, DEFAULT_SETTINGS, LIMITS

VERSION = "1.6.0"
APP_DIR = Path(__file__).parent
DATA_DIR = Path(os.environ.get("DATA_DIR", APP_DIR / "data"))
STATIC = APP_DIR / "static"
SOURCES_DIR = APP_DIR / "sources"
PLUGIN_DIR = DATA_DIR / "plugins"
CUSTOM_FILE = DATA_DIR / "custom_sources.json"
ENV_PATH = DATA_DIR / "auth.env"
INITIAL_PW_PATH = DATA_DIR / "initial-password.txt"
LOG_PATH = DATA_DIR / "veneto.log"
HOST = os.environ.get("HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT", "8450"))
SESSION_HOURS = float(os.environ.get("SESSION_HOURS", "12"))
PBKDF2_ROUNDS = 200_000
COOKIE = "veneto_session"
MAX_FAILS, LOCK_SECONDS = 5, 300
TYPES = {".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8",
         ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2"}
STATIC_OK = re.compile(r"^/(index\.html|app\.js|style\.css|favicon\.svg|lookfeel/(looks|base)\.css|lookfeel/lookfeel\.js|"
                       r"lookfeel/fonts/[a-z0-9-]+\.woff2)$")
CSP = ("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
       "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
STARTED = time.time()
LOGIN = (APP_DIR / "login.html").read_text()

STORE: Store = None
LOG_RING = deque(maxlen=600)
log = logging.getLogger("veneto")


def setup_logging():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    fmt = logging.Formatter("%(asctime)s %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    fh = logging.handlers.RotatingFileHandler(LOG_PATH, maxBytes=1_000_000, backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)

    class Ring(logging.Handler):
        def emit(self, rec):
            LOG_RING.append({"ts": rec.created, "level": rec.levelname.lower(), "msg": rec.getMessage()[:1000]})
    log.addHandler(fh)
    log.addHandler(sh)
    log.addHandler(Ring())
    log.setLevel(logging.INFO)


def applog(msg, level="info"):
    if level == "debug":
        log.debug(msg)
    else:
        getattr(log, {"warn": "warning"}.get(level, level), log.info)(msg)


# ── credentials (same scheme as the other apps) ────────────────────────────────
def read_auth():
    out = {}
    if ENV_PATH.exists():
        for line in ENV_PATH.read_text().splitlines():
            k, sep, v = line.partition("=")
            if sep:
                out[k.strip()] = v.strip()
    return out


def write_auth(values):
    env = read_auth()
    env.update(values)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    tmp = ENV_PATH.with_suffix(".tmp")
    tmp.write_text("".join(f"{k}={v}\n" for k, v in env.items()))
    os.chmod(tmp, 0o600)
    tmp.replace(ENV_PATH)


def hash_password(password, salt_hex=None):
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    return salt.hex(), hashlib.pbkdf2_hmac("sha256", password.encode(), salt, PBKDF2_ROUNDS).hex()


def set_credentials(username, password):
    salt, digest = hash_password(password)
    write_auth({"USERNAME": username, "PASSWORD_SALT": salt, "PASSWORD_HASH": digest,
                "SESSION_SECRET": secrets.token_hex(32)})
    INITIAL_PW_PATH.unlink(missing_ok=True)


def ensure_credentials():
    if read_auth().get("PASSWORD_HASH"):
        return
    username = os.environ.get("APP_USERNAME", "admin")
    password = secrets.token_urlsafe(12)
    set_credentials(username, password)
    INITIAL_PW_PATH.write_text(f"username: {username}\npassword: {password}\n"
                               "Change it with: docker compose exec -it veneto python3 set_password.py\n")
    os.chmod(INITIAL_PW_PATH, 0o600)
    log.info(f"[auth] random initial password written to {INITIAL_PW_PATH}")


def check_login(username, password):
    env = read_auth()
    user_ok = hmac.compare_digest(username.encode(), env.get("USERNAME", "").encode())
    _, digest = hash_password(password, env.get("PASSWORD_SALT") or "00")
    return user_ok & hmac.compare_digest(digest, env.get("PASSWORD_HASH", ""))


def _sign(payload):
    return hmac.new(read_auth().get("SESSION_SECRET", "").encode(), payload.encode(), "sha256").hexdigest()


def make_session(username):
    payload = f"{username}|{int(time.time() + SESSION_HOURS * 3600)}"
    return f"{payload}|{_sign(payload)}"


def valid_session(value):
    user, _, rest = (value or "").partition("|")
    exp, _, sig = rest.partition("|")
    if not (user and exp.isdigit() and sig) or int(exp) < time.time():
        return None
    return user if hmac.compare_digest(sig, _sign(f"{user}|{exp}")) else None


_fails, _flock = {}, threading.Lock()


def locked_for(ip):
    with _flock:
        n, until = _fails.get(ip, (0, 0))
        return max(0, int(until - time.time())) if n >= MAX_FAILS else 0


def record_fail(ip):
    with _flock:
        n, until = _fails.get(ip, (0, 0))
        if n >= MAX_FAILS and until < time.time():
            n = 0
        n += 1
        _fails[ip] = (n, time.time() + LOCK_SECONDS if n >= MAX_FAILS else 0)


# ── sources ──────────────────────────────────────────────────────────────────────
def load_sources():
    srcs, errors = registry.load_all(SOURCES_DIR, PLUGIN_DIR, CUSTOM_FILE)
    return srcs, errors


def sources_view():
    srcs, errors = load_sources()
    settings = STORE.settings()
    disabled = set(settings.get("disabled_sources", []))
    rank = {r["source_id"]: r for r in STORE.ranking()}
    out = []
    for s in srcs:
        m = s.meta()
        m["enabled"] = s.id not in disabled
        m["file"] = getattr(s, "file", "")
        m["key_set"] = bool(settings.get(s.needs)) if s.needs else None
        m["ranking"] = rank.get(s.id)
        out.append(m)
    out.sort(key=lambda m: (m["ranking"] or {}).get("rank", 999))
    customs = json.loads(CUSTOM_FILE.read_text()) if CUSTOM_FILE.exists() else []
    plugins = sorted(p.name for p in PLUGIN_DIR.glob("*.py")) if PLUGIN_DIR.is_dir() else []
    return {"sources": out, "errors": errors, "custom": customs, "plugins": plugins,
            "plugin_dir": str(PLUGIN_DIR), "categories": registry.CATEGORIES}


# ── searches ─────────────────────────────────────────────────────────────────────
ACTIVE = {}            # run_id -> {"engine": Engine, "org": {...}, "thread": Thread}
ACTIVE_LOCK = threading.Lock()


def normalize_domain(raw):
    """company.com from 'https://www.company.com/x', 'shop.company.com.br' -> company.com.br."""
    d = net.clean_host(raw or "")
    if not net.valid_host(d) or "." not in d:
        return None
    return net.registrable(d)


GOOGLE_PASTE_MAX = 300_000      # characters of pasted Google results per search


def start_search(raw_domain, user, google_paste=""):
    domain = normalize_domain(raw_domain)
    if not domain:
        return None, "That is not a valid domain name (example: company.com)."
    with ACTIVE_LOCK:
        if ACTIVE:
            rid = next(iter(ACTIVE))
            return None, f"A search is already running ({ACTIVE[rid]['org']['domain']}). Wait for it or stop it."
        org = STORE.org(domain, create=True)
        run_id = STORE.new_run(org["id"])
        settings = STORE.settings()
        settings["_data_dir"] = str(DATA_DIR)
        settings["_google_paste"] = (google_paste or "")[:GOOGLE_PASTE_MAX]
        srcs, errors = load_sources()
        disabled = set(settings.get("disabled_sources", []))
        srcs = [s for s in srcs if s.id not in disabled]
        for e in errors:
            log.warning(f"plugin not loaded: {e['file']}: {e['error'].splitlines()[-1] if e['error'] else ''}")
        eng = engine_mod.Engine(domain, srcs, settings, logger=applog)
        t = threading.Thread(target=_worker, args=(run_id, org, eng), name=f"search-{run_id}", daemon=True)
        ACTIVE[run_id] = {"engine": eng, "org": org, "thread": t, "user": user}
    log.info(f"search #{run_id} for {domain} started by {user!r} with {len(srcs)} source(s)")
    t.start()
    return run_id, None


def _stats_rows(run_id, eng, result, meta):
    rows = []
    findings = [f for f in result["findings"] if f["kind"] in OUTPUT_KINDS and
                not (f["kind"] == "domain" and f["data"].get("confidence") == "low")]
    for sid, st in eng.stats.items():
        mine = [f for f in findings if sid in f["sources"]]
        uniq = [f for f in mine if len(f["sources"]) == 1]
        by_kind = {}
        for f in mine:
            by_kind[f["kind"]] = by_kind.get(f["kind"], 0) + 1
        m = meta.get(sid, {})
        rows.append((run_id, sid, m.get("name", sid), m.get("category", ""), st["status"], st["seconds"], st["message"],
                     st.get("requests", 0), len(mine), len(uniq), json.dumps(by_kind)))
    return rows


def _worker(run_id, org, eng):
    try:
        result = eng.run()
        status = "cancelled" if eng.cancel.is_set() else "done"
        meta = {s.id: s.meta() for s in eng.sources}
        rows = _stats_rows(run_id, eng, result, meta)
        stats = [{"source_id": r[1], "name": r[2], "status": r[4], "seconds": r[5], "items": r[8], "unique_items": r[9]} for r in rows]
        m = report.model(org, {"id": run_id}, result["findings"], stats=stats)
        STORE.save_result(run_id, org["id"], result, rows, m["counts"], status,
                          name=(m["org_names"][0] if m["org_names"] else None))
        log.info(f"search #{run_id} for {org['domain']} {status} in {result['seconds']:.0f} s: " +
                 ", ".join(f"{k} {v}" for k, v in m["counts"].items()))
    except Exception as e:
        log.error(f"search #{run_id} failed: {traceback.format_exc()[-1500:]}")
        STORE.fail_run(run_id, f"{type(e).__name__}: {e}")
    finally:
        STORE.save_events(run_id, eng.events)
        with ACTIVE_LOCK:
            ACTIVE.pop(run_id, None)


def live(run_id, since=0):
    a = ACTIVE.get(run_id)
    if not a:
        return None
    e = a["engine"]
    with e.lock:
        events = [{"ts": t, "level": l, "msg": m} for t, l, m in e.events[since:] if l != "debug"]
        total = len(e.events)
        counts = {}
        for (k, _v) in e.findings:
            counts[k] = counts.get(k, 0) + 1
        stats = {k: dict(v) for k, v in e.stats.items()}
    return {"running": True, "phase": e.phase, "elapsed": round(time.time() - e.started), "events": events,
            "next": total, "stats": stats,
            "counts": {"subdomains": counts.get("subdomain", 0), "candidates": len(e.candidates), "ips": len(e.ips),
                       "netblocks": len(e.netblocks), "social": counts.get("social", 0), "brands": counts.get("brand", 0)},
            "domain": a["org"]["domain"], "run_id": run_id,
            "sources": [{"id": s.id, "name": s.name, "phase": s.phase} for s in e.sources]}


def run_view(run_id):
    run = STORE.run(run_id)
    if not run:
        return None
    org = {"id": run["org_id"], "domain": run["domain"], "name": run["name"]}
    findings = STORE.findings(run_id)
    stats = STORE.stats(run_id)
    m = report.model(org, run, findings, stats=stats)
    m["ips"] = run["extra"].get("ips", {})
    m["previous_run"] = run["extra"].get("previous_run")
    m["error"] = run.get("error")
    m["new_counts"] = {k: sum(1 for f in findings if f["kind"] == k and f["is_new"]) for k in OUTPUT_KINDS}
    if run["status"] in ("done", "cancelled") and (run.get("counts") or {}).get("health") is None:
        STORE.set_counts(run_id, m["counts"])      # searches made before v1.1.0 get their health score once, when viewed
    return m


def orgs_view():
    orgs = STORE.orgs()
    for o in orgs:
        if o["counts"] and o["counts"].get("health") is None and o.get("last_done"):
            m = run_view(o["last_done"])
            if m:
                o["counts"] = m["counts"]
    return orgs


def merged_view(domain):
    org = STORE.org(domain)
    if not org:
        return None
    runs = STORE.runs(org["id"])
    last = next((r for r in runs if r["status"] in ("done", "cancelled")), None)
    m = report.model(org, {"id": f"all ({len(runs)})", "started": last["started"] if last else None,
                           "seconds": None, "status": "merged",
                           "profile": STORE.run(last["id"])["profile"] if last else {}},
                     STORE.merged_findings(org["id"]))
    m["merged"] = True
    return m


def about():
    notes = (APP_DIR / "RELEASE_NOTES.md").read_text() if (APP_DIR / "RELEASE_NOTES.md").exists() else ""
    tail = []
    if LOG_PATH.exists():
        with open(LOG_PATH, "rb") as fh:
            fh.seek(max(0, LOG_PATH.stat().st_size - 120_000))
            tail = fh.read().decode("utf-8", "replace").splitlines()[-400:]
    srcs, errors = load_sources()
    return {"version": VERSION, "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "platform": platform.platform(), "started": STARTED, "uptime": round(time.time() - STARTED),
            "db_bytes": STORE.path.stat().st_size if STORE.path.exists() else 0, "dig": net.HAVE_DIG,
            "sources": len(srcs), "plugin_errors": errors, "log": tail, "release_notes": notes,
            "data_dir": str(DATA_DIR), "plugin_dir": str(PLUGIN_DIR)}


def masked_settings():
    s = STORE.settings()
    for k in SECRET_KEYS:
        if s.get(k):
            s[k] = "••••" + s[k][-4:]
    return {"values": s, "limits": LIMITS, "defaults": {k: v for k, v in DEFAULT_SETTINGS.items() if k not in SECRET_KEYS}}


def add_custom_source(body):
    name = str(body.get("name", "")).strip()[:60]
    url = str(body.get("url", "")).strip()[:600]
    kind = body.get("kind", "subdomains")
    if not name or not re.match(r"^https?://", url) or "{domain}" not in url and "{label}" not in url:
        return "Name and an http(s) URL containing {domain} (or {label}) are required."
    if kind not in ("subdomains", "domains", "social"):
        return "Kind must be subdomains, domains or social."
    rx = str(body.get("regex", "")).strip()[:400]
    if rx:
        try:
            re.compile(rx)
        except re.error as e:
            return f"Invalid regex: {e}"
    sid = "custom-" + re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30]
    items = json.loads(CUSTOM_FILE.read_text()) if CUSTOM_FILE.exists() else []
    items = [i for i in items if i["id"] != sid]
    items.append({"id": sid, "name": name, "url": url, "kind": kind, "regex": rx,
                  "headers": str(body.get("headers", ""))[:1000], "browser": bool(body.get("browser", True)),
                  "description": str(body.get("description", "")).strip()[:300] or f"Custom source: GET {url}",
                  "added": time.strftime("%Y-%m-%d %H:%M")})
    CUSTOM_FILE.write_text(json.dumps(items, indent=1))
    log.info(f"custom source {sid} added ({url})")
    return None


def save_plugin(body):
    fname = str(body.get("filename", "")).strip()
    code = str(body.get("code", ""))
    if not re.match(r"^[a-z0-9_]{2,40}\.py$", fname):
        return "File name must look like my_source.py (lowercase letters, digits, underscore)."
    if "@source(" not in code or len(code) > 200_000:
        return "The file must define at least one source with @source(...)."
    try:
        compile(code, fname, "exec")
    except SyntaxError as e:
        return f"Syntax error line {e.lineno}: {e.msg}"
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    (PLUGIN_DIR / fname).write_text(code)
    _, errors = load_sources()
    bad = [e for e in errors if e["file"] == fname]
    if bad:
        (PLUGIN_DIR / fname).unlink()
        return "The plugin failed to load and was not installed:\n" + bad[0]["error"]
    log.info(f"plugin {fname} installed")
    return None


def test_source(body):
    """Run ONE source against a domain (discover phase only) - used by the Sources page."""
    domain = normalize_domain(body.get("domain", ""))
    if not domain:
        return {"error": "invalid domain"}
    srcs, _ = load_sources()
    s = next((x for x in srcs if x.id == body.get("id")), None)
    if not s:
        return {"error": "unknown source"}
    if s.phase != "discover":
        return {"error": "IP-phase sources need resolved IPs; test them with a full search."}
    settings = STORE.settings()
    settings["_data_dir"] = str(DATA_DIR)
    settings["source_timeout"] = min(int(settings.get("source_timeout", 150)), 90)
    settings["_google_paste"] = str(body.get("google_paste") or "")[:GOOGLE_PASTE_MAX]
    eng = engine_mod.Engine(domain, [s], settings, logger=applog)
    log.info(f"source test {s.id} on {domain}")
    eng.run_phase("discover")
    found = {}
    for (k, v) in eng.findings:
        found.setdefault(k, []).append(v)
    return {"status": eng.stats.get(s.id, {}), "found": {k: sorted(v)[:200] for k, v in found.items() if not k.startswith("fact:")},
            "candidates": sorted(eng.candidates)[:100], "events": [m for _, l, m in eng.events if l != "debug"][-40:]}


class Handler(BaseHTTPRequestHandler):
    server_version = "Veneto/" + VERSION
    sys_version = ""

    def log_message(self, fmt, *args):
        pass

    def _headers(self, status, ctype=None, length=None, extra=()):
        self.send_response(status)
        if ctype:
            self.send_header("Content-Type", ctype)
        if length is not None:
            self.send_header("Content-Length", str(length))
        for k, v in (("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                     ("Referrer-Policy", "no-referrer"), ("Content-Security-Policy", CSP), *extra):
            self.send_header(k, v)
        self.end_headers()

    def _send(self, status, body, ctype="text/plain; charset=utf-8", extra=()):
        data = body.encode() if isinstance(body, str) else body
        self._headers(status, ctype, len(data), extra)
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj, default=str, ensure_ascii=False), "application/json; charset=utf-8",
                   [("Cache-Control", "no-store")])

    def _redirect(self, loc, extra=()):
        self._headers(303, length=0, extra=[("Location", loc), ("Cache-Control", "no-store"), *extra])

    def _user(self):
        jar = cookies.SimpleCookie(self.headers.get("Cookie", ""))
        return valid_session(jar[COOKIE].value) if COOKIE in jar else None

    def _cookie(self, value, max_age):
        return ("Set-Cookie", f"{COOKIE}={value}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Strict")

    def _login(self, status=200, error=""):
        page = LOGIN.replace("{{error}}", f'<p class="err" role="alert">{html.escape(error)}</p>' if error else "")
        self._send(status, page, TYPES[".html"], [("Cache-Control", "no-store")])

    def _download(self, data, fname, ctype):
        self._send(200, data, ctype, [("Content-Disposition", f"attachment; filename=\"{fname}\""), ("Cache-Control", "no-store")])

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        u = urlsplit(self.path)
        path, q = u.path, parse_qs(u.query)
        if path == "/healthz":
            return self._send(200, "ok")
        if path == "/login":
            return self._redirect("/") if self._user() else self._login()
        if path == "/favicon.svg":
            return self._send(200, (STATIC / "favicon.svg").read_bytes(), TYPES[".svg"])
        if not self._user() and not (path.startswith("/lookfeel/fonts/") and STATIC_OK.match(path)):
            if path.startswith("/api/"):
                return self._json({"error": "sign in required"}, 401)
            return self._redirect("/login")
        try:
            if path == "/api/orgs":
                return self._json({"orgs": orgs_view(), "active": [{"run_id": k, "domain": v["org"]["domain"]} for k, v in ACTIVE.items()]})
            m = re.fullmatch(r"/api/org/([a-z0-9.-]+)", path)
            if m:
                org = STORE.org(m.group(1))
                if not org:
                    return self._json({"error": "not found"}, 404)
                return self._json({"org": org, "runs": STORE.runs(org["id"]),
                                   "active": [k for k, v in ACTIVE.items() if v["org"]["id"] == org["id"]]})
            m = re.fullmatch(r"/api/org/([a-z0-9.-]+)/merged", path)
            if m:
                v = merged_view(m.group(1))
                return self._json(v) if v else self._json({"error": "not found"}, 404)
            m = re.fullmatch(r"/api/run/(\d+)", path)
            if m:
                v = run_view(int(m.group(1)))
                return self._json(v) if v else self._json({"error": "not found"}, 404)
            m = re.fullmatch(r"/api/run/(\d+)/live", path)
            if m:
                rid = int(m.group(1))
                v = live(rid, int((q.get("since") or ["0"])[0] or 0))
                if v:
                    return self._json(v)
                run = STORE.run(rid)
                return self._json({"running": False, "status": run["status"] if run else None})
            m = re.fullmatch(r"/api/run/(\d+)/events", path)
            if m:
                return self._json(STORE.events(int(m.group(1))))
            m = re.fullmatch(r"/api/export/(\d+|merged-[a-z0-9.-]+)\.(txt|pdf)", path)
            if m:
                key, fmt = m.groups()
                v = merged_view(key[7:]) if key.startswith("merged-") else run_view(int(key))
                if not v:
                    return self._json({"error": "not found"}, 404)
                stamp = time.strftime("%Y%m%d", time.localtime(v["started"] or time.time()))
                fname = f"veneto_{v['domain']}_{'all' if key.startswith('merged-') else 'run' + key}_{stamp}.{fmt}"
                log.info(f"export {fname} by {self._user()!r}")
                if fmt == "txt":
                    return self._download(report.txt(v, VERSION).encode("utf-8"), fname, "text/plain; charset=utf-8")
                return self._download(report.build_pdf(v, VERSION), fname, "application/pdf")
            if path == "/api/sources":
                return self._json(sources_view())
            if path == "/api/ranking":
                return self._json(STORE.ranking())
            if path == "/api/settings":
                return self._json(masked_settings())
            if path == "/api/about":
                return self._json(about())
            if path == "/api/status":
                return self._json({"active": [{"run_id": k, "domain": v["org"]["domain"]} for k, v in ACTIVE.items()],
                                   "version": VERSION, "user": self._user()})
        except Exception as e:
            log.error(f"GET {path}: {traceback.format_exc()[-800:]}")
            return self._json({"error": f"{type(e).__name__}: {e}"}, 500)
        if path == "/":
            path = "/index.html"
        if STATIC_OK.match(path):
            f = STATIC / path.lstrip("/")
            if not f.is_file():
                return self._send(404, "not found")
            cache = "public, max-age=2592000" if f.suffix == ".woff2" else "no-cache"
            return self._send(200, f.read_bytes(), TYPES[f.suffix], [("Cache-Control", cache)])
        return self._send(404, "not found")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = min(int(self.headers.get("Content-Length") or 0), 1_500_000)
        raw = self.rfile.read(length).decode("utf-8", "replace")
        if path == "/logout":
            return self._redirect("/login", [self._cookie("", 0)])
        if path.startswith("/api/"):
            user = self._user()
            if not user or self.headers.get("X-Requested-With") != "veneto":
                return self._json({"error": "forbidden"}, 403)
            try:
                body = json.loads(raw or "{}")
                if not isinstance(body, dict):
                    raise ValueError
            except ValueError:
                return self._json({"error": "invalid JSON"}, 400)
            try:
                return self._api_post(path, body, user)
            except Exception as e:
                log.error(f"POST {path}: {traceback.format_exc()[-800:]}")
                return self._json({"error": f"{type(e).__name__}: {e}"}, 500)
        if path != "/login":
            return self._send(404, "not found")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        ip = self.client_address[0]
        wait = locked_for(ip)
        if wait:
            return self._login(429, f"Too many attempts. Try again in {wait // 60 + 1} min.")
        if check_login(form.get("username", ""), form.get("password", "")):
            with _flock:
                _fails.pop(ip, None)
            log.info(f"[auth] sign-in ok {form['username']!r} from {ip}")
            return self._redirect("/", [self._cookie(make_session(form["username"]), int(SESSION_HOURS * 3600))])
        record_fail(ip)
        log.warning(f"[auth] sign-in FAILED from {ip}")
        return self._login(401, "Wrong username or password.")

    def _api_post(self, path, body, user):
        if path == "/api/search":
            rid, err = start_search(body.get("domain", ""), user, str(body.get("google_paste") or ""))
            return self._json({"error": err}, 409 if "running" in (err or "") else 400) if err else self._json({"run_id": rid})
        if path == "/api/cancel":
            a = ACTIVE.get(int(body.get("run_id", 0)))
            if not a:
                return self._json({"error": "not running"}, 404)
            a["engine"].cancel.set()
            log.info(f"search #{body.get('run_id')} cancel requested by {user!r}")
            return self._json({"ok": True})
        if path == "/api/settings":
            vals = STORE.save_settings(body)
            log.info(f"settings changed by {user!r}: " + ", ".join(sorted(k for k in body if k in DEFAULT_SETTINGS)))
            return self._json(masked_settings())
        if path == "/api/sources/toggle":
            s = STORE.settings()
            dis = set(s.get("disabled_sources", []))
            (dis.discard if body.get("enabled") else dis.add)(str(body.get("id")))
            STORE.save_settings({"disabled_sources": sorted(dis)})
            log.info(f"source {body.get('id')} {'enabled' if body.get('enabled') else 'disabled'} by {user!r}")
            return self._json({"ok": True})
        if path == "/api/sources/custom":
            err = add_custom_source(body)
            return self._json({"error": err}, 400) if err else self._json(sources_view())
        if path == "/api/sources/custom/delete":
            items = json.loads(CUSTOM_FILE.read_text()) if CUSTOM_FILE.exists() else []
            CUSTOM_FILE.write_text(json.dumps([i for i in items if i["id"] != body.get("id")], indent=1))
            log.info(f"custom source {body.get('id')} removed by {user!r}")
            return self._json(sources_view())
        if path == "/api/sources/plugin":
            err = save_plugin(body)
            return self._json({"error": err}, 400) if err else self._json(sources_view())
        if path == "/api/sources/plugin/delete":
            fname = str(body.get("filename", ""))
            if re.match(r"^[a-z0-9_]{2,40}\.py$", fname) and (PLUGIN_DIR / fname).exists():
                (PLUGIN_DIR / fname).unlink()
                log.info(f"plugin {fname} removed by {user!r}")
            return self._json(sources_view())
        if path == "/api/sources/test":
            return self._json(test_source(body))
        if path == "/api/org/delete":
            org = STORE.org(normalize_domain(body.get("domain", "")) or "")
            if not org:
                return self._json({"error": "not found"}, 404)
            if any(v["org"]["id"] == org["id"] for v in ACTIVE.values()):
                return self._json({"error": "a search for this organisation is running"}, 409)
            STORE.delete_org(org["id"])
            log.info(f"organisation {org['domain']} and its searches deleted by {user!r}")
            return self._json({"ok": True})
        return self._json({"error": "not found"}, 404)


def main():
    global STORE
    setup_logging()
    ensure_credentials()
    PLUGIN_DIR.mkdir(parents=True, exist_ok=True)
    STORE = Store(DATA_DIR)
    srcs, errors = load_sources()
    for e in errors:
        log.warning(f"plugin not loaded: {e['file']}")
    srv = ThreadingHTTPServer((HOST, PORT), Handler)
    srv.daemon_threads = True
    log.info(f"Veneto {VERSION} on http://{HOST}:{PORT}/ - {len(srcs)} source(s), dig={'yes' if net.HAVE_DIG else 'no (DoH fallback)'}; "
             "idle until a search is started")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
