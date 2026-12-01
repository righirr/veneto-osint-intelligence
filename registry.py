"""Source registry: built-in sources, drop-in Python plugins and sources defined in the GUI.

A source is a function `run(ctx)` plus metadata, registered with the @source decorator:

    from registry import source

    @source(id="my-source", name="My source", category="subdomains",
            description="What it queries", url="https://example.org")
    def run(ctx):
        r = ctx.http(f"https://example.org/api?q={ctx.domain}")
        for host in ctx.hosts_in(r.text):
            ctx.subdomain(host)

phase "discover" (default) runs first and sees only ctx.domain. phase "ip" runs after every
host was resolved and sees ctx.ips (dict ip -> info). The registry is rebuilt at the start of
every search, so a new plugin in data/plugins/ (or one added in the GUI) is used by the next
search without a restart.
"""
import importlib.util
import json
import re
import sys
import threading
import traceback
from pathlib import Path

CATEGORIES = ["subdomains", "domains", "dns", "ip", "web", "registry", "search", "profile"]
_lock = threading.Lock()
_current = None          # list being filled while modules load


class Source:
    def __init__(self, fn, id, name, category, description="", url="", phase="discover", origin="built-in",
                 needs=None, default_enabled=True, cost=""):
        self.fn, self.id, self.name, self.category = fn, id, name, category
        self.description, self.url, self.phase, self.origin = description, url, phase, origin
        self.needs, self.default_enabled, self.cost = needs, default_enabled, cost

    def meta(self):
        return {k: getattr(self, k) for k in ("id", "name", "category", "description", "url", "phase", "origin",
                                               "needs", "default_enabled", "cost")}


def source(id, name, category="subdomains", description="", url="", phase="discover", needs=None,
           default_enabled=True, cost=""):
    if not re.match(r"^[a-z0-9][a-z0-9_-]{1,40}$", id):
        raise ValueError(f"bad source id {id!r}")

    def deco(fn):
        if _current is not None:
            _current.append(Source(fn, id, name, category, description, url, phase, needs=needs,
                                   default_enabled=default_enabled, cost=cost))
        return fn
    return deco


def _load_file(path, origin, errors):
    global _current
    start = len(_current)
    try:
        spec = importlib.util.spec_from_file_location(f"veneto_src_{path.stem}_{abs(hash(str(path)))}", path)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
    except Exception:
        errors.append({"file": str(path.name), "error": traceback.format_exc(limit=3)[-600:]})
        del _current[start:]
        return
    for s in _current[start:]:
        s.origin = origin
        s.file = path.name


def custom_source(defn):
    """A GUI-defined source: GET a URL template, extract host names (or a regex) from the response."""
    url_tpl = defn["url"]
    kind = defn.get("kind", "subdomains")
    rx = re.compile(defn["regex"], re.I) if defn.get("regex") else None
    headers = {}
    for line in (defn.get("headers") or "").splitlines():
        k, sep, v = line.partition(":")
        if sep:
            headers[k.strip()] = v.strip()

    def run(ctx):
        url = url_tpl.replace("{domain}", ctx.domain).replace("{label}", ctx.label)
        r = ctx.http(url, headers=headers, browser=defn.get("browser", True))
        if not r.ok:
            raise ctx.Blocked(r.error or f"HTTP {r.status}")
        text = r.text
        found = []
        if rx:
            for m in rx.finditer(text):
                found.append(m.group(1) if m.groups() else m.group(0))
        else:
            found = ctx.hosts_in(text) if kind == "subdomains" else re.findall(r"[a-z0-9][a-z0-9.-]+\.[a-z]{2,}", text, re.I)
        for v in found:
            if kind == "subdomains":
                ctx.host(v)
            elif kind == "domains":
                ctx.candidate_domain(v, f"listed by {defn['name']}", 1)
            elif kind == "social":
                ctx.social_url(v)
    return Source(run, defn["id"], defn["name"], kind if kind in CATEGORIES else "subdomains",
                  defn.get("description", "Custom HTTP source added in the GUI"), url_tpl, "discover", origin="custom")


def load_all(builtin_dir, plugin_dir, custom_file):
    """Return (sources, errors). Built-ins first; a plugin with the same id replaces a built-in."""
    global _current
    with _lock:
        _current = []
        errors = []
        try:
            for p in sorted(Path(builtin_dir).glob("*.py")):
                if not p.name.startswith("_"):
                    _load_file(p, "built-in", errors)
            pdir = Path(plugin_dir)
            if pdir.is_dir():
                if str(pdir) not in sys.path:
                    pass
                for p in sorted(pdir.glob("*.py")):
                    if not p.name.startswith("_"):
                        _load_file(p, "plugin", errors)
            found = list(_current)
        finally:
            _current = None
    try:
        for d in json.loads(Path(custom_file).read_text()) if Path(custom_file).exists() else []:
            try:
                found.append(custom_source(d))
            except (KeyError, re.error) as e:
                errors.append({"file": "custom:" + d.get("id", "?"), "error": str(e)})
    except ValueError as e:
        errors.append({"file": Path(custom_file).name, "error": str(e)})
    by_id = {}
    for s in found:
        by_id[s.id] = s          # later (plugins, custom) override earlier ids
    return list(by_id.values()), errors
