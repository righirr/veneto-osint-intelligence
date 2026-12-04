"""SQLite storage (organisations, searches, findings, per-source statistics) and settings."""
import json
import os
import sqlite3
import threading
import time
from pathlib import Path

OUTPUT_KINDS = ("subdomain", "domain", "netblock", "country", "brand", "social", "website", "segment", "org")

DEFAULT_SETTINGS = {
    "disabled_sources": [],
    "shodan_api_key": "",
    "shodan_max_calls": 3,
    "otx_api_key": "",
    "urlscan_api_key": "",
    "google_kg_key": "",
    "search_pages": 5,
    "bruteforce": "small",
    "tld_sweep": True,
    "tlds": "",
    "source_timeout": 150,
    "http_timeout": 25,
    "concurrency": 8,
    "max_resolve": 4000,
    "max_ip_enrich": 400,
    "max_rdap": 60,
    "max_internetdb": 25,
    "max_reverse_ip": 3,
    "max_candidates": 120,
    "dns_server": "",
}
SECRET_KEYS = ("shodan_api_key", "otx_api_key", "urlscan_api_key", "google_kg_key")
LIMITS = {"shodan_max_calls": (0, 10), "search_pages": (1, 10), "source_timeout": (20, 600), "http_timeout": (5, 120),
          "concurrency": (1, 24), "max_resolve": (50, 20000), "max_ip_enrich": (10, 3000), "max_rdap": (0, 500),
          "max_internetdb": (0, 300), "max_reverse_ip": (0, 20), "max_candidates": (5, 400)}

SCHEMA = """
CREATE TABLE IF NOT EXISTS orgs (id INTEGER PRIMARY KEY, domain TEXT UNIQUE NOT NULL, name TEXT, created REAL);
CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, org_id INTEGER NOT NULL, started REAL, finished REAL,
  status TEXT, seconds REAL, counts TEXT, profile TEXT, extra TEXT, error TEXT);
CREATE INDEX IF NOT EXISTS runs_org ON runs(org_id);
CREATE TABLE IF NOT EXISTS findings (run_id INTEGER, kind TEXT, value TEXT, data TEXT, sources TEXT, is_new INTEGER,
  PRIMARY KEY (run_id, kind, value));
CREATE TABLE IF NOT EXISTS source_stats (run_id INTEGER, source_id TEXT, name TEXT, category TEXT, status TEXT,
  seconds REAL, message TEXT, requests INTEGER, items INTEGER, unique_items INTEGER, by_kind TEXT,
  PRIMARY KEY (run_id, source_id));
CREATE TABLE IF NOT EXISTS run_events (run_id INTEGER, ts REAL, level TEXT, msg TEXT);
CREATE INDEX IF NOT EXISTS events_run ON run_events(run_id);
"""


class Store:
    def __init__(self, data_dir):
        self.dir = Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.path = self.dir / "veneto.db"
        self.lock = threading.Lock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)
        # a search interrupted by a restart can never finish
        self.db.execute("UPDATE runs SET status='interrupted' WHERE status='running'")
        self.db.commit()

    # settings -------------------------------------------------------------------
    @property
    def settings_path(self):
        return self.dir / "settings.json"

    def settings(self):
        s = dict(DEFAULT_SETTINGS)
        s["shodan_api_key"] = os.environ.get("SHODAN_API_KEY", "")
        try:
            s.update(json.loads(self.settings_path.read_text()))
        except (OSError, ValueError):
            pass
        return s

    def save_settings(self, new):
        cur = self.settings()
        for k, v in new.items():
            if k not in DEFAULT_SETTINGS:
                continue
            d = DEFAULT_SETTINGS[k]
            if isinstance(d, bool):
                v = bool(v)
            elif isinstance(d, int):
                lo, hi = LIMITS.get(k, (0, 10 ** 6))
                v = max(lo, min(hi, int(v)))
            elif isinstance(d, list):
                v = [str(x) for x in v][:200]
            else:
                v = str(v).strip()[:4000]
            if k in SECRET_KEYS and v.startswith("••••"):
                continue          # masked value sent back unchanged
            cur[k] = v
        tmp = self.settings_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(cur, indent=1))
        os.chmod(tmp, 0o600)
        tmp.replace(self.settings_path)
        return cur

    # orgs / runs -----------------------------------------------------------------
    def org(self, domain, create=False):
        with self.lock:
            row = self.db.execute("SELECT * FROM orgs WHERE domain=?", (domain,)).fetchone()
            if row or not create:
                return dict(row) if row else None
            cur = self.db.execute("INSERT INTO orgs(domain, created) VALUES(?, ?)", (domain, time.time()))
            self.db.commit()
            return {"id": cur.lastrowid, "domain": domain, "name": None, "created": time.time()}

    def orgs(self):
        with self.lock:
            rows = self.db.execute("""
              SELECT o.*, (SELECT COUNT(*) FROM runs r WHERE r.org_id=o.id) AS runs,
                     (SELECT MAX(started) FROM runs r WHERE r.org_id=o.id) AS last_run,
                     (SELECT counts FROM runs r WHERE r.org_id=o.id AND r.status IN ('done','cancelled')
                        ORDER BY r.id DESC LIMIT 1) AS counts,
                     (SELECT id FROM runs r WHERE r.org_id=o.id AND r.status IN ('done','cancelled')
                        ORDER BY r.id DESC LIMIT 1) AS last_done,
                     (SELECT status FROM runs r WHERE r.org_id=o.id ORDER BY r.id DESC LIMIT 1) AS last_status
              FROM orgs o ORDER BY last_run DESC""").fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["counts"] = json.loads(d["counts"]) if d["counts"] else {}
            out.append(d)
        return out

    def set_counts(self, run_id, counts):
        with self.lock, self.db:
            self.db.execute("UPDATE runs SET counts=? WHERE id=?", (json.dumps(counts), run_id))

    def delete_org(self, org_id):
        with self.lock:
            runs = [r[0] for r in self.db.execute("SELECT id FROM runs WHERE org_id=?", (org_id,))]
            for rid in runs:
                for t in ("findings", "source_stats", "run_events"):
                    self.db.execute(f"DELETE FROM {t} WHERE run_id=?", (rid,))
            self.db.execute("DELETE FROM runs WHERE org_id=?", (org_id,))
            self.db.execute("DELETE FROM orgs WHERE id=?", (org_id,))
            self.db.commit()

    def new_run(self, org_id):
        with self.lock:
            cur = self.db.execute("INSERT INTO runs(org_id, started, status) VALUES(?, ?, 'running')", (org_id, time.time()))
            self.db.commit()
            return cur.lastrowid

    def runs(self, org_id):
        with self.lock:
            rows = self.db.execute("SELECT id, started, finished, status, seconds, counts, error FROM runs WHERE org_id=? ORDER BY id DESC",
                                   (org_id,)).fetchall()
        return [dict(r, counts=json.loads(r["counts"]) if r["counts"] else {}) for r in rows]

    def run(self, run_id):
        with self.lock:
            r = self.db.execute("SELECT r.*, o.domain, o.name FROM runs r JOIN orgs o ON o.id=r.org_id WHERE r.id=?",
                                (run_id,)).fetchone()
        if not r:
            return None
        d = dict(r)
        for k in ("counts", "profile", "extra"):
            d[k] = json.loads(d[k]) if d[k] else {}
        return d

    def previous_run(self, org_id, before_id):
        with self.lock:
            r = self.db.execute("SELECT id FROM runs WHERE org_id=? AND id<? AND status IN ('done','cancelled') ORDER BY id DESC LIMIT 1",
                                (org_id, before_id)).fetchone()
        return r[0] if r else None

    def finding_keys(self, run_id):
        with self.lock:
            return {(k, v) for k, v in self.db.execute("SELECT kind, value FROM findings WHERE run_id=?", (run_id,))}

    def save_result(self, run_id, org_id, result, stats_rows, counts, status, error=None, name=None):
        prev = self.previous_run(org_id, run_id)
        prev_keys = self.finding_keys(prev) if prev else None
        extra = {"ips": result.get("ips", {}), "wildcard": result.get("wildcard", []), "previous_run": prev}
        with self.lock:
            rows = []
            for f in result["findings"]:
                is_new = 0 if prev_keys is None else int((f["kind"], f["value"]) not in prev_keys)
                rows.append((run_id, f["kind"], f["value"], json.dumps(f["data"]), json.dumps(f["sources"]), is_new))
            self.db.executemany("INSERT OR REPLACE INTO findings VALUES(?,?,?,?,?,?)", rows)
            self.db.executemany("INSERT OR REPLACE INTO source_stats VALUES(?,?,?,?,?,?,?,?,?,?,?)", stats_rows)
            self.db.execute("UPDATE runs SET finished=?, status=?, seconds=?, counts=?, profile=?, extra=?, error=? WHERE id=?",
                            (time.time(), status, result.get("seconds"), json.dumps(counts),
                             json.dumps(result.get("profile", {})), json.dumps(extra), error, run_id))
            if name:
                self.db.execute("UPDATE orgs SET name=? WHERE id=?", (name, org_id))
            self.db.commit()

    def fail_run(self, run_id, error):
        with self.lock:
            self.db.execute("UPDATE runs SET finished=?, status='error', error=? WHERE id=?", (time.time(), error[:2000], run_id))
            self.db.commit()

    def save_events(self, run_id, events):
        with self.lock:
            self.db.executemany("INSERT INTO run_events VALUES(?,?,?,?)", [(run_id, t, l, m[:1000]) for t, l, m in events])
            self.db.commit()

    def events(self, run_id):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT ts, level, msg FROM run_events WHERE run_id=? ORDER BY rowid", (run_id,))]

    def findings(self, run_id):
        with self.lock:
            rows = self.db.execute("SELECT kind, value, data, sources, is_new FROM findings WHERE run_id=?", (run_id,)).fetchall()
        return [{"kind": r["kind"], "value": r["value"], "data": json.loads(r["data"]), "sources": json.loads(r["sources"]),
                 "is_new": bool(r["is_new"])} for r in rows]

    def merged_findings(self, org_id):
        """Union of every finished search of an organisation (latest data wins)."""
        with self.lock:
            rows = self.db.execute("""SELECT f.run_id, f.kind, f.value, f.data, f.sources FROM findings f
                JOIN runs r ON r.id=f.run_id WHERE r.org_id=? AND r.status IN ('done','cancelled') ORDER BY f.run_id""",
                                   (org_id,)).fetchall()
        out = {}
        for r in rows:
            key = (r["kind"], r["value"])
            srcs = set(json.loads(r["sources"]))
            if key in out:
                srcs |= set(out[key]["sources"])
            out[key] = {"kind": r["kind"], "value": r["value"], "data": json.loads(r["data"]), "sources": sorted(srcs),
                        "is_new": False, "first_run": out.get(key, {}).get("first_run", r["run_id"]), "last_run": r["run_id"]}
        return list(out.values())

    def stats(self, run_id):
        with self.lock:
            rows = self.db.execute("SELECT * FROM source_stats WHERE run_id=? ORDER BY items DESC", (run_id,)).fetchall()
        return [dict(r, by_kind=json.loads(r["by_kind"] or "{}")) for r in rows]

    def ranking(self):
        with self.lock:
            rows = self.db.execute("""
              SELECT source_id, MAX(name) AS name, MAX(category) AS category, COUNT(*) AS runs,
                     SUM(s.status='ok') AS ok, SUM(s.status='blocked') AS blocked, SUM(s.status IN ('error','timeout')) AS errors,
                     SUM(s.status='skipped') AS skipped, SUM(items) AS items, SUM(unique_items) AS unique_items,
                     ROUND(AVG(CASE WHEN s.status!='skipped' THEN s.seconds END), 1) AS avg_seconds,
                     MAX(s.run_id) AS last_run
              FROM source_stats s JOIN runs r ON r.id=s.run_id WHERE r.status IN ('done','cancelled')
              GROUP BY source_id""").fetchall()
            last = {r["source_id"]: dict(r) for r in self.db.execute(
                "SELECT source_id, status, message FROM source_stats WHERE (run_id, source_id) IN "
                "(SELECT MAX(run_id), source_id FROM source_stats GROUP BY source_id)")}
        out = []
        for r in rows:
            d = dict(r)
            d["last_status"] = last.get(d["source_id"], {}).get("status")
            d["last_message"] = last.get(d["source_id"], {}).get("message")
            ran = (d["runs"] or 0) - (d["skipped"] or 0)
            used = max(1, ran)
            d["success_rate"] = round(100 * (d["ok"] or 0) / used) if ran else None
            # score: unique findings weigh triple, everything is per search the source actually ran;
            # a source that was skipped in every search (no key, switched off) has no score and no rank
            d["score"] = round(((d["items"] or 0) + 2 * (d["unique_items"] or 0)) / used, 1) if ran else None
            out.append(d)
        out.sort(key=lambda d: (d["score"] is None, -(d["score"] or 0), -(d["items"] or 0)))
        for i, d in enumerate(x for x in out if x["score"] is not None):
            d["rank"] = i + 1
        return out
