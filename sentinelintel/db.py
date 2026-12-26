import json, sqlite3
from datetime import datetime, timezone
from .config import DB_PATH
SCHEMA = '''
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS sources(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, url TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS indicators(
 id INTEGER PRIMARY KEY, value TEXT UNIQUE NOT NULL, indicator_type TEXT NOT NULL,
 first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, description TEXT DEFAULT '',
 tags TEXT DEFAULT '', related_cve TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS evidence(
 id INTEGER PRIMARY KEY, indicator_id INTEGER NOT NULL REFERENCES indicators(id),
 source_id INTEGER NOT NULL REFERENCES sources(id), source_url TEXT NOT NULL,
 observed_at TEXT NOT NULL, UNIQUE(indicator_id,source_id,source_url));
CREATE TABLE IF NOT EXISTS relationships(
 id INTEGER PRIMARY KEY, left_id INTEGER NOT NULL REFERENCES indicators(id),
 right_id INTEGER NOT NULL REFERENCES indicators(id), rel_type TEXT NOT NULL,
 rationale TEXT NOT NULL, UNIQUE(left_id,right_id,rel_type));
CREATE TABLE IF NOT EXISTS techniques(
 id INTEGER PRIMARY KEY, indicator_id INTEGER NOT NULL REFERENCES indicators(id),
 technique_id TEXT NOT NULL, technique_name TEXT NOT NULL, rationale TEXT NOT NULL,
 UNIQUE(indicator_id,technique_id));
CREATE TABLE IF NOT EXISTS analysis_runs(
 id INTEGER PRIMARY KEY, run_at TEXT NOT NULL, indicator_count INTEGER NOT NULL,
 relationship_count INTEGER NOT NULL);
'''
def connect(path=None):
    p = path or DB_PATH
    p.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(p)
    c.row_factory = sqlite3.Row
    c.executescript(SCHEMA)
    return c
def now():
    return datetime.now(timezone.utc).isoformat()
def add_indicator(c, x):
    row = c.execute("SELECT id FROM indicators WHERE value=?", (x.value,)).fetchone()
    if row:
        iid = row["id"]
        c.execute("UPDATE indicators SET last_seen=?, description=CASE WHEN description='' THEN ? ELSE description END, tags=CASE WHEN tags='' THEN ? ELSE tags END, related_cve=CASE WHEN related_cve='' THEN ? ELSE related_cve END WHERE id=?",
                  (x.observed_at,x.description,x.tags,x.related_cve,iid))
    else:
        cur = c.execute("INSERT INTO indicators(value,indicator_type,first_seen,last_seen,description,tags,related_cve) VALUES(?,?,?,?,?,?,?)",
                        (x.value,x.indicator_type,x.observed_at,x.observed_at,x.description,x.tags,x.related_cve))
        iid = cur.lastrowid
    c.execute("INSERT OR IGNORE INTO sources(name,url) VALUES(?,?)", (x.source_name,x.source_url))
    sid = c.execute("SELECT id FROM sources WHERE name=?", (x.source_name,)).fetchone()["id"]
    c.execute("INSERT OR IGNORE INTO evidence(indicator_id,source_id,source_url,observed_at) VALUES(?,?,?,?)",
              (iid,sid,x.source_url,x.observed_at))
    return iid
def counts(c):
    return {t:c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
            for t in ("sources","indicators","evidence","relationships")}
