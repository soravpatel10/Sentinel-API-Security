"""SQLite-backed storage for Sentinel's educational API security MVP."""
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = os.getenv("SENTINEL_DB_PATH", str(Path(__file__).resolve().parents[1] / "sentinel.db"))

DEFAULT_POLICIES = [
    {"id": "SQLI-001", "name": "SQL Injection", "description": "Detect common SQL injection patterns in request paths, query strings and bodies.", "enabled": True, "severity": "high"},
    {"id": "XSS-001", "name": "Cross-Site Scripting", "description": "Detect common script injection and event-handler patterns.", "enabled": True, "severity": "high"},
    {"id": "TRAV-001", "name": "Path Traversal", "description": "Detect directory traversal sequences.", "enabled": True, "severity": "medium"},
    {"id": "UA-001", "name": "Suspicious User Agent", "description": "Detect common automated scanner user-agent signatures.", "enabled": True, "severity": "medium"},
]


def connect():
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(DB_PATH, timeout=15)
    db.row_factory = sqlite3.Row
    return db


def init_db():
    with connect() as db:
        db.executescript("""
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS events (
          id TEXT PRIMARY KEY, timestamp TEXT NOT NULL, client TEXT NOT NULL,
          path TEXT NOT NULL, findings TEXT NOT NULL, action TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS apis (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, base_url TEXT NOT NULL,
          environment TEXT NOT NULL DEFAULT 'production', status TEXT NOT NULL DEFAULT 'protected',
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS agents (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, environment TEXT NOT NULL,
          version TEXT NOT NULL, token TEXT NOT NULL UNIQUE, last_seen TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policies (
          id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL,
          enabled INTEGER NOT NULL, severity TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        """)
        if db.execute("SELECT COUNT(*) FROM policies").fetchone()[0] == 0:
            db.executemany("INSERT INTO policies VALUES (?,?,?,?,?)", [(p['id'],p['name'],p['description'],int(p['enabled']),p['severity']) for p in DEFAULT_POLICIES])
        db.execute("INSERT OR IGNORE INTO settings VALUES ('rate_limit','30')")
        db.execute("INSERT OR IGNORE INTO settings VALUES ('rate_window','60')")


def now(): return datetime.now(timezone.utc).isoformat()


def add_event(client, path, findings, action):
    event = {"id": str(uuid.uuid4()), "timestamp": now(), "client": client, "path": path, "findings": findings, "action": action}
    with connect() as db:
        db.execute("INSERT INTO events VALUES (?,?,?,?,?,?)", (event['id'],event['timestamp'],client,path,json.dumps(findings),action))
    return event


def list_events(limit=100):
    with connect() as db:
        rows = db.execute("SELECT * FROM events ORDER BY timestamp DESC LIMIT ?", (limit,)).fetchall()
    return [{**dict(r), "findings": json.loads(r['findings'])} for r in rows]


def summary():
    events = list_events(1000)
    blocked = sum(e['action'] == 'blocked' for e in events)
    allowed = sum(e['action'] == 'allowed' for e in events)
    categories = {}
    for e in events:
        for f in e['findings']: categories[f['category']] = categories.get(f['category'], 0) + 1
    return {"total_events": len(events), "blocked_requests": blocked, "allowed_requests": allowed,
            "rate_limited_requests": sum(e['action'] == 'rate_limited' for e in events),
            "top_categories": sorted([{"category":k,"count":v} for k,v in categories.items()], key=lambda x:x['count'], reverse=True)}


def get_policies():
    with connect() as db: rows = db.execute("SELECT * FROM policies ORDER BY id").fetchall()
    return [{**dict(r), "enabled": bool(r['enabled'])} for r in rows]


def update_policy(policy_id, enabled):
    with connect() as db:
        cur = db.execute("UPDATE policies SET enabled=? WHERE id=?", (int(enabled), policy_id))
        if not cur.rowcount: return None
        row = db.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
    return {**dict(row), "enabled": bool(row['enabled'])}


def get_rate_settings():
    with connect() as db:
        values = dict(db.execute("SELECT key,value FROM settings").fetchall())
    return {"limit": int(values.get('rate_limit',30)), "window_seconds": int(values.get('rate_window',60))}


def update_rate_settings(limit, window_seconds):
    with connect() as db:
        db.execute("UPDATE settings SET value=? WHERE key='rate_limit'", (str(limit),))
        db.execute("UPDATE settings SET value=? WHERE key='rate_window'", (str(window_seconds),))
    return get_rate_settings()


def list_apis():
    with connect() as db: return [dict(r) for r in db.execute("SELECT * FROM apis ORDER BY created_at DESC").fetchall()]


def create_api(name, base_url, environment):
    item = {"id":str(uuid.uuid4()),"name":name,"base_url":base_url,"environment":environment,"status":"protected","created_at":now()}
    with connect() as db: db.execute("INSERT INTO apis VALUES (?,?,?,?,?,?)", tuple(item.values()))
    return item


def delete_api(api_id):
    with connect() as db: cur = db.execute("DELETE FROM apis WHERE id=?", (api_id,))
    return bool(cur.rowcount)


def create_agent(name, environment, version):
    item = {"id":str(uuid.uuid4()),"name":name,"environment":environment,"version":version,"token":str(uuid.uuid4())+str(uuid.uuid4()),"last_seen":now(),"created_at":now()}
    with connect() as db: db.execute("INSERT INTO agents VALUES (?,?,?,?,?,?,?)", tuple(item.values()))
    return item


def heartbeat(token):
    with connect() as db:
        cur = db.execute("UPDATE agents SET last_seen=? WHERE token=?", (now(),token))
        if not cur.rowcount: return None
        row = db.execute("SELECT id,name,environment,version,last_seen,created_at FROM agents WHERE token=?", (token,)).fetchone()
    return dict(row)


def list_agents():
    with connect() as db: rows = db.execute("SELECT id,name,environment,version,last_seen,created_at FROM agents ORDER BY created_at DESC").fetchall()
    result=[]
    for r in rows:
        item=dict(r); item['status']='online' if (datetime.now(timezone.utc)-datetime.fromisoformat(item['last_seen'])).total_seconds() < 120 else 'offline'; result.append(item)
    return result


def delete_agent(agent_id):
    with connect() as db: cur=db.execute("DELETE FROM agents WHERE id=?",(agent_id,))
    return bool(cur.rowcount)
