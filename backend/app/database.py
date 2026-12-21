import sqlite3
from pathlib import Path
from contextlib import contextmanager

ROOT = Path(__file__).resolve().parents[2]
DB = ROOT / 'data' / 'sentinel.db'
SCHEMA = '''
CREATE TABLE IF NOT EXISTS sources(id INTEGER PRIMARY KEY, client TEXT NOT NULL, name TEXT NOT NULL, kind TEXT NOT NULL, UNIQUE(client,name));
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, source_id INTEGER NOT NULL REFERENCES sources(id), line_no INTEGER NOT NULL, timestamp TEXT NOT NULL, host TEXT NOT NULL, username TEXT, ip TEXT, kind TEXT NOT NULL, raw TEXT NOT NULL, UNIQUE(source_id,line_no,raw));
CREATE INDEX IF NOT EXISTS event_lookup ON events(host,username,ip,timestamp);
CREATE TABLE IF NOT EXISTS alerts(id INTEGER PRIMARY KEY, rule_id TEXT NOT NULL, event_id INTEGER NOT NULL REFERENCES events(id), severity TEXT NOT NULL, title TEXT NOT NULL, UNIQUE(rule_id,event_id));
CREATE TABLE IF NOT EXISTS alert_evidence(alert_id INTEGER REFERENCES alerts(id), event_id INTEGER REFERENCES events(id), PRIMARY KEY(alert_id,event_id));
CREATE TABLE IF NOT EXISTS cases(id INTEGER PRIMARY KEY, alert_id INTEGER UNIQUE NOT NULL REFERENCES alerts(id), status TEXT NOT NULL DEFAULT 'untriaged', assigned_to TEXT, verdict TEXT, confidence REAL, closing_reason TEXT);
CREATE TABLE IF NOT EXISTS agent_runs(id INTEGER PRIMARY KEY, case_id INTEGER NOT NULL REFERENCES cases(id), model TEXT, status TEXT NOT NULL, trace TEXT, token_count INTEGER, duration_ms INTEGER);
'''
@contextmanager
def connect(path=None):
    path = Path(path or DB)
    path.parent.mkdir(parents=True,exist_ok=True)
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    try:
        db.executescript(SCHEMA)
        with db: yield db
    finally: db.close()
