"""Local evidence ledger. An imported receipt is not independently authenticated."""
import json
import sqlite3
from contextlib import closing
from .evidence import HEX, PROJECT, VERSION, identifier, timestamp, validate_lifecycle


class Ledger:
    def __init__(self, path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS preflights(
                id INTEGER PRIMARY KEY, project TEXT NOT NULL, version TEXT NOT NULL,
                sha256 TEXT NOT NULL, report TEXT NOT NULL);
              CREATE INDEX IF NOT EXISTS preflights_identity ON preflights(project,version,sha256);
              CREATE TABLE IF NOT EXISTS receipts(
                project TEXT NOT NULL, version TEXT NOT NULL, sha256 TEXT NOT NULL,
                environment TEXT NOT NULL, run_id TEXT NOT NULL, receipt TEXT NOT NULL,
                PRIMARY KEY(project,version,sha256,environment,run_id));
              CREATE TABLE IF NOT EXISTS keyboard(
                id INTEGER PRIMARY KEY, project TEXT NOT NULL, version TEXT NOT NULL,
                sha256 TEXT NOT NULL, summary TEXT NOT NULL);
              CREATE TABLE IF NOT EXISTS discoveries(
                project TEXT NOT NULL, repository TEXT NOT NULL, release_id INTEGER NOT NULL,
                asset_id INTEGER NOT NULL, report TEXT NOT NULL,
                PRIMARY KEY(project,repository,release_id,asset_id));
            """)

    def record(self, report):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO preflights(project,version,sha256,report) VALUES(?,?,?,?)",
                       (report["project"],report["version"],report["sha256"],json.dumps(report)))

    def import_receipt(self, raw):
        receipt = validate_lifecycle(raw)
        with closing(sqlite3.connect(self.path)) as db, db:
            args = tuple(receipt[k] for k in ("project","version","sha256"))
            if not db.execute("SELECT 1 FROM preflights WHERE project=? AND version=? AND sha256=?", args).fetchone():
                raise ValueError("receipt does not match a registered artifact revision")
            key = (*args, receipt["environment"],receipt["run_id"])
            payload=json.dumps(receipt,sort_keys=True)
            prior=db.execute("SELECT receipt FROM receipts WHERE project=? AND version=? AND sha256=? AND environment=? AND run_id=?",key).fetchone()
            if prior:
                if prior[0]!=payload:
                    raise ValueError("run ID already exists with different evidence")
            else:
                db.execute("INSERT INTO receipts VALUES(?,?,?,?,?,?)",(*key,payload))
        return receipt

    def link_keyboard(self, project, version, digest, report):
        identifier(project, PROJECT, "project")
        identifier(version, VERSION, "version")
        identifier(digest, HEX, "SHA-256")
        cases=report.get("scenarios")
        if report.get("version")!=1 or report.get("engine") not in ("chromium","firefox","webkit") or not isinstance(cases,list) or not 1<=len(cases)<=30:
            raise ValueError("expected a v1 Focus Trail report")
        if not all(isinstance(s,dict) and isinstance(s.get("pass"),bool) and isinstance(s.get("id"),str) for s in cases):
            raise ValueError("invalid Focus Trail scenario results")
        total=len(cases)
        passing=sum(s["pass"] for s in cases)
        if not isinstance(report.get("pass"),bool) or report["pass"]!=(passing==total) or len({s["id"] for s in cases})!=total:
            raise ValueError("inconsistent Focus Trail result")
        summary={"engine":report["engine"],"passing":passing,"total":total,"captured_at":timestamp()}
        identity=(project,version,digest)
        with closing(sqlite3.connect(self.path)) as db, db:
            if not db.execute("SELECT 1 FROM preflights WHERE project=? AND version=? AND sha256=?",identity).fetchone():
                raise ValueError("keyboard report does not match a registered artifact revision")
            db.execute("INSERT INTO keyboard(project,version,sha256,summary) VALUES(?,?,?,?)",(*identity,json.dumps(summary)))
        return summary

    def record_discovery(self, data):
        keys=tuple(data[k] for k in ("project","repository","release_id","asset_id"))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT OR REPLACE INTO discoveries VALUES(?,?,?,?,?)",(*keys,json.dumps(data)))

    def discoveries(self):
        with closing(sqlite3.connect(self.path)) as db:
            return [json.loads(row[0]) for row in db.execute("SELECT report FROM discoveries ORDER BY rowid DESC LIMIT 100")]

    def portfolio(self):
        with closing(sqlite3.connect(self.path)) as db:
            rows=db.execute("""
              SELECT p.report FROM preflights p
              WHERE p.id = (SELECT max(q.id) FROM preflights q
                  WHERE (p.project,p.version,p.sha256)=(q.project,q.version,q.sha256))
              ORDER BY p.id DESC LIMIT 200
            """).fetchall()
            history=db.execute("SELECT receipt FROM receipts ORDER BY rowid DESC").fetchall()
            keyboard=db.execute("SELECT project,version,sha256,summary FROM keyboard ORDER BY id DESC").fetchall()
        by_keys={}
        for project,version,sha256,summary in keyboard:
            by_keys.setdefault((project,version,sha256),[]).append(json.loads(summary))
        by_release={}
        for row in history:
            receipt=json.loads(row[0])
            key=tuple(receipt[k] for k in ("project","version","sha256"))
            by_release.setdefault(key,[]).append(receipt)
        def row(artifact):
            identity=tuple(artifact[k] for k in ("project","version","sha256"))
            return {"artifact":artifact,"lifecycle":by_release.get(identity,[]),"keyboard":by_keys.get(identity,[])}
        return [row(artifact)
                for artifact in (json.loads(row[0]) for row in rows)]
