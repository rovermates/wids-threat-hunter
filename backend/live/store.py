"""Persistent manual registry and bounded audit, independent of uploaded captures."""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone


class LiveStore:
    def __init__(self,path):
        self.path=path;path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute('CREATE TABLE IF NOT EXISTS trusted (bssid TEXT PRIMARY KEY, value TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, time TEXT, action TEXT, detail TEXT)')

    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path,timeout=10)
        try:
            with db:yield db
        finally:db.close()

    def trusted(self):
        with self.connect() as db:return [json.loads(r[0]) for r in db.execute('SELECT value FROM trusted ORDER BY bssid')]

    def record(self,action,detail):
        with self.connect() as db:self._record(db,action,detail)

    def _record(self,db,action,detail):
        db.execute('INSERT INTO audit(time,action,detail) VALUES(?,?,?)',
                   (datetime.now(timezone.utc).isoformat(),action,json.dumps(detail)))
        db.execute('DELETE FROM audit WHERE id NOT IN (SELECT id FROM audit ORDER BY id DESC LIMIT 1000)')

    def put(self,item):
        with self.connect() as db:
            if db.execute('SELECT count(*) FROM trusted').fetchone()[0]>=500 and not db.execute(
                'SELECT 1 FROM trusted WHERE bssid=?',(item['bssid'],)).fetchone():raise ValueError('Trusted AP limit is 500.')
            db.execute('INSERT OR REPLACE INTO trusted VALUES(?,?)',(item['bssid'],json.dumps(item)))
            self._record(db,'trusted_ap_saved',item)

    def delete(self,bssid):
        with self.connect() as db:
            db.execute('DELETE FROM trusted WHERE bssid=?',(bssid,));self._record(db,'trusted_ap_removed',{'bssid':bssid})

    def audit(self):
        with self.connect() as db:return [dict(id=r[0],time=r[1],action=r[2],detail=json.loads(r[3]))
            for r in db.execute('SELECT id,time,action,detail FROM audit ORDER BY id DESC LIMIT 100')]
