"""Transactional SQLite storage for scans, attack surfaces and findings."""
import json
import re
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit


class DatabaseManager:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connection() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS scans (
                    scan_id TEXT PRIMARY KEY, owner TEXT, target_url TEXT NOT NULL,
                    start_time TEXT, end_time TEXT, status TEXT NOT NULL,
                    pages_crawled INTEGER NOT NULL DEFAULT 0, requests_sent INTEGER NOT NULL DEFAULT 0,
                    result_json TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS scans_owner_time ON scans(owner,start_time);
                CREATE TABLE IF NOT EXISTS urls (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    url TEXT NOT NULL, method TEXT, status_code INTEGER, content_type TEXT,
                    PRIMARY KEY(scan_id,url));
                CREATE TABLE IF NOT EXISTS parameters (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    url TEXT NOT NULL, name TEXT NOT NULL, location TEXT NOT NULL,
                    PRIMARY KEY(scan_id,url,name,location));
                CREATE TABLE IF NOT EXISTS technologies (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    name TEXT NOT NULL, version TEXT, confidence TEXT, source TEXT);
                CREATE TABLE IF NOT EXISTS findings (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    finding_id TEXT NOT NULL, title TEXT, category TEXT, url TEXT, method TEXT,
                    parameter TEXT, severity TEXT, confidence TEXT, status TEXT,
                    verification_status TEXT, risk_score REAL, data_json TEXT NOT NULL,
                    PRIMARY KEY(scan_id,finding_id));
                CREATE INDEX IF NOT EXISTS findings_filter ON findings(scan_id,severity,category,verification_status);
                CREATE TABLE IF NOT EXISTS cves (
                    scan_id TEXT NOT NULL REFERENCES scans(scan_id) ON DELETE CASCADE,
                    finding_id TEXT NOT NULL, cve_number TEXT NOT NULL, data_json TEXT NOT NULL,
                    PRIMARY KEY(scan_id,finding_id,cve_number));
                PRAGMA user_version=1;
            ''')

    @contextmanager
    def connection(self):
        db = sqlite3.connect(self.path,timeout=30)
        db.row_factory = sqlite3.Row
        db.execute('PRAGMA foreign_keys=ON')
        try:
            with db:
                yield db
        finally:
            db.close()

    def save_scan(self, scan, owner=None):
        scan_id = scan['scan_id']
        with self.connection() as db:
            db.execute('''INSERT INTO scans VALUES (?,?,?,?,?,?,?,?,?)
                ON CONFLICT(scan_id) DO UPDATE SET owner=COALESCE(excluded.owner,scans.owner),
                target_url=excluded.target_url,start_time=excluded.start_time,end_time=excluded.end_time,
                status=excluded.status,pages_crawled=excluded.pages_crawled,
                requests_sent=excluded.requests_sent,result_json=excluded.result_json''',
                (scan_id,owner,scan['target'],scan.get('started_at'),scan.get('finished_at'),scan['status'],
                 scan.get('crawl',{}).get('pages_crawled',0),scan.get('requests_sent',0),json.dumps(scan,ensure_ascii=False)))
            for table in ('urls','parameters','technologies','findings','cves'):
                db.execute('DELETE FROM ' + table + ' WHERE scan_id=?',(scan_id,))
            crawl = scan.get('crawl',{})
            for url, page in crawl.get('pages',{}).items():
                headers = {k.lower():v for k,v in page.get('headers',{}).items()}
                db.execute('INSERT INTO urls VALUES (?,?,?,?,?)',(scan_id,url,'GET',page.get('status_code'),headers.get('content-type')))
            for url, names in crawl.get('parameters',{}).items():
                for name in names:
                    db.execute('INSERT OR IGNORE INTO parameters VALUES (?,?,?,?)',(scan_id,url,name,'query'))
            for form in crawl.get('forms',[]):
                for field in form.get('inputs',[]):
                    if field.get('name'):
                        db.execute('INSERT OR IGNORE INTO parameters VALUES (?,?,?,?)',(scan_id,form['action'],field['name'],'form'))
            for tech in scan.get('technologies',[]):
                db.execute('INSERT INTO technologies VALUES (?,?,?,?,?)',(scan_id,tech['name'],tech.get('version'),tech.get('confidence'),tech.get('source')))
            for finding in scan.get('findings',[]):
                data = json.dumps(finding,ensure_ascii=False)
                db.execute('INSERT INTO findings VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)',
                    (scan_id,finding['finding_id'],finding['title'],finding['category'],finding['url'],finding['method'],finding.get('parameter'),
                     finding['severity'],finding['confidence'],finding['status'],finding.get('verification_status'),finding.get('risk_score'),data))
                for number in set(re.findall(r'\bCVE-\d{4}-\d{4,}\b',finding['title'])):
                    db.execute('INSERT INTO cves VALUES (?,?,?,?)',(scan_id,finding['finding_id'],number,data))

    def get_scan(self, scan_id, owner=None):
        with self.connection() as db:
            row = db.execute('SELECT result_json FROM scans WHERE scan_id=?' + (' AND owner=?' if owner is not None else ''),
                             (scan_id,owner) if owner is not None else (scan_id,)).fetchone()
        return json.loads(row['result_json']) if row else None

    def history(self, owner=None):
        with self.connection() as db:
            rows = db.execute('SELECT scan_id,target_url,start_time,end_time,status,pages_crawled,requests_sent FROM scans' +
                              (' WHERE owner=?' if owner is not None else '') + ' ORDER BY start_time DESC,scan_id DESC',
                              (owner,) if owner is not None else ()).fetchall()
        return [dict(row) for row in rows]

    def findings(self, scan_id, severity=None, category=None, verification_status=None):
        where, values = ['scan_id=?'],[scan_id]
        for name,value in (('severity',severity),('category',category),('verification_status',verification_status)):
            if value is not None:
                where.append(name + '=?'); values.append(value)
        with self.connection() as db:
            rows = db.execute('SELECT data_json FROM findings WHERE ' + ' AND '.join(where) + ' ORDER BY risk_score DESC,finding_id',values).fetchall()
        return [json.loads(row['data_json']) for row in rows]

    def update_review_status(self, scan_id, finding_id, review_status):
        if review_status not in ('Unreviewed','Reviewed','False positive','Accepted risk','Fixed'):
            raise ValueError('Unsupported review status')
        with self.connection() as db:
            row = db.execute('SELECT result_json FROM scans WHERE scan_id=?',(scan_id,)).fetchone()
            if not row:
                raise KeyError(scan_id)
            scan = json.loads(row['result_json'])
            matches = [finding for finding in scan.get('findings',[]) if finding['finding_id'] == finding_id]
            if not matches:
                raise KeyError(finding_id)
            matches[0]['review_status'] = review_status
            db.execute('UPDATE findings SET data_json=? WHERE scan_id=? AND finding_id=?',(json.dumps(matches[0]),scan_id,finding_id))
            db.execute('UPDATE scans SET result_json=? WHERE scan_id=?',(json.dumps(scan),scan_id))
