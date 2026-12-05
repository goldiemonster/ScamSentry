"""Local simulated integration, durable metadata and generation-fenced results."""
import json
import secrets
import time
import hmac
import hashlib
from fastapi import HTTPException
from app.security import CONSENT_VERSION, digest, has_consent
from app.providers.base import TemporaryFailure, Revoked, HistoryExpired, Unavailable
from app.detection.engine import assess

POLICY = "simulated-mail-v1"
SCOPE = "simulated.readonly"
PAGE = 100
LEASE = 30
MAX_ATTEMPTS = 4
DAY = 86400
SCHEMA = (
    """CREATE TABLE IF NOT EXISTS sim_pending (
       account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
       state_hash TEXT NOT NULL, expires REAL NOT NULL, retain INTEGER NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS sim_connections (
       account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
       generation INTEGER NOT NULL, status TEXT NOT NULL, policy TEXT NOT NULL,
       retain INTEGER NOT NULL, activated REAL NOT NULL, floor INTEGER NOT NULL,
       cursor INTEGER NOT NULL, watch_until REAL NOT NULL, coverage TEXT NOT NULL,
       epoch TEXT NOT NULL, processed INTEGER NOT NULL DEFAULT 0)""",
    """CREATE TABLE IF NOT EXISTS sim_jobs (
       account TEXT NOT NULL REFERENCES sim_connections(account) ON DELETE CASCADE,
       generation INTEGER NOT NULL, seq INTEGER NOT NULL, received REAL NOT NULL,
       status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, due REAL NOT NULL,
       lease TEXT, lease_until REAL, finished REAL,
       PRIMARY KEY(account,generation,seq))""",
    """CREATE TABLE IF NOT EXISTS sim_results (
       account TEXT NOT NULL REFERENCES sim_connections(account) ON DELETE CASCADE,
       generation INTEGER NOT NULL, seq INTEGER NOT NULL, created REAL NOT NULL,
       latency REAL NOT NULL, level TEXT NOT NULL, evidence TEXT NOT NULL,
       PRIMARY KEY(account,generation,seq))""",
)


def conflict():
    return HTTPException(409, "Simulated connection is not active")


class Ingestion:
    def __init__(self, store, provider, clock=time.time):
        self.store, self.provider, self.clock = store, provider, clock
        # Stable durable-provider epoch; old volatile connections must reconnect once.
        self.epoch = "durable-fixtures-v1"
        self.notification_key = secrets.token_bytes(32)
        with store.transaction() as db:
            for statement in SCHEMA:
                db.execute(statement)
            db.execute("UPDATE sim_connections SET status='reconnect', coverage='gap', generation=generation+1 WHERE epoch<>?", (self.epoch,))
            db.execute("DELETE FROM sim_jobs WHERE account IN (SELECT account FROM sim_connections WHERE epoch<>?)", (self.epoch,))
            db.execute("""CREATE TABLE IF NOT EXISTS sim_notifications (
                account TEXT NOT NULL REFERENCES sim_connections(account) ON DELETE CASCADE,
                nonce TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(account,nonce))""")

    def begin(self, db, user, scanning, processing, retain):
        if not (has_consent(user) and scanning and processing):
            raise HTTPException(403, "Separate scanning and processing consent required")
        state = secrets.token_urlsafe(32)
        db.execute("INSERT OR REPLACE INTO sim_pending VALUES(?,?,?,?)",
                   (user["id"], digest(state), self.clock()+300, int(retain)))
        return {"state":state, "scope":SCOPE, "simulation":True}

    def callback(self, account, state, approved, scope):
        # Consume a matched state even on denial; commit before returning any error.
        with self.store.transaction() as db:
            pending = db.execute("SELECT * FROM sim_pending WHERE account=?", (account,)).fetchone()
            if not pending or not secrets.compare_digest(pending["state_hash"], digest(state)):
                return False
            db.execute("DELETE FROM sim_pending WHERE account=?", (account,))
            user = db.execute("SELECT * FROM accounts WHERE id=? AND expires>?", (account,self.clock())).fetchone()
            if not user or not has_consent(user) or pending["expires"]<=self.clock() or not approved or scope!=SCOPE:
                return False
            floor = self.provider.checkpoint(account, db)
            previous = db.execute("SELECT generation FROM sim_connections WHERE account=?", (account,)).fetchone()
            generation = previous[0]+1 if previous else 1
            db.execute("DELETE FROM sim_connections WHERE account=?", (account,))
            db.execute("INSERT INTO sim_connections VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
                       (account,generation,"active",POLICY,pending["retain"],self.clock(),floor,floor,
                        self.clock()+7*DAY,"current",self.epoch))
            return True

    def active(self, db, account):
        return db.execute("""SELECT c.* FROM sim_connections c JOIN accounts a ON a.id=c.account
          WHERE c.account=? AND c.status='active' AND c.epoch=? AND c.policy=?
          AND a.consent=1 AND a.consent_version=? AND a.expires>?""",
          (account,self.epoch,POLICY,CONSENT_VERSION,self.clock())).fetchone()

    def stop(self, db, account, status):
        db.execute("DELETE FROM sim_pending WHERE account=?", (account,))
        db.execute("UPDATE sim_connections SET status=?, generation=generation+1, coverage='paused' WHERE account=?",
                   (status,account))
        db.execute("DELETE FROM sim_jobs WHERE account=?", (account,))
        if status in ("revoked","disconnected"):
            db.execute("DELETE FROM sim_results WHERE account=?", (account,))
            self.provider.clear(account, db)

    def control(self, db, user, action):
        account=user["id"]
        if action in ("pause","disconnect"):
            self.stop(db,account,"paused" if action=="pause" else "disconnected")
        elif action=="resume":
            row=db.execute("SELECT * FROM sim_connections WHERE account=?", (account,)).fetchone()
            if not row or row["status"]!="paused" or row["epoch"]!=self.epoch or not has_consent(user):
                raise conflict()
            # A pause is a coverage gap; do not import messages received during it.
            floor=self.provider.checkpoint(account, db)
            db.execute("UPDATE sim_connections SET status='active', floor=?, cursor=?, activated=?, coverage='gap' WHERE account=?",
                       (floor,floor,self.clock(),account))

    def synchronize(self, account):
        with self.store.transaction() as db:
            c=self.active(db,account)
            if not c:
                raise conflict()
            try:
                if c["watch_until"]<=self.clock()+DAY:
                    self.provider.renew(account)
                    db.execute("UPDATE sim_connections SET watch_until=? WHERE account=?", (self.clock()+7*DAY,account))
                gap=c["coverage"]=="gap"
                try:
                    refs=self.provider.history(account,c["cursor"],PAGE,db)
                except HistoryExpired:
                    refs=self.provider.recover(account,c["cursor"],PAGE,db)
                    gap=True
                cursor=c["cursor"]
                for ref in refs:
                    cursor=max(cursor,ref.sequence)
                    if ref.inbox and ref.sequence>c["floor"] and ref.received>=c["activated"]:
                        db.execute("INSERT OR IGNORE INTO sim_jobs(account,generation,seq,received,status,due) VALUES(?,?,?,?,?,?)",
                                   (account,c["generation"],ref.sequence,ref.received,"pending",self.clock()))
                db.execute("UPDATE sim_connections SET cursor=?, coverage=? WHERE account=?",
                           (cursor,"gap" if gap else "catching_up" if len(refs)==PAGE else "current",account))
            except TemporaryFailure:
                db.execute("UPDATE sim_connections SET coverage=CASE WHEN coverage='gap' THEN 'gap' ELSE 'degraded' END WHERE account=?", (account,))
            except Revoked:
                self.stop(db,account,"revoked")

    def work(self, account):
        with self.store.transaction() as db:
            c=self.active(db,account)
            if not c:
                return False
            now=self.clock()
            db.execute("UPDATE sim_jobs SET status='failed',finished=? WHERE account=? AND status='leased' AND lease_until<=? AND attempts>=?",
                       (now,account,now,MAX_ATTEMPTS))
            job=db.execute("""SELECT * FROM sim_jobs WHERE account=? AND generation=? AND attempts<?
              AND ((status='pending' AND due<=?) OR (status='leased' AND lease_until<=?)) ORDER BY seq LIMIT 1""",
              (account,c["generation"],MAX_ATTEMPTS,now,now)).fetchone()
            if not job:
                return False
            lease=secrets.token_hex(16)
            key=(account,job["generation"],job["seq"])
            db.execute("UPDATE sim_jobs SET status='leased',lease=?,lease_until=?,attempts=attempts+1 WHERE account=? AND generation=? AND seq=?",
                       (lease,now+LEASE,*key))
        # Admission and fetch serialized with revocation, then release DB during analysis.
        result=None
        outcome="done"
        try:
            with self.store.transaction() as db:
                c=self.active(db,account)
                if not c or c["generation"]!=key[1]:
                    return False
                owned=db.execute("SELECT 1 FROM sim_jobs WHERE account=? AND generation=? AND seq=? AND lease=? AND lease_until>?",
                                 (*key,lease,self.clock())).fetchone()
                if not owned:
                    return False
                body=self.provider.fetch(account,key[2],db)
            if len(body)>10000:
                outcome="unavailable"
            else:
                result=assess(body)
        except TemporaryFailure:
            outcome="retry"
        except Unavailable:
            outcome="unavailable"
        except Revoked:
            with self.store.transaction() as db:
                c=self.active(db,account)
                if c and c["generation"]==key[1]:
                    self.stop(db,account,"revoked")
            return False
        with self.store.transaction() as db:
            c=self.active(db,account)
            if not c or c["generation"]!=key[1]:
                return False
            row=db.execute("SELECT * FROM sim_jobs WHERE account=? AND generation=? AND seq=? AND lease=? AND status='leased' AND lease_until>?",
                           (*key,lease,self.clock())).fetchone()
            if not row:
                return False
            now=self.clock()
            if outcome=="retry" and row["attempts"]<MAX_ATTEMPTS:
                db.execute("UPDATE sim_jobs SET status='pending',due=?,lease=NULL,lease_until=NULL WHERE account=? AND generation=? AND seq=?",
                           (now+2**row["attempts"],*key))
            else:
                db.execute("UPDATE sim_jobs SET status=?,finished=?,lease=NULL,lease_until=NULL WHERE account=? AND generation=? AND seq=?",
                           ("failed" if outcome=="retry" else outcome,now,*key))
                if result:
                    db.execute("UPDATE sim_connections SET processed=processed+1 WHERE account=?", (account,))
                    if c["retain"]:
                        db.execute("INSERT OR IGNORE INTO sim_results VALUES(?,?,?,?,?,?,?)",
                                   (*key,now,max(0,now-job["received"]),result["risk_level"],
                                    json.dumps([f["id"] for f in result["findings"]])))
        return True

    def cleanup(self):
        now=self.clock()
        with self.store.transaction() as db:
            db.execute("DELETE FROM sim_pending WHERE expires<=?", (now,))
            db.execute("DELETE FROM sim_notifications WHERE expires<=?", (now,))
            self.provider.expire(db, now-DAY)
            db.execute("DELETE FROM sim_results WHERE created<=?", (now-90*DAY,))
            db.execute("DELETE FROM sim_jobs WHERE finished<=? OR (status IN ('pending','leased') AND received<=?)",
                       (now-7*DAY,now-DAY))
            db.execute("DELETE FROM accounts WHERE expires<=?", (now,))
            self.provider.prune({r[0] for r in db.execute("SELECT id FROM accounts")})

    def sign_notification(self, account, generation, sequence, timestamp, nonce):
        payload = json.dumps([account,generation,sequence,timestamp,nonce], separators=(",",":")).encode()
        return hmac.new(self.notification_key,payload,hashlib.sha256).hexdigest()

    def notify(self, account, generation, sequence, timestamp, nonce, signature):
        now = self.clock()
        if abs(now-timestamp)>60 or not hmac.compare_digest(
                self.sign_notification(account,generation,sequence,timestamp,nonce),signature):
            return False
        with self.store.transaction() as db:
            c=self.active(db,account)
            if not c or c["generation"]!=generation or sequence>self.provider.checkpoint(account,db):
                return False
            if db.execute("SELECT count(*) FROM sim_notifications WHERE account=?", (account,)).fetchone()[0]>=1000:
                return False
            return db.execute("INSERT OR IGNORE INTO sim_notifications VALUES(?,?,?)",
                              (account,nonce,now+120)).rowcount==1

    def cycle(self, after=""):
        # Fair bounded page of accounts; the cursor wraps on a subsequent cycle.
        self.cleanup()
        with self.store.transaction() as db:
            accounts=[r[0] for r in db.execute(
                "SELECT account FROM sim_connections WHERE status='active' AND epoch=? AND account>? ORDER BY account LIMIT 20",
                (self.epoch,after))]
        for account in accounts:
            try:
                self.synchronize(account)
                for _ in range(20):
                    if not self.work(account):
                        break
            except HTTPException as exc:
                if exc.status_code!=409:
                    raise
        return accounts[-1] if accounts else ""

    def dashboard(self, db, account):
        c=db.execute("SELECT * FROM sim_connections WHERE account=?", (account,)).fetchone()
        if not c:
            return {"status":"disconnected","coverage":"none","processed":0,"jobs":{},"assessments":[]}
        jobs={r[0]:r[1] for r in db.execute("SELECT status,count(*) FROM sim_jobs WHERE account=? GROUP BY status",(account,))}
        results=[{"risk_level":r["level"],"evidence_ids":json.loads(r["evidence"]),"latency_seconds":r["latency"]}
                 for r in db.execute("SELECT * FROM sim_results WHERE account=? ORDER BY created DESC LIMIT 20",(account,))]
        return {"status":c["status"],"coverage":c["coverage"],"processed":c["processed"],"jobs":jobs,"assessments":results}
