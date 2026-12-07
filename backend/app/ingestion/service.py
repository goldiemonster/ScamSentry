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

POLICY = "simulated-mail-v2"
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
    contacts = None

    def __init__(self, store, provider, clock=time.time):
        self.store, self.provider, self.clock = store, provider, clock
        # Stable durable-provider epoch; old volatile connections must reconnect once.
        self.epoch = "durable-fixtures-v1"
        self.notification_key = secrets.token_bytes(32)
        self.last_cycle = None
        self.cycle_errors = 0
        self.alerts = None
        with store.transaction() as db:
            for statement in SCHEMA:
                db.execute(statement)
            db.execute("UPDATE sim_connections SET status='reconnect', coverage='gap', generation=generation+1 WHERE epoch<>?", (self.epoch,))
            db.execute("DELETE FROM sim_jobs WHERE account IN (SELECT account FROM sim_connections WHERE epoch<>?)", (self.epoch,))
            db.execute("""CREATE TABLE IF NOT EXISTS sim_notifications (
                account TEXT NOT NULL REFERENCES sim_connections(account) ON DELETE CASCADE,
                nonce TEXT NOT NULL, expires REAL NOT NULL, PRIMARY KEY(account,nonce))""")

            db.execute("""CREATE TABLE IF NOT EXISTS sim_permissions (
                account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                scanning INTEGER NOT NULL CHECK(scanning IN (0,1)),
                processing INTEGER NOT NULL CHECK(processing IN (0,1)),
                retain INTEGER NOT NULL CHECK(retain IN (0,1)),
                policy TEXT NOT NULL, updated REAL NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS sim_permission_events (
                id INTEGER PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
                permission TEXT NOT NULL, granted INTEGER NOT NULL CHECK(granted IN (0,1)),
                policy TEXT NOT NULL, recorded REAL NOT NULL, reason TEXT NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS sim_permission_events_account ON sim_permission_events(account,id)")
            for table, fields in (
                ("sim_connections", {"last_sync":"REAL", "last_processed":"REAL", "failure_count":"INTEGER NOT NULL DEFAULT 0",
                                     "sync_revision":"INTEGER NOT NULL DEFAULT 0"}),
                ("sim_results", {"engine_version":"TEXT", "policy_version":"TEXT", "assessment_status":"TEXT",
                                 "uncertainty_reason":"TEXT", "potential_harm":"TEXT"})):
                present={r["name"] for r in db.execute(f"PRAGMA table_info({table})")}
                for name,kind in fields.items():
                    if name not in present:
                        db.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
            # Legacy authorizations did not have independently recorded permission
            # grants; fail closed rather than fabricate consent or provenance.
            for row in db.execute("SELECT account FROM sim_connections WHERE policy<>?",(POLICY,)).fetchall():
                self.stop(db,row["account"],"revoked")
                db.execute("UPDATE sim_connections SET status='reconnect',coverage='gap',policy=?,processed=0,retain=0,last_sync=NULL,last_processed=NULL,failure_count=0 WHERE account=?",(POLICY,row["account"]))
            db.execute("DELETE FROM sim_pending WHERE account IN (SELECT account FROM sim_connections WHERE policy<>?)",(POLICY,))
            # Legacy pending authorizations with no connection cannot prove v2 consent.
            # Version pending state separately, including across process restart.
            fields={r["name"] for r in db.execute("PRAGMA table_info(sim_pending)")}
            if "policy" not in fields:
                db.execute("ALTER TABLE sim_pending ADD COLUMN policy TEXT")
            if "claimed" not in fields:
                db.execute("ALTER TABLE sim_pending ADD COLUMN claimed INTEGER NOT NULL DEFAULT 0")
            db.execute("DELETE FROM sim_pending WHERE policy IS NULL OR policy<>?",(POLICY,))

    def permissions(self, db, account):
        row=db.execute("SELECT * FROM sim_permissions WHERE account=?",(account,)).fetchone()
        return {"scanning":bool(row and row["policy"]==POLICY and row["scanning"]),
                "processing":bool(row and row["policy"]==POLICY and row["processing"]),
                "retain":bool(row and row["policy"]==POLICY and row["retain"]),
                "policy":POLICY,"updated":row["updated"] if row else None}

    def record_permissions(self, db, account, scanning, processing, retain, reason):
        old=self.permissions(db,account)
        first=old["updated"] is None
        now=self.clock()
        desired={"scanning":bool(scanning),"processing":bool(processing),"retain":bool(retain)}
        for key,value in desired.items():
            if old[key]!=value or (first and reason=="authorize"):
                db.execute("INSERT INTO sim_permission_events(account,permission,granted,policy,recorded,reason) VALUES(?,?,?,?,?,?)",
                           (account,key,int(value),POLICY,now,reason))
        db.execute("""INSERT INTO sim_permissions VALUES(?,?,?,?,?,?)
            ON CONFLICT(account) DO UPDATE SET scanning=excluded.scanning,processing=excluded.processing,
            retain=excluded.retain,policy=excluded.policy,updated=excluded.updated""",
            (account,int(scanning),int(processing),int(retain),POLICY,now))

    def withdraw(self, db, user, permission):
        account=user["id"]
        p=self.permissions(db,account)
        p[permission]=False
        # A pending authorization must not restore a withdrawn permission.
        db.execute("DELETE FROM sim_pending WHERE account=?",(account,))
        if permission in ("scanning","processing"):
            self.stop(db,account,"revoked")
        else:
            if self.alerts:
                self.alerts.revoke(db,account,"withdraw_retention")
            self.record_permissions(db,account,p["scanning"],p["processing"],False,"withdraw_retention")
            db.execute("UPDATE sim_connections SET retain=0 WHERE account=?",(account,))
            db.execute("DELETE FROM sim_results WHERE account=?",(account,))

    def begin(self, db, user, scanning, processing, retain):
        if not (has_consent(user) and scanning and processing):
            raise HTTPException(403, "Separate scanning and processing consent required")
        existing=db.execute("SELECT status FROM sim_connections WHERE account=?",(user["id"],)).fetchone()
        if existing and existing["status"] in ("active","paused"):
            raise HTTPException(409,"Disconnect before authorizing again")
        state = secrets.token_urlsafe(32)
        db.execute("INSERT OR REPLACE INTO sim_pending(account,state_hash,expires,retain,policy) VALUES(?,?,?,?,?)",
                   (user["id"], digest(state), self.clock()+300, int(retain),POLICY))
        return {"state":state, "scope":SCOPE, "simulation":True}

    def callback(self, account, state, approved, scope):
        state_hash = digest(state)
        with self.store.transaction() as db:
            pending = db.execute("SELECT * FROM sim_pending WHERE account=?", (account,)).fetchone()
            if not pending or pending["claimed"] or not secrets.compare_digest(pending["state_hash"], state_hash):
                return False
            if not approved or scope != SCOPE or not self._can_activate(db, account, pending):
                db.execute("DELETE FROM sim_pending WHERE account=?", (account,))
                return False
            # Claim the state before starting the lookup. Consent changes can still remove it.
            db.execute("UPDATE sim_pending SET claimed=1 WHERE account=?", (account,))

        floor = self._checkpoint(account)
        with self.store.transaction() as db:
            pending = db.execute("SELECT * FROM sim_pending WHERE account=? AND state_hash=? AND claimed=1",
                                 (account, state_hash)).fetchone()
            if not pending:
                return False
            db.execute("DELETE FROM sim_pending WHERE account=?", (account,))
            if not self._can_activate(db, account, pending):
                return False
            previous = db.execute("SELECT generation FROM sim_connections WHERE account=?", (account,)).fetchone()
            generation = previous[0]+1 if previous else 1
            activated = self.clock()
            db.execute("DELETE FROM sim_connections WHERE account=?", (account,))
            db.execute("INSERT INTO sim_connections(account,generation,status,policy,retain,activated,floor,cursor,watch_until,coverage,epoch,processed) VALUES(?,?,?,?,?,?,?,?,?,?,?,0)",
                       (account,generation,"active",POLICY,pending["retain"],activated,floor,floor,
                        activated+7*DAY,"catching_up",self.epoch))
            self.record_permissions(db,account,True,True,bool(pending["retain"]),"authorize")
            return True

    def _can_activate(self, db, account, pending):
        now = self.clock()
        user = db.execute("SELECT consent,consent_version FROM accounts WHERE id=? AND expires>?",
                          (account, now)).fetchone()
        return bool(user and has_consent(user) and pending["expires"] > now and pending["policy"] == POLICY)

    def _checkpoint(self, account):
        try:
            return self.provider.checkpoint(account)
        except TemporaryFailure as exc:
            raise HTTPException(503, "Simulated mailbox checkpoint unavailable") from exc

    def active(self, db, account):
        return self._authorized_connection(db, account, "active")

    def _authorized_connection(self, db, account, status):
        return db.execute("""SELECT c.* FROM sim_connections c JOIN accounts a ON a.id=c.account JOIN sim_permissions p ON p.account=c.account
          WHERE c.account=? AND c.status=? AND c.epoch=? AND c.policy=?
          AND p.policy=c.policy AND p.scanning=1 AND p.processing=1
          AND a.consent=1 AND a.consent_version=? AND a.expires>?""",
          (account,status,self.epoch,POLICY,CONSENT_VERSION,self.clock())).fetchone()

    def stop(self, db, account, status):
        db.execute("DELETE FROM sim_pending WHERE account=?", (account,))
        db.execute("UPDATE sim_connections SET status=?, generation=generation+1, coverage='paused' WHERE account=?",
                   (status,account))
        db.execute("DELETE FROM sim_jobs WHERE account=?", (account,))
        if self.alerts:
            if status=="paused":
                self.alerts.pause(db,account)
            else:
                self.alerts.revoke(db,account,status)
        if status in ("revoked","disconnected"):
            self.record_permissions(db,account,False,False,False,status)
            db.execute("UPDATE sim_connections SET retain=0 WHERE account=?",(account,))
            db.execute("DELETE FROM sim_results WHERE account=?", (account,))
            self.provider.clear(account, db)

    def resume(self, account):
        with self.store.transaction(read_only=True) as db:
            before = self._authorized_connection(db, account, "paused")
            if not before:
                raise conflict()

        floor = self._checkpoint(account)
        with self.store.transaction() as db:
            current = self._authorized_connection(db, account, "paused")
            if not current or current["generation"] != before["generation"]:
                raise conflict()
            db.execute("""UPDATE sim_connections SET status='active', floor=?, cursor=?, activated=?, coverage='gap'
                          WHERE account=?""", (floor, floor, self.clock(), account))

    def synchronize(self, account):
        with self.store.transaction(read_only=True) as db:
            before = self.active(db, account)
            if not before:
                raise conflict()
        # Provider reads and renewal can wait without blocking consent changes.
        watch_until = before["watch_until"]
        refs = None
        history_expired = False
        try:
            if watch_until <= self.clock() + DAY:
                self.provider.renew(account)
                watch_until = self.clock() + 7 * DAY
            try:
                refs = self.provider.history(account, before["cursor"], PAGE)
            except HistoryExpired:
                history_expired = True
                refs = self.provider.recover(account, before["cursor"], PAGE)
        except TemporaryFailure:
            pass
        except Revoked:
            with self.store.transaction() as db:
                current = self.active(db, account)
                if current and current["generation"] == before["generation"]:
                    self.stop(db, account, "revoked")
            return

        with self.store.transaction() as db:
            current = self.active(db, account)
            if (not current or current["generation"] != before["generation"]
                    or current["sync_revision"] != before["sync_revision"]):
                return

            gap = current["coverage"] == "gap" or history_expired
            cursor = current["cursor"]
            last_sync = current["last_sync"]
            coverage = "degraded"
            if refs is not None:
                last_sync = self.clock()
                coverage = "catching_up" if len(refs) == PAGE else "current"
                for ref in refs:
                    cursor = max(cursor, ref.sequence)
                    if not ref.inbox or ref.sequence <= current["floor"] or ref.received <= current["activated"]:
                        continue
                    if ref.received <= last_sync - DAY:
                        gap = True
                        continue
                    db.execute("INSERT OR IGNORE INTO sim_jobs(account,generation,seq,received,status,due) VALUES(?,?,?,?,?,?)",
                               (account, current["generation"], ref.sequence, ref.received, "pending", last_sync))
            db.execute("""UPDATE sim_connections SET cursor=?, coverage=?, last_sync=?, watch_until=?,
                       sync_revision=sync_revision+1 WHERE account=?""",
                       (cursor, "gap" if gap else coverage, last_sync, watch_until, account))

    def _active_lease(self, db, key, lease):
        connection = self.active(db, key[0])
        if not connection or connection["generation"] != key[1]:
            return None
        job = db.execute("""SELECT * FROM sim_jobs WHERE account=? AND generation=? AND seq=?
                         AND lease=? AND status='leased' AND lease_until>?""",
                         (*key, lease, self.clock())).fetchone()
        return (connection, job) if job else None

    def work(self, account):
        with self.store.transaction() as db:
            c=self.active(db,account)
            if not c:
                return False
            now=self.clock()
            failed=db.execute("UPDATE sim_jobs SET status='failed',finished=? WHERE account=? AND status='leased' AND lease_until<=? AND attempts>=?",
                       (now,account,now,MAX_ATTEMPTS)).rowcount
            if failed:
                self.mark_failure(db,account,failed)
            job=db.execute("""SELECT * FROM sim_jobs WHERE account=? AND generation=? AND attempts<?
              AND ((status='pending' AND due<=?) OR (status='leased' AND lease_until<=?)) ORDER BY seq LIMIT 1""",
              (account,c["generation"],MAX_ATTEMPTS,now,now)).fetchone()
            if not job:
                return False
            lease=secrets.token_hex(16)
            key=(account,job["generation"],job["seq"])
            db.execute("UPDATE sim_jobs SET status='leased',lease=?,lease_until=?,attempts=attempts+1 WHERE account=? AND generation=? AND seq=?",
                       (lease,now+LEASE,*key))
        # Authorize the lease before and after retrieval, then recheck at commit.
        result=None
        admitted=None
        outcome="done"
        try:
            with self.store.transaction(read_only=True) as db:
                if self._active_lease(db, key, lease) is None:
                    return False
                if self.alerts:
                    alert_auth=self.alerts.allowed(db,account)
                    admitted=alert_auth["consent_generation"] if alert_auth else None
            body = self.provider.fetch(account, key[2])
            with self.store.transaction(read_only=True) as db:
                if self._active_lease(db, key, lease) is None:
                    return False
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
        except Exception as exc:
            # Unexpected detector/provider failures are retried; storage errors
            # propagate to the scheduler and are never mistaken for a result.
            import sqlite3
            if isinstance(exc,(sqlite3.Error,OSError,Revoked)):
                raise
            outcome="retry"
        with self.store.transaction() as db:
            active_lease = self._active_lease(db, key, lease)
            if active_lease is None:
                return False
            c, row = active_lease
            now=self.clock()
            if outcome=="retry" and row["attempts"]<MAX_ATTEMPTS:
                db.execute("UPDATE sim_jobs SET status='pending',due=?,lease=NULL,lease_until=NULL WHERE account=? AND generation=? AND seq=?",
                           (now+2**row["attempts"],*key))
            else:
                db.execute("UPDATE sim_jobs SET status=?,finished=?,lease=NULL,lease_until=NULL WHERE account=? AND generation=? AND seq=?",
                           ("failed" if outcome=="retry" else outcome,now,*key))
                if outcome in ("retry","unavailable"):
                    self.mark_failure(db,account)
                if result:
                    db.execute("UPDATE sim_connections SET processed=processed+1,last_processed=? WHERE account=?", (now,account))
                    if c["retain"] and self.permissions(db,account)["retain"]:
                        db.execute("""INSERT OR IGNORE INTO sim_results(account,generation,seq,created,latency,level,evidence,
                            engine_version,policy_version,assessment_status,uncertainty_reason,potential_harm) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
                                   (*key,now,max(0,now-job["received"]),result["risk_level"],
                                    json.dumps([f["id"] for f in result["findings"]]),result["engine_version"],
                                    POLICY,result["assessment_status"],result["uncertainty_reason"],result["potential_harm"]))
                        if self.alerts:
                            self.alerts.enqueue(db,account,key[1],key[2],result,admitted,job["received"])
        return True

    def mark_failure(self, db, account, count=1):
        db.execute("UPDATE sim_connections SET coverage='gap',failure_count=failure_count+? WHERE account=?",(count,account))

    def cleanup(self):
        now=self.clock()
        with self.store.transaction() as db:
            db.execute("DELETE FROM sim_pending WHERE expires<=?", (now,))
            db.execute("DELETE FROM sim_notifications WHERE expires<=?", (now,))
            if self.alerts:
                self.alerts.cleanup(db)
            if self.contacts:
                self.contacts.cleanup(db)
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
        with self.store.transaction(read_only=True) as db:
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
                    self.record_cycle_error(account)
            except Exception:
                self.record_cycle_error(account)
            if self.alerts:
                try:
                    for _ in range(20):
                        if not self.alerts.work(account):
                            break
                    self.alerts.reminders(account)
                except Exception:
                    self.record_cycle_error(account)
        if self.contacts:
            for _ in range(20):
                if not self.contacts.work():
                    break
        self.last_cycle=self.clock()
        return accounts[-1] if accounts else ""

    def record_cycle_error(self, account):
        self.cycle_errors+=1
        try:
            with self.store.transaction() as db:
                db.execute("UPDATE sim_connections SET coverage=CASE WHEN coverage='gap' THEN 'gap' ELSE 'degraded' END WHERE account=?",(account,))
        except Exception:
            pass  # database outage is reflected in readiness; no raw exception logs

    def dashboard(self, db, account):
        c=db.execute("SELECT * FROM sim_connections WHERE account=?", (account,)).fetchone()
        if not c:
            return {"status":"disconnected","coverage":"none","processed":0,"jobs":{},"assessments":[],
                    "permissions":self.permissions(db,account),"last_sync":None,"last_processed":None,"failure_count":0}
        jobs={r[0]:r[1] for r in db.execute("SELECT status,count(*) FROM sim_jobs WHERE account=? GROUP BY status",(account,))}
        results=[{"risk_level":r["level"],"evidence_ids":json.loads(r["evidence"]),"latency_seconds":r["latency"],
                  "engine_version":r["engine_version"],"policy_version":r["policy_version"],
                  "assessment_status":r["assessment_status"],"uncertainty_reason":r["uncertainty_reason"],"potential_harm":r["potential_harm"]}
                 for r in db.execute("SELECT * FROM sim_results WHERE account=? ORDER BY created DESC LIMIT 20",(account,))]
        coverage=c["coverage"]
        if c["status"]=="active" and coverage not in ("gap","degraded"):
            if jobs.get("failed",0) or jobs.get("unavailable",0):
                coverage="gap"
            elif c["last_sync"] is None or self.clock()-c["last_sync"]>60:
                coverage="degraded"
            elif jobs.get("pending",0) or jobs.get("leased",0) or self.provider.checkpoint(account,db)>c["cursor"]:
                coverage="catching_up"
        return {"status":c["status"],"coverage":coverage,"processed":c["processed"],"jobs":jobs,"assessments":results,
                "permissions":self.permissions(db,account),"last_sync":c["last_sync"],"last_processed":c["last_processed"],
                "failure_count":c["failure_count"]}
