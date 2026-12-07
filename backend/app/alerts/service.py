"""Durable local inbox and simulated prompt outbox. All writes use caller transaction."""
import json
import secrets
import time
from fastapi import HTTPException
from app.security import CONSENT_VERSION
from .policy import VERSION, GUIDANCE, DISCLAIMER, RECOVERY, decide
from .scheduling import DEFAULT, due, quiet_until

DAY=86400
LEASE=30
MAX_ATTEMPTS=5
QUEUE_LIMIT=500
RETAIN_LIMIT=1000
SCHEMA=(
"""CREATE TABLE IF NOT EXISTS alert_permissions (
 account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 granted INTEGER NOT NULL CHECK(granted IN (0,1)), generation INTEGER NOT NULL,
 policy TEXT NOT NULL, updated REAL NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS alert_permission_events (
 id INTEGER PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
 granted INTEGER NOT NULL CHECK(granted IN (0,1)), generation INTEGER NOT NULL,
 policy TEXT NOT NULL, recorded REAL NOT NULL, reason TEXT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS alert_preferences (
 account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE, value TEXT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS alert_events (
 id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES sim_connections(account) ON DELETE CASCADE,
 connection_generation INTEGER NOT NULL, seq INTEGER NOT NULL, consent_generation INTEGER NOT NULL,
 priority TEXT NOT NULL CHECK(priority IN ('P0','P1','P2','P3')), category TEXT NOT NULL,
 engine_version TEXT NOT NULL, policy_version TEXT NOT NULL, created REAL NOT NULL,
 visible REAL, acknowledged REAL, feedback TEXT, feedback_at REAL, reminder_count INTEGER NOT NULL DEFAULT 0,
 UNIQUE(account,connection_generation,seq))""",
"""CREATE INDEX IF NOT EXISTS alert_events_account ON alert_events(account,created,id)""",
"""CREATE TABLE IF NOT EXISTS alert_outbox (
 alert_id TEXT PRIMARY KEY REFERENCES alert_events(id) ON DELETE CASCADE,
 status TEXT NOT NULL CHECK(status IN ('pending','leased','delivered','failed','cancelled','expired','manual')),
 attempts INTEGER NOT NULL DEFAULT 0, due REAL, lease TEXT, lease_until REAL,
 expires REAL NOT NULL, finished REAL, batch_slot REAL)""",
"""CREATE INDEX IF NOT EXISTS alert_due ON alert_outbox(status,due,lease_until)""",
"""CREATE TABLE IF NOT EXISTS alert_receipts (
 alert_id TEXT PRIMARY KEY REFERENCES alert_events(id) ON DELETE CASCADE,
 delivered REAL NOT NULL, batch TEXT NOT NULL)""",
"""CREATE TABLE IF NOT EXISTS alert_health (
 account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
 failures INTEGER NOT NULL DEFAULT 0, overflow INTEGER NOT NULL DEFAULT 0,
 expired INTEGER NOT NULL DEFAULT 0, last_delivery REAL)""",
"""CREATE TABLE IF NOT EXISTS alert_reminders (
 alert_id TEXT PRIMARY KEY REFERENCES alert_events(id) ON DELETE CASCADE,
 due REAL NOT NULL, delivered REAL)""",
)


class Alerts:
    contacts = None

    def __init__(self,store,clock=time.time):
        self.store,self.clock=store,clock
        # One additive migration; no old alert content exists.
        with store.transaction() as db:
            for statement in SCHEMA:
                db.execute(statement)
            if "batch_slot" not in {r["name"] for r in db.execute("PRAGMA table_info(alert_outbox)")}:
                db.execute("ALTER TABLE alert_outbox ADD COLUMN batch_slot REAL")
                db.execute("UPDATE alert_outbox SET batch_slot=due")

    def permission(self,db,account):
        row=db.execute("SELECT * FROM alert_permissions WHERE account=?",(account,)).fetchone()
        return {"granted":bool(row and row["granted"] and row["policy"]==VERSION),
                "generation":row["generation"] if row else 0,"policy":VERSION,
                "updated":row["updated"] if row else None}

    def allowed(self,db,account,active=True):
        status="c.status='active'" if active else "c.status IN ('active','paused')"
        return db.execute(f"""SELECT c.generation AS connection_generation, p.generation AS consent_generation,p.updated AS consent_updated
            FROM accounts a JOIN sim_connections c ON c.account=a.id JOIN sim_permissions s ON s.account=a.id
            JOIN alert_permissions p ON p.account=a.id
            WHERE a.id=? AND a.expires>? AND a.consent=1 AND a.consent_version=?
            AND {status} AND c.policy='simulated-mail-v2' AND c.epoch='durable-fixtures-v1'
            AND s.policy=c.policy AND s.scanning=1 AND s.processing=1 AND s.retain=1 AND c.retain=1
            AND p.granted=1 AND p.policy=?""",(account,self.clock(),CONSENT_VERSION,VERSION)).fetchone()

    def prerequisites(self,db,account):
        return bool(db.execute("""SELECT 1 FROM accounts a JOIN sim_connections c ON c.account=a.id
            JOIN sim_permissions s ON s.account=a.id WHERE a.id=? AND a.expires>? AND a.consent=1
            AND a.consent_version=? AND c.status='active' AND c.epoch='durable-fixtures-v1'
            AND c.policy='simulated-mail-v2' AND s.policy=c.policy AND s.scanning=1 AND s.processing=1
            AND s.retain=1 AND c.retain=1""",(account,self.clock(),CONSENT_VERSION)).fetchone())

    def set_permission(self,db,account,granted,reason="user"):
        if granted and not self.prerequisites(db,account):
            raise HTTPException(403,"Scanning, processing and retention consent required")
        old=self.permission(db,account)
        if old["granted"]!=granted or old["updated"] is None:
            now=self.clock()
            generation=old["generation"]+1
            db.execute("""INSERT INTO alert_permissions VALUES(?,?,?,?,?)
                ON CONFLICT(account) DO UPDATE SET granted=excluded.granted,generation=excluded.generation,
                policy=excluded.policy,updated=excluded.updated""",(account,int(granted),generation,VERSION,now))
            db.execute("INSERT INTO alert_permission_events(account,granted,generation,policy,recorded,reason) VALUES(?,?,?,?,?,?)",
                       (account,int(granted),generation,VERSION,now,reason))
        if not granted:
            if self.contacts and self.contacts.sharing(db, account):
                self.contacts.set_sharing(db, account, "suspend")
            db.execute("DELETE FROM alert_events WHERE account=?",(account,))
            db.execute("DELETE FROM alert_health WHERE account=?",(account,))
        return self.permission(db,account)

    def revoke(self,db,account,reason):
        if self.permission(db,account)["updated"] is not None:
            self.set_permission(db,account,False,reason)

    def pause(self,db,account):
        if self.contacts and self.contacts.sharing(db, account):
            self.contacts.set_sharing(db, account, "suspend")
        # Already visible high-risk warnings remain; undelivered medium content is removed.
        db.execute("DELETE FROM alert_events WHERE account=? AND visible IS NULL",(account,))
        db.execute("""UPDATE alert_outbox SET status='cancelled',lease=NULL,lease_until=NULL,finished=?
            WHERE alert_id IN (SELECT id FROM alert_events WHERE account=?) AND status IN ('pending','leased','manual')""",
                   (self.clock(),account))
        db.execute("DELETE FROM alert_reminders WHERE alert_id IN (SELECT id FROM alert_events WHERE account=?)",(account,))

    def preferences(self,db,account):
        row=db.execute("SELECT value FROM alert_preferences WHERE account=?",(account,)).fetchone()
        return json.loads(row[0]) if row else DEFAULT.copy()

    def set_preferences(self,db,account,value):
        db.execute("""INSERT INTO alert_preferences VALUES(?,?)
            ON CONFLICT(account) DO UPDATE SET value=excluded.value""",(account,json.dumps(value)))
        now=self.clock()
        scheduled=0
        for row in db.execute("""SELECT e.id,e.priority,o.due FROM alert_events e JOIN alert_outbox o ON o.alert_id=e.id
            WHERE e.account=? AND o.status IN ('pending','leased','manual') ORDER BY e.priority,e.created,e.id""",(account,)).fetchall():
            target=due(now,row["priority"],value)
            if target is not None:
                if scheduled>=QUEUE_LIMIT:
                    db.execute("UPDATE alert_outbox SET status='failed',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,row["id"]))
                    self.count_failure(db,account,"overflow")
                    continue
                scheduled+=1
            db.execute("UPDATE alert_outbox SET due=?,batch_slot=?,status=?,lease=NULL,lease_until=NULL WHERE alert_id=?",
                       (target,target,"manual" if target is None else "pending",row["id"]))
        return value

    def count_failure(self,db,account,column):
        assert column in ("failures","overflow","expired")
        db.execute("INSERT OR IGNORE INTO alert_health(account) VALUES(?)",(account,))
        db.execute(f"UPDATE alert_health SET {column}={column}+1 WHERE account=?",(account,))

    def enqueue(self,db,account,generation,seq,result,admitted=None,received=None):
        auth=self.allowed(db,account)
        decision=decide(result)
        if not auth or not decision or auth["connection_generation"]!=generation or admitted!=auth["consent_generation"] or received is None or received<auth["consent_updated"]:
            return
        if db.execute("SELECT 1 FROM alert_events WHERE account=? AND connection_generation=? AND seq=?",(account,generation,seq)).fetchone():
            return
        n=db.execute("SELECT count(*) FROM alert_events WHERE account=?",(account,)).fetchone()[0]
        pending=db.execute("""SELECT count(*) FROM alert_outbox o JOIN alert_events e ON e.id=o.alert_id
            WHERE e.account=? AND o.status IN ('pending','leased')""",(account,)).fetchone()[0]
        if n>=RETAIN_LIMIT or (pending>=QUEUE_LIMIT and decision[0]!="P3" and due(self.clock(),decision[0],self.preferences(db,account)) is not None):
            self.count_failure(db,account,"overflow")
            return
        priority,category=decision
        now=self.clock()
        target=due(now,priority,self.preferences(db,account))
        identifier=secrets.token_hex(16)
        # All retained review entries visible immediately; delivery is a separate
        # simulated prompt. Manual/uncertain entries never generate a prompt.
        db.execute("""INSERT INTO alert_events(id,account,connection_generation,seq,consent_generation,priority,category,
            engine_version,policy_version,created,visible) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                   (identifier,account,generation,seq,auth["consent_generation"],priority,category,
                    result["engine_version"],VERSION,now,now))
        db.execute("INSERT INTO alert_outbox(alert_id,status,due,expires,batch_slot) VALUES(?,?,?,?,?)",
                   (identifier,"manual" if target is None else "pending",target,now+DAY,target))
        if self.contacts and priority == "P0":
            self.contacts.automatic(db, account, identifier, received)

    def claim(self,account):
        with self.store.transaction() as db:
            if not self.allowed(db,account):
                return None
            now=self.clock()
            for row in db.execute("""SELECT o.alert_id FROM alert_outbox o JOIN alert_events e ON e.id=o.alert_id
                WHERE e.account=? AND o.status='leased' AND o.lease_until<=? AND o.attempts>=?""",
                                  (account,now,MAX_ATTEMPTS)).fetchall():
                db.execute("UPDATE alert_outbox SET status='failed',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,row[0]))
                self.count_failure(db,account,"failures")
            row=db.execute("""SELECT e.id FROM alert_events e JOIN alert_outbox o ON o.alert_id=e.id
                WHERE e.account=? AND o.expires>? AND o.attempts<?
                AND ((o.status='pending' AND o.due<=?) OR (o.status='leased' AND o.lease_until<=?))
                ORDER BY e.priority,o.due,e.id LIMIT 1""",(account,now,MAX_ATTEMPTS,now,now)).fetchone()
            if not row:
                return None
            lease=secrets.token_hex(16)
            db.execute("UPDATE alert_outbox SET status='leased',attempts=attempts+1,lease=?,lease_until=? WHERE alert_id=?",
                       (lease,now+LEASE,row[0]))
            return row[0],lease

    def simulate(self,identifier):
        # Fault-injection seam. No external transport, destination or side effect.
        return None

    def finish(self,account,claimed,success):
        identifier,lease=claimed
        with self.store.transaction() as db:
            now=self.clock()
            auth=self.allowed(db,account)
            r=db.execute("""SELECT e.*,o.attempts,o.expires,o.due,o.batch_slot FROM alert_events e JOIN alert_outbox o ON o.alert_id=e.id
                WHERE e.account=? AND e.id=? AND o.status='leased' AND o.lease=? AND o.lease_until>?""",
                         (account,identifier,lease,now)).fetchone()
            if not r or not auth or r["connection_generation"]!=auth["connection_generation"] or r["consent_generation"]!=auth["consent_generation"]:
                return False
            if r["expires"]<=now:
                db.execute("UPDATE alert_outbox SET status='expired',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,identifier))
                self.count_failure(db,account,"expired")
                return False
            p=self.preferences(db,account)
            defer=now if r["priority"]=="P0" and p["override_high"] else quiet_until(now,p)
            if defer>now:
                db.execute("UPDATE alert_outbox SET status='pending',due=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(defer,identifier))
                return False
            if success:
                # Group medium prompts by scheduled UTC slot, not by message content.
                batch=("high:"+r["category"]+":"+str(int(r["created"]//1800))) if r["priority"]=="P0" else "digest:"+str(int(r["batch_slot"]//60))
                db.execute("INSERT OR IGNORE INTO alert_receipts VALUES(?,?,?)",(identifier,now,batch))
                db.execute("UPDATE alert_outbox SET status='delivered',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,identifier))
                db.execute("INSERT OR IGNORE INTO alert_health(account) VALUES(?)",(account,))
                db.execute("UPDATE alert_health SET last_delivery=? WHERE account=?",(now,account))
            elif r["attempts"]>=MAX_ATTEMPTS:
                db.execute("UPDATE alert_outbox SET status='failed',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,identifier))
                self.count_failure(db,account,"failures")
            else:
                db.execute("UPDATE alert_outbox SET status='pending',due=?,lease=NULL,lease_until=NULL WHERE alert_id=?",
                           (now+2**r["attempts"]+secrets.randbelow(250)/1000,identifier))
            return True

    def work(self,account):
        claimed=self.claim(account)
        if not claimed:
            return False
        try:
            self.simulate(claimed[0])
        except Exception:
            return self.finish(account,claimed,False)
        return self.finish(account,claimed,True)

    def cleanup(self,db):
        now=self.clock()
        for r in db.execute("""SELECT e.account,e.id FROM alert_events e JOIN alert_outbox o ON o.alert_id=e.id
            WHERE o.status IN ('pending','leased') AND o.expires<=?""",(now,)).fetchall():
            self.count_failure(db,r["account"],"expired")
            db.execute("UPDATE alert_outbox SET status='expired',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=?",(now,r["id"]))
        db.execute("DELETE FROM alert_events WHERE created<=?",(now-30*DAY,))
        db.execute("""DELETE FROM alert_events WHERE account IN (SELECT c.account FROM sim_connections c LEFT JOIN sim_permissions p ON c.account=p.account WHERE c.status NOT IN (\'active\',\'paused\') OR c.retain=0 OR p.retain IS NOT 1)""")
        # Never resurrect prompts from an expired or revoked connection.
        db.execute("""DELETE FROM alert_events WHERE account IN (SELECT id FROM accounts WHERE expires<=?)""",(now,))

    def details(self,db,account,identifier):
        if not self.allowed(db,account,active=False):
            raise HTTPException(404,"Alert not found")
        r=db.execute("""SELECT e.*,o.status,o.batch_slot,r.delivered,r.batch FROM alert_events e JOIN alert_outbox o ON o.alert_id=e.id
            LEFT JOIN alert_receipts r ON r.alert_id=e.id WHERE e.account=? AND e.id=? AND e.visible IS NOT NULL
            AND e.created>?""",(account,identifier,self.clock()-30*DAY)).fetchone()
        if not r:
            raise HTTPException(404,"Alert not found")
        title,guide=GUIDANCE[r["category"]]
        return dict(id=r["id"],priority=r["priority"],category=r["category"],title=title,guidance=guide,
                    disclaimer=DISCLAIMER,recovery=RECOVERY,created=r["created"],acknowledged=r["acknowledged"],
                    feedback=r["feedback"],delivery_status=r["status"],delivered=r["delivered"],reminder_count=r["reminder_count"],
                    engine_version=r["engine_version"],policy_version=r["policy_version"],
                    batch=r["batch"],scheduled=r["batch_slot"])

    def inbox_index(self,db,account,limit,offset=0):
        if not self.allowed(db,account,active=False):
            return []
        return db.execute("""SELECT id,priority,created FROM alert_events WHERE account=? AND visible IS NOT NULL AND created>?
            ORDER BY priority,created DESC,id LIMIT ? OFFSET ?""",(account,self.clock()-30*DAY,limit,offset)).fetchall()

    def inbox(self,db,account,limit=50,offset=0):
        ids=self.inbox_index(db,account,limit,offset)
        return [self.details(db,account,r[0]) for r in ids]

    def summary(self,db,account):
        permission=self.permission(db,account)
        effective=bool(self.allowed(db,account,active=False))
        if not effective:
            return dict(permission=permission,effective=False,unread=0,total=0,failures=0,overflow=0,expired=0,pending=0,prompts=0)
        health=db.execute("SELECT * FROM alert_health WHERE account=?",(account,)).fetchone()
        total=db.execute("SELECT count(*) FROM alert_events WHERE account=? AND created>?",(account,self.clock()-30*DAY)).fetchone()[0]
        unread=db.execute("SELECT count(*) FROM alert_events WHERE account=? AND acknowledged IS NULL AND created>?",
                          (account,self.clock()-30*DAY)).fetchone()[0]
        pending=db.execute("""SELECT count(*) FROM alert_outbox o JOIN alert_events e ON e.id=o.alert_id
            WHERE e.account=? AND o.status IN ('pending','leased')""",(account,)).fetchone()[0]
        prompts=db.execute("""SELECT count(DISTINCT r.batch) FROM alert_receipts r JOIN alert_events e ON e.id=r.alert_id
            WHERE e.account=?""",(account,)).fetchone()[0]
        return dict(permission=permission,effective=True,unread=unread,total=total,pending=pending,prompts=prompts,
                    failures=health["failures"] if health else 0,overflow=health["overflow"] if health else 0,
                    expired=health["expired"] if health else 0)

    def acknowledge(self,db,account,identifier):
        self.details(db,account,identifier)
        db.execute("UPDATE alert_events SET acknowledged=COALESCE(acknowledged,?) WHERE id=? AND account=?",
                   (self.clock(),identifier,account))
        db.execute("DELETE FROM alert_reminders WHERE alert_id=?",(identifier,))
        db.execute("UPDATE alert_outbox SET status='cancelled',finished=?,lease=NULL,lease_until=NULL WHERE alert_id=? AND status IN ('pending','leased')",(self.clock(),identifier))
        return self.details(db,account,identifier)

    def feedback(self,db,account,identifier,value):
        self.details(db,account,identifier)
        db.execute("UPDATE alert_events SET feedback=?,feedback_at=? WHERE id=? AND account=?",
                   (value,self.clock(),identifier,account))
        return self.details(db,account,identifier)

    def remind(self,db,account,identifier,minutes):
        self.details(db,account,identifier)
        if not self.allowed(db,account):
            raise HTTPException(409,"Active alerts required")
        row=db.execute("SELECT acknowledged,reminder_count,connection_generation FROM alert_events WHERE id=? AND account=?",(identifier,account)).fetchone()
        if row["acknowledged"] is not None or row["reminder_count"]>=3 or row["connection_generation"]!=self.allowed(db,account)["connection_generation"]:
            raise HTTPException(409,"Reminder unavailable")
        target=quiet_until(self.clock()+minutes*60,self.preferences(db,account))
        db.execute("""INSERT INTO alert_reminders VALUES(?,?,NULL) ON CONFLICT(alert_id) DO UPDATE SET due=excluded.due,delivered=NULL WHERE alert_reminders.delivered IS NOT NULL""",(identifier,target))
        return {"scheduled":True}

    def reminders(self,account):
        with self.store.transaction() as db:
            auth=self.allowed(db,account)
            if not auth:
                return
            now=self.clock()
            p=self.preferences(db,account)
            for r in db.execute("""SELECT e.id FROM alert_reminders r JOIN alert_events e ON e.id=r.alert_id
                WHERE e.account=? AND e.connection_generation=? AND e.consent_generation=?
                AND e.acknowledged IS NULL AND e.created>? AND r.delivered IS NULL AND r.due<=? LIMIT 20""",
                                (account,auth["connection_generation"],auth["consent_generation"],now-30*DAY,now)).fetchall():
                target=quiet_until(now,p)
                if target>now:
                    db.execute("UPDATE alert_reminders SET due=? WHERE alert_id=?",(target,r[0]))
                else:
                    db.execute("UPDATE alert_reminders SET delivered=? WHERE alert_id=?",(now,r[0]))
                    db.execute("UPDATE alert_events SET reminder_count=reminder_count+1 WHERE id=?",(r[0],))
