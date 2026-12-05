"""Mutual enrollment and transactional authorization for a local synthetic inbox."""
import hmac
import secrets
import time
from datetime import datetime, timezone

from fastapi import HTTPException

from app.alerts.scheduling import quiet_until
from app.security import digest

from .identity import Identity
from .schema import SCHEMA

DAY = 86400
INVITE_LIFETIME = 900
LEASE = 30
MAX_ATTEMPTS = 5
AUTOMATIC_LIMIT = 5
GUIDANCE_CODE = "check_in_privately"
QUIET = {"quiet_enabled": True, "quiet_start": "22:00", "quiet_end": "07:00"}


def unavailable():
    return HTTPException(404, "Trusted contact item unavailable")


def forbidden():
    return HTTPException(403, "Sharing authorization required")


class TrustedContacts:
    def __init__(self, store, alerts, clock=time.time):
        self.store, self.alerts, self.clock = store, alerts, clock
        self.identity = Identity(store, clock)
        with store.transaction() as db:
            for statement in SCHEMA:
                db.execute(statement)

    def audit(self, db, owner, event):
        db.execute("INSERT INTO contact_audit(owner,event,recorded) VALUES(?,?,?)",
                   (owner, event, self.clock()))

    def sharing(self, db, owner):
        return db.execute("SELECT * FROM contact_sharing WHERE owner=?", (owner,)).fetchone()

    def set_sharing(self, db, owner, action, challenge=None):
        current = self.sharing(db, owner)
        state = "suspended" if action == "suspend" else "enabled"
        if action != "suspend":
            self.identity.consume(db, owner, challenge, action, owner)
            if (action == "enable" and current) or (action == "resume" and
                    (not current or current["state"] != "suspended")):
                raise HTTPException(409, "Sharing state changed")
            if not self.alerts.allowed(db, owner):
                raise forbidden()
        if not current or current["state"] != state:
            db.execute("""INSERT INTO contact_sharing VALUES(?,?,1,?)
                ON CONFLICT(owner) DO UPDATE SET state=excluded.state,
                generation=contact_sharing.generation+1, updated=excluded.updated""",
                       (owner, state, self.clock()))
            if state == "suspended":
                db.execute("DELETE FROM contact_challenges WHERE account=?", (owner,))
                db.execute("DELETE FROM contact_previews WHERE owner=?", (owner,))
                self.cancel(db, db.execute(
                    "SELECT id FROM contact_relationships WHERE owner=?", (owner,)).fetchall())
                db.execute("UPDATE contact_relationships SET automatic_after=NULL WHERE owner=?", (owner,))
            self.audit(db, owner, action)
        return {"sharing": state}

    def cancel(self, db, links, mode=None):
        bindings = [(identifier, mode, mode) for (identifier,) in links]
        db.executemany("""DELETE FROM contact_receipts WHERE notification IN
            (SELECT id FROM contact_jobs WHERE relationship_id=? AND (? IS NULL OR mode=?))""", bindings)
        db.executemany("""UPDATE contact_jobs SET status='cancelled',lease=NULL,lease_until=NULL
            WHERE relationship_id=? AND (? IS NULL OR mode=?) AND status IN ('leased','pending','delivered')""", bindings)

    def generations(self, db, account):
        row = db.execute("""SELECT s.generation FROM contact_security s JOIN accounts a ON a.id=s.account
            WHERE s.account=? AND a.expires>?""", (account, self.clock())).fetchone()
        return row[0] if row else None

    def bound(self, db, link):
        return (self.generations(db, link["owner"]) == link["owner_security"]
                and self.generations(db, link["recipient"]) == link["recipient_security"])

    def relationship(self, db, account, identifier, role):
        row = db.execute("SELECT * FROM contact_relationships WHERE id=?", (identifier,)).fetchone()
        if not row or row[role] != account or row["state"] == "ended" or not self.bound(db, row):
            raise unavailable()
        if row["state"] != "active" and row["invite_expires"] <= self.clock():
            raise unavailable()
        return row

    def invite(self, db, owner, recipient, challenge):
        self.identity.consume(db, owner, challenge, "invite", recipient)
        owner_security = self.generations(db, owner)
        recipient_security = self.generations(db, recipient)
        if not recipient_security or owner == recipient:
            raise unavailable()
        now = self.clock()
        link = db.execute("SELECT * FROM contact_relationships WHERE owner=? AND recipient=?",
                          (owner, recipient)).fetchone()
        if link and (link["state"] == "active" or
                     (link["state"] != "ended" and link["invite_expires"] > now)):
            raise HTTPException(409, "A relationship or invitation already exists")
        count = db.execute("""SELECT count(*) FROM contact_relationships l
            JOIN accounts a ON a.id=l.recipient JOIN contact_security s ON s.account=l.recipient
            WHERE l.owner=? AND a.expires>? AND l.owner_security=? AND s.generation=l.recipient_security
            AND (l.state='active' OR (l.state<>'ended' AND l.invite_expires>?))""",
                           (owner, now, owner_security, now)).fetchone()[0]
        if count >= 3:
            raise HTTPException(409, "Trusted contact limit reached")
        identifier = link["id"] if link else secrets.token_hex(16)
        if link:
            self.clear_relationship_challenges(db, identifier)
        token, phrase = secrets.token_urlsafe(32), secrets.token_hex(8)
        db.execute("""INSERT INTO contact_relationships
            (id,owner,recipient,state,generation,owner_security,recipient_security,token_hash,phrase_hash,invite_expires)
            VALUES(?,?,?,'invited',1,?,?,?,?,?)
            ON CONFLICT(owner,recipient) DO UPDATE SET state='invited',
                generation=contact_relationships.generation+1, owner_security=excluded.owner_security,
                recipient_security=excluded.recipient_security, token_hash=excluded.token_hash,
                phrase_hash=excluded.phrase_hash, invite_expires=excluded.invite_expires,
                automatic_after=NULL, timezone='UTC'""",
                   (identifier, owner, recipient, owner_security, recipient_security,
                    digest(token), digest(phrase), now + INVITE_LIFETIME))
        self.audit(db, owner, "invite")
        return {"id": identifier, "token": token, "phrase": phrase}

    def redeem(self, db, recipient, token, phrase):
        row = db.execute("""SELECT * FROM contact_relationships WHERE recipient=? AND token_hash=?
            AND state='invited' AND invite_expires>?""", (recipient, digest(token), self.clock())).fetchone()
        if not row or not self.bound(db, row) or not hmac.compare_digest(digest(phrase), row["phrase_hash"]):
            raise unavailable()
        db.execute("UPDATE contact_relationships SET state='redeemed',token_hash=NULL,phrase_hash=NULL WHERE id=?",
                   (row["id"],))
        self.audit(db, row["owner"], "redeem")
        return {"id": row["id"], "owner_alias": self.alias(row["owner"])}

    def accept(self, db, recipient, identifier, challenge, tz):
        row = self.relationship(db, recipient, identifier, "recipient")
        if row["state"] != "redeemed":
            raise unavailable()
        self.identity.consume(db, recipient, challenge, "accept", identifier)
        db.execute("UPDATE contact_relationships SET state='accepted',timezone=? WHERE id=?", (tz, identifier))
        self.audit(db, row["owner"], "accept")
        return {"state": "accepted"}

    def confirm(self, db, owner, identifier, challenge):
        row = self.relationship(db, owner, identifier, "owner")
        if row["state"] != "accepted":
            raise unavailable()
        self.identity.consume(db, owner, challenge, "confirm", identifier)
        db.execute("UPDATE contact_relationships SET state='active',invite_expires=NULL WHERE id=?", (identifier,))
        self.audit(db, owner, "confirm")
        return {"state": "active"}

    def end(self, db, account, identifier, role):
        row = self.relationship(db, account, identifier, role)
        if role == "recipient" and row["state"] == "invited":
            raise unavailable()
        self.end_links(db, [(identifier,)])
        self.audit(db, row["owner"], "revoke" if role == "owner" else "opt_out")
        return {"state": "ended"}

    @staticmethod
    def clear_relationship_challenges(db, identifier):
        db.execute("DELETE FROM contact_challenges WHERE target=? OR substr(target,1,33)=?",
                   (identifier, identifier + ":"))

    def end_links(self, db, links):
        self.cancel(db, links)
        db.executemany("DELETE FROM contact_previews WHERE relationship=?", links)
        for (identifier,) in links:
            self.clear_relationship_challenges(db, identifier)
        db.executemany("""UPDATE contact_relationships SET state='ended', generation=generation+1,
            token_hash=NULL,phrase_hash=NULL,invite_expires=NULL,automatic_after=NULL WHERE id=?""", links)

    def rotate(self, db, account, challenge):
        bearer, secret = self.identity.rotate(db, account, challenge)
        self.set_sharing(db, account, "suspend")
        links = db.execute("""SELECT id,owner FROM contact_relationships
            WHERE (owner=? OR recipient=?) AND state<>'ended'""", (account, account)).fetchall()
        self.end_links(db, [(row["id"],) for row in links])
        for owner in {account, *(row["owner"] for row in links)}:
            self.audit(db, owner, "credentials_rotated")
        return {"bearer": bearer, "secret": secret}

    def automatic_permission(self, db, owner, identifier, enabled, challenge):
        row = self.relationship(db, owner, identifier, "owner")
        if row["state"] != "active":
            raise unavailable()
        if enabled:
            self.identity.consume(db, owner, challenge, "automatic", identifier)
            if not self.authorized_link(db, row):
                raise forbidden()
            if row["automatic_after"] is not None:
                return {"automatic_after": row["automatic_after"]}
        effective = self.clock() + DAY if enabled else None
        db.execute("UPDATE contact_relationships SET automatic_after=? WHERE id=?", (effective, identifier))
        if not enabled:
            self.cancel(db, [(identifier,)], mode="automatic")
        self.audit(db, owner, "automatic_on" if enabled else "automatic_off")
        return {"automatic_after": effective}

    def authorized_link(self, db, link):
        sharing = self.sharing(db, link["owner"])
        if link["state"] == "active" and sharing and sharing["state"] == "enabled" and self.bound(db, link):
            return sharing
        return None

    def source(self, db, owner, identifier):
        allowed = self.alerts.allowed(db, owner)
        if not allowed:
            return None
        return db.execute("""SELECT * FROM alert_events WHERE id=? AND account=? AND priority='P0'
            AND visible IS NOT NULL AND created>? AND connection_generation=? AND consent_generation=?""",
                          (identifier, owner, self.clock() - 30 * DAY,
                           allowed["connection_generation"], allowed["consent_generation"])).fetchone()

    @staticmethod
    def alias(owner):
        return "Contact " + digest("trusted-contact-alias:" + owner)[:8].upper()

    def payload(self, owner, created, identifier=None, acknowledged=False):
        value = {"owner_alias": self.alias(owner), "priority": "assistance_requested",
                 "time_bucket": datetime.fromtimestamp(created, timezone.utc).date().isoformat(),
                 "guidance_code": GUIDANCE_CODE}
        if identifier is not None:
            value.update(id=identifier, acknowledged=bool(acknowledged))
        return value

    def manual(self, db, owner, identifier, alert_id, preview, challenge=None):
        link = self.relationship(db, owner, identifier, "owner")
        sharing = self.authorized_link(db, link)
        if not sharing:
            raise forbidden()
        alert = self.source(db, owner, alert_id)
        if not alert:
            raise unavailable()
        if preview:
            db.execute("""INSERT INTO contact_previews VALUES(?,?,?,?)
                ON CONFLICT(owner) DO UPDATE SET relationship=excluded.relationship,
                source=excluded.source,expires=excluded.expires""",
                       (owner, identifier, alert_id, self.clock() + 120))
            return self.payload(owner, alert["created"])
        self.identity.consume(db, owner, challenge, "share", f"{identifier}:{alert_id}")
        if not db.execute("""DELETE FROM contact_previews WHERE owner=? AND relationship=? AND source=?
                AND expires>?""", (owner, identifier, alert_id, self.clock())).rowcount:
            raise HTTPException(409, "Review this warning before sharing")
        if self.enqueue(db, link, alert_id, sharing, "manual", self.clock()):
            return {"status": "queued"}
        existing = db.execute("""SELECT status FROM contact_jobs
            WHERE source_alert_id=? AND relationship_id=?""", (alert_id, identifier)).fetchone()
        if existing["status"] in ("cancelled", "failed"):
            raise HTTPException(409, "This warning is no longer available to share")
        return {"status": "already_submitted"}

    def automatic(self, db, owner, alert_id, received):
        alert = self.source(db, owner, alert_id)
        if not alert:
            return
        now = self.clock()
        links = db.execute("""SELECT * FROM contact_relationships
            WHERE owner=? AND state='active' AND automatic_after<=?""", (owner, received)).fetchall()
        for link in links:
            sharing = self.authorized_link(db, link)
            if not sharing or received < sharing["updated"]:
                continue
            bucket = int(received // 1800)
            recipient = link["recipient"]
            recent = db.execute("SELECT count(*) FROM contact_auto_groups WHERE recipient=? AND admitted>?",
                                (recipient, now - DAY)).fetchone()[0]
            grouped = db.execute("SELECT 1 FROM contact_auto_groups WHERE recipient=? AND bucket=?",
                                 (recipient, bucket)).fetchone()
            if recent >= AUTOMATIC_LIMIT or grouped:
                continue
            due = quiet_until(now, {**QUIET, "timezone": link["timezone"]})
            if self.enqueue(db, link, alert_id, sharing, "automatic", due):
                db.execute("INSERT INTO contact_auto_groups VALUES(?,?,?)", (recipient, bucket, now))

    def enqueue(self, db, link, alert, sharing, mode, due):
        return bool(db.execute("""INSERT INTO contact_jobs
            (id,source_alert_id,relationship_id,relationship_generation,sharing_generation,mode,status,due,expires)
            VALUES(?,?,?,?,?,?,'pending',?,?) ON CONFLICT(source_alert_id,relationship_id) DO NOTHING""",
                   (secrets.token_hex(16), alert, link["id"], link["generation"], sharing["generation"],
                    mode, due, self.clock() + DAY)).rowcount)

    def snapshot(self, db, job, *, for_delivery=False):
        link = db.execute("SELECT * FROM contact_relationships WHERE id=?", (job["relationship_id"],)).fetchone()
        sharing = self.authorized_link(db, link)
        if not sharing or link["generation"] != job["relationship_generation"] or sharing["generation"] != job["sharing_generation"]:
            return None
        source = self.source(db, link["owner"], job["source_alert_id"])
        if for_delivery and job["mode"] == "automatic" and (
                link["automatic_after"] is None or not source or source["created"] < link["automatic_after"]):
            return None
        return (link, source) if source else None

    def claim(self):
        with self.store.transaction() as db:
            now = self.clock()
            db.execute("""UPDATE contact_jobs SET status='failed',lease=NULL,lease_until=NULL
                WHERE status IN ('leased','pending') AND (expires<=? OR
                (status='leased' AND lease_until<=? AND attempts>=?))""", (now, now, MAX_ATTEMPTS))
            job = db.execute("""SELECT id FROM contact_jobs WHERE expires>? AND attempts<? AND
                ((status='pending' AND due<=?) OR (status='leased' AND lease_until<=?))
                ORDER BY due,id LIMIT 1""", (now, MAX_ATTEMPTS, now, now)).fetchone()
            if not job:
                return None
            lease = secrets.token_hex(16)
            db.execute("UPDATE contact_jobs SET status='leased',attempts=attempts+1,lease=?,lease_until=? WHERE id=?",
                       (lease, now + LEASE, job["id"]))
            return job["id"], lease

    def finish(self, claim):
        identifier, lease = claim
        with self.store.transaction() as db:
            now = self.clock()
            job = db.execute("""SELECT * FROM contact_jobs WHERE id=? AND status='leased'
                AND lease=? AND lease_until>? AND expires>?""", (identifier, lease, now, now)).fetchone()
            if not job:
                return False
            snapshot = self.snapshot(db, job, for_delivery=True)
            if not snapshot:
                db.execute("UPDATE contact_jobs SET status='cancelled',lease=NULL,lease_until=NULL WHERE id=?", (identifier,))
                return False
            if job["mode"] == "automatic":
                recipient = snapshot[0]["recipient"]
                count, first = db.execute("""SELECT count(*),min(delivered) FROM contact_auto_deliveries
                    WHERE recipient=? AND delivered>?""", (recipient, now - DAY)).fetchone()
                available = first + DAY if count >= AUTOMATIC_LIMIT else now
                due = quiet_until(available, {**QUIET, "timezone": snapshot[0]["timezone"]})
                if due > now:
                    db.execute("""UPDATE contact_jobs SET status='pending',due=?,lease=NULL,lease_until=NULL,
                        attempts=attempts-1 WHERE id=?""", (due, identifier))
                    return False
                db.execute("INSERT INTO contact_auto_deliveries(recipient,delivered) VALUES(?,?)", (recipient, now))
            db.execute("INSERT INTO contact_receipts(notification,delivered) VALUES(?,?)", (identifier, now))
            db.execute("UPDATE contact_jobs SET status='delivered',lease=NULL,lease_until=NULL WHERE id=?", (identifier,))
            return True

    def work(self):
        claim = self.claim()
        if not claim:
            return False
        self.finish(claim)
        return True

    def inbox(self, db, recipient, identifier=None):
        rows = db.execute("""SELECT j.*,r.acknowledged FROM contact_receipts r
            JOIN contact_jobs j ON j.id=r.notification
            JOIN contact_relationships l ON l.id=j.relationship_id
            WHERE l.recipient=? AND r.delivered>? AND (? IS NULL OR j.id=?)
            ORDER BY r.delivered DESC,j.id""", (recipient, self.clock() - 30 * DAY, identifier, identifier))
        warnings = []
        for job in rows:
            snapshot = self.snapshot(db, job)
            if snapshot:
                link, source = snapshot
                warnings.append(self.payload(link["owner"], source["created"], job["id"], job["acknowledged"]))
            if len(warnings) == 100:
                break
        return warnings

    def acknowledge(self, db, recipient, identifier):
        if not self.inbox(db, recipient, identifier):
            raise unavailable()
        db.execute("UPDATE contact_receipts SET acknowledged=1 WHERE notification=?", (identifier,))
        return {"acknowledged": True}

    def overview(self, db, account):
        sharing = self.sharing(db, account)
        outgoing, incoming = [], []
        for row in db.execute("""SELECT * FROM contact_relationships WHERE (owner=? OR recipient=?)
            AND (state='active' OR (state<>'ended' AND invite_expires>?)) ORDER BY id""",
                              (account, account, self.clock())):
            if not self.bound(db, row):
                continue
            item = {"id": row["id"], "state": row["state"]}
            if row["owner"] == account:
                outgoing.append({**item, "automatic_after": row["automatic_after"],
                                 "recipient_alias": self.alias(row["recipient"])})
            elif row["state"] != "invited":
                incoming.append({**item, "owner_alias": self.alias(row["owner"])})
        return {"address": account, "alias": self.alias(account), "sharing": sharing["state"] if sharing else "disabled",
                "outgoing": outgoing, "incoming": incoming}

    def audit_history(self, db, owner):
        return [dict(row) for row in db.execute("""SELECT event,recorded FROM contact_audit WHERE owner=?
            AND recorded>? ORDER BY id DESC LIMIT 100""", (owner, self.clock() - 90 * DAY))]

    def cleanup(self, db):
        now = self.clock()
        self.end_links(db, db.execute("""SELECT id FROM contact_relationships
            WHERE state NOT IN ('active','ended') AND invite_expires<=?""", (now,)).fetchall())
        db.execute("DELETE FROM contact_challenges WHERE expires<=?", (now,))
        db.execute("DELETE FROM contact_previews WHERE expires<=?", (now,))
        db.execute("DELETE FROM contact_auto_groups WHERE admitted<=?", (now - DAY,))
        db.execute("DELETE FROM contact_auto_deliveries WHERE delivered<=?", (now - DAY,))
        db.execute("DELETE FROM contact_audit WHERE recorded<=?", (now - 90 * DAY,))
        db.execute("DELETE FROM contact_receipts WHERE delivered<=?", (now - 30 * DAY,))
