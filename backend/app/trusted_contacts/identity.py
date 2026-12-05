"""Synthetic independent authorization. Provisioning is local operator-only."""
import secrets
import time
import hmac
import re
from fastapi import HTTPException
from app.security import digest

ACTIONS=frozenset(("invite","accept","confirm","automatic","resume","rotate","enable","share"))
TOKEN=re.compile(r"[A-Za-z0-9_-]{43}")

class Identity:
    def __init__(self,store,clock=time.time):
        self.store,self.clock=store,clock
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS contact_security(
                account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                secret_hash TEXT NOT NULL, generation INTEGER NOT NULL DEFAULT 1)""")
            db.execute("""CREATE TABLE IF NOT EXISTS contact_challenges(
                token_hash TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES contact_security(account) ON DELETE CASCADE,
                generation INTEGER NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL, expires REAL NOT NULL)""")

    def provision(self,account, *, lifetime_days=None):
        if lifetime_days is not None and (type(lifetime_days) is not int or not 1 <= lifetime_days <= 7):
            raise ValueError("Synthetic account lifetime must be one to seven days")
        secret=secrets.token_urlsafe(32)
        with self.store.transaction() as db:
            if not db.execute("SELECT 1 FROM accounts WHERE id=? AND expires>?",(account,self.clock())).fetchone():
                raise HTTPException(404,"Account unavailable")
            if db.execute("SELECT 1 FROM contact_security WHERE account=?",(account,)).fetchone():
                raise HTTPException(409,"Already provisioned")
            db.execute("INSERT INTO contact_security VALUES(?,?,1)",(account,digest(secret)))
            if lifetime_days is not None:
                db.execute("UPDATE accounts SET expires=? WHERE id=?",
                           (int(self.clock()) + lifetime_days * 86400, account))
        return secret

    def issue(self,db,account,secret,action,target):
        row=db.execute("SELECT s.* FROM contact_security s JOIN accounts a ON a.id=s.account WHERE s.account=? AND a.expires>?",(account,self.clock())).fetchone()
        if not row or not TOKEN.fullmatch(secret) or not hmac.compare_digest(row["secret_hash"],digest(secret)):
            raise HTTPException(403,"Independent authorization required")
        if action not in ACTIONS or not isinstance(target,str) or len(target)>256:
            raise HTTPException(422,"Invalid action")
        db.execute("DELETE FROM contact_challenges WHERE expires<=? OR account=?",(self.clock(),account))
        token=secrets.token_urlsafe(32)
        db.execute("INSERT INTO contact_challenges VALUES(?,?,?,?,?,?)",(digest(token),account,row["generation"],action,target,self.clock()+120))
        return token

    def consume(self,db,account,token,action,target):
        if not isinstance(token, str) or not TOKEN.fullmatch(token):
            raise HTTPException(403,"Authorization required")
        row=db.execute("""SELECT c.token_hash FROM contact_challenges c JOIN contact_security s ON s.account=c.account
            JOIN accounts a ON a.id=c.account WHERE c.token_hash=? AND c.account=? AND c.action=? AND c.target=?
            AND c.generation=s.generation AND c.expires>? AND a.expires>?""",
            (digest(token),account,action,target,self.clock(),self.clock())).fetchone()
        if not row:
            raise HTTPException(403,"Authorization required")
        db.execute("DELETE FROM contact_challenges WHERE token_hash=?",(row[0],))

    def rotate(self,db,account,challenge):
        self.consume(db,account,challenge,"rotate",account)
        bearer,secret=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
        db.execute("UPDATE accounts SET token_hash=? WHERE id=?",(digest(bearer),account))
        db.execute("UPDATE contact_security SET secret_hash=?,generation=generation+1 WHERE account=?",(digest(secret),account))
        db.execute("DELETE FROM contact_challenges WHERE account=?",(account,))
        return bearer,secret
