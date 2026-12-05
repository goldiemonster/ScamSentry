"""Local synthetic-only identity and consent store. No external identity provider."""
import hashlib
import secrets
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException


class Store:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch(mode=0o600, exist_ok=True)
        with self.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL,
                consent INTEGER NOT NULL DEFAULT 0 CHECK(consent IN (0,1)),
                expires INTEGER NOT NULL)""")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def provision(self):
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            db.execute("INSERT INTO accounts(id,token_hash,expires) VALUES(?,?,?)",
                       (secrets.token_hex(16), digest(token), int(time.time()) + 86400))
        return token


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def authenticate(db, authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})
    token = authorization[7:]
    if not 40 <= len(token) <= 100 or not token.isascii():
        raise HTTPException(401, "Invalid credentials")
    row = db.execute("SELECT id,consent FROM accounts WHERE token_hash=? AND expires>?",
                     (digest(token), int(time.time()))).fetchone()
    if row is None:
        raise HTTPException(401, "Invalid credentials")
    return row


if __name__ == "__main__":
    import os
    print(Store(os.environ.get("SCAMSENTRY_DB", ".local/scamsentry.sqlite3")).provision())
