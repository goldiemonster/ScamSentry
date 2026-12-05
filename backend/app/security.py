"""Local synthetic-only identity and consent store. No external identity provider."""
import hashlib
import os
import re
import secrets
import sqlite3
import stat
import time
from contextlib import contextmanager
from pathlib import Path

from fastapi import HTTPException

CONSENT_VERSION = "synthetic-analysis-v1"


class Store:
    def __init__(self, path):
        self.path = Path(path).absolute()
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.check_directory()
        flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(self.path, flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise PermissionError("Database must be a regular file")
            if os.name == "posix" and os.fstat(fd).st_mode & 0o077:
                raise PermissionError("Database permissions must exclude group and other users")
        finally:
            os.close(fd)
        with self.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS accounts (
                id TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL,
                consent INTEGER NOT NULL DEFAULT 0 CHECK(consent IN (0,1)),
                expires INTEGER NOT NULL)""")
            # Additive migration for local databases created by the first Phase 1 draft.
            if "consent_version" not in {r["name"] for r in db.execute("PRAGMA table_info(accounts)")}:
                db.execute("ALTER TABLE accounts ADD COLUMN consent_version TEXT")
                db.execute("UPDATE accounts SET consent=0")
            db.execute("""CREATE TABLE IF NOT EXISTS consent_events (
                event_id INTEGER PRIMARY KEY, account_id TEXT NOT NULL
                REFERENCES accounts(id) ON DELETE CASCADE,
                granted INTEGER NOT NULL CHECK(granted IN (0,1)),
                policy_version TEXT NOT NULL, recorded_at INTEGER NOT NULL)""")
            db.execute("CREATE INDEX IF NOT EXISTS consent_events_account ON consent_events(account_id)")

    def check_directory(self):
        if os.name == "posix":
            info = self.path.parent.stat()
            if info.st_uid != os.getuid() or info.st_mode & 0o022:
                raise PermissionError("Database directory must be owned by the operator and not writable by others")

    def check_file(self):
        self.check_directory()
        info = self.path.lstat()
        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("Database must be a regular file")
        if os.name == "posix" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
            raise PermissionError("Database must be private and owned by the operator")

    @contextmanager
    def transaction(self, read_only=False):
        self.check_file()
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA secure_delete=ON")
            if read_only:
                db.execute("PRAGMA query_only=ON")
            db.execute("BEGIN" if read_only else "BEGIN IMMEDIATE")
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()

    def purge_expired(self):
        with self.transaction() as db:
            return db.execute("DELETE FROM accounts WHERE expires<=?", (int(time.time()),)).rowcount

    def provision(self):
        token = secrets.token_urlsafe(32)
        with self.transaction() as db:
            now = int(time.time())
            db.execute("DELETE FROM accounts WHERE expires<=?", (now,))
            db.execute("INSERT INTO accounts(id,token_hash,expires) VALUES(?,?,?)",
                       (secrets.token_hex(16), digest(token), now + 86400))
        return token


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def unauthorized():
    return HTTPException(401, "Authentication required", headers={"WWW-Authenticate": "Bearer"})


def authenticate(db, authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise unauthorized()
    token = authorization[7:]
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise unauthorized()
    row = db.execute("SELECT id,consent,consent_version FROM accounts WHERE token_hash=? AND expires>?",
                     (digest(token), int(time.time()))).fetchone()
    if row is None:
        raise unauthorized()
    return row


def has_consent(user):
    return bool(user["consent"]) and user["consent_version"] == CONSENT_VERSION


def record_consent(db, user, granted):
    if user["consent_version"] != CONSENT_VERSION or bool(user["consent"]) != granted:
        db.execute("INSERT INTO consent_events(account_id,granted,policy_version,recorded_at) VALUES(?,?,?,?)",
                   (user["id"], int(granted), CONSENT_VERSION, int(time.time())))
        db.execute("UPDATE accounts SET consent=?,consent_version=? WHERE id=?",
                   (int(granted), CONSENT_VERSION, user["id"]))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Local synthetic-only account administration")
    parser.add_argument("--purge-expired", action="store_true")
    args = parser.parse_args()
    store = Store(os.environ.get("SCAMSENTRY_DB", ".local/scamsentry.sqlite3"))
    print(store.purge_expired() if args.purge_expired else store.provision())
