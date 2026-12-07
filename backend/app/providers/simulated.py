"""Durable fake mailbox: persist fixture IDs only, never arbitrary text."""
from contextlib import contextmanager
from threading import RLock
from .base import Reference, TemporaryFailure, Unavailable

FIXTURES = (
    "Synthetic: Dad, this is my new number. Send me money today.",
    "Synthetic: Your scheduled computer repair is complete.",
    "Synthetic: Never share your verification code with anyone.",
)


class SimulatedProvider:
    def __init__(self, store, clock):
        self.store, self.clock = store, clock
        self.faults = {}
        self.lock = RLock()
        self.fetch_count = 0
        with store.transaction() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS sim_mailboxes (
                account TEXT PRIMARY KEY REFERENCES accounts(id) ON DELETE CASCADE,
                sequence INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS sim_fixtures (
                account TEXT NOT NULL REFERENCES sim_mailboxes(account) ON DELETE CASCADE,
                seq INTEGER NOT NULL, received REAL NOT NULL, inbox INTEGER NOT NULL,
                fixture INTEGER NOT NULL CHECK(fixture BETWEEN 0 AND 2),
                PRIMARY KEY(account,seq))""")

    @contextmanager
    def transaction(self, db, *, read_only=False):
        if db is not None:
            yield db
        else:
            with self.store.transaction(read_only=read_only) as conn:
                yield conn

    def inject(self, account, fixture=0, inbox=True, db=None):
        if type(fixture) is not int or not 0 <= fixture < len(FIXTURES):
            raise ValueError("Invalid synthetic fixture")
        with self.transaction(db) as conn:
            conn.execute("INSERT OR IGNORE INTO sim_mailboxes VALUES(?,0)", (account,))
            if conn.execute("SELECT count(*) FROM sim_fixtures WHERE account=?", (account,)).fetchone()[0] >= 1000:
                raise TemporaryFailure()
            conn.execute("UPDATE sim_mailboxes SET sequence=sequence+1 WHERE account=?", (account,))
            n = self.checkpoint(account, conn)
            conn.execute("INSERT INTO sim_fixtures VALUES(?,?,?,?,?)",
                         (account,n,self.clock(),int(inbox),fixture))
            return n

    def checkpoint(self, account, db=None):
        with self.transaction(db, read_only=True) as conn:
            row = conn.execute("SELECT sequence FROM sim_mailboxes WHERE account=?", (account,)).fetchone()
            return row[0] if row else 0

    def fault(self, account, operation, error):
        with self.lock:
            self.faults[account, operation] = error

    def check(self, account, operation):
        with self.lock:
            error = self.faults.pop((account, operation), None)
        if error:
            raise error()

    def history(self, account, after, limit, db=None):
        self.check(account, "history")
        return self.recover(account, after, limit, db)

    def recover(self, account, after, limit, db=None):
        self.check(account, "recover")
        with self.transaction(db, read_only=True) as conn:
            return [Reference(r[0],r[1],bool(r[2])) for r in conn.execute(
                "SELECT seq,received,inbox FROM sim_fixtures WHERE account=? AND seq>? ORDER BY seq LIMIT ?",
                (account,after,limit))]

    def fetch(self, account, sequence):
        self.check(account, "fetch")
        with self.lock:
            self.fetch_count += 1
        with self.store.transaction(read_only=True) as conn:
            row = conn.execute("SELECT fixture FROM sim_fixtures WHERE account=? AND seq=?", (account,sequence)).fetchone()
            if not row:
                raise Unavailable()
            return FIXTURES[row[0]]

    def renew(self, account):
        self.check(account, "renew")

    def clear(self, account, db=None):
        with self.transaction(db) as conn:
            conn.execute("DELETE FROM sim_mailboxes WHERE account=?", (account,))
        with self.lock:
            for key in list(self.faults):
                if key[0] == account:
                    del self.faults[key]

    def prune(self, active_accounts):
        with self.lock:
            for key in list(self.faults):
                if key[0] not in active_accounts:
                    del self.faults[key]

    def expire(self, db, cutoff):
        # Mark a gap before removing unobserved or unfinished expired references.
        db.execute("""UPDATE sim_connections SET coverage='gap' WHERE EXISTS (
            SELECT 1 FROM sim_fixtures f WHERE f.account=sim_connections.account
            AND f.received<=? AND f.inbox=1 AND f.seq>sim_connections.floor
            AND (f.seq>sim_connections.cursor OR EXISTS (
            SELECT 1 FROM sim_jobs j WHERE j.account=f.account AND j.seq=f.seq
            AND j.generation=sim_connections.generation AND j.status IN ('pending','leased'))))""",
            (cutoff,))
        db.execute("DELETE FROM sim_fixtures WHERE received<=?", (cutoff,))
