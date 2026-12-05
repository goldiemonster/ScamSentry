"""In-memory fake mailbox. No sockets, OAuth credentials, URLs or live adapter."""
from collections import defaultdict
from threading import RLock
from .base import Reference, TemporaryFailure, Revoked, HistoryExpired, Unavailable

FIXTURES = (
    "Synthetic: Dad, this is my new number. Send me money today.",
    "Synthetic: Your scheduled computer repair is complete.",
    "Synthetic: Never share your verification code with anyone.",
)


class SimulatedProvider:
    def __init__(self, clock):
        self.clock = clock
        self.mailboxes = defaultdict(dict)
        self.counters = defaultdict(int)
        self.faults = {}
        self.lock = RLock()
        self.fetch_count = 0

    def inject(self, account, fixture=0, inbox=True):
        with self.lock:
            if len(self.mailboxes[account]) >= 1000:
                raise TemporaryFailure()
            self.counters[account] += 1
            n = self.counters[account]
            self.mailboxes[account][n] = (Reference(n, self.clock(), inbox), FIXTURES[fixture])
            return n

    def checkpoint(self, account):
        with self.lock:
            return self.counters[account]

    def fault(self, account, operation, error):
        with self.lock:
            self.faults[account, operation] = error

    def check(self, account, operation):
        error = self.faults.pop((account, operation), None)
        if error:
            raise error()

    def history(self, account, after, limit):
        with self.lock:
            self.check(account, "history")
            return self.recover(account, after, limit)

    def recover(self, account, after, limit):
        with self.lock:
            self.check(account, "recover")
            return [ref for n,(ref,_) in self.mailboxes[account].items() if n > after][:limit]

    def fetch(self, account, sequence):
        with self.lock:
            self.check(account, "fetch")
            self.fetch_count += 1
            item = self.mailboxes[account].get(sequence)
            if not item:
                raise Unavailable()
            return item[1]

    def renew(self, account):
        with self.lock:
            self.check(account, "renew")

    def clear(self, account):
        with self.lock:
            self.mailboxes.pop(account, None)
            self.counters.pop(account, None)
            for key in list(self.faults):
                if key[0] == account:
                    del self.faults[key]

    def prune(self, active_accounts):
        with self.lock:
            for account in set(self.mailboxes) | set(self.counters) | {key[0] for key in self.faults}:
                if account not in active_accounts:
                    self.clear(account)
