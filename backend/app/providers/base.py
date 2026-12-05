from dataclasses import dataclass
from typing import Protocol


class TemporaryFailure(Exception):
    pass


class Revoked(Exception):
    pass


class HistoryExpired(Exception):
    pass


class Unavailable(Exception):
    pass


@dataclass(frozen=True)
class Reference:
    sequence: int
    received: float
    inbox: bool


class MailProvider(Protocol):
    def checkpoint(self, account: str, db=None) -> int: ...
    def history(self, account: str, after: int, limit: int, db=None) -> list[Reference]: ...
    def recover(self, account: str, after: int, limit: int, db=None) -> list[Reference]: ...
    def fetch(self, account: str, sequence: int, db=None) -> str: ...
    def renew(self, account: str) -> None: ...
