"""Read Gmail history through a supplied transport without opening a connection."""

import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated

from pydantic import BaseModel, Field, StringConstraints, ValidationError

from .base import HistoryExpired, TemporaryFailure

HISTORY_ID_PATTERN = r"^(0|[1-9][0-9]*)$"
HistoryId = Annotated[str, StringConstraints(pattern=HISTORY_ID_PATTERN)]
NonemptyText = Annotated[str, StringConstraints(min_length=1)]
FetchHistory = Callable[[dict[str, str | int]], tuple[int, object]]


class InvalidHistoryResponse(Exception):
    pass


class HistoryRequestFailed(Exception):
    def __init__(self, status: int):
        self.status = status
        super().__init__(f"Gmail history request failed with HTTP {status}")


@dataclass(frozen=True)
class HistoryScan:
    start_cursor: str
    page_token: str | None = None

    def __post_init__(self):
        if not isinstance(self.start_cursor, str) or not re.fullmatch(HISTORY_ID_PATTERN, self.start_cursor):
            raise ValueError("A decimal Gmail history cursor is required")
        if self.page_token is not None and (not isinstance(self.page_token, str) or not self.page_token):
            raise ValueError("A continuation page token must be nonempty text")


@dataclass(frozen=True)
class HistoryBatch:
    message_ids: tuple[str, ...]
    continuation: HistoryScan | None = None
    next_cursor: str | None = None


class _Message(BaseModel):
    id: NonemptyText


class _Addition(BaseModel):
    message: _Message


class _HistoryRecord(BaseModel):
    messagesAdded: list[_Addition] = Field(default_factory=list)


class _HistoryPage(BaseModel):
    historyId: HistoryId
    nextPageToken: NonemptyText | None = None
    history: list[_HistoryRecord] = Field(default_factory=list)


def _read_page(fetch: FetchHistory, cursor: str, page_token: str | None) -> _HistoryPage:
    params: dict[str, str | int] = {
        "startHistoryId": cursor,
        "labelId": "INBOX",
        "historyTypes": "messageAdded",
        "maxResults": 100,
        "fields": "history(messagesAdded(message(id))),nextPageToken,historyId",
    }
    if page_token is not None:
        params["pageToken"] = page_token

    status, payload = fetch(params)
    if status == 404:
        raise HistoryExpired("Gmail history cursor requires recovery")
    if status == 429 or 500 <= status <= 599:
        raise TemporaryFailure("Gmail history is temporarily unavailable")
    if status != 200:
        raise HistoryRequestFailed(status)

    try:
        page = _HistoryPage.model_validate(payload, strict=True)
    except ValidationError:
        raise InvalidHistoryResponse("Gmail returned an invalid history page") from None
    if page.nextPageToken is None and "nextPageToken" in page.model_fields_set:
        raise InvalidHistoryResponse("Gmail returned a null history page token")
    if (len(page.historyId), page.historyId) < (len(cursor), cursor):
        raise InvalidHistoryResponse("Gmail returned a history cursor older than the starting cursor")
    return page


def read_history_batch(fetch: FetchHistory, scan: HistoryScan, *, page_budget: int = 4) -> HistoryBatch:
    """Return staged Inbox candidates and either a continuation or a proposed cursor.

    The caller makes candidates durable before saving progress and rechecks current
    message eligibility before fetching content. An exception returns no progress.
    """
    if type(page_budget) is not int or page_budget < 1:
        raise ValueError("The page budget must be a positive integer")

    seen_tokens = set()
    message_ids = {}
    page_token = scan.page_token
    for _ in range(page_budget):
        if page_token is not None:
            seen_tokens.add(page_token)
        page = _read_page(fetch, scan.start_cursor, page_token)
        for record in page.history:
            for addition in record.messagesAdded:
                message_ids[addition.message.id] = None

        page_token = page.nextPageToken
        if page_token is None:
            return HistoryBatch(tuple(message_ids), next_cursor=page.historyId)
        if page_token in seen_tokens:
            raise InvalidHistoryResponse("Gmail repeated a history page token")

    return HistoryBatch(tuple(message_ids), continuation=HistoryScan(scan.start_cursor, page_token))
