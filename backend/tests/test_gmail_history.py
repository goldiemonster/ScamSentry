import pytest

from app.providers.base import HistoryExpired, TemporaryFailure
from app.providers.gmail_history import (
    HistoryRequestFailed,
    HistoryScan,
    InvalidHistoryResponse,
    read_history_batch,
)


class ScriptedHistory:
    def __init__(self, *pages):
        self.pages = iter(pages)
        self.requests = []

    def __call__(self, params):
        self.requests.append(params)
        return next(self.pages)


def added(*message_ids):
    return [{"message": {"id": message_id}} for message_id in message_ids]


def test_partial_batch_preserves_start_cursor_and_resumes_at_page_token():
    start = "9007199254740993"
    finish = "9007199254750101"
    fetch = ScriptedHistory(
        (200, {"historyId": finish, "nextPageToken": "page+2=", "history": [
            {"messagesAdded": added("m-a", "m-a"), "messages": [{"id": "generic"}]},
            {"labelsAdded": [{"message": {"id": "labeled"}}]},
        ]}),
        (200, {"historyId": finish, "nextPageToken": "page/3", "history": [
            {"messagesAdded": added("m-b")},
        ]}),
        (200, {"historyId": finish, "history": [{"messagesAdded": added("m-b", "m-c")}]}),
    )

    partial = read_history_batch(fetch, HistoryScan(start), page_budget=1)
    assert partial.message_ids == ("m-a",)
    assert partial.continuation == HistoryScan(start, "page+2=")
    assert partial.next_cursor is None

    completed = read_history_batch(fetch, partial.continuation)
    assert completed.message_ids == ("m-b", "m-c")
    assert completed.next_cursor == finish
    assert completed.continuation is None
    assert [request.get("pageToken") for request in fetch.requests] == [None, "page+2=", "page/3"]
    for request in fetch.requests:
        assert request["startHistoryId"] == start
        assert request["labelId"] == "INBOX"
        assert request["historyTypes"] == "messageAdded"
        assert request["maxResults"] == 100
        assert request["fields"] == "history(messagesAdded(message(id))),nextPageToken,historyId"


def test_empty_terminal_page_can_advance_the_cursor():
    fetch = ScriptedHistory((200, {"historyId": "10000"}))
    result = read_history_batch(fetch, HistoryScan("985"))
    assert result.message_ids == ()
    assert result.next_cursor == "10000"


@pytest.mark.parametrize("status", [429, 503])
def test_temporary_failure_mid_batch_returns_no_cursor_and_can_restart(status):
    first_page = {"historyId": "150", "nextPageToken": "page-2", "history": [{"messagesAdded": added("m-a")}]}
    scan = HistoryScan("80")
    failed = ScriptedHistory((200, first_page), (status, {"error": {"message": "provider details"}}))
    with pytest.raises(TemporaryFailure):
        read_history_batch(failed, scan)

    retry = ScriptedHistory((200, first_page), (200, {"historyId": "150"}))
    result = read_history_batch(retry, scan)
    assert result.message_ids == ("m-a",) and result.next_cursor == "150"
    assert [request["startHistoryId"] for request in retry.requests] == ["80", "80"]


def test_expired_cursor_reports_recovery_without_advancing():
    fetch = ScriptedHistory(
        (200, {"historyId": "150", "nextPageToken": "page-2", "history": [{"messagesAdded": added("m-a")}]}),
        (404, {}),
    )
    with pytest.raises(HistoryExpired):
        read_history_batch(fetch, HistoryScan("80"))
    assert [r.get("pageToken") for r in fetch.requests] == [None, "page-2"]


def test_authorization_failure_reports_the_status_without_response_details():
    fetch = ScriptedHistory((401, {"error": {"message": "provider details"}}))
    with pytest.raises(HistoryRequestFailed, match="401") as error:
        read_history_batch(fetch, HistoryScan("80"))
    assert error.value.status == 401
    assert "provider details" not in str(error.value)


@pytest.mark.parametrize("payload", [
    {"historyId": "79"},
    {"historyId": 100},
    {"history": []},
    {"historyId": "100", "history": [{"messagesAdded": [{"message": {"id": ""}}]}]},
    {"historyId": "100", "nextPageToken": ""},
    {"historyId": "100", "nextPageToken": None},
])
def test_incomplete_or_invalid_pages_never_propose_a_cursor(payload):
    with pytest.raises(InvalidHistoryResponse):
        read_history_batch(ScriptedHistory((200, payload)), HistoryScan("80"))


def test_repeated_page_token_stops_within_the_batch():
    fetch = ScriptedHistory((200, {"historyId": "100", "nextPageToken": "repeat"}))
    with pytest.raises(InvalidHistoryResponse, match="page token"):
        read_history_batch(fetch, HistoryScan("80", "repeat"))
    assert len(fetch.requests) == 1


@pytest.mark.parametrize(("cursor", "page_token", "page_budget"), [("abc", None, 1), ("80", "", 1), ("80", None, 0)])
def test_invalid_scan_parameters_do_not_reach_the_transport(cursor, page_token, page_budget):
    fetch = ScriptedHistory()
    with pytest.raises(ValueError):
        read_history_batch(fetch, HistoryScan(cursor, page_token), page_budget=page_budget)
    assert fetch.requests == []
