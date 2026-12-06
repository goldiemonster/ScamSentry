import sqlite3

import pytest

from app.ingestion.gmail_sync import GmailHistorySync, SyncStatus
from app.providers.base import TemporaryFailure
from app.providers.gmail_history import InvalidHistoryResponse
from app.security import Store, authenticate, record_consent


def set_consent(store, authorization, granted):
    with store.transaction() as db:
        user = authenticate(db, authorization)
        record_consent(db, user, granted)
        return user["id"]


@pytest.fixture
def connected(tmp_path):
    store = Store(tmp_path / "history.sqlite3")
    authorization = "Bearer " + store.provision()
    account = set_consent(store, authorization, True)
    sync = GmailHistorySync(store)
    connection_id = sync.connect(account, "80")
    assert connection_id is not None
    return store, sync, authorization, account, connection_id


def response(cursor, *message_ids, token=None):
    page = {"historyId": cursor, "history": [
        {"messagesAdded": [{"message": {"id": message_id}} for message_id in message_ids]},
    ]}
    if token is not None:
        page["nextPageToken"] = token
    return 200, page


def persisted(store, account):
    with store.transaction(read_only=True) as db:
        connection = db.execute("""SELECT cursor, page_token, recovery_required FROM gmail_history_connections
                                WHERE account = ?""", (account,)).fetchone()
        candidates = db.execute("""SELECT m.message_id, m.ready FROM gmail_history_candidates m
                                JOIN gmail_history_connections c USING (connection_id)
                                WHERE c.account = ? ORDER BY m.message_id""", (account,)).fetchall()
        return tuple(connection) if connection else None, [tuple(row) for row in candidates]


def test_partial_scan_resumes_after_reopening_store_and_deduplicates(connected):
    store, sync, _, account, connection_id = connected
    assert sync.connect(account, "200") is None
    assert sync.sync(account, lambda *_: response("120", "m-a", token="second")) == SyncStatus.PARTIAL
    assert persisted(store, account) == (("80", "second", 0), [("m-a", 0)])

    restarted = GmailHistorySync(Store(store.path))

    def final_page(bound_connection, params):
        assert bound_connection == connection_id
        assert params["startHistoryId"] == "80" and params["pageToken"] == "second"
        return response("122", "m-a", "m-b")

    assert restarted.sync(account, final_page) == SyncStatus.COMPLETE
    assert persisted(store, account) == (("122", None, 0), [("m-a", 1), ("m-b", 1)])
    assert restarted.sync(account, lambda *_: response("135", "m-b")) == SyncStatus.COMPLETE
    assert persisted(store, account) == (("135", None, 0), [("m-a", 1), ("m-b", 1)])


def test_transient_failure_preserves_saved_progress(connected):
    store, sync, _, account, _ = connected
    sync.sync(account, lambda *_: response("120", "m-a", token="second"))
    with pytest.raises(TemporaryFailure):
        sync.sync(account, lambda *_: (503, {}))
    assert persisted(store, account) == (("80", "second", 0), [("m-a", 0)])


def test_expired_cursor_discards_unfinished_pages_and_retains_completed_candidates(connected):
    store, sync, _, account, _ = connected
    sync.sync(account, lambda *_: response("90", "ready"))
    sync.sync(account, lambda *_: response("100", "pending", token="second"))
    assert sync.sync(account, lambda *_: (404, {})) == SyncStatus.RECOVERY_REQUIRED
    assert persisted(store, account) == (("90", None, 1), [("ready", 1)])
    assert sync.sync(account, lambda *_: pytest.fail("Recovery must be handled first")) == SyncStatus.RECOVERY_REQUIRED


def test_failed_cursor_write_rolls_back_new_candidates_and_readiness(connected):
    store, sync, _, account, _ = connected
    sync.sync(account, lambda *_: response("100", "m-a", token="second"))
    with store.transaction() as db:
        db.execute("""CREATE TRIGGER fail_cursor_write BEFORE UPDATE OF cursor ON gmail_history_connections
                   BEGIN SELECT RAISE(ABORT, 'simulated cursor write failure'); END""")

    with pytest.raises(sqlite3.IntegrityError, match="simulated cursor write failure"):
        sync.sync(account, lambda *_: response("100", "m-b"))
    assert persisted(store, account) == (("80", "second", 0), [("m-a", 0)])

    with store.transaction() as db:
        db.execute("DROP TRIGGER fail_cursor_write")
    assert sync.sync(account, lambda *_: response("100", "m-b")) == SyncStatus.COMPLETE
    assert persisted(store, account) == (("100", None, 0), [("m-a", 1), ("m-b", 1)])


def test_page_token_cycle_cannot_save_another_batch(connected):
    store, sync, _, account, _ = connected
    sync.sync(account, lambda *_: response("100", "m-a", token="second"))
    sync.sync(account, lambda *_: response("100", "m-b", token="third"))
    with pytest.raises(InvalidHistoryResponse, match="previously saved"):
        sync.sync(account, lambda *_: response("100", "m-c", token="second"))
    assert persisted(store, account) == (("80", "third", 0), [("m-a", 0), ("m-b", 0)])


def test_withdrawal_and_regrant_during_a_read_cannot_restore_old_progress(connected):
    store, sync, authorization, account, old_connection = connected
    sync.sync(account, lambda *_: response("100", "m-a", token="second"))

    def withdraw_while_waiting(connection_id, _params):
        assert connection_id == old_connection
        set_consent(store, authorization, False)
        assert persisted(store, account) == (None, [])
        assert sync.connect(account, "125") is None
        assert sync.sync(account, lambda *_: pytest.fail("Consent was withdrawn")) == SyncStatus.INACTIVE
        set_consent(store, authorization, True)
        replacement = sync.connect(account, "130")
        assert replacement is not None and replacement != old_connection
        return response("110", "m-b")

    assert sync.sync(account, withdraw_while_waiting) == SyncStatus.SUPERSEDED
    assert persisted(store, account) == (("130", None, 0), [])


def test_older_page_cannot_overwrite_a_more_recent_commit(connected):
    store, sync, _, account, _ = connected

    def finish_in_another_worker(_connection_id, _params):
        assert sync.sync(account, lambda *_: response("120", "m-current")) == SyncStatus.COMPLETE
        return response("100", "m-stale", token="second")

    assert sync.sync(account, finish_in_another_worker) == SyncStatus.SUPERSEDED
    assert persisted(store, account) == (("120", None, 0), [("m-current", 1)])


@pytest.mark.parametrize("delete_account", [False, True])
def test_disconnect_or_deletion_cascades_staged_data(connected, delete_account):
    store, sync, _, account, _ = connected
    sync.sync(account, lambda *_: response("100", "m-a", token="second"))
    if delete_account:
        with store.transaction() as db:
            db.execute("DELETE FROM accounts WHERE id = ?", (account,))
    else:
        sync.disconnect(account)
    assert sync.sync(account, lambda *_: pytest.fail("The connection was removed")) == SyncStatus.INACTIVE
    with store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM gmail_history_candidates").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM gmail_history_page_tokens").fetchone()[0] == 0
