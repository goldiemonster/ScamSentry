"""Local acceptance tests using synthetic accounts, process death and real SQLite locks."""
import multiprocessing
import signal
import statistics
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from threading import Barrier

import pytest

from app.ingestion.scheduler import Scheduler
from app.trusted_contacts.service import LEASE
from test_trusted_contacts import (Clock, enable, enroll, queue_sources, setup_contacts,
                                   sharing_source, submit_rows)


@pytest.mark.parametrize("transition", ("revoke", "suspend", "rotate", "expiry", "delete"))
def test_forced_concurrent_fence_2000_each(tmp_path, transition):
    app, (owner, recipient, _) = setup_contacts(tmp_path)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    sources = queue_sources(app, owner, 2000)
    barrier = Barrier(2, timeout=10)
    with service.store.transaction(read_only=True) as db:
        account = db.execute("SELECT * FROM accounts WHERE id=?", (recipient.account,)).fetchone()
        security = db.execute("SELECT * FROM contact_security WHERE account=?", (recipient.account,)).fetchone()
        relationship = db.execute("SELECT * FROM contact_relationships WHERE id=?", (link,)).fetchone()

    def worker():
        for source in sources:
            submit_rows(service, owner, link, [source])
            claim = service.claim()
            assert claim
            barrier.wait()
            barrier.wait()
            assert not service.finish(claim)
            barrier.wait()
            barrier.wait()

    def invalidate(db):
        if transition == "revoke":
            service.end(db, owner.account, link, "owner")
        elif transition == "suspend":
            service.set_sharing(db, owner.account, "suspend")
        elif transition == "rotate":
            challenge = service.identity.issue(db, recipient.account, recipient.secret, "rotate", recipient.account)
            updated = service.rotate(db, recipient.account, challenge)
            recipient.secret = updated["secret"]
        elif transition == "expiry":
            db.execute("UPDATE accounts SET expires=0 WHERE id=?", (recipient.account,))
        else:
            db.execute("DELETE FROM accounts WHERE id=?", (recipient.account,))

    def reset_fixture(db):
        # Restore test-only state for the next independent race after checking this attempt.
        if transition == "delete":
            db.execute("INSERT INTO accounts(id,token_hash,consent,expires,consent_version) VALUES(?,?,?,?,?)", tuple(account))
            db.execute("INSERT INTO contact_security(account,secret_hash,generation) VALUES(?,?,?)", tuple(security))
            db.execute("""INSERT INTO contact_relationships
                (id,owner,recipient,state,generation,owner_security,recipient_security,
                 token_hash,phrase_hash,invite_expires,automatic_after,timezone)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""", tuple(relationship))
        elif transition == "expiry":
            db.execute("UPDATE accounts SET expires=? WHERE id=?", (account["expires"], recipient.account))
        else:
            db.execute("UPDATE contact_sharing SET state='enabled' WHERE owner=?", (owner.account,))
            db.execute("UPDATE contact_relationships SET state='active',recipient_security=? WHERE id=?",
                       (service.generations(db, recipient.account), link))

    with ThreadPoolExecutor(max_workers=1) as executor:
        delivery = executor.submit(worker)
        try:
            for _ in sources:
                barrier.wait()
                with service.store.transaction() as db:
                    invalidate(db)
                barrier.wait()
                barrier.wait()
                with service.store.transaction() as db:
                    assert db.execute("SELECT count(*) FROM contact_receipts").fetchone()[0] == 0
                    reset_fixture(db)
                barrier.wait()
            delivery.result(timeout=10)
        finally:
            barrier.abort()
    print(f'PHASE4B_RACE_{transition}: forced fences=2000, post-invalidation receipts=0')


def crash_worker(service, boundary, ready):
    claim = service.claim()
    assert claim
    if boundary == 'before_commit':
        original_transaction = service.store.transaction

        @contextmanager
        def pause_before_commit(read_only=False):
            with original_transaction(read_only=read_only) as db:
                yield db
                assert db.execute("SELECT count(*) FROM contact_receipts").fetchone()[0] > 0
                ready.send(claim[0])
                signal.pause()

        service.store.transaction = pause_before_commit
    assert service.finish(claim)
    ready.send(claim[0])
    signal.pause()


def test_subprocess_crash_recovery_100(tmp_path):
    clock = Clock()
    app, (owner, recipient, _) = setup_contacts(tmp_path, clock)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    sources = queue_sources(app, owner, 100)
    process_context = multiprocessing.get_context('fork')
    for index, source in enumerate(sources):
        boundary = 'before_commit' if index < 50 else 'after_commit'
        submit_rows(service, owner, link, [source])
        read, write = process_context.Pipe(duplex=False)
        child = process_context.Process(target=crash_worker, args=(service, boundary, write))
        child.start()
        write.close()
        try:
            assert read.poll(10), 'Child did not reach the selected receipt boundary'
            notification = read.recv()
        finally:
            if child.is_alive():
                child.kill()
            child.join(10)
            read.close()
        assert child.exitcode == -signal.SIGKILL
        with service.store.transaction(read_only=True) as db:
            exists = db.execute('SELECT 1 FROM contact_receipts WHERE notification=?', (notification,)).fetchone()
            assert bool(exists) == (boundary == 'after_commit')
        assert service.claim() is None
        clock.now += LEASE + 1
        assert service.work() == (boundary == 'before_commit')
        assert service.claim() is None
    with service.store.transaction(read_only=True) as db:
        assert db.execute('SELECT count(*) FROM contact_receipts').fetchone()[0] == 100
        assert all(row[0] == 'delivered' for row in db.execute('SELECT status FROM contact_jobs'))
    print('PHASE4B_CRASH: actual SIGKILL before commit=50, after commit=50; recovered=100/100; duplicates=0')


def test_two_worker_claims_and_durable_deduplication(tmp_path):
    app, (owner, recipient, _) = setup_contacts(tmp_path)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    alerts = queue_sources(app, owner, 200)
    start = Barrier(2)

    def worker():
        start.wait(10)
        submit_rows(service, owner, link, alerts)
        settled = 0
        while claim := service.claim():
            settled += service.finish(claim)
        return settled

    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(worker)
        second = executor.submit(worker)
        assert first.result(timeout=30) + second.result(timeout=30) == len(alerts)
    with service.store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM contact_jobs").fetchone()[0] == len(alerts)
        assert db.execute("SELECT count(*) FROM contact_receipts").fetchone()[0] == len(alerts)
    print('PHASE4B_DEDUP: two concurrent writers/workers; 200/200 unique receipts')


def test_eligible_delivery_rate_and_latency(tmp_path):
    app, (owner, recipient, _) = setup_contacts(tmp_path)
    service = app.state.contacts
    sharing_source(owner)
    link = enroll(owner, recipient)
    enable(owner)
    alerts = queue_sources(app, owner, 1000)
    submit_rows(service, owner, link, alerts)
    scheduler = Scheduler(app.state.ingestion, 1.0)
    scheduler.start()
    started = time.monotonic()
    try:
        while time.monotonic() - started < 65:
            with service.store.transaction(read_only=True) as db:
                latency = [row[0] for row in db.execute("""SELECT r.delivered-j.due FROM contact_receipts r
                    JOIN contact_jobs j ON j.id=r.notification""")]
            if len(latency) == len(alerts):
                break
            time.sleep(0.25)
    finally:
        scheduler.stop()
    ratio = len(latency) / len(alerts)
    p95 = statistics.quantiles(latency, n=100, method='inclusive')[94]
    assert ratio >= .999
    assert p95 <= 60
    print(f'PHASE4B_DELIVERY: {len(latency)}/{len(alerts)} ({ratio:.2%}), due-to-receipt p95={p95:.3f}s; real scheduler interval=1s')
