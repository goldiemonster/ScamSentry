import socket
import subprocess
import sys
import math
import secrets
import threading
from concurrent.futures import ThreadPoolExecutor
import time

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.ingestion import service
from app.providers.base import TemporaryFailure, Revoked, HistoryExpired, Unavailable


class Clock:
    def __init__(self):
        self.offset = 0

    def __call__(self):
        return time.time()+self.offset

    def advance(self, seconds):
        self.offset += seconds


@pytest.fixture
def sim(tmp_path, monkeypatch):
    # Block external IP sockets, not the TestClient event-loop socketpair.
    original = socket.socket.connect
    def guarded(sock, address):
        if sock.family in (socket.AF_INET, socket.AF_INET6):
            raise AssertionError("Network forbidden")
        return original(sock, address)
    monkeypatch.setattr(socket.socket, "connect", guarded)
    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: pytest.fail("Network forbidden"))
    clock = Clock()
    app = create_app(tmp_path / "sim.sqlite3", rate=1000, clock=clock)
    token = app.state.store.provision()
    with app.state.store.transaction() as db:
        account = db.execute("SELECT id FROM accounts").fetchone()[0]
    with TestClient(app, headers={"Authorization":"Bearer "+token}) as c:
        assert c.put("/consent", json={"granted":True}).status_code == 200
        yield c, app.state.ingestion, account, clock


def begin(c, retain=True):
    r = c.post("/simulation/authorize", json={"scanning":True,"processing":True,"retain":retain})
    assert r.status_code == 200
    return r.json()["state"]


def callback(c,state,approved=True,scope=service.SCOPE):
    return c.post("/simulation/callback", json={"state":state,"approved":approved,"scope":scope})


def connect(c,retain=True):
    assert callback(c,begin(c,retain)).status_code == 200


def test_authorization_state_scope_denial_and_replay(sim):
    c,s,a,clock=sim
    assert c.post("/simulation/authorize", json={"scanning":False,"processing":True}).status_code == 403
    state=begin(c)
    assert callback(c,"a"*43).status_code == 400
    assert callback(c,state,False).status_code == 400
    assert callback(c,state).status_code == 400
    assert callback(c,begin(c),scope="simulated.modify").status_code == 400
    assert callback(c,begin(c),scope="").status_code == 400
    state=begin(c)
    clock.advance(301)
    assert callback(c,state).status_code == 400
    connect(c)
    assert c.get("/simulation").json()["status"]=="active"


def test_pending_activation_yields_to_withdrawal_and_new_authorization(sim, monkeypatch):
    client, ingestion, _, _ = sim
    state = begin(client)
    entered, release = threading.Event(), threading.Event()
    checkpoint = ingestion.provider.checkpoint

    def delay_first_checkpoint(*args):
        floor = checkpoint(*args)
        if not entered.is_set():
            entered.set()
            assert release.wait(5)
        return floor

    monkeypatch.setattr(ingestion.provider, "checkpoint", delay_first_checkpoint)
    with ThreadPoolExecutor(max_workers=2) as pool:
        older = pool.submit(callback, client, state)
        try:
            assert entered.wait(3)
            assert pool.submit(callback, client, state).result(timeout=3).status_code == 400
            withdrawal = pool.submit(client.post, "/simulation/permissions/withdraw", json={"permission": "retain"})
            assert not withdrawal.result(timeout=3).json()["permissions"]["retain"]
            new_state = begin(client, retain=False)
        finally:
            release.set()
        assert older.result(timeout=5).status_code == 400
    assert callback(client, new_state).status_code == 200
    assert not client.get("/simulation").json()["permissions"]["retain"]


def test_disconnect_rejects_a_resume_with_a_pending_checkpoint(sim, monkeypatch):
    client, ingestion, _, _ = sim
    connect(client)
    assert client.post("/simulation/control", json={"action": "pause"}).status_code == 200
    entered, release = threading.Event(), threading.Event()
    checkpoint = ingestion.provider.checkpoint

    def delayed_checkpoint(*args):
        floor = checkpoint(*args)
        entered.set()
        assert release.wait(5)
        return floor

    monkeypatch.setattr(ingestion.provider, "checkpoint", delayed_checkpoint)
    with ThreadPoolExecutor(max_workers=2) as pool:
        resume = pool.submit(client.post, "/simulation/control", json={"action": "resume"})
        try:
            assert entered.wait(3)
            disconnect = pool.submit(client.post, "/simulation/control", json={"action": "disconnect"})
            assert disconnect.result(timeout=3).json()["status"] == "disconnected"
        finally:
            release.set()
        assert resume.result(timeout=5).status_code == 409
    assert client.get("/simulation").json()["status"] == "disconnected"


def test_resume_skips_a_message_arriving_before_activation_at_the_same_time(sim, monkeypatch):
    client, ingestion, account, clock = sim
    connect(client)
    assert client.post("/simulation/control", json={"action": "pause"}).status_code == 200
    instant = clock()
    monkeypatch.setattr(ingestion, "clock", lambda: instant)
    monkeypatch.setattr(ingestion.provider, "clock", lambda: instant)
    checkpoint = ingestion.provider.checkpoint
    arrivals = []

    def arrive_after_checkpoint(mailbox, db=None):
        floor = checkpoint(mailbox, db)
        if db is None and not arrivals:
            arrivals.append(ingestion.provider.inject(mailbox))
        return floor

    monkeypatch.setattr(ingestion.provider, "checkpoint", arrive_after_checkpoint)
    assert client.post("/simulation/control", json={"action": "resume"}).status_code == 200
    assert arrivals == [1]
    instant += 1
    assert ingestion.provider.inject(account, fixture=1) == 2
    dashboard = client.post("/simulation/tick").json()
    assert dashboard["jobs"] == {"done": 1} and dashboard["coverage"] == "gap"
    with ingestion.store.transaction(read_only=True) as db:
        assert [row["seq"] for row in db.execute("SELECT seq FROM sim_results")] == [2]


def test_checkpoint_failure_consumes_activation_and_leaves_resume_retryable(sim, monkeypatch):
    client, ingestion, _, _ = sim
    checkpoint = ingestion.provider.checkpoint

    def unavailable(*_args):
        raise TemporaryFailure()

    state = begin(client)
    with monkeypatch.context() as patch:
        patch.setattr(ingestion.provider, "checkpoint", unavailable)
        assert callback(client, state).status_code == 503
    assert callback(client, state).status_code == 400
    connect(client)

    assert client.post("/simulation/control", json={"action": "pause"}).status_code == 200
    with monkeypatch.context() as patch:
        patch.setattr(ingestion.provider, "checkpoint", unavailable)
        assert client.post("/simulation/control", json={"action": "resume"}).status_code == 503
    assert client.get("/simulation").json()["status"] == "paused"
    assert client.post("/simulation/control", json={"action": "resume"}).status_code == 200


def test_inbox_activation_dedup_and_privacy(sim):
    c,s,a,clock=sim
    s.provider.inject(a)
    connect(c)
    s.provider.inject(a,inbox=False)
    s.provider.inject(a)
    s.synchronize(a)
    s.synchronize(a)
    assert s.work(a)
    assert not s.work(a)
    d=c.get("/simulation").json()
    assert d["processed"]==1 and len(d["assessments"])==1
    assert s.provider.fetch_count==1
    assert b"Send me money today" not in s.store.path.read_bytes()
    assert c.post("/simulation/inject",json={"fixture":0,"text":"private"}).status_code==422


def test_disconnect_finishes_while_mailbox_history_is_pending(sim, monkeypatch):
    client, ingestion, account, _ = sim
    connect(client)
    ingestion.provider.inject(account)
    entered, release = threading.Event(), threading.Event()
    history = ingestion.provider.history

    def delayed_history(*args):
        references = history(*args)
        entered.set()
        assert release.wait(5)
        return references

    monkeypatch.setattr(ingestion.provider, "history", delayed_history)
    with ThreadPoolExecutor(max_workers=2) as pool:
        tick = pool.submit(client.post, "/simulation/tick")
        try:
            assert entered.wait(3)
            disconnect = pool.submit(client.post, "/simulation/control", json={"action": "disconnect"})
            assert disconnect.result(timeout=3).json()["status"] == "disconnected"
            connect(client)
        finally:
            release.set()
        status = tick.result(timeout=5).json()
    assert status["status"] == "active"
    assert status["jobs"] == {}
    assert status["processed"] == 0


def test_overlapping_mailbox_reads_preserve_newer_progress(sim, monkeypatch):
    client, ingestion, account, _ = sim
    connect(client)
    ingestion.provider.inject(account)
    entered, release = threading.Event(), threading.Event()
    history = ingestion.provider.history

    def first_page_waits(*args):
        references = history(*args)
        if len(references) == 1:
            entered.set()
            assert release.wait(5)
        return references

    monkeypatch.setattr(ingestion.provider, "history", first_page_waits)
    with ThreadPoolExecutor(max_workers=2) as pool:
        older = pool.submit(ingestion.synchronize, account)
        try:
            assert entered.wait(3)
            newer = pool.submit(client.post, "/simulation/inject", json={"fixture": 1})
            assert newer.result(timeout=3).status_code == 200
            newer = pool.submit(client.post, "/simulation/tick")
            assert newer.result(timeout=3).json()["processed"] == 2
        finally:
            release.set()
        older.result(timeout=5)
    status = client.get("/simulation").json()
    assert status["jobs"] == {"done": 2}
    assert status["coverage"] == "current"
    assert ingestion.provider.fetch_count == 2


def test_late_sync_failure_cannot_replace_a_successful_empty_sync(sim, monkeypatch):
    client, ingestion, account, _ = sim
    connect(client)
    entered, release = threading.Event(), threading.Event()
    history = ingestion.provider.history

    def delayed_failure(*args):
        if entered.is_set():
            return history(*args)
        entered.set()
        assert release.wait(5)
        raise TemporaryFailure()

    monkeypatch.setattr(ingestion.provider, "history", delayed_failure)
    with ThreadPoolExecutor(max_workers=2) as pool:
        older = pool.submit(ingestion.synchronize, account)
        try:
            assert entered.wait(3)
            newer = pool.submit(ingestion.synchronize, account)
            newer.result(timeout=3)
        finally:
            release.set()
        older.result(timeout=5)
    assert client.get("/simulation").json()["coverage"] == "current"


def test_expired_reference_cannot_return_from_pending_history(sim, monkeypatch):
    client, ingestion, account, clock = sim
    connect(client)
    ingestion.provider.inject(account)
    history = ingestion.provider.history

    def expire_after_read(*args):
        references = history(*args)
        clock.advance(service.DAY + 1)
        ingestion.cleanup()
        return references

    with ingestion.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=? WHERE id=?", (clock() + 2 * service.DAY, account))
    monkeypatch.setattr(ingestion.provider, "history", expire_after_read)
    ingestion.synchronize(account)
    status = client.get("/simulation").json()
    assert status["jobs"] == {}
    assert status["coverage"] == "gap"


def test_account_isolation_and_state_binding(sim):
    c,s,a,clock=sim
    state=begin(c)
    token=s.store.provision()
    headers={"Authorization":"Bearer "+token}
    assert c.put("/consent",headers=headers,json={"granted":True}).status_code==200
    assert c.post("/simulation/callback",headers=headers,json={"state":state,"approved":True,"scope":service.SCOPE}).status_code==400
    assert callback(c,state).status_code==200
    s.provider.inject(a)
    assert c.post("/simulation/tick").status_code==200
    assert c.get("/simulation",headers=headers).json()["assessments"]==[]
    assert c.post("/simulation/tick",headers=headers).status_code==409


def test_pause_resume_revoke_delete(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    assert c.post("/simulation/control",json={"action":"pause"}).status_code==200
    assert not s.work(a)
    s.provider.inject(a)
    assert c.post("/simulation/control",json={"action":"resume"}).status_code==200
    s.provider.inject(a)
    assert c.post("/simulation/tick").json()["processed"]==1
    assert c.put("/consent",json={"granted":False}).status_code==200
    assert c.get("/simulation").json()["assessments"]==[]
    assert not s.work(a)
    assert c.post("/simulation/control",json={"action":"resume"}).status_code==409
    assert c.delete("/account").status_code==200
    with s.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM sim_connections").fetchone()[0]==0
    with s.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM sim_mailboxes WHERE account=?", (a,)).fetchone()[0]==0


def test_no_retention_and_disconnect(sim):
    c,s,a,clock=sim
    connect(c,False)
    assert c.post("/simulation/inject",json={"fixture":1}).status_code==200
    d=c.post("/simulation/tick").json()
    assert d["processed"]==1 and d["assessments"]==[]
    assert c.post("/simulation/control",json={"action":"disconnect"}).json()["status"]=="disconnected"


def test_fault_reconciliation_retry_revoked(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.provider.fault(a,"history",TemporaryFailure)
    s.synchronize(a)
    assert c.get("/simulation").json()["coverage"]=="degraded"
    s.provider.fault(a,"history",HistoryExpired)
    s.synchronize(a)
    assert c.get("/simulation").json()["coverage"]=="gap"
    s.provider.fault(a,"fetch",TemporaryFailure)
    assert s.work(a)
    assert not s.work(a)
    clock.advance(3)
    assert s.work(a)
    s.provider.inject(a)
    s.synchronize(a)
    s.provider.fault(a,"fetch",Revoked)
    assert not s.work(a)
    assert c.get("/simulation").json()["status"]=="revoked"


def test_worker_lease_recovery_and_unavailable(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    with s.store.transaction() as db:
        db.execute("UPDATE sim_jobs SET status='leased',attempts=1,lease='abandoned',lease_until=?", (clock()-1,))
    assert s.work(a)
    s.provider.inject(a)
    s.synchronize(a)
    s.provider.fault(a,"fetch",Unavailable)
    assert s.work(a)
    assert c.get("/simulation").json()["jobs"]=={"done":1,"unavailable":1}


def test_disconnect_during_message_retrieval_discards_fixture(sim, monkeypatch):
    client, ingestion, account, _ = sim
    connect(client)
    assert client.put("/alerts/consent", json={"granted": True}).status_code == 200
    ingestion.provider.inject(account)
    entered, release = threading.Event(), threading.Event()
    fetch = ingestion.provider.fetch
    assess = service.assess
    assessments = []

    def delayed_fetch(*args):
        body = fetch(*args)
        entered.set()
        assert release.wait(5)
        return body

    def count_assessment(body):
        assessments.append(1)
        return assess(body)

    monkeypatch.setattr(ingestion.provider, "fetch", delayed_fetch)
    monkeypatch.setattr(service, "assess", count_assessment)
    with ThreadPoolExecutor(max_workers=2) as pool:
        tick = pool.submit(client.post, "/simulation/tick")
        try:
            assert entered.wait(3)
            disconnect = pool.submit(client.post, "/simulation/control", json={"action": "disconnect"})
            assert disconnect.result(timeout=3).json()["status"] == "disconnected"
        finally:
            release.set()
        status = tick.result(timeout=5).json()
    assert status["processed"] == 0 and status["assessments"] == [] and status["jobs"] == {}
    assert not assessments
    assert client.get("/alerts").json() == []


def test_reclaimed_lease_discards_late_fixture_before_analysis(sim, monkeypatch):
    client, ingestion, account, clock = sim
    connect(client)
    ingestion.provider.inject(account)
    ingestion.synchronize(account)
    entered, release = threading.Event(), threading.Event()
    fetch = ingestion.provider.fetch
    assess = service.assess
    assessments = []

    def delay_first_fetch(*args):
        body = fetch(*args)
        if not entered.is_set():
            entered.set()
            assert release.wait(5)
        return body

    def count_assessment(body):
        assessments.append(1)
        return assess(body)

    monkeypatch.setattr(ingestion.provider, "fetch", delay_first_fetch)
    monkeypatch.setattr(service, "assess", count_assessment)
    with ThreadPoolExecutor(max_workers=2) as pool:
        older = pool.submit(ingestion.work, account)
        try:
            assert entered.wait(3)
            clock.advance(service.LEASE + 1)
            replacement = pool.submit(ingestion.work, account)
            assert replacement.result(timeout=3)
        finally:
            release.set()
        assert not older.result(timeout=5)
    status = client.get("/simulation").json()
    assert status["processed"] == len(assessments) == 1
    assert status["jobs"] == {"done": 1}


def test_revocation_during_analysis_discards_result(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    entered,release=threading.Event(),threading.Event()
    original=service.assess
    def blocking(body):
        entered.set()
        assert release.wait(5)
        return original(body)
    monkeypatch.setattr(service,"assess",blocking)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(s.work,a)
        try:
            assert entered.wait(3)
            assert c.put("/consent",json={"granted":False}).status_code==200
        finally:
            release.set()
        assert not future.result(timeout=5)
    assert c.get("/simulation").json()["assessments"]==[]


def test_batch_coverage_and_latency(sim):
    c,s,a,clock=sim
    connect(c)
    start=time.perf_counter()
    for i in range(200):
        s.provider.inject(a,i%3)
    for _ in range(2):
        s.synchronize(a)
        while s.work(a):
            pass
    elapsed=time.perf_counter()-start
    with s.store.transaction() as db:
        rows=db.execute("SELECT latency FROM sim_results WHERE account=? ORDER BY latency",(a,)).fetchall()
        assert len(rows)==200
        assert db.execute("SELECT count(*) FROM sim_jobs WHERE status='done'").fetchone()[0]==200
    p95=rows[math.ceil(.95*len(rows))-1][0]
    assert 0 < p95 < 60
    assert elapsed<60
    print(f"PHASE3_BATCH eligible=200 processed=200 duplicate=0 wall_seconds={elapsed:.4f} p95_seconds={p95:.4f}")


def test_restart_recovers_pending_and_leased_jobs(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    s.provider.inject(a)
    with s.store.transaction() as db:
        db.execute("UPDATE sim_jobs SET status='leased',attempts=1,lease='abandoned',lease_until=?", (clock()-1,))
    # Independent Python process, same database, no network provider.
    program = """
import sys
from app.main import create_app
app=create_app(sys.argv[1])
s=app.state.ingestion
s.synchronize(sys.argv[2])
while s.work(sys.argv[2]):
    pass
"""
    run=subprocess.run([sys.executable,"-c",program,str(s.store.path),a],capture_output=True,timeout=20)
    assert run.returncode==0, run.stderr.decode()
    d=c.get("/simulation").json()
    assert d["status"]=="active" and d["processed"]==2
    assert d["jobs"]=={"done":2} and len(d["assessments"])==2
    s.synchronize(a)
    assert not s.work(a)
    print("PHASE3_RESTART recoverable=2 recovered=2 duplicates=0")

def test_watch_renewal_and_retention_cleanup(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    assert s.work(a)
    with s.store.transaction() as db:
        db.execute("UPDATE sim_connections SET watch_until=?", (clock()-1,))
    s.synchronize(a)
    with s.store.transaction() as db:
        assert db.execute("SELECT watch_until FROM sim_connections").fetchone()[0]>clock()
        db.execute("UPDATE sim_results SET created=?", (clock()-91*service.DAY,))
        db.execute("UPDATE sim_jobs SET finished=?", (clock()-8*service.DAY,))
    s.cleanup()
    assert c.get("/simulation").json()["assessments"]==[]
    assert c.get("/simulation").json()["jobs"]=={}
    with s.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=0")
    s.cleanup()
    with s.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM sim_mailboxes WHERE account=?", (a,)).fetchone()[0]==0
    assert c.get("/simulation").status_code==401


def test_retry_exhaustion_and_gap_persistence(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.provider.fault(a,"history",HistoryExpired)
    s.synchronize(a)
    s.provider.fault(a,"history",TemporaryFailure)
    s.synchronize(a)
    assert c.get("/simulation").json()["coverage"]=="gap"
    for i in range(service.MAX_ATTEMPTS):
        s.provider.fault(a,"fetch",TemporaryFailure)
        assert s.work(a)
        clock.advance(2**(i+1))
    assert c.get("/simulation").json()["jobs"]=={"failed":1}
    assert not s.work(a)


def test_mailbox_limit_and_revocation_cleanup(sim):
    c,s,a,clock=sim
    connect(c)
    for _ in range(1000):
        s.provider.inject(a)
    assert c.post("/simulation/inject",json={"fixture":0}).status_code==429
    assert c.put("/consent",json={"granted":False}).status_code==200
    with s.store.transaction() as db:
        assert db.execute("SELECT count(*) FROM sim_mailboxes WHERE account=?", (a,)).fetchone()[0]==0


def test_signed_notifications_replay_tamper_expiry_and_scope(sim):
    c,s,a,clock=sim
    connect(c)
    seq=s.provider.inject(a)
    with s.store.transaction() as db:
        generation=s.active(db,a)["generation"]
    stamp=int(clock())
    nonce=secrets.token_hex(16)
    body={"account":a,"generation":generation,"sequence":seq,"timestamp":stamp,"nonce":nonce,
          "signature":s.sign_notification(a,generation,seq,stamp,nonce)}
    assert c.post("/simulation/notification",json={**body,"signature":"0"*64}).status_code==401
    assert c.post("/simulation/notification",json={**body,"sequence":seq+1}).status_code==401
    assert c.post("/simulation/notification",json={**body,"account":"0"*32}).status_code==401
    assert c.post("/simulation/notification",json=body).status_code==200
    assert c.post("/simulation/notification",json=body).status_code==401
    stale=stamp-61
    nonce=secrets.token_hex(16)
    assert c.post("/simulation/notification",json={**body,"timestamp":stale,"nonce":nonce,
        "signature":s.sign_notification(a,generation,seq,stale,nonce)}).status_code==401
    assert c.post("/simulation/control",json={"action":"pause"}).status_code==200
    nonce=secrets.token_hex(16)
    assert c.post("/simulation/notification",json={**body,"nonce":nonce,
        "signature":s.sign_notification(a,generation,seq,stamp,nonce)}).status_code==401


def test_background_scheduler_and_retention(tmp_path):
    app=create_app(tmp_path/"scheduler.sqlite3",rate=1000,scheduler_interval=.02)
    token=app.state.store.provision()
    with TestClient(app,headers={"Authorization":"Bearer "+token}) as c:
        assert c.put("/consent",json={"granted":True}).status_code==200
        connect(c)
        assert c.post("/simulation/inject",json={"fixture":0}).status_code==200
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if c.get("/simulation").json()["processed"]==1:
                break
            time.sleep(.02)
        assert c.get("/simulation").json()["processed"]==1
        with app.state.store.transaction() as db:
            db.execute("UPDATE sim_results SET created=0")
            db.execute("UPDATE sim_fixtures SET received=0")
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            with app.state.store.transaction() as db:
                if db.execute("SELECT count(*) FROM sim_fixtures").fetchone()[0]==0:
                    break
            time.sleep(.02)
        assert c.get("/simulation").json()["assessments"]==[]
        with app.state.store.transaction() as db:
            assert db.execute("SELECT count(*) FROM sim_fixtures").fetchone()[0]==0
    assert not app.state.scheduler.thread.is_alive()


def test_expired_unprocessed_fixture_marks_gap(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    with s.store.transaction() as db:
        db.execute("UPDATE sim_fixtures SET received=?", (clock()-service.DAY-1,))
    s.cleanup()
    assert c.get("/simulation").json()["coverage"]=="gap"
    assert s.provider.checkpoint(a)==1
    assert s.provider.inject(a)==2
