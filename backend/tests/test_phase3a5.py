import threading
from concurrent.futures import ThreadPoolExecutor
import pytest
from fastapi.testclient import TestClient
from app.main import create_app
from app.ingestion import service
from app.providers.base import Unavailable
from test_simulation import sim, connect, begin, callback


def test_server_permissions_audit_and_withdrawal(sim):
    c,s,a,clock=sim
    connect(c)
    d=c.get("/simulation").json()
    assert d["permissions"]["scanning"] and d["permissions"]["processing"] and d["permissions"]["retain"]
    s.provider.inject(a)
    s.synchronize(a)
    assert c.get("/simulation").json()["coverage"]=="catching_up"
    assert s.work(a)
    d=c.get("/simulation").json()
    assert d["coverage"]=="current"
    result=d["assessments"][0]
    assert result["engine_version"]=="rules-v2e-directed"
    assert result["policy_version"]==service.POLICY and result["assessment_status"]=="assessed"
    assert result["potential_harm"]=="high"
    assert d["last_sync"] and d["last_processed"]
    assert c.post("/simulation/authorize",json={"scanning":True,"processing":True}).status_code==409
    d=c.post("/simulation/permissions/withdraw",json={"permission":"retain"}).json()
    assert not d["permissions"]["retain"] and d["permissions"]["scanning"]
    assert d["assessments"]==[]
    s.provider.inject(a)
    s.synchronize(a)
    assert s.work(a)
    assert c.get("/simulation").json()["assessments"]==[]
    d=c.post("/simulation/permissions/withdraw",json={"permission":"scanning"}).json()
    assert d["status"]=="revoked" and not any(d["permissions"][k] for k in ("scanning","processing","retain"))
    assert not s.work(a)
    assert c.post("/simulation/control",json={"action":"resume"}).status_code==409
    with s.store.transaction(read_only=True) as db:
        events=[tuple(r) for r in db.execute("SELECT permission,granted,reason FROM sim_permission_events ORDER BY id")]
    assert events==[("scanning",1,"authorize"),("processing",1,"authorize"),("retain",1,"authorize"),
                    ("retain",0,"withdraw_retention"),("scanning",0,"revoked"),("processing",0,"revoked")]
    assert c.delete("/account").status_code==200
    with s.store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM sim_permission_events").fetchone()[0]==0


def test_pending_withdrawal_and_account_binding(sim):
    c,s,a,clock=sim
    state=begin(c)
    assert c.post("/simulation/permissions/withdraw",json={"permission":"processing"}).status_code==200
    assert callback(c,state).status_code==400
    connect(c)
    other=s.store.provision()
    h={"Authorization":"Bearer "+other}
    assert c.post("/simulation/permissions/withdraw",headers=h,json={"permission":"scanning"}).status_code==200
    assert c.get("/simulation").json()["permissions"]["scanning"]
    assert c.post("/simulation/permissions/withdraw",json={"permission":"retain","account":a}).status_code==422


def test_coverage_terminal_failure_and_staleness(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    s.provider.fault(a,"fetch",Unavailable)
    assert s.work(a)
    assert c.get("/simulation").json()["coverage"]=="gap"
    s.synchronize(a)
    d=c.get("/simulation").json()
    assert d["coverage"]=="gap" and d["failure_count"]==1
    c.post("/simulation/control",json={"action":"disconnect"})
    connect(c)
    s.synchronize(a)
    assert c.get("/simulation").json()["coverage"]=="current"
    clock.advance(61)
    assert c.get("/simulation").json()["coverage"]=="degraded"


def test_retention_withdrawal_during_assessment(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    entered,release=threading.Event(),threading.Event()
    original=service.assess
    def blocked(body):
        entered.set()
        assert release.wait(5)
        return original(body)
    monkeypatch.setattr(service,"assess",blocked)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future=pool.submit(s.work,a)
        try:
            assert entered.wait(3)
            assert c.post("/simulation/permissions/withdraw",json={"permission":"retain"}).status_code==200
        finally:
            release.set()
        assert future.result(timeout=5)
    d=c.get("/simulation").json()
    assert d["processed"]==1 and not d["assessments"]


def test_scheduler_isolates_account_failure(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    other=s.store.provision()
    h={"Authorization":"Bearer "+other}
    assert c.put("/consent",headers=h,json={"granted":True}).status_code==200
    pending=c.post("/simulation/authorize",headers=h,json={"scanning":True,"processing":True,"retain":True}).json()
    assert c.post("/simulation/callback",headers=h,json={"state":pending["state"],"approved":True,"scope":service.SCOPE}).status_code==200
    with s.store.transaction(read_only=True) as db:
        b=db.execute("SELECT id FROM accounts WHERE id<>?",(a,)).fetchone()[0]
    bad,good=sorted([a,b])
    s.provider.inject(good)
    original=s.synchronize
    def fail_one(account):
        if account==bad:
            raise RuntimeError("synthetic failure")
        return original(account)
    monkeypatch.setattr(s,"synchronize",fail_one)
    s.cycle()
    with s.store.transaction(read_only=True) as db:
        assert s.dashboard(db,good)["processed"]==1
        assert s.dashboard(db,bad)["coverage"]=="degraded"
    assert s.cycle_errors==1 and s.last_cycle is not None


def test_read_only_transactions_and_readiness(sim):
    import sqlite3
    c,s,a,clock=sim
    with pytest.raises(sqlite3.OperationalError):
        with s.store.transaction(read_only=True) as db:
            db.execute("DELETE FROM accounts")
    assert c.get("/ready").json()=={"status":"ready","scheduler":"disabled"}
    assert c.get("/consent").json()["granted"]


def test_legacy_permissions_fail_closed(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    assert s.work(a)
    with s.store.transaction() as db:
        db.execute("UPDATE sim_connections SET policy='simulated-mail-v1'")
        db.execute("DELETE FROM sim_permissions")
    restarted=create_app(s.store.path)
    with restarted.state.store.transaction(read_only=True) as db:
        d=restarted.state.ingestion.dashboard(db,a)
        assert d["status"]=="reconnect" and not d["permissions"]["scanning"]
        assert not d["assessments"]
    assert not restarted.state.ingestion.work(a)


def test_explicit_initial_retention_denial_audited(sim):
    c,s,a,clock=sim
    pending=c.post("/simulation/authorize",json={"scanning":True,"processing":True,"retain":False}).json()
    assert callback(c,pending["state"]).status_code==200
    with s.store.transaction(read_only=True) as db:
        assert [tuple(r) for r in db.execute("SELECT permission,granted FROM sim_permission_events ORDER BY id")]==[("scanning",1),("processing",1),("retain",0)]
