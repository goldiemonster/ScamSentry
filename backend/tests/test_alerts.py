import sqlite3
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime,timezone
import pytest
from app.main import create_app
from app.alerts.policy import decide
from app.alerts.scheduling import DEFAULT,due,quiet_until
from app.alerts.service import MAX_ATTEMPTS
from app.ingestion import service
from test_simulation import sim,connect

def grant(c):
    assert c.put("/alerts/consent",json={"granted":True}).status_code==200
    assert c.put("/alerts/preferences",json={**DEFAULT,"quiet_enabled":False}).status_code==200

def inject(s,a,n=1):
    for _ in range(n):
        s.provider.inject(a)
    s.synchronize(a)
    for _ in range(n):
        assert s.work(a)

def test_policy():
    for risk,harm,expected in [("high","high","P0"),("medium","high","P1"),("medium","medium","P2"),("unable","unknown","P3")]:
        assert decide({"risk_level":risk,"potential_harm":harm,"findings":[]})[0]==expected
    assert decide({"risk_level":"low"}) is None
    with pytest.raises(ValueError):
        decide({"risk_level":"bogus"})

def test_consent_prerequisites_and_no_backfill(sim):
    c,s,a,clock=sim
    assert c.put("/alerts/consent",json={"granted":True}).status_code==403
    connect(c,False)
    assert c.put("/alerts/consent",json={"granted":True}).status_code==403
    inject(s,a)
    assert c.get("/alerts").json()==[]
    c.post("/simulation/control",json={"action":"disconnect"})
    connect(c)
    inject(s,a)
    grant(c)
    assert c.get("/alerts").json()==[]
    inject(s,a)
    assert len(c.get("/alerts").json())==1
    assert s.alerts.work(a)
    assert not s.alerts.work(a)
    assert c.get("/alerts/summary").json()["prompts"]==1

def test_revocation_fences_leased_delivery(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    claimed=s.alerts.claim(a)
    assert claimed
    identifier=claimed[0]
    assert c.put("/alerts/consent",json={"granted":False}).status_code==200
    assert not s.alerts.finish(a,claimed,True)
    assert c.get("/alerts/"+identifier).status_code==404
    grant(c)
    assert not s.alerts.finish(a,claimed,True)
    with s.store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM alert_receipts").fetchone()[0]==0
        assert db.execute("SELECT count(*) FROM alert_permission_events").fetchone()[0]==3

@pytest.mark.parametrize("action",["retain","scanning","processing","disconnect","general","delete"])
def test_permission_cascade(sim,action):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    claim=s.alerts.claim(a)
    if action in ("retain","scanning","processing"):
        assert c.post("/simulation/permissions/withdraw",json={"permission":action}).status_code==200
    elif action=="disconnect":
        assert c.post("/simulation/control",json={"action":action}).status_code==200
    elif action=="general":
        assert c.put("/consent",json={"granted":False}).status_code==200
    else:
        assert c.delete("/account").status_code==200
    assert not s.alerts.finish(a,claim,True)
    with s.store.transaction(read_only=True) as db:
        for table in ("alert_events","alert_outbox","alert_receipts"):
            assert db.execute("SELECT count(*) FROM "+table).fetchone()[0]==0

def test_grant_during_assessment_does_not_backfill(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    entered,release=threading.Event(),threading.Event()
    original=service.assess
    def block(body):
        entered.set()
        assert release.wait(5)
        return original(body)
    monkeypatch.setattr(service,"assess",block)
    with ThreadPoolExecutor(max_workers=1) as pool:
        f=pool.submit(s.work,a)
        try:
            assert entered.wait(3)
            grant(c)
        finally:
            release.set()
        assert f.result(timeout=5)
    assert c.get("/alerts").json()==[]

def test_atomic_outbox_and_restart(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    original=s.alerts.enqueue
    def fail(*args):
        raise sqlite3.OperationalError("synthetic failure")
    monkeypatch.setattr(s.alerts,"enqueue",fail)
    s.provider.inject(a)
    s.synchronize(a)
    with pytest.raises(sqlite3.OperationalError):
        s.work(a)
    assert c.get("/simulation").json()["processed"]==0
    assert c.get("/alerts").json()==[]
    monkeypatch.setattr(s.alerts,"enqueue",original)
    clock.advance(31)
    assert s.work(a)
    claimed=s.alerts.claim(a)
    clock.advance(31)
    restarted=create_app(s.store.path,clock=clock)
    assert restarted.state.alerts.work(a)
    assert not s.alerts.finish(a,claimed,True)
    assert not restarted.state.alerts.work(a)
    assert c.get("/alerts/summary").json()["prompts"]==1

def test_retries_and_terminal_failure(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    def fail(_):
        raise RuntimeError("synthetic failure")
    monkeypatch.setattr(s.alerts,"simulate",fail)
    for _ in range(MAX_ATTEMPTS):
        assert s.alerts.work(a)
        clock.advance(20)
    assert not s.alerts.work(a)
    assert c.get("/alerts/summary").json()["failures"]==1
    assert c.get("/alerts").json()[0]["delivery_status"]=="failed"

def test_pause_keeps_inbox_and_cancels_prompt(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    claim=s.alerts.claim(a)
    assert c.post("/simulation/control",json={"action":"pause"}).status_code==200
    assert not s.alerts.finish(a,claim,True)
    assert c.get("/alerts").json()[0]["delivery_status"]=="cancelled"
    assert c.post("/simulation/control",json={"action":"resume"}).status_code==200
    assert not s.alerts.work(a)

def test_isolation_feedback_reminders_and_strict_schema(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    identifier=c.get("/alerts").json()[0]["id"]
    other={"Authorization":"Bearer "+s.store.provision()}
    for path in ("","/acknowledge","/feedback","/remind"):
        r=c.get("/alerts/"+identifier,headers=other) if not path else c.post("/alerts/"+identifier+path,headers=other,json={"value":"suspicious"} if path=="/feedback" else {"minutes":60} if path=="/remind" else None)
        assert r.status_code==404
    assert c.post("/alerts/"+identifier+"/feedback",json={"value":"verified_by_user","text":"anything"}).status_code==422
    assert c.post("/alerts/"+identifier+"/feedback",json={"value":"verified_by_user"}).json()["feedback"]=="verified_by_user"
    for _ in range(3):
        assert c.post("/alerts/"+identifier+"/remind",json={"minutes":30}).status_code==200
        clock.advance(1801)
        s.alerts.reminders(a)
    assert c.post("/alerts/"+identifier+"/remind",json={"minutes":30}).status_code==409
    first=c.post("/alerts/"+identifier+"/acknowledge").json()["acknowledged"]
    assert c.post("/alerts/"+identifier+"/acknowledge").json()["acknowledged"]==first
    assert c.get("/alerts/summary").json()["unread"]==0

def test_scheduling_and_dst():
    p={**DEFAULT,"timezone":"America/New_York"}
    stamp=lambda t: datetime.fromisoformat(t).timestamp()
    assert quiet_until(stamp("2026-12-05T23:00:00-05:00"),p)==stamp("2026-12-06T07:00:00-05:00")
    assert due(stamp("2026-12-05T10:00:00-05:00"),"P1",p)==stamp("2026-12-05T18:00:00-05:00")
    assert due(stamp("2026-12-05T23:00:00-05:00"),"P0",{**p,"override_high":True})==stamp("2026-12-05T23:00:00-05:00")
    assert due(stamp("2026-12-05T10:00:00-05:00"),"P2",{**p,"digest":"manual"}) is None
    assert due(stamp("2026-12-05T10:00:00-05:00"),"P3",p) is None
    assert quiet_until(stamp("2026-03-08T01:00:00-05:00"),{**p,"quiet_end":"02:30"})==stamp("2026-03-08T03:00:00-04:00")
    assert quiet_until(stamp("2026-11-01T01:10:00-05:00"),{**p,"quiet_end":"01:30"})==stamp("2026-11-01T01:30:00-05:00")

def test_digest_and_preferences(sim,monkeypatch):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    result={"risk_level":"medium","potential_harm":"high","findings":[{"category":"invoice","id":"test"}],"engine_version":"test","assessment_status":"assessed","uncertainty_reason":None}
    monkeypatch.setattr(service,"assess",lambda _:result)
    inject(s,a,3)
    assert len(c.get("/alerts").json())==3
    assert not s.alerts.work(a)
    with s.store.transaction(read_only=True) as db:
        target=db.execute("SELECT min(due) FROM alert_outbox").fetchone()[0]
    clock.advance(target-clock()+1)
    for _ in range(3):
        assert s.alerts.work(a)
    assert c.get("/alerts/summary").json()["prompts"]==1
    assert c.put("/alerts/preferences",json={**DEFAULT,"timezone":"invalid"}).status_code==422
    assert c.put("/alerts/preferences",json={**DEFAULT,"quiet_end":"22:00"}).status_code==422


def test_queued_pregrant_not_backfilled(sim):
    c,s,a,clock=sim
    connect(c)
    s.provider.inject(a)
    s.synchronize(a)
    grant(c)
    assert s.work(a)
    assert c.get("/alerts").json()==[]

def test_concurrent_delivery_dedup(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    with ThreadPoolExecutor(max_workers=4) as pool:
        outcomes=list(pool.map(lambda _:s.alerts.work(a),range(8)))
    assert sum(outcomes)==1
    assert c.get("/alerts/summary").json()["prompts"]==1

def test_queue_overflow_and_expiry(sim,monkeypatch):
    from app.alerts import service as alert_service
    c,s,a,clock=sim
    connect(c)
    grant(c)
    monkeypatch.setattr(alert_service,"QUEUE_LIMIT",1)
    inject(s,a,2)
    d=c.get("/alerts/summary").json()
    assert d["overflow"]==1 and d["pending"]==1
    with s.store.transaction() as db:
        db.execute("UPDATE alert_outbox SET expires=0")
        s.alerts.cleanup(db)
    assert c.get("/alerts/summary").json()["expired"]==1

def test_90_day_retention(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    assert s.alerts.work(a)
    with s.store.transaction() as db:
        db.execute("UPDATE accounts SET expires=?",(clock()+91*86400,))
    clock.advance(90*86400)
    s.cleanup()
    with s.store.transaction(read_only=True) as db:
        for table in ("alert_events","alert_outbox","alert_receipts"):
            assert db.execute("SELECT count(*) FROM "+table).fetchone()[0]==0


def test_hundred_recoverable_faults_and_thousand_replays(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a,100)
    for _ in range(100):
        claim=s.alerts.claim(a)
        assert claim and s.alerts.finish(a,claim,False)
    clock.advance(3)
    claims=[]
    for _ in range(100):
        claim=s.alerts.claim(a)
        assert claim and s.alerts.finish(a,claim,True)
        claims.append(claim)
    for i in range(1000):
        assert not s.alerts.finish(a,claims[i%100],True)
    with s.store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM alert_receipts").fetchone()[0]==100
    assert c.get("/alerts/summary").json()["prompts"]==1
    print("PHASE4A_FAULT recoverable=100 recovered=100 replay_attempts=1000 duplicate=0")

def test_hundred_revocation_fences(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    for _ in range(100):
        inject(s,a)
        claim=s.alerts.claim(a)
        assert claim
        with s.store.transaction() as db:
            s.alerts.set_permission(db,a,False)
        assert not s.alerts.finish(a,claim,True)
        with s.store.transaction() as db:
            s.alerts.set_permission(db,a,True)
    with s.store.transaction(read_only=True) as db:
        assert db.execute("SELECT count(*) FROM alert_receipts").fetchone()[0]==0
        assert db.execute("SELECT count(*) FROM alert_events").fetchone()[0]==0
    print("PHASE4A_REVOCATION cases=100 unauthorized=0")

def test_acknowledge_cancels_pending_prompt(sim):
    c,s,a,clock=sim
    connect(c)
    grant(c)
    inject(s,a)
    identifier=c.get("/alerts").json()[0]["id"]
    claim=s.alerts.claim(a)
    assert claim
    assert c.post("/alerts/"+identifier+"/acknowledge").status_code==200
    assert not s.alerts.finish(a,claim,True)
    assert c.get("/alerts/"+identifier).json()["delivery_status"]=="cancelled"
