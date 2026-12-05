"""Measured local workloads. No external transport or real messages."""
import math
import time
import pytest
from app.main import create_app
from app.security import authenticate,record_consent
from app.ingestion.service import SCOPE
from app.alerts.scheduling import DEFAULT


@pytest.mark.parametrize(("accounts","messages"),[(10,100),(50,100)])
def test_alert_workload(tmp_path,accounts,messages):
    app=create_app(tmp_path/"load.sqlite3")
    store,s=app.state.store,app.state.ingestion
    ids=[]
    for _ in range(accounts):
        token=store.provision()
        with store.transaction() as db:
            user=authenticate(db,"Bearer "+token)
            record_consent(db,user,True)
            user=authenticate(db,"Bearer "+token)
            pending=s.begin(db,user,True,True,True)
            a=user["id"]
        assert s.callback(a,pending["state"],True,SCOPE)
        with store.transaction() as db:
            s.alerts.set_permission(db,a,True)
            s.alerts.set_preferences(db,a,{**DEFAULT,"quiet_enabled":False})
            for _ in range(messages):
                s.provider.inject(a,db=db)
        ids.append(a)
    start=time.monotonic()
    cursor=""
    for _ in range(100):
        cursor=s.cycle(cursor)
        with store.transaction(read_only=True) as db:
            count=db.execute("SELECT count(*) FROM alert_receipts").fetchone()[0]
        if count==accounts*messages:
            break
    elapsed=time.monotonic()-start
    with store.transaction(read_only=True) as db:
        rows=[r[0] for r in db.execute("SELECT r.delivered-e.created FROM alert_receipts r JOIN alert_events e ON e.id=r.alert_id ORDER BY 1")]
        assert db.execute("SELECT count(DISTINCT account) FROM alert_events").fetchone()[0]==accounts
        assert db.execute("SELECT count(*) FROM alert_events").fetchone()[0]==len(rows)
        arrival=[r[0] for r in db.execute("SELECT r.delivered-j.received FROM alert_receipts r JOIN alert_events e ON e.id=r.alert_id JOIN sim_jobs j ON j.account=e.account AND j.generation=e.connection_generation AND j.seq=e.seq ORDER BY 1")]
        assert len(arrival)==len(rows)
    assert len(rows)==accounts*messages
    p95=rows[math.ceil(.95*len(rows))-1]
    arrival_p95=arrival[math.ceil(.95*len(arrival))-1]
    print(f"PHASE4A_LOAD accounts={accounts} eligible={accounts*messages} delivered={len(rows)} duplicate=0 p95_seconds={p95:.4f} wall_seconds={elapsed:.4f} arrival_p95_seconds={arrival_p95:.4f}")
    assert p95<=60
