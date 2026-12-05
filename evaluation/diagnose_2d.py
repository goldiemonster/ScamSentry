"""Known original challenge errors, synthetic-only."""
from collections import defaultdict
from app.detection.engine import assess
from benchmark import load
groups=defaultdict(list)
for r in load()["challenge"]:
    a=assess(r["text"])
    if (r["label"]=="legitimate" and a["risk_level"]=="high") or (r["label"]=="scam" and a["risk_level"] not in ("medium","high")):
        groups[r["campaign_id"],r["label"]].append((r["text"],a["risk_level"],[f["id"] for f in a["findings"]]))
for k,v in groups.items():
    print("PHASE2E_CAUSE",k,len(v),repr(v[0]))
