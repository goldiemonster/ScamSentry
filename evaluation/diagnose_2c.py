"""Trace false positives on known development benchmarks, no real messages."""
import runpy
from collections import defaultdict
from pathlib import Path
from app.detection.engine import assess
from benchmark import load

ROOT=Path(__file__).resolve().parents[1]
sets={"original":load()["test"],"supplementary":[r for r in runpy.run_path(str(ROOT/"datasets/supplementary/generate.py"))["rows"]() if r["split"]=="heldout"]}
for name,rows in sets.items():
    groups=defaultdict(list)
    for row in rows:
        if row["label"]!="legitimate":
            continue
        result=assess(row["text"])
        if result["risk_level"]=="high":
            groups[row.get("family",row.get("campaign_id"))].append((row["text"],[f["id"] for f in result["findings"]]))
    for group,items in sorted(groups.items()):
        print("PHASE2D_CAUSE",name,group,len(items),repr(items[0]))
