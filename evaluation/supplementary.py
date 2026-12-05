"""Evaluate frozen supplementary scenarios; no threshold search or fitting."""
import hashlib
import json
import math
import runpy
from collections import Counter, defaultdict
from pathlib import Path
from time import perf_counter
from app.detection.v2 import assess as previous
from app.detection.v2b import assess as assess_v2b
from app.detection.v2c import assess as assess_v2c
from app.detection.v2d import assess as assess_v2d
from app.detection.engine import assess
from benchmark import metrics, wilson

ROOT=Path(__file__).resolve().parents[1]


def evaluate(rows, detector):
    levels=[]
    times=[]
    for r in rows:
        start=perf_counter()
        levels.append(detector(r["text"])["risk_level"])
        times.append((perf_counter()-start)*1000)
    labeled=[r for r in rows if r["label"]!="ambiguous"]
    results=metrics([{**r, 'campaign_id':r['family']} for r in rows], levels)
    results["high_precision"]=results["high_precision"] if results["high_tp"]+results["high_fp"] else None
    results["p95_ms"]=sorted(times)[math.ceil(.95*len(times))-1]
    groups=defaultdict(list)
    for r,l in zip(rows,levels):
        groups[r["family"]].append((r,l))
    negative=[v for v in groups.values() if v[0][0]["label"]=="legitimate"]
    positive=[v for v in groups.values() if v[0][0]["label"]=="scam"]
    ambiguous=[v for v in groups.values() if v[0][0]["label"]=="ambiguous"]
    results["family_summary"]={
        "legitimate_families":len(negative),
        "legitimate_families_any_high":sum(any(l=="high" for _,l in v) for v in negative),
        "legitimate_families_any_alert":sum(any(l in ("medium","high") for _,l in v) for v in negative),
        "scam_families":len(positive),
        "scam_families_all_detected":sum(all(l in ("medium","high") for _,l in v) for v in positive),
        "scam_families_any_missed":sum(any(l not in ("medium","high") for _,l in v) for v in positive),
        "ambiguous_families":len(ambiguous),
        "ambiguous_families_all_abstained":sum(all(l=="unable" for _,l in v) for v in ambiguous)}
    results["legitimate_abstentions"]=sum(r["label"]=="legitimate" and l=="unable" for r,l in zip(rows,levels))
    results["scam_abstentions"]=sum(r["label"]=="scam" and l=="unable" for r,l in zip(rows,levels))
    results["alert_precision"]=results["tp"]/(results["tp"]+results["fp"]) if results["tp"]+results["fp"] else None
    results["high_fpr_row_ci_naive"]=wilson(results["high_fp"],sum(r["label"]=="legitimate" for r in labeled))
    results["family_outcomes"]={k:dict(Counter(l for _,l in v)) for k,v in sorted(groups.items())}
    return results


def main():
    generate=runpy.run_path(str(ROOT/"datasets/supplementary/generate.py"))["rows"]
    rows=list(generate())
    counts=Counter((r["split"],r["label"]) for r in rows)
    assert counts=={("development","legitimate"):1000,("heldout","legitimate"):5000,
        ("development","scam"):200,("heldout","scam"):600,
        ("development","ambiguous"):100,("heldout","ambiguous"):300}
    assert len({r["id"] for r in rows})==len(rows)==len({r["text"] for r in rows})
    groups={s:{r["family"] for r in rows if r["split"]==s} for s in ("development","heldout")}
    assert not groups["development"] & groups["heldout"]
    digest=hashlib.sha256("\n".join(json.dumps(r,sort_keys=True,ensure_ascii=False) for r in rows).encode()).hexdigest()
    report={"counts":{"/".join(k):v for k,v in counts.items()},"family_counts":{k:len(v) for k,v in groups.items()},"sha256":digest,"results":{}}
    for split in groups:
        partition=[r for r in rows if r["split"]==split]
        report["results"][split]={"v2":evaluate(partition,previous),"v2b":evaluate(partition,assess_v2b),"v2c":evaluate(partition,assess_v2c),"v2d":evaluate(partition,assess_v2d),"v2e":evaluate(partition,assess)}
    print("PHASE2B_REPORT "+json.dumps(report,sort_keys=True))


if __name__=="__main__":
    main()
