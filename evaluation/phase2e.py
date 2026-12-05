"""Cross-benchmark release gates; fail CI on any miss."""
import hashlib
import json
import runpy
from collections import Counter
from pathlib import Path
from app.detection.v2d import assess as prior
from app.detection.v2e import narrow
from app.detection.engine import assess
from supplementary import evaluate
from benchmark import load

ROOT=Path(__file__).resolve().parents[1]
def corpus(path):
    return list(runpy.run_path(str(ROOT/path))["rows"]())
def canonical(rows):
    return hashlib.sha256("\n".join(json.dumps(r,sort_keys=True,ensure_ascii=False) for r in rows).encode()).hexdigest()
def compact(m):
    return {k:v for k,v in m.items() if k!="family_outcomes"}
def main():
    original=load()
    b=corpus("datasets/supplementary/generate.py")
    c=corpus("datasets/phase2c/generate.py")
    d=corpus("datasets/phase2d/generate.py")
    assert canonical(b)=="18bbf17310adec2a0515b1a9e14ac0193d7a667ea3f11e13ea6114c6f5e038fa"
    assert canonical(c)=="aa6e058f79104feb5baebceaaf24d713d139e827769879f9d601decdc6c35114"
    assert canonical(d)=="4c16905a2daad3f3a9135850379e7291a757d7ab7ad012b2833113632a62dcb3"
    e=corpus("datasets/phase2e/generate.py")
    counts=Counter(r["label"] for r in e)
    assert counts=={"scam":650,"legitimate":1300,"ambiguous":100}
    assert len({r["id"] for r in e})==len(e)==len({r["text"] for r in e})
    older=[r for rows in original.values() for r in rows]+b+c+d
    assert not {r["text"] for r in e} & {r["text"] for r in older}
    sets={"original_test":[{**r,"family":r["campaign_id"]} for r in original["test"]],
          "original_challenge":[{**r,"family":r["campaign_id"]} for r in original["challenge"]],
          "supplementary_heldout":[r for r in b if r["split"]=="heldout"],
          "phase2c":c,"phase2d":d,"phase2e":e}
    report={}
    for name,rows in sets.items():
        old=compact(evaluate(rows,prior))
        new=compact(evaluate(rows,assess))
        gates={"recall":new["recall"]>=.85,
               "category_recall":min(v["recall"] for v in new["category"].values())>=.75,
               "high_precision":new["high_precision"] is not None and new["high_precision"]>=.9,
               "high_fpr":new["high_fpr"]<=.01,
               "macro_f1":new["macro_f1"]>=.85,
               "p95_ms":new["p95_ms"]<=500}
        report[name]={"v2d":old,"narrow":compact(evaluate(rows,narrow)),"directed":new,"gates":gates}
    print("PHASE2E_REPORT "+json.dumps({"counts":counts,"sha256":canonical(e),"results":report},sort_keys=True),flush=True)
    if not all(all(v["gates"].values()) for v in report.values()):
        raise SystemExit("Cross-benchmark release gates failed")
if __name__=="__main__":
    main()
