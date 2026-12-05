"""Fresh frozen scenario evaluation, no tuning."""
import hashlib
import json
import runpy
from collections import Counter
from pathlib import Path
from app.detection.v2b import assess as old
from app.detection.engine import assess
from supplementary import evaluate

ROOT=Path(__file__).resolve().parents[1]

def main():
    rows=list(runpy.run_path(str(ROOT/"datasets/phase2c/generate.py"))["rows"]())
    counts=Counter(r["label"] for r in rows)
    assert counts=={"legitimate":6000,"scam":1000,"ambiguous":300}
    assert len({r["id"] for r in rows})==len(rows)==len({r["text"] for r in rows})
    prior=list(runpy.run_path(str(ROOT/"datasets/supplementary/generate.py"))["rows"]())
    assert not {r["text"] for r in rows} & {r["text"] for r in prior}
    original=[json.loads(line) for path in (ROOT/"datasets/synthetic").glob("*.jsonl")
              for line in path.read_text().splitlines()]
    assert not {r["text"] for r in rows} & {r["text"] for r in original}
    digest=hashlib.sha256("\n".join(json.dumps(r,sort_keys=True,ensure_ascii=False) for r in rows).encode()).hexdigest()
    results={"v2b":evaluate(rows,old),"v2c":evaluate(rows,assess)}
    m=results["v2c"]
    gates={"recall":m["recall"]>=.85,"category_recall":min(v["recall"] for v in m["category"].values())>=.75,
           "high_precision":m["high_precision"] is not None and m["high_precision"]>=.9,
           "high_fpr":m["high_fpr"]<=.01,"macro_f1":m["macro_f1"]>=.85,"p95_ms":m["p95_ms"]<=500}
    print("PHASE2C_REPORT "+json.dumps({"counts":counts,"sha256":digest,"results":results,"gates":gates},sort_keys=True))

if __name__=="__main__":
    main()
