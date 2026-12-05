"""Offline synthetic evaluation. Never train on validation/test/challenge."""
import json
import math
from pathlib import Path
from collections import Counter
from time import perf_counter

from app.detection.baseline import assess as baseline
from app.detection.engine import assess
from models import Vectorizer, LinearModel, NaiveBayes

ROOT = Path(__file__).resolve().parents[1] / "datasets" / "synthetic"


def load():
    data = {s:[json.loads(line) for line in (ROOT / (s+".jsonl")).read_text().splitlines()]
            for s in ("train","validation","test","challenge")}
    assert [len(v) for v in data.values()] == [1200,300,300,200]
    rows = [r for v in data.values() for r in v]
    assert Counter(r["label"] for r in rows) == {"scam":900,"legitimate":900,"ambiguous":200}
    assert len({r["message_id"] for r in rows}) == len(rows)
    assert len({r["text"] for r in rows}) == len(rows)
    assert all(r["source"] == "synthetic" for r in rows)
    groups = [set(r["campaign_id"] for r in v) for v in data.values()]
    assert sum(map(len,groups)) == len(set.union(*groups))
    return data


def divide(a,b):
    return a/b if b else 0.


def wilson(a,b):
    if not b:
        return None
    p=a/b
    z=1.96
    center=(p+z*z/(2*b))/(1+z*z/b)
    half=z*math.sqrt(p*(1-p)/b+z*z/(4*b*b))/(1+z*z/b)
    return [round(max(0,center-half),4),round(min(1,center+half),4)]


def metrics(rows, levels):
    pairs = [(r,l) for r,l in zip(rows,levels) if r["label"] != "ambiguous"]
    tp=sum(r["label"]=="scam" and l in ("medium","high") for r,l in pairs)
    fp=sum(r["label"]=="legitimate" and l in ("medium","high") for r,l in pairs)
    positives=sum(r["label"]=="scam" for r,l in pairs)
    negatives=len(pairs)-positives
    fn,tn=positives-tp,negatives-fp
    high_tp=sum(r["label"]=="scam" and l=="high" for r,l in pairs)
    high_fp=sum(r["label"]=="legitimate" and l=="high" for r,l in pairs)
    recall=divide(tp,positives)
    fpr=divide(high_fp,negatives)
    high_recall=divide(high_tp,positives)
    percat={}
    for c in sorted({r["category"] for r,l in pairs if r["label"]=="scam"}):
        ls=[l for r,l in pairs if r["label"]=="scam" and r["category"]==c]
        percat[c]={"n":len(ls),"recall":divide(sum(l in ("medium","high") for l in ls),len(ls))}
    return {"n":len(pairs),"campaigns":len({r["campaign_id"] for r,l in pairs}),
            "tp":tp,"fp":fp,"tn":tn,"fn":fn,"high_tp":high_tp,"high_fp":high_fp,
            "recall":recall,"recall_ci_naive":wilson(tp,positives),
            "high_precision":divide(high_tp,high_tp+high_fp),"high_precision_ci_naive":wilson(high_tp,high_tp+high_fp),
            "high_fpr":fpr,"high_fpr_ci_naive":wilson(high_fp,negatives),
            "macro_f1":(divide(2*tp,2*tp+fp+fn)+divide(2*tn,2*tn+fp+fn))/2,
            "category":percat,"abstentions":sum(l=="unable" for l in levels),
            "ambiguous_n":len(rows)-len(pairs),
            "ambiguous_abstain":sum(r["label"]=="ambiguous" and l=="unable" for r,l in zip(rows,levels)),
            "ambiguous_high":sum(r["label"]=="ambiguous" and l=="high" for r,l in zip(rows,levels)),
            "projected_high_precision":{str(p):divide(p*high_recall,p*high_recall+(1-p)*fpr) for p in (.01,.05,.1)}}


def level(score,medium,high):
    return "high" if score>=high else "medium" if score>=medium else "low"


def choose_threshold(rows,scores):
    # Prespecified grid; choose solely on validation, prioritizing gates, then macro F1.
    best=None
    for m in range(20,81,5):
        for h in range(m+5,96,5):
            result=metrics(rows,[level(s,m,h) for s in scores])
            ok=(result["recall"]>=.85 and result["high_precision"]>=.9 and result["high_fpr"]<=.01)
            key=(ok,result["macro_f1"],result["high_precision"],-result["high_fpr"],result["recall"],h)
            if best is None or key>best[0]:
                best=(key,m,h)
    return best[1:]


def main():
    data=load()
    train=[r for r in data["train"] if r["label"]!="ambiguous"]
    vec=Vectorizer().fit([r["text"] for r in train])
    xs=[vec.transform(r["text"]) for r in train]
    ys=[int(r["label"]=="scam") for r in train]
    models={"logistic":LinearModel("logistic"),"naive_bayes":NaiveBayes(),"linear_svm":LinearModel("svm")}
    for model in models.values():
        model.fit(xs,ys)
    scores={}
    for split,rows in data.items():
        if split=="train":
            continue
        x=[vec.transform(r["text"]) for r in rows]
        scores[split]={name:[model.score(v) for v in x] for name,model in models.items()}
        scores[split]["rules"]=[assess(r["text"])["risk_score"] for r in rows]
    thresholds={name:choose_threshold(data["validation"],scores["validation"][name]) for name in models}
    validation={name:metrics(data["validation"],[level(s,*thresholds[name]) for s in scores["validation"][name]]) for name in models}
    selected=max(models,key=lambda n:(validation[n]["macro_f1"],validation[n]["high_precision"],-validation[n]["high_fpr"]))
    for split in scores:
        scores[split]["hybrid"]=[.5*a+.5*b for a,b in zip(scores[split]["rules"],scores[split][selected])]
    thresholds["hybrid"]=choose_threshold(data["validation"],scores["validation"]["hybrid"])
    results={}
    for split in ("validation","test","challenge"):
        rows=data[split]
        results[split]={"baseline":metrics(rows,[baseline(r["text"])["risk_level"] for r in rows]),
                        "rules":metrics(rows,[assess(r["text"])["risk_level"] for r in rows])}
        for name,threshold in thresholds.items():
            results[split][name]=metrics(rows,[level(s,*threshold) for s in scores[split][name]])
    times=[]
    for r in data["test"]:
        start=perf_counter()
        assess(r["text"])
        times.append((perf_counter()-start)*1000)
    p95=sorted(times)[math.ceil(.95*len(times))-1]
    active=results["test"]["rules"]
    gates={"high_precision":active["high_precision"]>=.9,"recall":active["recall"]>=.85,
           "category_recall":min(x["recall"] for x in active["category"].values())>=.75,
           "high_fpr":active["high_fpr"]<=.01,"macro_f1":active["macro_f1"]>=.85,"p95_engine_ms":p95<=500}
    print("PHASE2_REPORT "+json.dumps({"dataset_counts":{s:len(v) for s,v in data.items()},
        "selected_ml_for_hybrid":selected,"thresholds":thresholds,"results":results,
        "active_rules_p95_ms":p95,"active_rules_gates":gates,
        "notes":"Naive Wilson intervals assume independent messages, which synthetic campaign variants are not. Latency is engine only, not API. ML scores uncalibrated; candidates offline; no automatic promotion."},sort_keys=True))


if __name__=="__main__":
    main()
