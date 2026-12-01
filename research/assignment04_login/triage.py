"""Bound erroneous automatic alerts and quantify the cases requiring independent evidence."""

from pathlib import Path
import numpy as np, json, joblib, sys, hashlib
from model import splits
from evaluate import read, write
from refine import train, predict, corrected


def disposition(margin, witness, gate, upper):
    if margin < 0:
        return "normal"
    if gate and witness >= upper:
        return "phishing"
    return "needs_more_evidence"


def fit_upper(rs, name):
    folds = splits(rs)
    oof = np.zeros(len(rs))
    for t, v in folds:
        oof[v] = predict(train([rs[i] for i in t], name), [rs[i] for i in v], name)
    req = []
    for source in sorted({r["source"] for r in rs}):
        normals = [i for i, r in enumerate(rs) if r["source"] == source and r["y"] == 0]
        eligible = [
            i for i in normals if rs[i]["frozen"] >= 0.4 and rs[i]["binding"]["gate"]
        ]
        budget = int(0.05 * len(normals))
        ordered = sorted((oof[i] for i in eligible), reverse=True)
        if len(ordered) > budget:
            req.append(float(np.nextafter(ordered[budget], np.inf)))
    return max([0.5, *req])


def measure(rows, model, upper):
    risk = predict(model["model"], rows, model["family"])
    result = []
    for r, v in zip(rows, risk):
        margin = corrected(r, v, model["cuts"], model["family"])
        d = disposition(margin, v, r["binding"]["gate"], upper)
        result.append(
            dict(
                case=r["id"],
                split=r.get("split", "confirmation"),
                y=r["y"],
                disposition=d,
                witness=float(v),
            )
        )
    return result


def table(pred):
    out = []
    for split in sorted({r["split"] for r in pred}):
        for y in (0, 1):
            group = [r for r in pred if r["y"] == y and r["split"] == split]
            out.append(
                dict(
                    panel=split,
                    label=y,
                    n=len(group),
                    auto_normal=sum(r["disposition"] == "normal" for r in group),
                    auto_phishing=sum(r["disposition"] == "phishing" for r in group),
                    needs_more_evidence=sum(
                        r["disposition"] == "needs_more_evidence" for r in group
                    ),
                )
            )
    return out


def build(src, dest):
    data = read(src)
    bs = json.loads((src / "binding.json").read_text())
    for r in data:
        r["binding"] = bs[r["id"]]
    model = joblib.load(src / "highres_heads.joblib")["origin_detail"]
    upper = fit_upper([r for r in data if r["split"] == "fit"], model["family"])
    (dest / "triage_policy.json").write_text(
        json.dumps(
            dict(
                upper=upper,
                method="Bound automatic positive alerts to 5% of training normals per source in out-of-fold predictions.",
                binary_model_hash=hashlib.sha256(
                    (src / "highres_heads.joblib").read_bytes()
                ).hexdigest(),
            ),
            indent=2,
        )
    )
    pred = measure([r for r in data if r["split"] != "fit"], model, upper)
    write(dest / "triage_predictions.csv", pred)
    write(dest / "triage_metrics.csv", table(pred))


if __name__ == "__main__":
    build(Path(sys.argv[1]), Path(sys.argv[2]))
