"""Train a prespecified form-evidence challenger on the original training folds."""

from pathlib import Path
from collections import Counter
import json, sys, joblib, numpy as np
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import ExtraTreesClassifier
from learner import key, weights, objective, score
from train_replay import report_csv, metric

# Exclude scheme, URL shape, title/domain echo and page volume from the challenger.
KEEP = [0, 1, 2, 4, 5, 6, 7, 8, 10, 13, 14, 15, 17, 18, 19]


def block(r):
    dom = r["dom"]
    return (r["source"], int(dom[9]), int(dom[22] > 0), int(dom[0]))


def sample_weights(rows):
    counts = Counter((block(r), r["y"]) for r in rows)
    w = weights(rows)
    for i, r in enumerate(rows):
        cat = block(r)
        y = r["y"]
        a = counts[cat, y]
        b = counts[cat, 1 - y]
        w[i] *= (min(a, b) + 2) / (a + 2) if b else 0.15
    return w / np.mean(w)


def x(r):
    return [r["dom"][i] for i in KEEP] + r["context"]


def train(rows, algo):
    w = sample_weights(rows)
    X = [x(r) for r in rows]
    y = [r["y"] for r in rows]
    if algo == "logistic":
        model = make_pipeline(
            StandardScaler(), LogisticRegression(C=0.16, max_iter=800, random_state=494)
        )
        model.fit(X, y, logisticregression__sample_weight=w)
    else:
        model = ExtraTreesClassifier(
            n_estimators=170,
            min_samples_leaf=4,
            max_features=0.7,
            n_jobs=1,
            random_state=494,
        )
        model.fit(X, y, sample_weight=w)
    return model


def main(root):
    rows = [json.loads(l) for l in (root / "data/form_design.jsonl").open()]
    t = [r for r in rows if r["panel"].endswith("_fit")]
    e = [r for r in rows if not r["panel"].endswith("_fit")]
    assert not {r["group"] for r in t} & {r["group"] for r in e}
    assert len({r["group"] for r in rows}) == len(rows)
    choices = []
    w = sample_weights(t)
    fold = np.array([int(key("fold-r2/" + r["group"])[:8], 16) % 5 for r in t])
    y = np.array([r["y"] for r in t])
    for algo in ("logistic", "extra_trees"):
        pp = np.zeros(len(t))
        for f in range(5):
            m = train([r for i, r in enumerate(t) if fold[i] != f], algo)
            pp[fold == f] = m.predict_proba(
                [x(r) for i, r in enumerate(t) if fold[i] == f]
            )[:, 1]
        choices.append((objective(y, pp, w), algo))
    best = min(choices)[1]
    m = train(t, best)
    joblib.dump(m, root / "model/form_context.joblib", compress=3)
    (root / "results/form_freeze.json").write_text(
        json.dumps(
            dict(
                training_rows=len(t),
                oof={n: v for v, n in choices},
                chosen=best,
                threshold=0.5,
                model_sha256=__import__("hashlib")
                .sha256((root / "model/form_context.joblib").read_bytes())
                .hexdigest(),
            ),
            indent=2,
        )
    )
    prev = joblib.load(root / "model/unseen.joblib")
    out = [
        dict(
            id=r["id"],
            group=r["group"],
            pair=r.get("pair"),
            panel=r["panel"],
            y=r["y"],
            static=score(prev, dict(r, history=[0.0] * 7))["static"],
            form_challenger=float(m.predict_proba([x(r)])[0, 1]),
        )
        for r in e
    ]
    report_csv(root / "results/form_predictions.csv", out)
    report_csv(
        root / "results/form_comparison.csv",
        [
            dict(panel=p, model=k, **metric([r for r in out if r["panel"] == p], k))
            for p in sorted({r["panel"] for r in e})
            for k in ("static", "form_challenger")
        ],
    )


if __name__ == "__main__":
    main(Path(sys.argv[1]))
