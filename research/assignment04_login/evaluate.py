from pathlib import Path
import argparse, csv, json
import numpy as np, joblib
from scipy.optimize import linear_sum_assignment
from model import vector, scores, apply, fit, centered, gate_row


def read(path):
    data = [json.loads(l) for l in (path / "design.jsonl").open()]
    with np.load(path / "embeddings.npz", allow_pickle=False) as z:
        assert list(z["ids"]) == [r["id"] for r in data]
        for r, v in zip(data, z["matrix"]):
            r["embedding"] = v
    return data


def write(path, rows):
    with path.open("w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def outcomes(rs, arm):
    yy = np.array([r["y"] for r in rs])
    pos = np.array([r[arm] >= 0 for r in rs], bool)
    old = np.array([r["frozen"] >= 0 for r in rs], bool)
    fp = int(sum((yy == 0) & pos))
    fn = int(sum((yy == 1) & ~pos))
    return dict(
        normal=int(sum(yy == 0)),
        phishing=int(sum(yy == 1)),
        fp=fp,
        fn=fn,
        benign_saved=int(sum((yy == 0) & old & ~pos)),
        phish_lost=int(sum((yy == 1) & old & ~pos)),
    )


def pair(rows):
    ps = []
    for src in sorted({r["source"] for r in rows}):
        a, b = ([r for r in rows if r["source"] == src and r["y"] == i] for i in (0, 1))
        if not a or not b:
            continue
        va, vb = (np.array([r["pixels"][:96] for r in g]) for g in (a, b))
        grid = np.sqrt(np.mean((va[:, None, 48:] - vb[None, :, 48:]) ** 2, axis=2))
        hist = np.abs(va[:, None, :48] - vb[None, :, :48]).sum(axis=2) / 6
        valid = (grid <= 0.22) & (hist <= 0.62)
        cost = (grid / 0.22 + hist / 0.62) / 2
        k = min(len(a), len(b)) + 2
        ii, jj = linear_sum_assignment(
            np.hstack([np.where(valid, cost, 3 * k), np.full((len(a), len(a)), k)])
        )
        for i, j in zip(ii, jj):
            if j < len(b) and valid[i, j]:
                ps.append(
                    dict(
                        source=src,
                        normal=a[i]["id"],
                        phish=b[j]["id"],
                        grid=float(grid[i, j]),
                        color=float(hist[i, j]),
                    )
                )
    return ps


def main(path, out):
    out.mkdir(exist_ok=True, parents=True)
    data = read(path)
    train = [r for r in data if r["split"] == "fit"]
    models, grid = fit(train)
    write(out / "oof_search.csv", grid)
    joblib.dump(models, out / "heads.joblib", compress=3)
    predicted = {}
    for r in data:
        predicted[r["id"]] = dict(
            id=r["id"],
            group=r["group"],
            source=r["source"],
            split=r["split"],
            pair=r["pair"],
            y=r["y"],
            login_gate=r["gate"],
            old_probability=r["frozen"],
            frozen=centered(r["frozen"], 0.40),
        )
    for k, m in models.items():
        x = np.asarray([vector(r, m["family"]) for r in data], float)
        vs = scores(m["model"], m["family"], x)
        for r, v in zip(data, vs):
            predicted[r["id"]][k] = apply(gate_row(r, m["family"]), v, m["cut"])
    arms = ["frozen", *models]
    outcomes_table = []
    pair_table = []

    def report(tag, rs):
        for arm in arms:
            outcomes_table.append(dict(panel=tag, policy=arm, **outcomes(rs, arm)))

    for split in ["original", "fresh", "LNU", "project"]:
        items = [predicted[r["id"]] for r in data if r["split"] == split]
        report(split, items)
        if split in ["fresh", "original"]:
            for src in sorted({r["source"] for r in items}):
                report(split + "_" + src, [r for r in items if r["source"] == src])
    pairs = pair([r for r in data if r["split"] == "fresh"])
    if pairs:
        report(
            "fresh_matched",
            [predicted[p[k]] for p in pairs for k in ("normal", "phish")],
        )
        write(out / "new_pairs.csv", pairs)
    for a in arms:
        for panel, rs in [
            (
                "fresh_matched",
                [(predicted[p["normal"]], predicted[p["phish"]]) for p in pairs],
            ),
            (
                "original",
                [
                    (
                        next(
                            r
                            for r in predicted.values()
                            if r["pair"] == k and r["y"] == 0
                        ),
                        next(
                            r
                            for r in predicted.values()
                            if r["pair"] == k and r["y"] == 1
                        ),
                    )
                    for k in range(1, 8)
                ],
            ),
        ]:
            pair_table.append(
                dict(
                    panel=panel,
                    policy=a,
                    n=len(rs),
                    both_correct=sum(l[a] < 0 <= b[a] for l, b in rs),
                    phish_ranks_higher=sum(l[a] < b[a] for l, b in rs),
                )
            )
    write(out / "predictions.csv", list(predicted.values()))
    write(out / "metrics.csv", outcomes_table)
    write(out / "pair_metrics.csv", pair_table)
    selection = {
        k: {i: v for i, v in m.items() if i != "model"} for k, m in models.items()
    }
    (out / "selection.json").write_text(json.dumps(selection, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("data", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    main(a.data, a.output)
