"""Verify normal CLI replay on real paired evidence and four-modality captures."""

import json, gzip, tempfile, csv, subprocess, sys
from pathlib import Path
from subjects import R, P, read, key


def main():
    expected = {
        r["id"]: r
        for r in csv.DictReader(
            (R / "release/results/predictions.csv").open(encoding="utf-8-sig")
        )
    }
    raw = {
        v["image"][:22]: (m, v)
        for m in ("fresh", "fresh2", "fresh3", "fresh4")
        for v in read(P / m / "phishpedia.jsonl")
    }
    uu = [r for r in read(P / "cohort.jsonl") if r["panel"] == "new"]
    chosen = [
        next(r for r in uu if expected[r["id"]]["history_state"] == s)
        for s in ("record", "no_root_hit", "incomplete", "parent_only")
    ]

    def invoke(*args):
        return json.loads(
            subprocess.check_output(
                [
                    sys.executable,
                    str(Path(__file__).with_name("infer.py")),
                    "--root",
                    str(R / "release"),
                    *map(str, args),
                ]
            )
        )

    receipts = []
    with tempfile.TemporaryDirectory() as j:
        h = Path(j) / "page.html"
        for r in chosen:
            i = r["id"]
            mode, rec = raw[i]
            folder = P / mode
            sha = rec["image"]
            png = folder / "png" / (sha + ".png")
            h.write_bytes(gzip.decompress((folder / (sha + ".html.gz")).read_bytes()))
            rez = invoke(
                "--screenshot",
                png,
                "--url",
                r["url"],
                "--html",
                h,
                "--as-of",
                "20190101000000",
                "--history-dir",
                P / "history",
            )
            assert abs(rez["score"] - float(expected[i]["selected"])) < 1e-10
            pix = invoke("--screenshot", png)
            assert abs(pix["score"] - float(expected[i]["two_views"])) < 1e-10
            receipts.append(
                dict(
                    id=i,
                    route=rez["route"],
                    screenshot_route=pix["route"],
                    history_state=rez["history_state"],
                    agreement=True,
                )
            )
    for folder in sorted((P / "native").iterdir()):
        i = key("native-diagnostic/" + folder.name)[:22]
        ex = expected.get(i)
        if not ex or ex["eligible"] != "True":
            continue
        rez = invoke(
            "--capture",
            folder,
            "--history-dir",
            P / "history",
            "--as-of",
            "20190101000000",
        )
        assert abs(rez["score"] - float(ex["frozen_four"])) < 1e-10
        receipts.append(
            dict(
                id=i,
                route=rez["route"],
                agreement=True,
                requires_evidence=rez["requires_evidence"],
            )
        )
    (R / "release/results/raw_replay_check.json").write_text(
        json.dumps(receipts, indent=2)
    )


if __name__ == "__main__":
    main()
