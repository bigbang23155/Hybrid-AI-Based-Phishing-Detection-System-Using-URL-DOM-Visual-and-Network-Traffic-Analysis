"""Apply the previous development decision to the new panel from the original captures."""

from subjects import B, P, read
import json
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from predict_login import load, score_image
from model import centered


def one(row):
    f = P / "prior_scores" / (row["id"] + ".json")
    if f.exists():
        return
    old = float(
        bundle["baseline"]["external_visual"].predict_proba([row["global_pixels"]])[
            0, 1
        ]
    )
    if old < 0.4:
        result = dict(visual_candidate=centered(old, 0.4), reason="already_negative")
    else:
        filename = imgs[row["id"]]
        result = score_image(filename.read_bytes(), bundle, row["url"], True)
    f.write_text(
        json.dumps(
            dict(
                id=row["id"], margin=result["visual_candidate"], reason=result["reason"]
            )
        )
    )


if __name__ == "__main__":
    bundle = load(B / "bundle")
    imgs = {
        f.stem[:22]: f
        for m in ("fresh", "fresh2", "fresh3", "fresh4")
        for f in (P / m / "png").glob("*.png")
    }
    (P / "prior_scores").mkdir(exist_ok=True)
    with ProcessPoolExecutor(4) as pool:
        list(
            pool.map(
                one,
                [r for r in read(P / "cohort.jsonl") if r["panel"] == "new"],
                chunksize=1,
            )
        )
