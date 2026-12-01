"""Read previously acquired, development-only same-scan capture bundles."""

from pathlib import Path
from zipfile import ZipFile
import io, json, hashlib, gzip
import joblib, numpy as np
from subjects import P, B, R, rank_keys, ranked, key
from evidence import surface, glimpse
from research.urlscan_v1.secure_store import unseal
from research.full_model_v2.features import visual_features, FEATURES
from research.multimodal_dev.predict import record
from research.multimodal_dev.model import matrix
from research.multimodal_dev.public_fit import SPECS


def signed(p, cut):
    return (p - cut) / (1 - cut if p >= cut else cut)


def four_score(folder, heads):
    has_visual = (folder / "screenshot.png").is_file()
    if has_visual:
        row = record(None, capture=folder)
    else:
        from research.full_model_v2.features import http_features, url_features, vector
        from research.multimodal_dev.features import traffic

        scan = json.loads((folder / "result.json").read_bytes())
        if folder.name != scan["task"]["uuid"]:
            raise ValueError("Capture ID mismatch")
        row = record(scan["page"]["url"], (folder / "dom.html").read_text("utf-8-sig"))
        row["features"]["url"] = vector("url", url_features(scan["task"]["url"]))
        row["features"]["http"] = vector("http", http_features(scan))
        row["net"] = traffic(scan)
    specs = {
        "static_context": "extended",
        **{k: SPECS[k][0] for k in ("dom", "joint", "http20", "http54", "http54_tree")},
    }
    c = {
        k: float(heads[k].predict_proba(matrix([row], rep))[0, 1])
        for k, rep in specs.items()
    }
    http = np.mean([c[k] for k in ("http20", "http54", "http54_tree")])
    stat = 0.25 * c["static_context"] + 0.75 * (
        0.4 * c["joint"] + 0.4 * http + 0.2 * c["dom"]
    )
    if not has_visual:
        return float(signed(stat, 0.45)), float(http)
    visual = float(
        heads["external_visual"].predict_proba([row["features"]["visual"]])[0, 1]
    )
    return float(0.85 * signed(stat, 0.45) + 0.15 * signed(visual, 0.4)), float(http)


def main():
    heads = joblib.load(B / "bundle/frozen_heads.joblib")
    ranks = rank_keys()
    out = []
    statuses = {}
    domains = set()
    pem = (R.parent / "acquisition/private_key.pem").read_bytes()
    with ZipFile(next((R.parent / "a04_checked_input").glob("*.zip"))) as z:
        for label in ("first_native", "second_native", "benign_native"):
            with ZipFile(
                io.BytesIO(unseal(z.read(label + "/evidence.enc"), pem))
            ) as inner:
                for row in map(
                    json.loads, z.read(label + "/records.jsonl").splitlines()
                ):
                    if row["partition"] != "validation":
                        continue
                    i = row["id"]
                    folder = P / "native" / i
                    folder.mkdir(exist_ok=True, parents=True)
                    try:
                        for name, k in [
                            ("dom.html", "html_sha256"),
                            ("screenshot.png", "image_sha256"),
                            ("result.json", "result_sha256"),
                        ]:
                            data = inner.read(i + "/" + name)
                            assert hashlib.sha256(data).hexdigest() == row[k]
                            (folder / name).write_bytes(data)
                        url = json.loads((folder / "result.json").read_bytes())["page"][
                            "url"
                        ]
                        v = surface((folder / "dom.html").read_text("utf-8-sig"), url)
                        full, http = four_score(folder, heads)
                        rk = ranked(v["domain"], ranks)
                        if v["login"] and not rk:
                            img = (folder / "screenshot.png").read_bytes()
                            v["visual"] = glimpse(img)[0]
                            pix = visual_features(img)
                            v["global_pixels"] = [pix[k] for k in FEATURES["visual"]]
                            domains.add(v["domain"])
                        v.update(
                            id=key("native-diagnostic/" + i)[:22],
                            panel="http_replay",
                            y=int(row["label"]),
                            source=label,
                            ranked=rk,
                            full=full,
                            http=http,
                            label_source=row["label_source"],
                        )
                        out.append(v)
                        statuses["ok"] = statuses.get("ok", 0) + 1
                    except (ValueError, KeyError, UnicodeError, OSError) as e:
                        statuses[type(e).__name__] = (
                            statuses.get(type(e).__name__, 0) + 1
                        )
    (P / "native.jsonl").write_text("".join(json.dumps(r) + "\n" for r in out))
    (P / "native_domains.txt").write_text("\n".join(sorted(domains)))
    print(
        statuses,
        "eligible",
        sum(r["login"] and not r["ranked"] for r in out),
        "total",
        len(out),
        flush=True,
    )


if __name__ == "__main__":
    main()
