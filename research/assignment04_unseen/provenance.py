"""Write content fingerprints for public inputs and identify scopes actually evaluated."""

from pathlib import Path
import hashlib, json
from subjects import R, P, B, read


def fingerprint(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    root = R / "release"
    results = root / "results"
    results.mkdir(exist_ok=True, parents=True)
    d = dict(
        project_code="61a453e51c5482ed76a7f2d440276c6379ae9bcf",
        previous_bundle=fingerprint(next((R / "previous").glob("*.zip"))),
        sources={
            "Phish360": "https://web.cs.hacettepe.edu.tr/~selman/phish360-dataset/",
            "Phishpedia": "https://github.com/lindsey98/Phishpedia",
            "CommonCrawl": "https://index.commoncrawl.org/",
            "Wayback": "https://archive.org/help/wayback_api.php",
        },
        source_files={
            k: fingerprint(P / k)
            for k in [
                "ben.parquet",
                "ph.parquet",
                "CC-MAIN-2018-05.idx",
                "CC-MAIN-2018-51.idx",
            ]
        },
        archive_windows={
            m: dict(
                completed=len(list((P / m).glob("window_*.jsonl"))),
                candidates=len(read(P / m / "phishpedia.jsonl")),
            )
            for m in ("fit", "confirm", "fresh", "fresh2", "fresh3", "fresh4")
        },
        official_test_accessed=False,
    )
    (results / "source_manifest.json").write_text(json.dumps(d, indent=2))


if __name__ == "__main__":
    main()
