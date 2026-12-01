"""Download the four named publisher train shards at a pinned revision."""

import argparse
import hashlib
import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import requests

from research.submission_v3.challenge import REVISION

NAMES = (
    "train-003.parquet",
    "train-014.parquet",
    "train-041.parquet",
    "train-046.parquet",
)
BASE = (
    "https://huggingface.co/datasets/phreshphish/phreshphish/resolve/"
    + REVISION
    + "/data/"
)


def fetch(directory):
    directory.mkdir(parents=True, exist_ok=True)
    inventory = requests.get(
        "https://huggingface.co/api/datasets/phreshphish/phreshphish/tree/"
        + REVISION
        + "/data",
        params={"limit": 100},
        timeout=45,
    )
    inventory.raise_for_status()
    required = {
        Path(x["path"]).name: x
        for x in inventory.json()
        if Path(x["path"]).name in NAMES
    }
    if set(required) != set(NAMES):
        raise ValueError("incomplete inventory")

    def one(name):
        entry = required[name]
        path = directory / name
        if not path.exists():
            temp = path.with_suffix(".part")
            with (
                requests.get(BASE + name, timeout=100, stream=True) as response,
                temp.open("wb") as out,
            ):
                response.raise_for_status()
                for block in response.iter_content(1 << 20):
                    out.write(block)
            with temp.open("rb") as inp:
                if (
                    hashlib.file_digest(inp, "sha256").hexdigest()
                    != entry["lfs"]["oid"]
                ):
                    raise ValueError(name)
            temp.rename(path)
        with path.open("rb") as inp:
            checksum = hashlib.file_digest(inp, "sha256").hexdigest()
        if checksum != entry["lfs"]["oid"] or path.stat().st_size != entry["size"]:
            raise ValueError(name)
        return {"name": name, "bytes": path.stat().st_size, "sha256": checksum}

    with ThreadPoolExecutor(4) as pool:
        receipts = list(pool.map(one, NAMES))
    (directory / "inventory.json").write_text(json.dumps(receipts, indent=2))


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("directory", type=Path)
    fetch(p.parse_args().directory)
