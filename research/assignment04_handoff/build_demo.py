"""Build the self-contained course demo from saved validation decisions."""
import argparse
import json
from pathlib import Path

def build(records, template, output):
    rows = json.loads(records.read_text())
    if len({r["case"] for r in rows}) != len(rows):
        raise ValueError("Case IDs must be unique")
    html = template.read_text().replace("__ROWS__", json.dumps(rows).replace("<", "\\u003c"))
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(html)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cases", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    build(args.cases, Path(__file__).with_name("demo.template.html"), args.output)
