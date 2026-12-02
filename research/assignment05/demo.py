"""Build the offline case viewer from the final prediction ledger."""
import argparse
import csv
import json
from pathlib import Path


def build(ledger, out):
    cases = {}
    with ledger.open() as f:
        for row in csv.DictReader(f):
            case = cases.setdefault(row['case'], {k:row[k] for k in ('dataset','label','source','form','tags','pattern')})
            case.setdefault('models', {})[row['model']] = [
                row['route'], float(row['score']) if row['score'] else None,
                float(row['threshold']), int(float(row['decision'])) if row['decision'] else None]
    template = Path(__file__).with_name('demo.template.html').read_text()
    out.write_text(template.replace('__CASES__',json.dumps(cases,separators=(',',':')).replace('<','\\u003c')))


if __name__ == '__main__':
    p=argparse.ArgumentParser()
    p.add_argument('ledger',type=Path)
    p.add_argument('out',type=Path)
    args=p.parse_args()
    build(args.ledger,args.out)
