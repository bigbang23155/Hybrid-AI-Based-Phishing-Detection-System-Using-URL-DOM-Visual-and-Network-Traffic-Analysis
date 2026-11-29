"""Prepare a source cohort, optionally adding validated manual rows to train only."""
import argparse,copy,json
from pathlib import Path
from .intake import public_records
from .split import grouped_split,historical_matches
from .core import write_json

def run(captures,root,output,manual_path=None):
    rows=public_records(captures);forced,audit=historical_matches(rows,root)
    if manual_path:
        manual=[json.loads(x) for x in manual_path.read_text().splitlines()]
        manual=[x for x in manual if x['partition']=='train']
        for r in manual:r['historical_group']=r['group']
        rows+=manual;forced+=[r['id'] for r in manual]
    receipt=grouped_split(rows,output,force_train_ids=forced)
    write_json(output/'historical_overlap.json',audit)
    return receipt
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--captures',type=Path,required=True);p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--output',type=Path,required=True);p.add_argument('--manual-records',type=Path);a=p.parse_args()
    print(json.dumps(run(a.captures,a.root,a.output,a.manual_records)))
