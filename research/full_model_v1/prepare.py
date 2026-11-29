"""Prepare a source cohort, optionally adding validated manual rows to train only."""
import argparse,copy,json
from pathlib import Path
from .intake import public_records
from .split import grouped_split,historical_matches,assign_groups
from .core import write_json

def run(captures,root,output,manual_path=None,*,development_only=False):
    rows=public_records(captures);forced,audit=historical_matches(rows,root)
    if manual_path:
        manual=[json.loads(x) for x in manual_path.read_text().splitlines()]
        manual=[x for x in manual if x['partition']=='train']
        for r in manual:r['historical_group']=r['group']
        rows+=manual;forced+=[r['id'] for r in manual]
    if development_only:
        if output.exists():raise ValueError('fresh_output_required')
        components=assign_groups(rows)
        for r in rows:r['partition']='train'
        output.mkdir(parents=True)
        (output/'development.jsonl').write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in rows))
        write_json(output/'partition_manifest.json',[{k:r.get(k) for k in ('id','group','partition','label','label_source')} for r in rows])
        receipt={'mode':'development_pilot_only','rows':len(rows),'groups':len(components),'test_evaluations':0,
                 'new_independent_test':'not_created','reason':'Explicit development-only run; no independent holdout claim.',
                 'positive_domain_count':len({r['domain'] for r in rows if r['label']==1 and r['label_source']!='single-human-assisted-pilot-v1'})}
        write_json(output/'split_receipt.json',receipt)
    else:receipt=grouped_split(rows,output,force_train_ids=forced)
    write_json(output/'historical_overlap.json',audit)
    return receipt
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--captures',type=Path,required=True);p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--output',type=Path,required=True);p.add_argument('--manual-records',type=Path);p.add_argument('--development-only',action='store_true');a=p.parse_args()
    print(json.dumps(run(a.captures,a.root,a.output,a.manual_records,development_only=a.development_only)))
