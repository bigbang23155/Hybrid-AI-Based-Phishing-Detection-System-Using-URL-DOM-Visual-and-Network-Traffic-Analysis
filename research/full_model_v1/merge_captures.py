"""Merge authenticated capture folders without overwriting identities or evidence."""
import argparse,json,shutil
from pathlib import Path
from .core import write_json,sha

def merge(folders,output):
    if output.exists():raise ValueError('fresh_output_required')
    seen={};provenance=[]
    for folder in folders:
        for r in json.loads((folder/'records.json').read_text()):
            if r['id'] in seen:
                old,oldfolder=seen[r['id']]
                if old['label']!=r['label'] or old['captured_at']!=r['captured_at'] or old['artifacts']!=r['artifacts']:raise ValueError('capture_conflict')
            else:seen[r['id']]=(r,folder)
        provenance.append({'records_sha256':sha(folder/'records.json'),'policy':json.loads((folder/'policy.json').read_text())})
    output.mkdir(parents=True)
    for rid,(r,folder) in seen.items():shutil.copytree(folder/rid,output/rid)
    write_json(output/'records.json',[r for r,f in seen.values()]);write_json(output/'acquisition_provenance.json',provenance)
    return len(seen)
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--input',type=Path,nargs='+',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(merge(a.input,a.output))
