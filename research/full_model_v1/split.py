"""Domain/content components; locked holdout is written separately, never evaluated."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import numpy as np
from sklearn.model_selection import StratifiedGroupKFold
from .core import SEED,write_json

def assign_groups(rows):
    parent=list(range(len(rows)))
    def find(i):
        while parent[i]!=i:parent[i]=parent[parent[i]];i=parent[i]
        return i
    def union(i,j):parent[find(i)]=find(j)
    keys={}
    for i,r in enumerate(rows):
        for kind in ('domain','submitted_domain','html_sha256','image_sha256','template_sha256','historical_group'):
            value=r.get(kind)
            if not value:continue
            key=('domain' if kind=='submitted_domain' else kind,value)
            if key in keys:union(i,keys[key])
            else:keys[key]=i
    components={}
    for i,r in enumerate(rows):components.setdefault(find(i),[]).append(r)
    for component in components.values():
        group=hashlib.sha256('\n'.join(sorted(r['id'] for r in component)).encode()).hexdigest()
        for r in component:r['group']=group
    return components

def grouped_split(rows,output,*,force_train_ids=()):
    if output.exists():raise ValueError('fresh_output_required')
    if len(rows)<12 or min(Counter(r['label'] for r in rows).values())<6:raise ValueError('insufficient_rows_for_grouped_holdout')
    components=assign_groups(rows)
    y=np.array([r['label'] for r in rows]);g=np.array([r['group'] for r in rows]);x=np.zeros(len(rows))
    forced={r['group'] for r in rows if r['id'] in force_train_ids}
    # First fold is fixed before any fitting. Exposure-linked groups remain train.
    folds=list(StratifiedGroupKFold(4,shuffle=True,random_state=SEED).split(x,y,g))
    test={i for i in folds[0][1] if g[i] not in forced}
    val={i for i in folds[1][1] if g[i] not in forced}
    for i,r in enumerate(rows):r['partition']='test' if i in test else 'validation' if i in val else 'train'
    for part in ('train','validation','test'):
        if {r['label'] for r in rows if r['partition']==part}!={0,1}:raise ValueError('grouped_split_has_one_class_partition')
    output.mkdir(parents=True);holdout=output/'locked_test';holdout.mkdir(mode=0o700)
    for name,subset in [('development.jsonl',[r for r in rows if r['partition']!='test']),('locked_test/test.jsonl',[r for r in rows if r['partition']=='test'])]:
        (output/name).write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in subset))
    manifest=[{k:r.get(k) for k in ('id','group','partition','label','label_source','html_sha256','image_sha256')} for r in rows]
    write_json(output/'partition_manifest.json',manifest)
    receipt={'seed':SEED,'counts':{p:dict(Counter(str(r['label']) for r in rows if r['partition']==p)) for p in ('train','validation','test')},
             'groups':len(components),'test_evaluations':0,'independence':'domain/exact-content grouped; campaign independence unestablished',
             'test_sha256':hashlib.sha256((holdout/'test.jsonl').read_bytes()).hexdigest()}
    write_json(output/'split_receipt.json',receipt);return receipt

def historical_matches(rows,root):
    """Use exposure identifiers only; never load historical test features."""
    import gzip
    domains=set();htmls=set();used=[]
    candidates=[root/'results/assignment03/holdout_v1/partition_manifest.jsonl.gz']
    candidates+=list((root/'research/robustness_v1/evidence').glob('history*/historical_exposure_registry.jsonl*'))
    for path in candidates:
        opener=gzip.open if path.suffix=='.gz' else open
        with opener(path,'rt') as f:
            for line in f:
                r=json.loads(line)
                if r.get('registered_domain_sha256'):domains.add(r['registered_domain_sha256'])
                if r.get('html_sha256'):htmls.add(r['html_sha256'])
        used.append({'path':str(path.relative_to(root)),'sha256':hashlib.sha256(path.read_bytes()).hexdigest()})
    ids=[]
    for r in rows:
        if (r.get('html_sha256') in htmls or any(hashlib.sha256(r.get(k,'').encode()).hexdigest() in domains for k in ('domain','submitted_domain'))):ids.append(r['id'])
    return ids,{'sources':used,'matched_rows':len(ids),'scope':'available historical identifiers; unknown campaigns remain unknown'}
