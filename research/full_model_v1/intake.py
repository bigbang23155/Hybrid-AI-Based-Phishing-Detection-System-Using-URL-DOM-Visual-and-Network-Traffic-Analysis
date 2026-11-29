"""Bind private manual decisions and aligned public scan artifacts to the core schema."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
from pathlib import Path
from phishing_url.features import extract_features
from phishing_url.dom_features import extract_dom_features
from phishing_url.url_cleaning import registered_domain
from research.assignment04_v1 import visual
from research.multimodal_v1 import network_http
from research.manual_review_v1.train_pilot import validate,read_csv
from .core import SCHEMA,FEATURES,write_json,sha

def blank():return {m:[None]*len(n) for m,n in FEATURES.items()}
def vector(m,d):return [d.get(n) for n in FEATURES[m]]
def manual(root,reviews,snapshots):
    with gzip.open(root/'results/assignment03/holdout_v1/partition_manifest.jsonl.gz','rt') as f:
        manifest={r['sample_id']:{k:r[k] for k in ('partition','final_group')} for r in map(json.loads,f)}
    queue={r['review_id']:r for r in map(json.loads,(root/'research/robustness_v1/evidence/intake/review_queue_blinded.jsonl').read_text().splitlines())}
    public={r['review_id']:r for r in read_csv(root/'research/manual_review_v1/batch_v1.csv')}
    rows=read_csv(reviews);selected={r['review_id'] for r in validate(rows,public,queue,manifest,snapshots)}
    result=[]
    for r in rows:
        url=r['url_defanged'].replace('hxxps://','https://',1).replace('hxxp://','http://',1)
        features=blank();features['url']=vector('url',extract_features(url));features['dom']=vector('dom',extract_dom_features((snapshots/r['snapshot_file']).read_text(),url))
        result.append({'schema':SCHEMA,'id':r['review_id'],'group':r['original_group'],'historical_group':r['original_group'],
            'partition':'train' if r['review_id'] in selected else 'held',
            'label':int(r['pilot_label']) if r['review_id'] in selected else None,
            'label_source':'single-human-assisted-pilot-v1','features':features,
            'domain':registered_domain(url),'html_sha256':r['html_sha256'],
            'provenance':{'reviews_sha256':sha(reviews),'captured_at':None,'historical_partition':'validation'},
            'missing_reasons':{'visual':'no_aligned_original_screenshot','http':'no_original_http_capture'}})
    return result

def public_records(folder):
    captures=json.loads((folder/'records.json').read_text());rows=[]
    for c in captures:
        data={}
        for kind,a in c['artifacts'].items():
            p=folder/c['id']/a['file']
            if not p.resolve().is_relative_to(folder.resolve()) or p.is_symlink() or sha(p)!=a['sha256'] or p.stat().st_size!=a['bytes']:raise ValueError('artifact_integrity')
            data[kind]=p.read_bytes()
        j=json.loads(data['result']);task=j['task']
        if task['uuid']!=c['id'] or task['time']!=c['captured_at'] or task['url']!=c['url'] or task['visibility']!='public':raise ValueError('unaligned_capture')
        from .acquire import source_label
        expected_source='urlscan_phishing_verdict' if c['label']==1 else 'official_root_assumed_benign'
        if c['label_source']!=expected_source or source_label(j,c['label'],registered_domain(c['final_url']))!=c['label']:raise ValueError('unsupported_source_label')
        features=blank();features['url']=vector('url',extract_features(c['url']))
        missing={}
        for kind,name in [('dom','dom'),('screenshot','visual')]:
            if kind not in data:missing[name]='artifact_not_supplied';continue
            try:
                features[name]=vector(name,extract_dom_features(data[kind].decode('utf-8-sig'),c['final_url']) if name=='dom' else visual.extract(data[kind])['values'])
            except (ValueError,UnicodeError,OSError):missing[name]='feature_extraction_failed_or_limit'
        features['http']=vector('http',network_http.extract(j)['values'])
        rows.append({'schema':SCHEMA,'id':c['id'],'group':'pending','partition':'train','label':c['label'],
            'label_source':c['label_source'],'features':features,'missing_reasons':missing,'domain':registered_domain(c['final_url']),
            'submitted_domain':registered_domain(c['url']),
            'html_sha256':hashlib.sha256(data['dom']).hexdigest() if 'dom' in data else None,
            'template_sha256':__import__('research.urlscan_v1.similarity',fromlist=['dom_signature']).dom_signature(data['dom'])['canonical_sha256'] if 'dom' in data else None,
            'image_sha256':hashlib.sha256(data['screenshot']).hexdigest() if 'screenshot' in data else None,
            'provenance':{'captured_at':c['captured_at'],'capture_sha256':sha(folder/c['id']/'capture.json'),'human_reviewed':False}})
    return rows

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--reviews',type=Path);p.add_argument('--snapshots',type=Path);p.add_argument('--public-captures',type=Path);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    rows=public_records(a.public_captures) if a.public_captures else manual(a.root,a.reviews,a.snapshots)
    with a.output.open('x') as f:
        for r in rows:f.write(json.dumps(r,allow_nan=False)+'\n')
