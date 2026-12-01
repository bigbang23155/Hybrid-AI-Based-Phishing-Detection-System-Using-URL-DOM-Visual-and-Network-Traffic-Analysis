"""Isolated provisional fitting on reviewed historical validation snapshots.

This deliberately does not import two-human adjudications, alter frozen artifacts,
evaluate validation/test, predict held reviews, or claim generalization.
"""
import argparse
import csv
import gzip
import hashlib
import importlib.metadata
import json
from pathlib import Path
from datetime import datetime, timezone
from collections import Counter

import joblib
import numpy as np
from phishing_url.features import extract_features, FEATURE_NAMES
from phishing_url.dom_features import extract_dom_features, DOM_FEATURE_NAMES
from phishing_url.modality_contract import make_unfitted_model

POLICY='single-human-assisted-pilot-v1'

def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def read_csv(path):
    with path.open(encoding='utf-8-sig',newline='') as f:return list(csv.DictReader(f))

def validate(rows, public, queue, manifest, snapshots):
    if not rows or len({r['review_id'] for r in rows})!=len(rows):raise ValueError('duplicate/empty batch')
    if {r['review_id'] for r in rows}!=set(public):raise ValueError('batch membership changed')
    seen={};selected=[]
    for r in sorted(rows,key=lambda x:x['review_id']):
        rid=r['review_id']
        if any(r.get(k)!=v for k,v in public[rid].items()):raise ValueError('public/private decision mismatch')
        if r['policy_version']!=POLICY or r['formal_training_eligible']!='false':raise ValueError('wrong policy')
        if r['human_label'] not in ('0','1','uncertain') or r['assistant_recommended_label'] not in ('0','1','uncertain'):
            raise ValueError('invalid label')
        q=queue[rid];m=manifest[q['sample_id']]
        if r['sample_id']!=q['sample_id'] or r['html_sha256']!=q['html_sha256']:raise ValueError('source binding')
        if m['partition']!='validation' or r['original_partition']!='validation':raise ValueError('only historical validation audit permitted')
        if r['original_group']!=m['final_group']:raise ValueError('group binding')
        if r['snapshot_file']!=rid+'.html.txt' or sha(snapshots/r['snapshot_file'])!=q['html_sha256']:
            raise ValueError('snapshot integrity')
        note=snapshots/(rid+'.txt')
        if sha(note)!=r['reading_note_sha256']:raise ValueError('note integrity')
        if '\nURL: '+r['url_defanged']+'\n' not in note.read_text():raise ValueError('URL binding')
        eligible=r['human_label'] in ('0','1') and r['human_label']==r['assistant_recommended_label'] and not r['hold_reason']
        if r['pilot_training_eligible']!=str(eligible).lower():raise ValueError('eligibility mismatch')
        if not eligible:
            if r['pilot_label'] or r['pilot_fit_included']!='false':raise ValueError('held row entered training')
            continue
        if r['pilot_label']!=r['human_label']:raise ValueError('label overwritten')
        duplicate=seen.get(r['html_sha256'])
        if duplicate:
            if duplicate['pilot_label']!=r['pilot_label']:raise ValueError('duplicate label conflict')
            if r['pilot_fit_included']!='false' or r['duplicate_of_review_id']!=duplicate['review_id']:raise ValueError('dedup mismatch')
        else:
            if r['pilot_fit_included']!='true' or r['duplicate_of_review_id']:raise ValueError('dedup mismatch')
            selected.append(r);seen[r['html_sha256']]=r
    if {r['pilot_label'] for r in selected}!={'0','1'}:raise ValueError('both classes required')
    return selected

def run(root, reviews, snapshots, output):
    if output.exists():raise FileExistsError('fresh output required')
    # Reading partition metadata is permitted; no test HTML/features/labels enter fitting.
    with gzip.open(root/'results/assignment03/holdout_v1/partition_manifest.jsonl.gz','rt') as f:
        manifest={r['sample_id']:{k:r[k] for k in ('partition','final_group')} for r in map(json.loads,f)}
    queue={r['review_id']:r for r in map(json.loads,(root/'research/robustness_v1/evidence/intake/review_queue_blinded.jsonl').read_text().splitlines())}
    public_path=root/'research/manual_review_v1/batch_v1.csv'
    public={r['review_id']:r for r in read_csv(public_path)}
    rows=read_csv(reviews);selected=validate(rows,public,queue,manifest,snapshots)
    lock=json.loads((root/'config/assignment03_final_evaluation_v1.json').read_text())['file_sha256']
    for p,h in lock.items():
        if sha(root/p)!=h:raise ValueError('frozen file changed')
    protocol=json.loads((root/'config/assignment03_modeling_protocol_v1.json').read_text())
    seed=protocol['primary_model_seed'];u=[];d=[]
    for r in selected:
        url=r['url_defanged'].replace('hxxps://','https://',1).replace('hxxp://','http://',1)
        uf=extract_features(url);df=extract_dom_features((snapshots/r['snapshot_file']).read_text(),url)
        u.append([uf[n] for n in FEATURE_NAMES]);d.append([df[n] for n in DOM_FEATURE_NAMES])
    u=np.array(u,dtype=float);d=np.array(d,dtype=float)
    if not (np.isfinite(u).all() and np.isfinite(d).all()):raise ValueError('nonfinite features')
    y=np.array([int(r['pilot_label']) for r in selected]);matrices={'url_only':u,'dom_only':d,'url_dom':np.column_stack([u,d])}
    output.mkdir(parents=True);models=output/'models';models.mkdir()
    names={'url_only':list(FEATURE_NAMES),'dom_only':list(DOM_FEATURE_NAMES),'url_dom':list(FEATURE_NAMES)+list(DOM_FEATURE_NAMES)}
    fits=[]
    for family in ('random_forest','gradient_boosting'):
        for modality,x in matrices.items():
            model=make_unfitted_model(protocol,family,seed);model.fit(x,y)
            path=models/(family+'__'+modality+'.joblib')
            joblib.dump({'model':model,'feature_names':names[modality],'policy':POLICY,'scope':'historical_validation_reused_for_fit_only','not_for_deployment':True},path)
            # Serialization integrity only; never compute or publish resubstitution accuracy.
            restored=joblib.load(path)['model']
            if not np.array_equal(model.predict_proba(x),restored.predict_proba(x)):raise ValueError('model serialization mismatch')
            fits.append(dict(model=family,modality=modality,feature_count=x.shape[1],model_sha256=sha(path),serialization_verified=True))
    for p,h in lock.items():
        if sha(root/p)!=h:raise ValueError('frozen file changed during fit')
    np.savez_compressed(output/'private_training_features.npz',url=u,dom=d,label=y,review_id=np.array([r['review_id'] for r in selected]))
    receipt=dict(status='isolated_provisional_fit_completed',policy=POLICY,finished_at_utc=datetime.now(timezone.utc).isoformat(),
        execution='local_executor',source_commit='281e7883f9ee1a29063826864ac83e9b15cc32d2',reviews=54,
        human_label_counts=dict(Counter(r['human_label'] for r in rows)),held_rows=sum(r['pilot_training_eligible']=='false' for r in rows),
        provisional_consensus=sum(r['pilot_training_eligible']=='true' for r in rows),duplicate_rows=sum(bool(r['duplicate_of_review_id']) for r in rows),
        fitted_rows=len(selected),fitted_classes=dict(Counter(str(v) for v in y)),fitted_groups=len({r['original_group'] for r in selected}),
        seed=seed,model_fits=fits,metrics=None,validation_evaluations=0,test_evaluations=0,formal_label_adoptions=0,
        human_reviewer_count=1,independent_blind_review=False,frozen_files_verified=len(lock),
        input_hashes={'full_csv':sha(reviews),'public_csv':sha(public_path),'private_features':sha(output/'private_training_features.npz'),
            'implementation':sha(Path(__file__)),'protocol':sha(root/'config/assignment03_modeling_protocol_v1.json')},
        packages={p:importlib.metadata.version(p) for p in ('numpy','scikit-learn','joblib','tldextract')},
        limitations=['All 54 records originate in historical validation; fitted rows must never validate these pilot models.',
            'One human reviewer assisted by AI; no independent two-human adjudication or exact capture timestamps.',
            'Selected review batch, not random or representative; no accuracy/generalization claim.',
            'No historical baseline retraining, four-modality training, production promotion, or test evaluation.'])
    (output/'training_receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    return receipt

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    for name in ('root','reviews','snapshots','output'):p.add_argument('--'+name,type=Path,required=True)
    a=p.parse_args();print(json.dumps(run(a.root,a.reviews,a.snapshots,a.output),indent=2))
