"""Exploratory grouped OOF comparison on the small assisted-review cohort.

This is a NEW experiment. These are not old validation scores, an independent
holdout, or deployment performance. Labels and protocol were previously exposed.
The final fit remains the predeclared random-forest bundle regardless of OOF rank.
"""
import argparse
from collections import Counter
import json
from pathlib import Path
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from .core import SEED,COMBINATIONS,FAMILIES,FEATURES,fit_one,score,metrics,validate_record,write_json,eligible

def run(rows,output):
    if output.exists():raise ValueError('fresh_output_required')
    for r in rows:validate_record(r)
    rows=[r for r in rows if r['partition']=='train']
    y=np.array([r['label'] for r in rows]);groups=np.array([r['group'] for r in rows]);x=np.zeros(len(rows))
    folds=list(StratifiedGroupKFold(n_splits=4,shuffle=True,random_state=SEED).split(x,y,groups))
    scores={};ledger=[];fits=[]
    for fold,(tr,va) in enumerate(folds):
        if set(groups[tr])&set(groups[va]):raise ValueError('group_overlap')
        if len(set(y[tr]))!=2:raise ValueError('one_class_training_fold')
        train=[rows[i] for i in tr];val=[rows[i] for i in va]
        ledger += [{'id':rows[i]['id'],'group':rows[i]['group'],'fold':fold,'label':rows[i]['label']} for i in va]
        for combo,mods in COMBINATIONS.items():
            for family in FAMILIES:
                key=family+'__'+combo;entry=fit_one(train,mods,family)
                if entry is None:continue
                scores.setdefault(key,np.full(len(rows),np.nan))[va]=score(entry,val)
                fits.append({'fold':fold,'model':key,'fit_rows':entry['fit_rows'],'validation_rows':len(va),'group_overlap':0})
    for family in FAMILIES:
        parts=[scores[family+'__'+m] for m in FEATURES if family+'__'+m in scores]
        if parts:scores[family+'__late_equal']=np.nanmean(np.array(parts),axis=0)
    paired=np.array([eligible(r,tuple(FEATURES)) for r in rows])
    expected=[f+'__'+c for f in FAMILIES for c in COMBINATIONS]
    if not all(k in scores for k in expected):paired[:]=False
    else:
        for k in expected:paired &= np.isfinite(scores[k])
    output.mkdir(parents=True)
    paired_table=[{'model':k,'evaluation':'paired_complete_case_grouped_oof',**metrics(y[paired],p[paired])} for k,p in scores.items()]
    pd.DataFrame(paired_table).to_csv(output/'paired_complete_case_comparison.csv',index=False)
    write_json(output/'paired_ids.json',[r['id'] for r,use in zip(rows,paired) if use])
    table=[{'model':k,'evaluation':'exploratory_grouped_oof_not_independent_test',**metrics(y,p)} for k,p in scores.items()]
    pd.DataFrame(table).to_csv(output/'comparison.csv',index=False);write_json(output/'comparison.json',table)
    pd.DataFrame([{'id':r['id'],'group':r['group'],'label':r['label'],'model':k,'score':float(p[i]) if np.isfinite(p[i]) else None} for k,p in scores.items() for i,r in enumerate(rows)]).to_csv(output/'oof_predictions.csv',index=False)
    write_json(output/'folds.json',ledger);write_json(output/'fits.json',fits)
    write_json(output/'receipt.json',{'rows':len(rows),'paired_complete_case_rows':int(paired.sum()),'groups':len(set(groups)),'folds':4,'seed':SEED,'fits':len(fits),'oof_scores':sum(np.isfinite(v).sum().item() for v in scores.values()),'test_evaluations':0,'used_for_final_model_selection':False,'limitations':['Post-exposure exploratory cross-validation on a small selected review batch.','Single assisted reviewer; no claim of independent labels or deployment generalization.']})
    return table
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--records',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    run([json.loads(x) for x in a.records.read_text().splitlines()],a.output)
