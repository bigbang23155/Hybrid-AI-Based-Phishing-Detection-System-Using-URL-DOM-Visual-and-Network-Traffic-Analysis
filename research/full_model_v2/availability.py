"""Fit missing-modality routes on training OOF only; keep the original fit intact.

This revision was motivated by a development-validation missing-DOM error.
Its validation results are exploratory and must not be described as independent.
"""
import argparse,copy,itertools,json,shutil
from pathlib import Path
import numpy as np,pandas as pd,joblib
from research.full_model_v1.core import write_json,sha,COMBINATIONS
from .model import threshold,at,weighted,MODS

def learn(bundle,df):
 if not {'id','group','label','model','score'}<=set(df):raise ValueError('oof_columns')
 if not set(df.id)<=set(bundle['train_ids']):raise ValueError('nontraining_oof')
 wide=df.pivot(index=['id','group','label'],columns='model',values='score');y=wide.index.get_level_values('label').to_numpy();groups=wide.index.get_level_values('group').to_numpy();p=np.array([wide[bundle['single_models'][m]].to_numpy() for m in MODS]).T;routes={};audit=[]
 for bits in itertools.product((False,True),repeat=4):
  mask=[m for m,k in zip(MODS,bits) if k]
  if not mask or len(mask)==4:continue
  # Use common observed rows to prevent a head from benefiting from a different denominator.
  present=np.isfinite(p[:,np.array(bits)]).all(1)
  if min([int((present & (y==k)).sum()) for k in (0,1)])<5 or len(set(groups[present]))<8:continue
  q=p.copy();q[:,~np.array(bits)]=np.nan
  options={m:q[:,i] for i,m in enumerate(MODS) if m in mask}
  options['weighted_fusion']=weighted(q,bundle['weights'])
  for combo,key in bundle['combo_models'].items():
   if set(COMBINATIONS[combo])<=set(mask):options[combo]=wide[key].to_numpy()
  candidates=[]
  for name,values in options.items():
   t=threshold(y[present],values[present]);met=at(y[present],values[present],t)
   candidates.append({'pattern':'+'.join(mask),'model':name,'threshold':t,'groups':len(set(groups[present])),**met})
  best=sorted(candidates,key=lambda z:(-z['f1'],-z['precision'],z['brier'],z['model']))[0]
  routes['+'.join(mask)]={k:best[k] for k in ('model','threshold','n','groups')};audit+=candidates
 return routes,audit

def run(source,output):
 if output.exists():raise ValueError('fresh_output_required')
 bundle=joblib.load(source/'models/bundle.joblib');df=pd.read_csv(source/'training_oof_scores.csv');routes,audit=learn(bundle,df)
 shutil.copytree(source,output);bundle['availability_routes']=routes;bundle['availability_policy']='training-oof-pattern-selection-v2.1';joblib.dump(bundle,output/'models/bundle.joblib')
 pd.DataFrame(audit).to_csv(output/'availability_training_comparison.csv',index=False)
 write_json(output/'availability_receipt.json',{'fit_source':'training_oof_scores.csv','fit_source_sha256':sha(source/'training_oof_scores.csv'),'routes':routes,'validation_labels_used_for_route_fit':False,'motivation':'development-validation missing-modality error; not independent confirmation','test_evaluations':0,'old_bundle_sha256':sha(source/'models/bundle.joblib'),'new_bundle_sha256':sha(output/'models/bundle.joblib')})
 return routes
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(run(a.run,a.output)))
