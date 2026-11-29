"""Paired development diagnostics; cluster bootstrap is conditional on selected models."""
import argparse,json,itertools
from pathlib import Path
import numpy as np,pandas as pd
from research.full_model_v1.core import write_json,metrics
from .model import at

def run(folder):
 data=pd.read_csv(folder/'validation_scores.csv');selection=json.loads((folder/'selection.json').read_text());ts=selection['thresholds'];models=sorted(data.model.unique());pivot=data.pivot(index=['id','group','label'],columns='model',values='score').dropna();y=pivot.index.get_level_values('label').to_numpy();groups=pivot.index.get_level_values('group').to_numpy();ug=np.unique(groups);rng=np.random.default_rng(4940429)
 rows=[];samples={m:[] for m in models}
 for _ in range(500):
  gs=rng.choice(ug,len(ug),replace=True);idx=np.concatenate([np.flatnonzero(groups==g) for g in gs]);
  if len(set(y[idx]))<2:continue
  for m in models:samples[m].append(at(y[idx],pivot[m].to_numpy()[idx],ts[m])['f1'])
 for m in models:
  vals=np.array(samples[m]);rows.append({'model':m,'paired_rows':len(pivot),'groups':len(ug),'f1':at(y,pivot[m].to_numpy(),ts[m])['f1'],'bootstrap_f1_low':float(np.quantile(vals,.025)),'bootstrap_f1_high':float(np.quantile(vals,.975)),'bootstrap_samples':len(vals),'interpretation':'conditional development uncertainty; selection bias and source-label error not covered'})
 pd.DataFrame(rows).to_csv(folder/'group_bootstrap.csv',index=False)
 target=selection['selected'];delta=[]
 for m in models:
  d=np.array(samples[target])-np.array(samples[m]);delta.append({'selected':target,'reference':m,'f1_delta':at(y,pivot[target].to_numpy(),ts[target])['f1']-at(y,pivot[m].to_numpy(),ts[m])['f1'],'bootstrap_delta_low':float(np.quantile(d,.025)),'bootstrap_delta_high':float(np.quantile(d,.975))})
 pd.DataFrame(delta).to_csv(folder/'paired_gain_intervals.csv',index=False)
 # Expose individual disagreements/errors for follow-up; never relabel automatically.
 out=[]
 for (id,g,label),row in pivot.iterrows():
  out.append({'id':id,'group':g,'source_label':label,'selected_prediction':int(row[target]>=ts[target]),'selected_error':int(row[target]>=ts[target])!=label,'single_modalities_wrong':','.join(m for m in ('url','dom','visual','http') if int(row[m]>=ts[m])!=label),'single_modalities_correct':','.join(m for m in ('url','dom','visual','http') if int(row[m]>=ts[m])==label)})
 pd.DataFrame(out).to_csv(folder/'error_review.csv',index=False)
 write_json(folder/'diagnostic_receipt.json',{'bootstrap_unit':'domain/content component','bootstrap_resamples':500,'seed':4940429,'all_models_same_complete_validation_rows':len(pivot),'test_evaluations':0,'limitations':['Validation is used for selection; intervals are conditional and exploratory.','No uncertainty estimate includes incorrect source labels.']})
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);a=p.parse_args();run(a.run)
