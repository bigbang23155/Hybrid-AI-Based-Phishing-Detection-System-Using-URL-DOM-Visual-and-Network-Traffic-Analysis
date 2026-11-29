"""Training-defined complexity strata and validation calibration diagnostics."""
import argparse,json
from pathlib import Path
import numpy as np,pandas as pd
from research.full_model_v1.core import write_json
from .model import at

def run(records,folder):
 rows=[json.loads(x) for x in records.read_text().splitlines()]
 if any(r['partition']=='test' for r in rows):raise ValueError('test_forbidden')
 train=[r for r in rows if r['partition']=='train'];val={r['id']:r for r in rows if r['partition']=='validation'}
 tags=[r['features']['dom'][0] for r in train if r['features']['dom'][0] is not None]
 q1,q3=map(float,np.quantile(tags,[.25,.75]));scores=pd.read_csv(folder/'validation_scores.csv');selection=json.loads((folder/'selection.json').read_text());result=[]
 for model,df in scores.groupby('model'):
  for subgroup in ('simple','middle','complex','password','no_password','inner_page','root_page'):
   ids=[]
   for id,r in val.items():
    tag=r['features']['dom'][0];password=r['features']['dom'][3];inner=r['provenance'].get('inner_page')
    use=(subgroup=='simple' and tag is not None and tag<q1 or subgroup=='middle' and tag is not None and q1<=tag<q3 or subgroup=='complex' and tag is not None and tag>=q3 or subgroup=='password' and password is not None and password>0 or subgroup=='no_password' and password==0 or subgroup=='inner_page' and inner is True or subgroup=='root_page' and inner is False)
    if use:ids.append(id)
   sub=df[df.id.isin(ids)];p=sub.score.to_numpy();y=sub.label.to_numpy();result.append({'model':model,'subgroup':subgroup,'normal_rows':int((y==0).sum()),'phishing_rows':int((y==1).sum()),**at(y,p,selection['thresholds'][model])})
 pd.DataFrame(result).to_csv(folder/'subgroup_comparison.csv',index=False)
 calibration=[]
 for model,df in scores.groupby('model'):
  df=df.dropna(subset=['score'])
  for lower in np.arange(0,1,.1):
   sub=df[(df.score>=lower)&(df.score<(lower+.1) if lower<.9 else df.score<=1)]
   if len(sub):calibration.append({'model':model,'bin_lower':float(lower),'rows':len(sub),'mean_score':float(sub.score.mean()),'observed_phishing_fraction':float(sub.label.mean())})
 pd.DataFrame(calibration).to_csv(folder/'score_reliability.csv',index=False)
 write_json(folder/'subgroup_protocol.json',{'tag_cutoffs_training_only':[q1,q3],'training_rows_used':len(tags),'validation_only':True,'test_evaluations':0,'small_cells_are_descriptive_not_precise_estimates':True})
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--records',type=Path,required=True);p.add_argument('--run',type=Path,required=True);a=p.parse_args();run(a.records,a.run)
