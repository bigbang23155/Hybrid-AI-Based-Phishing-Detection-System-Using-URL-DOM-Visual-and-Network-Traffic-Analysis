"""Evaluate the verified previous frozen bundle on new validation only."""
import argparse,copy,json
from pathlib import Path
import numpy as np,pandas as pd,joblib
from research.full_model_v1.core import predict,sha,write_json,SCHEMA as OLD_SCHEMA
from .features import BASE_WIDTH
from .model import at,validate,usable,MODS

def run(records,bundle,receipt,output):
 if output.exists():raise ValueError('fresh_output_required')
 expected=json.loads(receipt.read_text())['models_sha256']['bundle.joblib']
 if sha(bundle)!=expected:raise ValueError('frozen_bundle_integrity')
 rows=[json.loads(s) for s in records.read_text().splitlines()];validate(rows);rows=[r for r in rows if r['partition']=='validation'];rows=[r for r,k in zip(rows,usable(rows,MODS)) if k]
 old=copy.deepcopy(rows)
 for r in old:
  r['schema']=OLD_SCHEMA;r['features']={m:r['features'][m][:n] for m,n in BASE_WIDTH.items()}
 preds=predict(joblib.load(bundle),old);ps=np.array([r['score'] if r['score'] is not None else np.nan for r in preds]);y=np.array([r['label'] for r in rows]);result={'model':'frozen_v1_deployed_bundle','cohort':'v2_common_complete_validation','threshold':.5,'bundle_sha256':expected,**at(y,ps)}
 output.mkdir();pd.DataFrame([result]).to_csv(output/'comparison.csv',index=False);write_json(output/'predictions.json',preds);write_json(output/'receipt.json',{'frozen_bundle_sha256':expected,'validation_rows':len(rows),'test_evaluations':0,'label_source':'new validation retains original source assertions','model_refit':False})
 return result
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--records',type=Path,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--receipt',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(run(a.records,a.bundle,a.receipt,a.output)))
