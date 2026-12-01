"""Evaluate all 16 modality availability patterns on common validation rows only."""
import argparse,copy,itertools,json
from pathlib import Path
import joblib,numpy as np,pandas as pd
from .core import FEATURES,eligible,predict,metrics,write_json,validate_record

def run(bundle,records,output):
    if output.exists():raise ValueError('fresh_output_required')
    for r in records:validate_record(r)
    rows=[r for r in records if r['partition']=='validation' and eligible(r,tuple(FEATURES))]
    results=[];predictions=[]
    for bits in itertools.product((False,True),repeat=4):
        masked=copy.deepcopy(rows);names=[m for m,b in zip(FEATURES,bits) if b]
        pattern='+'.join(names) or 'none'
        for r in masked:
            for m,b in zip(FEATURES,bits):
                if not b:r['features'][m]=[None]*len(FEATURES[m])
        ps=predict(bundle,masked);scores=[np.nan if p['score'] is None else p['score'] for p in ps]
        results.append({'available_modalities':pattern,'attempted':len(rows),'abstained':sum(p['score'] is None for p in ps),**metrics([r['label'] for r in rows],scores)})
        predictions += [{'pattern':pattern,**p} for p in ps]
    output.mkdir(parents=True);pd.DataFrame(results).to_csv(output/'missing_modality_comparison.csv',index=False)
    write_json(output/'receipt.json',{'patterns':16,'validation_rows':len(rows),'test_evaluations':0,'training_rows_scored':0})
    (output/'predictions.jsonl').write_text(''.join(json.dumps(p,allow_nan=False)+'\n' for p in predictions))
    return results
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--records',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    run(joblib.load(a.bundle),[json.loads(x) for x in a.records.read_text().splitlines()],a.output)
