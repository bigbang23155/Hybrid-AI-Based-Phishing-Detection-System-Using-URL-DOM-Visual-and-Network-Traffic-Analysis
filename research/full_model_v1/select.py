"""Select the all-four family using development OOF results; preserve tuning provenance."""
import argparse,json,shutil
from pathlib import Path
import joblib,pandas as pd
from .core import predict,sha,write_json

def run(source,comparison,records,output):
    if output.exists():raise ValueError('fresh_output_required')
    table=pd.read_csv(comparison)
    if set(table['evaluation'])!={'paired_complete_case_grouped_oof'}:raise ValueError('development_oof_required')
    candidates=table[table.model.str.endswith('__all_four') & (table.n>=4)]
    if candidates.empty:raise ValueError('no_common_development_comparison')
    best=candidates.sort_values(['f1','model'],ascending=[False,True]).iloc[0]
    family=best['model'].split('__')[0]
    bundle=joblib.load(source/'models/bundle.joblib')
    if best['model'] not in bundle['entries']:raise ValueError('selected_model_not_fitted')
    bundle['selected_family']=family;bundle['selection']='source_development_grouped_oof_all_four_f1'
    selection={'comparison_sha256':sha(comparison),'selected_family':family,'selected_model':best['model'],
        'common_oof_rows':int(best['n']),'development_oof_f1_used_for_selection':float(best['f1']),
        'unbiased_performance_estimate':False,'new_fit_performed':False,'test_evaluations':0,
        'input_bundle_sha256':sha(source/'models/bundle.joblib'),'selection_code_sha256':sha(Path(__file__)),
        'reason':'Core all-four prototype selection; independent confirmation still required.'}
    predictions=predict(bundle,records)
    shutil.copytree(source,output)
    # These outputs describe the old selection and must be regenerated.
    for p in output.glob('demo*.html'):p.unlink()
    joblib.dump(bundle,output/'models/bundle.joblib')
    replay=predict(joblib.load(output/'models/bundle.joblib'),records)
    import numpy as np
    if not all((a['score'] is None and b['score'] is None) or (a['score'] is not None and b['score'] is not None and np.isclose(a['score'],b['score'],rtol=0,atol=1e-12)) for a,b in zip(predictions,replay)):raise ValueError('selected_bundle_serialization_mismatch')
    selection['serialization_verified']=True
    (output/'predictions.jsonl').write_text(''.join(json.dumps(p,allow_nan=False)+'\n' for p in predictions))
    pd.DataFrame([{k:v for k,v in p.items() if k!='individual_scores'}|{m+'_score':v for m,v in p['individual_scores'].items()} for p in predictions]).to_csv(output/'predictions.csv',index=False)
    receipt=json.loads((output/'receipt.json').read_text());receipt['selected_family']=family;receipt['selection']=bundle['selection'];receipt['models_sha256']['bundle.joblib']=sha(output/'models/bundle.joblib');receipt['selection_receipt']=selection
    write_json(output/'receipt.json',receipt);write_json(output/'selection_receipt.json',selection)
    return selection
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--run',type=Path,required=True);p.add_argument('--comparison',type=Path,required=True);p.add_argument('--records',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    print(json.dumps(run(a.run,a.comparison,[json.loads(x) for x in a.records.read_text().splitlines()],a.output)))
