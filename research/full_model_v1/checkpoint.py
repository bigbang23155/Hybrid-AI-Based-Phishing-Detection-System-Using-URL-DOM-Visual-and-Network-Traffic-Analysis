"""Predict from the existing verified Collector contract, preserving freshness masks."""
import argparse,json
from pathlib import Path
import joblib
from research.assignment04_v1.integration import upgrade,validate
from .core import FEATURES,SCHEMA,predict,write_json

def to_record(evidence):
    validate(evidence)
    features={};states={}
    for name,names in FEATURES.items():
        source=evidence['modalities']['network_http' if name=='http' else name]
        if source['features']['feature_order']!=names:raise ValueError('registry_mismatch')
        features[name]=[source['features']['values'][n] if source['usable_mask'][n] else None for n in names]
        states[name]={'acquisition':source['acquisition_status'],'extraction':source['extraction_status'],
                      'freshness':source['temporal']['status'],'reasons':source['reasons']}
    return {'schema':SCHEMA,'id':evidence['item_id'],'partition':'inference','features':features,'evidence_states':states}

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--checkpoint',type=Path,required=True);p.add_argument('--as-of',required=True);p.add_argument('--max-age-seconds',type=float,required=True);p.add_argument('--bundle',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args()
    if a.output.exists():raise ValueError('fresh_output_required')
    evidence=upgrade(a.checkpoint,as_of=a.as_of,max_age_seconds=a.max_age_seconds);record=to_record(evidence)
    result=predict(joblib.load(a.bundle),[record])[0];result['evidence_states']=record['evidence_states'];write_json(a.output,result)
