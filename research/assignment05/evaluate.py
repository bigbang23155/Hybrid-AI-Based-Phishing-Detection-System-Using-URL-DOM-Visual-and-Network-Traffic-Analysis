"""One batch of frozen predictions per set. Summaries can be replayed from the ledger."""
import argparse
import json
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from research.assignment05.cohort import BUNDLE, LOCKED, check, digest, read_rows
from research.full_model_v2.model import MODS, outputs, route_predictions
from research.submission_v3.challenge import stratum

HEADS = [*MODS, 'url_dom']
POLICIES = {'stacked_final':'stacked_fusion', 'dom_led':'dom'}
CHALLENGE = '39565056f03b0e9b69a81042ee1596e373009cd9d4e287654d1104136f6a5af1'


def batch(bundle, rows, name):
    ordered = sorted(rows, key=lambda r:r['id'])
    blind = [{k:r[k] for k in ('schema','id','features')} | {'partition':'inference'} for r in ordered]
    values, individual = outputs(bundle, blind)
    routes = {k:route_predictions(bundle,blind,values,individual,v) for k,v in POLICIES.items()}
    ledger = []
    for i, r in enumerate(ordered):
        tags, forms, _, passwords = r['features']['dom'][:4]
        pattern = '+'.join(m for j,m in enumerate(MODS) if np.isfinite(individual[i,j]))
        identifier = f'{name[0].upper()}{i+1:02d}'
        base = dict(dataset=name,case=identifier,unit=r.get('pair',r['group']),label=r['label'],
                    source=r['label_source'],pattern=pattern,tags=tags,
                    band=stratum(tags) if tags is not None else 'unknown',
                    form=('unknown' if forms is None else 'password' if passwords else 'other form' if forms else 'no form'),
                    inner=r.get('provenance',{}).get('inner_page'),scheme_missing=r.get('scheme_missing',False))
        for model in HEADS:
            s, t = values[model][i], bundle['thresholds'][model]
            ledger.append(base | dict(model=model,route=model if np.isfinite(s) else 'unavailable',score=s,
                                      threshold=t,decision=int(s>=t) if np.isfinite(s) else None))
        for model, records in routes.items():
            q = records[i]
            ledger.append(base | dict(model=model,route=q['used_policy'] if q['prediction'] is not None else 'unavailable',
                                      score=q['score'],threshold=q['threshold'],decision=q['prediction']))
    return pd.DataFrame(ledger)


def verify_development(bundle, a04):
    rows = read_rows((a04/'core/validation.jsonl').read_bytes())
    frame = batch(bundle, rows, 'validation')
    for model, fname in [('stacked_final','expected_multimodal_predictions.jsonl'),('dom_led','expected_predictions.jsonl')]:
        truth = sorted(read_rows((a04/'core'/fname).read_bytes()), key=lambda r:r['id'])
        actual = frame[frame.model==model]
        if not (actual.decision.tolist()==[r['prediction'] for r in truth]
                and actual.route.tolist()==[r['used_policy'] for r in truth]
                and np.allclose(actual.score, [r['score'] for r in truth], atol=1e-12,rtol=0)):
            raise ValueError('Development replay mismatch')
    return frame


def run(a04, sealed, out):
    bundle_path = a04/'core/final_model/models/bundle.joblib'
    check(bundle_path.read_bytes(), BUNDLE)
    bundle = joblib.load(bundle_path)
    dev = verify_development(bundle, a04)
    datasets = {name:read_rows(check((sealed/(name+'.jsonl')).read_bytes(), sha))
                for name,sha in [('locked',LOCKED),('challenge',CHALLENGE)]}
    for name, rows in datasets.items():
        ids = {r['id'] for r in rows}
        if len(ids)!=len(rows) or ids.intersection(bundle['train_ids']) or any(r['group'] in bundle['train_groups'] for r in rows):
            raise ValueError('Training overlap or repeated case')
    out.mkdir(parents=True,exist_ok=False)
    frames = []
    for name, rows in datasets.items():
        result = batch(bundle,rows,name)
        result.to_csv(out/(name+'.csv'),index=False)
        frames.append(result)
    ledger = out/'predictions.csv'
    pd.concat(frames).to_csv(ledger,index=False)
    dev.to_csv(out/'development_replay.csv',index=False)
    (out/'receipt.json').write_text(json.dumps(dict(protocol_commit='141a9b21d1d4ac7140808ba884346ea5e0d86b57',
        bundle_sha256=BUNDLE,locked_sha256=LOCKED,challenge_sha256=CHALLENGE,predictions_sha256=digest(ledger.read_bytes()),
        prediction_batches={k:1 for k in datasets},development_route_and_score_checks=50),indent=2)+'\n')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    for k in ('a04','sealed','out'):
        p.add_argument('--'+k,required=True,type=Path)
    run(**vars(p.parse_args()))
