"""All 16 missing-modality patterns on held-out groups, selected family fixed."""
import argparse,copy,itertools,json
from pathlib import Path
import numpy as np,pandas as pd
from sklearn.model_selection import StratifiedGroupKFold
from .core import SEED,FEATURES,COMBINATIONS,fit_one,eligible,predict,metrics,write_json,validate_record

def run(rows,family,output):
    if output.exists():raise ValueError('fresh_output_required')
    for r in rows:validate_record(r)
    rows=[r for r in rows if r['partition']=='train'];y=np.array([r['label'] for r in rows]);g=np.array([r['group'] for r in rows]);predictions=[];fits=[]
    for fold,(tr,va) in enumerate(StratifiedGroupKFold(4,shuffle=True,random_state=SEED).split(np.zeros(len(rows)),y,g)):
        if set(g[tr])&set(g[va]):raise ValueError('group_overlap')
        train=[rows[i] for i in tr];val=[rows[i] for i in va if eligible(rows[i],tuple(FEATURES))]
        entries={}
        for c,mods in COMBINATIONS.items():
            e=fit_one(train,mods,family)
            if e:entries[family+'__'+c]=e;fits.append({'fold':fold,'model':family+'__'+c,'train_rows':e['fit_rows'],'group_overlap':0})
        bundle={'selected_family':family,'entries':entries,'train_groups':list(set(g[tr]))}
        for bits in itertools.product((False,True),repeat=4):
            masked=copy.deepcopy(val);pattern='+'.join(m for m,b in zip(FEATURES,bits) if b) or 'none'
            for r in masked:
                r['partition']='validation'
                for m,b in zip(FEATURES,bits):
                    if not b:r['features'][m]=[None]*len(FEATURES[m])
            predictions += [{'fold':fold,'pattern':pattern,'label':r['label'],**p} for r,p in zip(masked,predict(bundle,masked))]
    table=[]
    for pattern in sorted({p['pattern'] for p in predictions}):
        ps=[p for p in predictions if p['pattern']==pattern]
        table.append({'pattern':pattern,'attempted':len(ps),'abstained':sum(p['score'] is None for p in ps),**metrics([p['label'] for p in ps],[np.nan if p['score'] is None else p['score'] for p in ps])})
    output.mkdir(parents=True);pd.DataFrame(table).to_csv(output/'missing_modality_comparison.csv',index=False)
    (output/'predictions.jsonl').write_text(''.join(json.dumps(p,allow_nan=False)+'\n' for p in predictions))
    write_json(output/'fits.json',fits);write_json(output/'receipt.json',{'family':family,'seed':SEED,'patterns':16,'predictions':len(predictions),'fits':len(fits),'test_evaluations':0,'scope':'Post-selection exploratory development OOF stress; not independent performance.'})
    return table
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--records',type=Path,required=True);p.add_argument('--family',required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();run([json.loads(x) for x in a.records.read_text().splitlines()],a.family,a.output)
