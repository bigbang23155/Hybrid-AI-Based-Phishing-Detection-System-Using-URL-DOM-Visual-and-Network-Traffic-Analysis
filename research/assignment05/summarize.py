"""Replay performance, paired comparisons and subgroup counts from saved decisions."""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd


def ratio(num, den):
    return np.divide(num, den, where=den!=0, out=np.full(np.shape(den), np.nan, dtype=float))


def stats(counts):
    tn, fp, fn, tp, total = counts.T
    decided = tn+fp+fn+tp
    return dict(precision=ratio(tp,tp+fp), recall=ratio(tp,tp+fn), f1=ratio(2*tp,2*tp+fp+fn),
                coverage=ratio(decided,total), referral=ratio(total-decided,total))


def interval(draws):
    finite = draws[np.isfinite(draws)]
    return list(np.quantile(finite,[.025,.975])) + [len(finite)] if len(finite) else [np.nan,np.nan,0]


def wilson(tp, n):
    if n==0:
        return [np.nan,np.nan]
    z = 1.95996398454
    p = tp/n
    center = p+z*z/(2*n)
    radius = z*np.sqrt(p*(1-p)/n+z*z/(4*n*n))
    return [(center-radius)/(1+z*z/n), (center+radius)/(1+z*z/n)]


def bootstrap_weights(units):
    n = len(units)
    lookup = {u:i for i,u in enumerate(units)}
    rng = np.random.default_rng(49405)
    weights = rng.multinomial(n,np.full(n,1/n),size=10000)
    return lookup, weights


def collect(frame, name, cohort, metrics, pairs):
    units = sorted(frame.unit.unique())
    lookup, weights = bootstrap_weights(units)
    saved = {}
    for model, sub in frame.groupby('model',sort=False):
        sub = sub.sort_values('case')
        counts = np.zeros((len(units),5),dtype=int)
        for row in sub.itertuples():
            cell = counts[lookup[row.unit]]
            cell[4] += 1
            if pd.notna(row.decision):
                cell[2*row.label + int(row.decision)] += 1
        total = counts.sum(0)
        obs = stats(total)
        samples = stats(weights @ counts)
        rec = dict(dataset=name,cohort=cohort,model=model,units=len(units),tn=total[0],fp=total[1],
                   fn=total[2],tp=total[3],eligible=total[4],decided=total[:4].sum())
        for k,v in obs.items():
            rec[k]=v.item()
            rec[k+'_lo'], rec[k+'_hi'], rec[k+'_draws'] = interval(samples[k])
        rec['recall_wilson_lo'], rec['recall_wilson_hi'] = wilson(total[3],total[2]+total[3])
        metrics.append(rec)
        saved[model]=(sub.set_index('case'),obs,samples)
    base, base_obs, base_samples = saved['url_dom']
    for model,(sub,obs,samples) in saved.items():
        if model=='url_dom':
            continue
        aligned = sub.decision.notna() & base.decision.notna()
        a = base.loc[aligned,'decision'] == base.loc[aligned,'label']
        b = sub.loc[aligned,'decision'] == sub.loc[aligned,'label']
        rec = dict(dataset=name,cohort=cohort,model=model,compared_to='url_dom',paired_n=int(aligned.sum()),
                   fixed=int((~a&b).sum()),harmed=int((a&~b).sum()),both_wrong=int((~a&~b).sum()))
        if aligned.all():
            rec['delta_f1'] = (obs['f1']-base_obs['f1']).item()
            rec['lo'],rec['hi'],rec['draws']=interval(samples['f1']-base_samples['f1'])
        pairs.append(rec)


def summarize(ledger, out):
    data = pd.read_csv(ledger)
    if data.duplicated(['dataset','case','model']).any():
        raise ValueError('Duplicate predictions')
    metrics, pairs, strata = [],[],[]
    for name, frame in data.groupby('dataset',sort=False):
        collect(frame,name,'all',metrics,pairs)
        complete = frame.pattern=='url+dom+visual+http'
        shared = complete if complete.any() else frame.pattern=='url+dom+visual'
        if shared.any():
            collect(frame[shared],name,'shared4' if complete.any() else 'shared3',metrics,pairs)
        for (model,), sub in frame.groupby(['model']):
            for field in ('form','band','source','inner','scheme_missing'):
                for (value,label), g in sub.groupby([field,'label'],dropna=False):
                    strata.append(dict(dataset=name,model=model,field=field,value=value,label=label,n=len(g),
                                       decisions=g.decision.count(),errors=((g.decision!=label)&g.decision.notna()).sum()))
    out.mkdir(exist_ok=True,parents=True)
    for name,rows in [('metrics',metrics),('paired',pairs),('subgroups',strata)]:
        pd.DataFrame(rows).to_csv(out/(name+'.csv'),index=False,float_format='%.9g')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('ledger',type=Path)
    p.add_argument('out',type=Path)
    a=p.parse_args()
    summarize(a.ledger,a.out)
