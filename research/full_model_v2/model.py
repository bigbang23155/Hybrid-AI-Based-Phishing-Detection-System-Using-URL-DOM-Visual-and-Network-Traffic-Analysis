"""Training-only selection and cross-fitted stacking. Test records are forbidden."""
import argparse,copy,itertools,json,math
from collections import Counter
from pathlib import Path
import numpy as np,pandas as pd,joblib
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.linear_model import LogisticRegression
from research.full_model_v1.core import make_model,metrics,write_json,sha,FAMILIES,COMBINATIONS,SEED
from .features import FEATURES,BASE_WIDTH
from .prepare import SCHEMA
MODS=tuple(FEATURES)

def validate(rows):
 if len({r['id'] for r in rows})!=len(rows):raise ValueError('duplicate_id')
 for r in rows:
  if r.get('schema')!=SCHEMA or r.get('partition') not in ('train','validation','inference','held'):raise ValueError('schema_or_test_forbidden')
  if set(r['features'])!=set(MODS):raise ValueError('modalities')
  if r['partition'] in ('train','validation') and (type(r.get('label')) is not int or r['label'] not in (0,1) or not r.get('group') or not r.get('label_source')):raise ValueError('label_provenance')
  for m,names in FEATURES.items():
   if len(r['features'][m])!=len(names):raise ValueError('feature_width')
   if any(v is not None and (type(v) not in (int,float) or not np.isfinite(v)) for v in r['features'][m]):raise ValueError('invalid_feature')

def matrix(rows,mods,baseline=False):
 return np.array([[np.nan if v is None else v for m in mods for v in r['features'][m][:BASE_WIDTH[m] if baseline else len(FEATURES[m])]] for r in rows],dtype=float)
def usable(rows,mods):return np.array([all(any(v is not None for v in r['features'][m]) for m in mods) for r in rows])
def fit(rows,mods,family,baseline=False):
 keep=usable(rows,mods);rs=[r for r,k in zip(rows,keep) if k];y=np.array([r['label'] for r in rs])
 if len(y)<6 or len(set(y))!=2 or min(Counter(y).values())<2:return None
 x=matrix(rs,mods,baseline);cols=np.isfinite(x).any(0)
 if not cols.any():return None
 estimator=make_model(family);estimator.fit(x[:,cols],y)
 return {'model':estimator,'columns':cols,'mods':mods,'family':family,'baseline':baseline,'fit_rows':len(rs),'train_groups':sorted({r['group'] for r in rs})}
def score(entry,rows):
 p=np.full(len(rows),np.nan)
 if entry is None:return p
 keep=usable(rows,entry['mods']);idx=np.flatnonzero(keep)
 if len(idx):
  x=matrix([rows[i] for i in idx],entry['mods'],entry['baseline']);offset=0;valid=np.ones(len(idx),bool)
  for m in entry['mods']:
   n=BASE_WIDTH[m] if entry['baseline'] else len(FEATURES[m]);cs=entry['columns'][offset:offset+n];valid &= np.isfinite(x[:,offset:offset+n][:,cs]).any(1);offset+=n
  idx=idx[valid]
  if len(idx):p[idx]=entry['model'].predict_proba(x[valid][:,entry['columns']])[:,list(entry['model'].classes_).index(1)]
 return p

def balanced_brier(y,p):
 keep=np.isfinite(p)
 if not all(np.any(keep & (y==k)) for k in (0,1)):return float('inf')
 return sum(np.mean((p[keep & (y==k)]-k)**2) for k in (0,1))/2

def threshold(y,p):
 # Finite predeclared grid; precision target is only a train-OOF selection criterion.
 best=None
 for t in np.linspace(.15,.85,29):
  met=at(y,p,t)
  if met.get('n',0)==0:continue
  qualified=met['precision']>=.8 and met['recall']>=.5
  rank=(qualified,met['f1'],met['precision'],-abs(t-.5))
  if best is None or rank>best[0]:best=(rank,float(t),met)
 return best[1] if best else .5

def at(y,p,t=.5):
 # Shift only decision threshold; probability metrics use the original scores.
 p=np.asarray(p);result=metrics(y,p)
 decision=metrics(y,np.where(np.isfinite(p),np.where(p>=t,1.,0.),np.nan))
 for k in ('tn','fp','fn','tp','precision','recall','f1','fpr','balanced_accuracy'):
  if k in decision:result[k]=decision[k]
 if result.get('n',0):result['accuracy']=(result['tp']+result['tn'])/result['n']
 return result

def meta_x(p):
 mask=np.isfinite(p);x=np.nan_to_num(p,nan=.5)
 disagreement=np.array([np.abs(x[:,i]-x[:,j])*mask[:,i]*mask[:,j] for i,j in itertools.combinations(range(4),2)]).T
 return np.column_stack([x,mask.astype(float),disagreement])
def weighted(p,w):
 good=np.isfinite(p);den=(good*w).sum(1);num=(np.nan_to_num(p,nan=0)*w).sum(1)
 return np.divide(num,den,out=np.full(len(p),np.nan),where=den>0)
def stacked(model,p):
 out=np.full(len(p),np.nan);keep=np.isfinite(p).any(1)
 if keep.any():out[keep]=model.predict_proba(meta_x(p[keep]))[:,1]
 return out

def fusion_fit(y,p,groups):
 weights=np.array([max(.05,1-balanced_brier(y,p[:,i])/.25) for i in range(4)])
 xs=[];ys=[];ws=[]
 for mask in itertools.product((False,True),repeat=4):
  if not any(mask):continue
  q=p.copy();q[:,np.logical_not(mask)]=np.nan;keep=np.isfinite(q).any(1)
  xs.append(meta_x(q[keep]));ys.append(y[keep]);ws.append(np.full(keep.sum(),1/15))
 meta=LogisticRegression(C=.5,max_iter=2000,random_state=SEED)
 meta.fit(np.vstack(xs),np.concatenate(ys),sample_weight=np.concatenate(ws))
 return meta,weights

def outputs(bundle,rows,mask=None):
 validate(rows);entries=bundle['entries'];singles=[]
 for m in MODS:
  e=entries[bundle['single_models'][m]];singles.append(score(e,rows))
 p=np.array(singles).T
 if mask is not None:p[:,[m not in mask for m in MODS]]=np.nan
 table={m:p[:,i] for i,m in enumerate(MODS)}
 table['weighted_fusion']=weighted(p,bundle['weights']);table['stacked_fusion']=stacked(bundle['meta'],p);table['equal_fusion']=weighted(p,np.ones(4))
 for c in ('url_dom','url_dom_visual','all_four'):
  key=bundle['combo_models'][c]
  table[c]=score(entries[key],rows) if mask is None or set(COMBINATIONS[c])<=set(mask) else np.full(len(rows),np.nan)
 return table,p

def predict(bundle,rows,mask=None):
 tables,p=outputs(bundle,rows,mask)
 return route_predictions(bundle,rows,tables,p,bundle['selected'])

def route_predictions(bundle,rows,tables,p,choice):
 primary=tables[choice].copy();used=[];policies=[];cuts=[]
 for i in range(len(rows)):
  observed=[m for m,v in zip(MODS,p[i]) if np.isfinite(v)];pattern='+'.join(observed)
  needs_route=not np.isfinite(primary[i]) or (choice in ('stacked_fusion','weighted_fusion','equal_fusion') and len(observed)<4)
  route=bundle.get('availability_routes',{}).get(pattern) if needs_route else None
  policy=route['model'] if route else choice if np.isfinite(primary[i]) else 'weighted_fusion'
  primary[i]=tables[policy][i];policies.append(policy);cuts.append(route['threshold'] if route else bundle['thresholds'][policy])
  used.append(list(COMBINATIONS[policy]) if policy in COMBINATIONS and np.isfinite(primary[i]) else observed)
 result=[]
 for i,r in enumerate(rows):
  fallback=policies[i]!=choice;t=cuts[i]
  result.append({'id':r['id'],'score':float(primary[i]) if np.isfinite(primary[i]) else None,'prediction':int(primary[i]>=t) if np.isfinite(primary[i]) else None,'threshold':t,'selected_model':choice,'used_policy':policies[i],'fallback':fallback,'used_modalities':used[i],'individual_scores':{m:float(v) for m,v in zip(MODS,p[i]) if np.isfinite(v)},'status':'predicted' if np.isfinite(primary[i]) else 'abstained_no_evidence','partition':r['partition'],'label_source':r.get('label_source'),'known_training_group':r.get('group') in bundle['train_groups'] or r['id'] in bundle.get('train_ids',[]),'calibrated_probability':False})
 return result

def run(rows,output):
 validate(rows)
 if output.exists():raise ValueError('fresh_output_required')
 train=[r for r in rows if r['partition']=='train'];val=[r for r in rows if r['partition']=='validation']
 if {r['group'] for r in train}&{r['group'] for r in val}:raise ValueError('group_leakage')
 if any(len({r['label'] for r in rs})!=2 for rs in (train,val)):raise ValueError('both_classes_required')
 y=np.array([r['label'] for r in train]);groups=np.array([r['group'] for r in train]);folds=list(StratifiedGroupKFold(4,shuffle=True,random_state=SEED).split(np.zeros(len(train)),y,groups))
 oof={};ledger=[];entries={};baseline={};fitlog=[]
 for fold,(tr,va) in enumerate(folds):
  if set(groups[tr])&set(groups[va]):raise ValueError('inner_group_leakage')
  a=[train[i] for i in tr];b=[train[i] for i in va]
  ledger += [{'id':train[i]['id'],'group':train[i]['group'],'fold':fold} for i in va]
  for combo,mods in COMBINATIONS.items():
   for fam in FAMILIES:
    for old in (False,True):
     k=('v1__' if old else '')+fam+'__'+combo;e=fit(a,mods,fam,old)
     if e is None:raise ValueError('insufficient_training_fold:'+k)
     oof.setdefault(k,np.full(len(train),np.nan))[va]=score(e,b)
     fitlog.append({'fold':fold,'model':k,'fit_rows':e['fit_rows'],'group_overlap':0})
  print(json.dumps({'completed_inner_fold':fold}),flush=True)
 for combo,mods in COMBINATIONS.items():
  for fam in FAMILIES:
   k=fam+'__'+combo;entries[k]=fit(train,mods,fam);baseline[k]=fit(train,mods,fam,True)
 entries.update({'v1__'+k:v for k,v in baseline.items()})
 selected={c:min((prefix+f+'__'+c for prefix in ('','v1__') for f in FAMILIES),key=lambda k:(balanced_brier(y,oof[k]),k)) for c in COMBINATIONS}
 singles={m:selected[m] for m in MODS};p=np.array([oof[singles[m]] for m in MODS]).T;meta,weights=fusion_fit(y,p,groups)
 train_scores={m:p[:,i] for i,m in enumerate(MODS)};train_scores.update({c:oof[selected[c]] for c in ('url_dom','url_dom_visual','all_four')});train_scores['weighted_fusion']=weighted(p,weights)
 thresholds={k:threshold(y,v) for k,v in train_scores.items()};thresholds['stacked_fusion']=.5;thresholds['equal_fusion']=.5
 bundle={'schema':SCHEMA,'features':FEATURES,'entries':entries,'single_models':singles,'combo_models':{c:selected[c] for c in ('url_dom','url_dom_visual','all_four')},'meta':meta,'weights':weights,'thresholds':thresholds,'train_groups':sorted(set(groups)),'train_ids':[r['id'] for r in train],'selected':'weighted_fusion','seed':SEED,'not_for_production':True}
 values,_=outputs(bundle,val);vy=np.array([r['label'] for r in val]);complete=usable(val,MODS)
 if len(set(vy[complete]))<2:raise ValueError('common_validation_requires_both_classes')
 table=[]
 for version,es in [('baseline_v1_features',baseline),('extended_v2_features',{k:v for k,v in entries.items() if not k.startswith('v1__')})]:
  for k,e in es.items():table.append({'model':k,'version':version,'cohort':'common_complete_validation','threshold':.5,**at(vy[complete],score(e,val)[complete])})
 policy_table=[{'model':k,'version':'selected_by_training_oof','cohort':'common_complete_validation','threshold':thresholds[k],**at(vy[complete],v[complete],thresholds[k])} for k,v in values.items()]
 # Select once on common validation F1, tie-breaking precision and smaller complexity.
 best=sorted(policy_table,key=lambda z:(-z['f1'],-z['precision'],z['brier'],z['model']))[0];bundle['selected']=best['model']
 output.mkdir(parents=True);(output/'models').mkdir();joblib.dump(bundle,output/'models/bundle.joblib');joblib.dump(baseline,output/'models/baseline_v1_features.joblib')
 predictions=predict(bundle,rows);replayed=predict(joblib.load(output/'models/bundle.joblib'),rows)
 for a,b in zip(predictions,replayed):
  assert a['prediction']==b['prediction']
  assert a['score'] is None and b['score'] is None or np.isclose(a['score'],b['score'],atol=1e-12,rtol=0)
 (output/'predictions.jsonl').write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in predictions));pd.DataFrame(predictions).to_csv(output/'predictions.csv',index=False)
 pd.DataFrame(table+policy_table).to_csv(output/'comparison.csv',index=False);pd.DataFrame(policy_table).to_csv(output/'fusion_comparison.csv',index=False)
 pd.DataFrame([{'id':r['id'],'group':r['group'],'label':r['label'],'model':k,'score':float(p[i]) if np.isfinite(p[i]) else None} for k,p in values.items() for i,r in enumerate(val)]).to_csv(output/'validation_scores.csv',index=False)
 pd.DataFrame([{'id':r['id'],'group':r['group'],'label':r['label'],'model':k,'score':float(p[i]) if np.isfinite(p[i]) else None} for k,p in oof.items() for i,r in enumerate(train)]).to_csv(output/'training_oof_scores.csv',index=False)
 write_json(output/'folds.json',ledger);write_json(output/'fits.json',fitlog)
 write_json(output/'selection.json',{'single_models':singles,'combo_models':bundle['combo_models'],'weights':dict(zip(MODS,weights.tolist())),'thresholds':thresholds,'selected':bundle['selected'],'selection_data':'validation; no independent test','meta_training':'only base out-of-fold predictions; synthetic modality masks retain original labels; fixed 0.5 stack threshold','precision_target_on_training_oof':.8,'target_is_not_guaranteed':True})
 complement=[]
 for a,b in itertools.combinations(values,2):
  keep=complete & np.isfinite(values[a]) & np.isfinite(values[b]);ya=values[a][keep]>=thresholds[a];yb=values[b][keep]>=thresholds[b];truth=vy[keep];ea=ya!=truth;eb=yb!=truth
  complement.append({'a':a,'b':b,'n':int(keep.sum()),'a_errors_corrected_by_b':int((ea & ~eb).sum()),'a_correct_b_wrong':int((~ea & eb).sum()),'both_wrong':int((ea & eb).sum()),'prediction_disagreement':float(np.mean(ya!=yb)),'net_error_reduction_using_b':int((ea & ~eb).sum()-(~ea & eb).sum())})
 pd.DataFrame(complement).to_csv(output/'complementarity.csv',index=False)
 stress=[];rawstress=[];vr=[r for r,k in zip(val,complete) if k]
 for bits in itertools.product((False,True),repeat=4):
  mask=[m for m,k in zip(MODS,bits) if k];out=predict(bundle,vr,mask);label='+'.join(mask) or 'none';ps=np.array([np.nan if r['score'] is None else r['score'] for r in out]);decisions=np.array([np.nan if r['prediction'] is None else r['prediction'] for r in out],dtype=float);met=metrics(vy[complete],ps);dmet=metrics(vy[complete],decisions)
  for key in ('tn','fp','fn','tp','precision','recall','f1','fpr','balanced_accuracy'):
   if key in dmet:met[key]=dmet[key]
  stress.append({'pattern':label,'attempted':len(out),'abstained':sum(r['score'] is None for r in out),**met});rawstress += [dict(r,pattern=label) for r in out]
 pd.DataFrame(stress).to_csv(output/'missing_modality_comparison.csv',index=False);(output/'missing_modality_predictions.jsonl').write_text(''.join(json.dumps(r,allow_nan=False)+'\n' for r in rawstress))
 receipt={'schema':SCHEMA,'train_rows':len(train),'validation_rows':len(val),'common_complete_validation_rows':int(complete.sum()),'training_groups':len(set(groups)),'base_models_v2':sum(not k.startswith('v1__') for k in entries),'candidate_models_total':len(entries),'matched_baseline_models':len(baseline),'inner_oof_fits':len(fitlog),'meta_models':1,'selected':bundle['selected'],'test_evaluations':0,'serialized_prediction_match':True,'input_sha256':__import__('hashlib').sha256(json.dumps(rows,sort_keys=True).encode()).hexdigest(),'feature_counts':{m:len(v) for m,v in FEATURES.items()},'code_sha256':{p.name:sha(p) for p in Path(__file__).parent.glob('*.py')},'model_sha256':{p.name:sha(p) for p in (output/'models').glob('*.joblib')},'evaluation':'single development validation used for selection, not an unbiased final estimate','source_label_limitation':'provider assertions/official-page assumptions, not independent human adjudication'}
 write_json(output/'receipt.json',receipt);return receipt
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--records',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();print(json.dumps(run([json.loads(s) for s in a.records.read_text().splitlines()],a.output)))
