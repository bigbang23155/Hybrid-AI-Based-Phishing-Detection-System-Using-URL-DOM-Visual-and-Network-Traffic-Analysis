"""Train-only preprocessing, fixed model candidates, and missing-modality inference."""
import hashlib
import json
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.neighbors import KNeighborsClassifier
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, roc_auc_score, average_precision_score, balanced_accuracy_score, brier_score_loss
from phishing_url.features import FEATURE_NAMES
from phishing_url.dom_features import DOM_FEATURE_NAMES
from research.assignment04_v1.visual import NAMES as VISUAL_NAMES
from research.multimodal_v1.network_http import NAMES as HTTP_NAMES

SEED=4940429
SCHEMA='core-multimodal-v1'
FEATURES={'url':list(FEATURE_NAMES),'dom':list(DOM_FEATURE_NAMES),'visual':list(VISUAL_NAMES),'http':list(HTTP_NAMES)}
COMBINATIONS={'url':('url',),'dom':('dom',),'visual':('visual',),'http':('http',),
              'url_dom':('url','dom'),'url_dom_visual':('url','dom','visual'),
              'all_four':('url','dom','visual','http')}
FAMILIES=('logistic_regression','random_forest','extra_trees','hist_gradient_boosting','rbf_svm','knn')

def write_json(path,obj):path.write_text(json.dumps(obj,ensure_ascii=False,indent=2,allow_nan=False)+'\n')
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()

def validate_record(r):
    if r.get('schema')!=SCHEMA or not isinstance(r.get('id'),str):raise ValueError('record_schema')
    if r.get('partition') not in ('train','validation','inference','held'):raise ValueError('test_or_unknown_partition_forbidden')
    if r['partition'] in ('train','validation'):
        if type(r.get('label')) is not int or r['label'] not in (0,1):raise ValueError('binary_label_required')
        if not r.get('group') or not r.get('label_source'):raise ValueError('label_or_group_provenance_required')
    if set(r.get('features',{}))!=set(FEATURES):raise ValueError('feature_modalities')
    for m,names in FEATURES.items():
        values=r['features'][m]
        if len(values)!=len(names):raise ValueError('feature_width')
        for v in values:
            if v is not None and (type(v) not in (float,int) or not np.isfinite(v)):raise ValueError('invalid_feature')
    return r

def available(r,m):return any(v is not None for v in r['features'][m])
def eligible(r,mods):return all(available(r,m) for m in mods)
def matrix(rows,mods):return np.asarray([[np.nan if x is None else x for m in mods for x in r['features'][m]] for r in rows],dtype=float)

def make_model(family):
    if family=='logistic_regression':model=LogisticRegression(C=0.5,class_weight='balanced',max_iter=2000,random_state=SEED)
    elif family=='random_forest':model=RandomForestClassifier(n_estimators=200,max_depth=8,min_samples_leaf=2,class_weight='balanced',random_state=SEED,n_jobs=2)
    elif family=='extra_trees':model=ExtraTreesClassifier(n_estimators=200,max_depth=8,min_samples_leaf=2,class_weight='balanced',random_state=SEED,n_jobs=2)
    elif family=='hist_gradient_boosting':model=HistGradientBoostingClassifier(max_iter=100,max_leaf_nodes=7,min_samples_leaf=3,l2_regularization=2,early_stopping=False,class_weight='balanced',random_state=SEED)
    elif family=='rbf_svm':model=SVC(C=1.0,kernel='rbf',gamma='scale',class_weight='balanced',probability=True,random_state=SEED)
    elif family=='knn':model=KNeighborsClassifier(n_neighbors=3,weights='distance',algorithm='brute')
    else:raise ValueError('unknown_model_family')
    # Unobserved training columns are removed before the pipeline. Missingness
    # indicators only describe columns that contain missing values in training.
    return make_pipeline(SimpleImputer(strategy='median',add_indicator=True),StandardScaler(),model)

def fit_one(rows,mods,family):
    fitrows=[r for r in rows if eligible(r,mods)]
    y=np.array([r['label'] for r in fitrows])
    if len(y)<4 or len(set(y))!=2 or min(np.bincount(y,minlength=2))<2:return None
    x=matrix(fitrows,mods);columns=np.isfinite(x).any(axis=0)
    if not columns.any():return None
    model=make_model(family);model.fit(x[:,columns],y)
    return {'model':model,'columns':columns,'modalities':mods,'family':family,'fit_rows':len(y),
            'feature_names':[m+'.'+n for m in mods for n in FEATURES[m]],
            'train_groups':sorted({r['group'] for r in fitrows})}

def score(entry,rows):
    result=np.full(len(rows),np.nan);ix=[i for i,r in enumerate(rows) if eligible(r,entry['modalities'])]
    if ix:
        x=matrix([rows[i] for i in ix],entry['modalities'])[:,entry['columns']]
        # A modality with no observed fitted column must not yield an imputed-only prediction.
        usable=np.ones(len(ix),dtype=bool)
        offset=0;kept_offset=0
        for m in entry['modalities']:
            width=len(FEATURES[m]);kept=int(entry['columns'][offset:offset+width].sum())
            usable &= np.isfinite(x[:,kept_offset:kept_offset+kept]).any(axis=1)
            offset+=width;kept_offset+=kept
        if usable.any():result[np.asarray(ix)[usable]]=entry['model'].predict_proba(x[usable])[:,list(entry['model'].classes_).index(1)]
    return result

def metrics(y,p):
    y=np.asarray(y);p=np.asarray(p);keep=np.isfinite(p);y=y[keep];p=p[keep]
    if not len(y):return {'n':0}
    pred=(p>=0.5).astype(int);tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
    return {'n':len(y),'tn':int(tn),'fp':int(fp),'fn':int(fn),'tp':int(tp),
        'precision':float(precision_score(y,pred,zero_division=0)),'recall':float(recall_score(y,pred,zero_division=0)),
        'f1':float(f1_score(y,pred,zero_division=0)),'fpr':float(fp/(fp+tn)) if fp+tn else None,
        'balanced_accuracy':float(balanced_accuracy_score(y,pred)) if len(set(y))==2 else None,
        'roc_auc':float(roc_auc_score(y,p)) if len(set(y))==2 else None,
        'average_precision':float(average_precision_score(y,p)) if len(set(y))==2 else None,
        'brier':float(brier_score_loss(y,p))}

def fit_suite(train):
    entries={};status=[]
    for combo,mods in COMBINATIONS.items():
        for family in FAMILIES:
            key=family+'__'+combo;entry=fit_one(train,mods,family)
            if entry:entries[key]=entry
            status.append({'model':key,'status':'trained' if entry else 'insufficient_observed_labeled_training_rows',
                'fit_rows':entry['fit_rows'] if entry else 0})
    return entries,status

def predict(bundle,rows):
    for r in rows:validate_record(r)
    fam=bundle['selected_family'];entries=bundle['entries'];predictions=[]
    values={k:score(v,rows) for k,v in entries.items()}
    for i,r in enumerate(rows):
        singles={m:float(values[fam+'__'+m][i]) for m in FEATURES
                 if fam+'__'+m in values and np.isfinite(values[fam+'__'+m][i])}
        best=next((c for c in ('all_four','url_dom_visual','url_dom','url','dom','visual','http')
                  if fam+'__'+c in values and np.isfinite(values[fam+'__'+c][i])),None)
        # Equal probability fusion is explicit and uncalibrated. Never average a missing model.
        late=float(np.mean(list(singles.values()))) if singles else None
        best_mods=list(entries[fam+'__'+best]['modalities']) if best else []
        p=float(values[fam+'__'+best][i]) if best else None
        used=best_mods
        predictions.append({'id':r['id'],'score':p,'prediction':None if p is None else int(p>=.5),
            'status':'predicted' if p is not None else 'abstained_no_usable_trained_modality',
            'fusion':'feature_concatenation_with_available_subset_fallback','family':fam,'late_equal_score':late,'individual_scores':singles,
            'feature_fusion_model':best,'feature_fusion_score':float(values[fam+'__'+best][i]) if best else None,
            'available_modalities':[m for m in FEATURES if available(r,m)],
            'used_modalities':used,'late_equal_modalities':list(singles),'untrained_modalities':[m for m in FEATURES if fam+'__'+m not in entries],
            'input_scope':r.get('label_source','unlabeled'),'calibrated_probability':False,
            'known_training_group':r.get('group') in bundle.get('train_groups',[]) or r['id'] in bundle.get('train_ids',[])})
    return predictions

def run(records,output,scope):
    if output.exists():raise ValueError('fresh_output_required')
    for r in records:validate_record(r)
    if len({r['id'] for r in records})!=len(records):raise ValueError('duplicate_record')
    train=[r for r in records if r['partition']=='train'];val=[r for r in records if r['partition']=='validation']
    if {r['group'] for r in train}&{r['group'] for r in val}:raise ValueError('train_validation_group_leakage')
    if len({r['label'] for r in train})!=2:raise ValueError('training_requires_both_classes')
    entries,status=fit_suite(train)
    complete=[r for r in val if eligible(r,tuple(FEATURES))]
    comparisons=[];raw=[]
    for k,e in entries.items():
        for cohort,rs in [('all_available_validation',val),('paired_four_modality_validation',complete)]:
            ps=score(e,rs);met=metrics([r['label'] for r in rs],ps)
            comparisons.append({'model':k,'cohort':cohort,**met})
            if cohort=='all_available_validation':
                raw += [{'id':r['id'],'group':r['group'],'label':r['label'],'model':k,'score':float(p) if np.isfinite(p) else None} for r,p in zip(rs,ps)]
    # With no independent common validation cohort, retain a predeclared RF default.
    candidates=[x for x in comparisons if x['cohort']=='paired_four_modality_validation' and x['model'].endswith('__all_four') and x['n']>=4 and {r['label'] for r in complete}=={0,1}]
    best=sorted(candidates,key=lambda x:(-x['f1'],x['model']))[0]['model'] if candidates else None
    selected=best.split('__')[0] if best else 'random_forest'
    bundle={'schema':SCHEMA,'features':FEATURES,'entries':entries,'selected_family':selected,'scope':scope,
            'selection':'validation_all_four_f1_at_0.5' if best else 'predeclared_random_forest_no_common_validation',
            'train_ids':sorted(r['id'] for r in train),'train_groups':sorted({r['group'] for r in train}),'inference_policy':'available-subset-v1','threshold':.5,'seed':SEED,'not_for_production':True}
    predictions=predict(bundle,records)
    for cohort,rs in [('all_available_validation',val),('paired_four_modality_validation',complete)]:
        byid={r['id']:r for r in predictions};ps=[byid[r['id']]['late_equal_score'] for r in rs]
        comparisons.append({'model':selected+'__late_equal','cohort':cohort,**metrics([r['label'] for r in rs],[np.nan if p is None else p for p in ps])})
    output.mkdir(parents=True);(output/'models').mkdir()
    joblib.dump(bundle,output/'models'/'bundle.joblib')
    restored=joblib.load(output/'models'/'bundle.joblib')
    replayed=predict(restored,records)
    for before,after in zip(predictions,replayed):
        for key in ('score','feature_fusion_score','late_equal_score'):
            if before[key] is None:
                if after[key] is not None:raise ValueError('serialization_mismatch')
            elif not np.isclose(before[key],after[key],rtol=0,atol=1e-12):raise ValueError('serialization_mismatch')
        if before['prediction']!=after['prediction']:raise ValueError('serialization_mismatch')
    for k,e in entries.items():joblib.dump({**e,'schema':SCHEMA,'scope':scope},output/'models'/(k+'.joblib'))
    write_json(output/'model_status.json',status);write_json(output/'comparison.json',comparisons)
    (output/'predictions.jsonl').write_text(''.join(json.dumps(p,allow_nan=False)+'\n' for p in predictions))
    (output/'validation_scores.jsonl').write_text(''.join(json.dumps(p,allow_nan=False)+'\n' for p in raw))
    import pandas as pd
    pd.DataFrame(comparisons).to_csv(output/'comparison.csv',index=False)
    pd.DataFrame([{k:v for k,v in p.items() if k not in ('individual_scores',)} | {m+'_score':p['individual_scores'].get(m) for m in FEATURES} for p in predictions]).to_csv(output/'predictions.csv',index=False)
    write_json(output/'feature_registry.json',{'schema':SCHEMA,'features':FEATURES,'feature_counts':{m:len(n) for m,n in FEATURES.items()}})
    coverage=[{'partition':part,'label':label,'n':len(rs),'modalities':{m:sum(available(r,m) for r in rs) for m in FEATURES}}
        for part in ('train','validation','held') for label in (0,1,None)
        if (rs:=[r for r in records if r['partition']==part and r.get('label')==label])]
    write_json(output/'coverage.json',coverage)
    from datetime import datetime, timezone
    import importlib.metadata
    receipt={'finished_at_utc':datetime.now(timezone.utc).isoformat(),
        'input_records_sha256':hashlib.sha256(json.dumps(records,sort_keys=True,allow_nan=False).encode()).hexdigest(),
        'implementation_sha256':{p.name:sha(p) for p in Path(__file__).parent.glob('*.py')},
        'package_versions':{p:importlib.metadata.version(p) for p in ('numpy','scikit-learn','pandas','Pillow','joblib','tldextract')},
        'schema':SCHEMA,'scope':scope,'train_rows':len(train),'validation_rows':len(val),
        'paired_four_modality_validation_rows':len(complete),'trained_models':len(entries),'model_status':status,
        'selected_family':selected,'selection':bundle['selection'],'seed':SEED,'threshold':.5,
        'test_evaluations':0,'serialization_verified':True,'models_sha256':{p.name:sha(p) for p in (output/'models').glob('*.joblib')},
        'limitations':['Source assertions and assisted human review labels are not independent adjudication.',
            'Small selected cohort; validation scores are exploratory, not generalization evidence.',
            'HTTP metadata, not packet captures. No calibrated probability or zero-day claim.',
            'No trained model is created for an entirely unavailable modality.']}
    write_json(output/'receipt.json',receipt);return receipt
