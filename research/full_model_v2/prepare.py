"""Hash-verified capture preparation; frozen group holdout before model fitting."""
import argparse,copy,json,hashlib,io
import numpy as np
from PIL import Image
from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit
from research.full_model_v1.core import sha,write_json
from research.full_model_v1.split import assign_groups,grouped_split,historical_matches
from research.urlscan_v1.similarity import dom_signature
from phishing_url.url_cleaning import registered_domain
from .features import FEATURES,vector,url_features,dom_features,visual_features,http_features
from .acquire import accepted_label
SCHEMA='core-multimodal-v2'
def image_hash(data):
 with Image.open(io.BytesIO(data)) as image:
  a=np.asarray(image.convert('L').resize((9,8)),dtype=float)
 return int(''.join('1' if x else '0' for x in (a[:,1:]>a[:,:-1]).ravel()),2)

def near_image_groups(rows):
 parent=list(range(len(rows)))
 def find(i):
  while parent[i]!=i:parent[i]=parent[parent[i]];i=parent[i]
  return i
 for i,a in enumerate(rows):
  if a.get('near_image_hash') is None:continue
  for k,b in enumerate(rows[:i]):
   if b.get('near_image_hash') is not None and (a['near_image_hash']^b['near_image_hash']).bit_count()<=4:parent[find(i)]=find(k)
 groups={}
 for i,r in enumerate(rows):
  if r.get('near_image_hash') is not None:groups.setdefault(find(i),[]).append(r)
 for group in groups.values():
  h=hashlib.sha256('\n'.join(sorted(r['id'] for r in group)).encode()).hexdigest()
  for r in group:r['historical_group']='image-component-'+h

def manual_rows(root,reviews,snapshots):
 from research.full_model_v1.intake import manual
 from research.manual_review_v1.train_pilot import read_csv
 raw={r['review_id']:r for r in read_csv(reviews)};rows=[]
 for r in manual(root,reviews,snapshots):
  if r['partition']!='train':continue
  c=raw[r['id']];url=c['url_defanged'].replace('hxxps://','https://',1).replace('hxxp://','http://',1)
  r['schema']=SCHEMA;r['features']={m:[None]*len(v) for m,v in FEATURES.items()};r['features']['url']=vector('url',url_features(url));r['features']['dom']=vector('dom',dom_features((snapshots/c['snapshot_file']).read_text(),url));rows.append(r)
 return rows

def captures(folder):
 rows=[]
 for c in json.loads((folder/'records.json').read_text()):
  data={}
  for kind,a in c['artifacts'].items():
   p=folder/c['id']/a['file']
   if p.is_symlink() or not p.resolve().is_relative_to(folder.resolve()) or sha(p)!=a['sha256'] or p.stat().st_size!=a['bytes']:raise ValueError('artifact_integrity')
   data[kind]=p.read_bytes()
  j=json.loads(data['result']);t=j['task']
  if t['uuid']!=c['id'] or t['time']!=c['captured_at'] or t['url']!=c['url'] or j['page']['url']!=c['final_url']:raise ValueError('capture_alignment')
  if c['label_source'] not in ('urlscan_phishing_verdict','official_root_assumed_benign','official_page_assumed_benign'):raise ValueError('unknown_label_provenance')
  allowed=c.get('allowlisted_domain') or registered_domain(c['url'])
  if accepted_label(j,c['label'],allowed)!=c['label']:raise ValueError('unsupported_source_label')
  f={m:[None]*len(names) for m,names in FEATURES.items()};f['url']=vector('url',url_features(c['url']));reasons={}
  for modality,kind,fn in [('dom','dom',lambda b:dom_features(b.decode('utf-8-sig'),c['final_url'])),('visual','screenshot',visual_features),('http','result',lambda b:http_features(json.loads(b)))]:
   if kind not in data:reasons[modality]='artifact_missing';continue
   try:f[modality]=vector(modality,fn(data[kind]))
   except (ValueError,UnicodeError,OSError):reasons[modality]='extraction_failed'
  rows.append({'schema':SCHEMA,'id':c['id'],'partition':'train','group':'pending','label':c['label'],'label_source':c['label_source'],'features':f,'missing_reasons':reasons,'domain':registered_domain(c['final_url']),'submitted_domain':registered_domain(c['url']),'html_sha256':hashlib.sha256(data['dom']).hexdigest() if 'dom' in data else None,'image_sha256':hashlib.sha256(data['screenshot']).hexdigest() if 'screenshot' in data else None,'near_image_hash':image_hash(data['screenshot']) if 'screenshot' in data and 'visual' not in reasons else None,'template_sha256':dom_signature(data['dom'])['canonical_sha256'] if 'dom' in data else None,'provenance':{'captured_at':c['captured_at'],'capture_sha256':sha(folder/c['id']/'capture.json'),'human_reviewed':False,'inner_page':urlsplit(c['url']).path not in ('','/')}})
 return rows

def run(folders,old_records,root,output,reviews=None,snapshots=None):
 rows=[];seen=set()
 for folder in folders:
  for r in captures(folder):
   if r['id'] not in seen:rows.append(r);seen.add(r['id'])
 source_count=len(rows)
 if reviews:rows+=manual_rows(root,reviews,snapshots)
 near_image_groups(rows)
 old=[json.loads(x) for x in old_records.read_text().splitlines()]
 historical,audit=historical_matches(rows,root)
 # Any linked old development domain/content stays outside the new holdout.
 combined=copy.deepcopy(rows)+old;assign_groups(combined)
 oldgroups={r['group'] for r in combined[len(rows):]}
 forced={r['id'] for r in rows if r['label_source']=='single-human-assisted-pilot-v1'}|set(historical)|{r['id'] for r in combined[:len(rows)] if r['group'] in oldgroups}
 receipt=grouped_split(rows,output,force_train_ids=forced)
 write_json(output/'feature_registry.json',{'schema':SCHEMA,'features':FEATURES,'source_labels_excluded':True})
 write_json(output/'historical_overlap.json',dict(audit,old_development_linked_rows=sum(r['id'] in forced for r in rows),forced_train_ids=sorted(forced)))
 write_json(output/'data_inventory.json',{'rows':len(rows),'source_rows':source_count,'manual_fit_rows':len(rows)-source_count,'complete':sum(all(any(v is not None for v in r['features'][m]) for m in FEATURES) for r in rows),'labels':dict(Counter(str(r['label']) for r in rows)),'domains_by_class':{str(y):len({r['domain'] for r in rows if r['label']==y}) for y in (0,1)},'inner_pages_by_class':{str(y):sum(r['provenance'].get('inner_page',False) for r in rows if r['label']==y) for y in (0,1)},'unknown_campaign_overlap':'not ruled out','test_evaluations':0})
 return receipt
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--captures',type=Path,nargs='+',required=True);p.add_argument('--old-development',type=Path,required=True);p.add_argument('--root',type=Path,default=Path('.'));p.add_argument('--output',type=Path,required=True);p.add_argument('--reviews',type=Path);p.add_argument('--snapshots',type=Path);a=p.parse_args();print(json.dumps(run(a.captures,a.old_development,a.root,a.output,a.reviews,a.snapshots)))
