"""Bounded GET-only public acquisition with domain-diverse candidate ordering."""
import argparse,json,os,hashlib
from collections import Counter,defaultdict
from datetime import datetime,timezone
from pathlib import Path
from urllib.parse import urlencode,urlsplit
from research.urlscan_v1.client import Client,CaptureError,json_object,scan_id
from research.urlscan_v1.collector import validate_png
from research.urlscan_v1.secure_store import seal_directory,public_key
from research.full_model_v1.acquire import BENIGN,source_label,digest,dump
from phishing_url.url_cleaning import registered_domain

DOMAINS=tuple(dict.fromkeys(BENIGN+('harvard.edu','yale.edu','princeton.edu','cornell.edu','berkeley.edu','umich.edu','utexas.edu','washington.edu','ucla.edu','nyu.edu','ox.ac.uk','cam.ac.uk','ed.ac.uk','ucl.ac.uk','imperial.ac.uk','anu.edu.au','unimelb.edu.au','unsw.edu.au','nus.edu.sg','ntu.edu.sg','ntu.edu.tw','nthu.edu.tw','ncku.edu.tw','nctu.edu.tw','nycu.edu.tw','u-tokyo.ac.jp','kyoto-u.ac.jp','ethz.ch','epfl.ch','utoronto.ca','ubc.ca','mcgill.ca','apache.org','postgresql.org','sqlite.org','rust-lang.org','golang.org','r-project.org','numpy.org','pandas.pydata.org','scipy.org','scikit-learn.org','pytorch.org','tensorflow.org','jupyter.org','libreoffice.org','gimp.org','inkscape.org','blender.org','videolan.org','openssl.org','curl.se','gnu.org','eff.org','archive.org','wikimedia.org','wikipedia.org','openstreetmap.org','redcross.org','unicef.org','worldbank.org','imf.org','oecd.org','europa.eu','gov.uk','canada.ca','australia.gov.au','data.gov','census.gov','usgs.gov','energy.gov','epa.gov','cdc.gov','fda.gov','ncbi.nlm.nih.gov','microsoft.com','apple.com','adobe.com','zoom.us','dropbox.com','salesforce.com','shopify.com','atlassian.com','notion.so','slack.com')))
POLICY={'version':'public-domain-diverse-v2','target_per_class':80,'max_per_domain':2,'max_results_examined':350,'request_budget':850,'search_pages_per_positive_query':5,'seed':4940429,'new_scan_submissions':0,'historical_private_queries':0,'source_labels_not_human':True,'negative_page_policy':'allowlisted exact root/www hostname, any path, same final host','ordering':'seeded round-robin registered domains; class interleaved','window':'2026-10-30 through 2026-11-29; account scope may be shorter'}

def accepted_label(j,label,domain=None):
 if label==1:return source_label(j,1)
 try:
  start=urlsplit(j['task']['url']);end=urlsplit(j['page']['url'])
  if domain not in DOMAINS or j['task']['visibility']!='public' or not 200<=int(j['page']['status'])<300:return None
  if start.scheme not in ('http','https') or end.scheme not in ('http','https'):return None
  if start.hostname not in (domain,'www.'+domain) or end.hostname not in (domain,'www.'+domain):return None
  if any(v.get('malicious') is True for v in j.get('verdicts',{}).values() if isinstance(v,dict)):return None
  return 0
 except (KeyError,ValueError,TypeError):return None

def diverse(hits,excluded):
 groups=defaultdict(list);seen=set()
 for label,domain,h in hits:
  uid=h.get('_id');url=h.get('page',{}).get('url')
  if not uid or uid in seen or uid in excluded or not url:continue
  seen.add(uid);groups[(label,registered_domain(url))].append((label,domain,h))
 for g in groups:groups[g].sort(key=lambda x:digest((str(POLICY['seed'])+x[2]['_id']).encode()))
 order=sorted(groups,key=lambda g:digest((str(POLICY['seed'])+str(g)).encode()))
 # At most three candidates from a domain per pass, not three accepted pages.
 for depth in range(max(map(len,groups.values()),default=0)):
  for label in (0,1):
   for g in order:
    if g[0]==label and len(groups[g])>depth:yield groups[g][depth]

def run(work,publish,recipient,client,exclude):
 if work.exists() or publish.exists():raise ValueError('fresh_output_required')
 public_key(recipient.read_bytes());work.mkdir(parents=True,mode=0o700)
 hits=[];records=[];attempts=[];counts=Counter();domains=Counter();stop=None;searches=[]
 old=json.loads(exclude.read_text()) if exclude else {'ids':[],'domains':{}}
 def search(q,pages=1):
  after=None
  for page in range(pages):
   params={'q':q,'size':100}
   if after:params['search_after']=','.join(map(str,after))
   j=json_object(client.get('/api/v1/search/?'+urlencode(params)));results=j.get('results',[])
   dump(work/('search-'+str(len(searches))+'.json'),j)
   searches.append({'query':q,'page':page,'results':len(results),'search_date_limit_days':j.get('search_date_limit_days')})
   yield from results
   if len(results)<100:break
   newer=results[-1].get('sort')
   if not newer or newer==after:break
   after=newer
 try:
  # Root AND inner pages are eligible, but sources remain explicitly assumed benign.
  for start in range(0,len(DOMAINS),10):
   ds=DOMAINS[start:start+10]
   names=[n for d in ds for n in (d,'www.'+d)]
   q='task.domain.keyword:('+ ' OR '.join(names)+') AND task.visibility:public AND page.status:200'
   for h in search(q):
    host=urlsplit(h.get('task',{}).get('url','')).hostname
    domain=next((d for d in ds if host in (d,'www.'+d)),None)
    if domain:hits.append((0,domain,h))
  for clause in ('task.source:(openphish OR phishtank)','task.tags:phishing'):
   q=clause+' AND task.visibility:public AND page.status:200 AND date:[2026-10-30 TO 2026-11-29]'
   hits.extend((1,None,h) for h in search(q,POLICY['search_pages_per_positive_query']))
  for label,domain,h in diverse(hits,set(old['ids'])):
   if counts[label]>=POLICY['target_per_class']:continue
   guess=registered_domain(h['page']['url'])
   if domains[guess]>=POLICY['max_per_domain'] or old.get('domains',{}).get(guess,0)>=2:continue
   if len(attempts)>=POLICY['max_results_examined']:break
   uid=scan_id(h['_id']);a={'id':uid,'source_class':label,'status':'attempted'};attempts.append(a)
   try:
    j=json_object(client.result(uid))
    if j.get('task',{}).get('uuid')!=uid:raise ValueError('scan_identity_mismatch')
    if accepted_label(j,label,domain)!=label:a['status']='source_label_or_page_quality_not_supported';continue
    dom=registered_domain(j['page']['url'])
    if domains[dom]+old.get('domains',{}).get(dom,0)>=POLICY['max_per_domain']:a['status']='domain_cap';continue
    payloads={'result':json.dumps(j).encode()}
    for kind,path in [('dom','/dom/'+uid+'/'),('screenshot','/screenshots/'+uid+'.png')]:
     try:
      b=client.get(path).body
      if kind=='screenshot':validate_png(b)
      elif len(b)>2*1024*1024 or b'<' not in b:raise ValueError('invalid_dom')
      payloads[kind]=b
     except CaptureError as exc:
      if exc.status in (401,403,429) or exc.code in ('request_budget_exhausted','retry_deferred'):raise
      a[kind+'_error']=exc.code
     except ValueError:a[kind+'_error']='invalid_artifact'
    folder=work/uid;folder.mkdir();artifacts={}
    for kind,b in payloads.items():
     fn={'result':'result.json','dom':'dom.html','screenshot':'screenshot.png'}[kind];(folder/fn).write_bytes(b)
     artifacts[kind]={'file':fn,'sha256':digest(b),'bytes':len(b)}
    c={'id':uid,'label':label,'label_source':'urlscan_phishing_verdict' if label else 'official_page_assumed_benign','human_reviewed':False,'url':j['task']['url'],'final_url':j['page']['url'],'domain':dom,'allowlisted_domain':domain,'captured_at':j['task']['time'],'retrieved_at':datetime.now(timezone.utc).isoformat(),'artifacts':artifacts}
    dump(folder/'capture.json',c);records.append(c);counts[label]+=1;domains[dom]+=1;a['status']='complete' if len(artifacts)==3 else 'partial'
    print(json.dumps({'accepted':dict(counts),'unique_domains':len(domains),'requests':client.requests}),flush=True)
   except CaptureError as exc:
    a['status']=exc.code
    if exc.status in (401,403,429) or exc.code in ('request_budget_exhausted','retry_deferred'):raise
 except CaptureError as exc:stop={'code':exc.code,'status':exc.status}
 finally:
  dump(work/'records.json',records);dump(work/'attempts.json',attempts);dump(work/'searches.json',searches);dump(work/'policy.json',POLICY)
  publish.mkdir(parents=True,mode=0o700);dump(publish/'encryption_receipt.json',seal_directory(work,publish/'evidence.enc',recipient))
  summary={'policy':POLICY,'counts':dict(counts),'complete':sum(len(c['artifacts'])==3 for c in records),'unique_domains_by_class':{str(y):len({c['domain'] for c in records if c['label']==y}) for y in (0,1)},'attempts':len(attempts),'requests':client.requests,'candidate_hits':len(hits),'attempt_states':dict(Counter(a['status'] for a in attempts)),'stop':stop,'test_evaluations':0}
  dump(publish/'acquisition_summary.json',summary)
 return summary
if __name__=='__main__':
 p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--publish',type=Path,required=True);p.add_argument('--exclude',type=Path);a=p.parse_args()
 client=Client(os.environ.pop('URLSCAN_API_KEY',''),request_limit=850,interval=2,attempts=2)
 print(json.dumps(run(a.work,a.publish,Path('research/urlscan_v1/config/evidence-recipient.pem'),client,a.exclude)))
