"""Bounded public archived scans, encrypted before upload. Never submits scans.

Labels in this new cohort are provisional source assertions, NOT human reviews.
A benign allowlist is not proof a page is benign. URLscan phishing verdicts can err.
"""
import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlencode, urlsplit
from research.urlscan_v1.client import Client, CaptureError, json_object, scan_id
from research.urlscan_v1.collector import normalized_url, validate_png
from research.urlscan_v1.secure_store import seal_directory, public_key

BENIGN = ('python.org','mozilla.org','mit.edu','stanford.edu','nasa.gov','weather.gov',
          'bbc.com','w3.org','kernel.org','ubuntu.com','debian.org','gnu.org',
          'ietf.org','iana.org','icann.org','nist.gov','noaa.gov','si.edu',
          'loc.gov','nih.gov','who.int','un.org','unesco.org','illinoisstate.edu')
POLICY = {'version':'public-source-pilot-v1','max_per_class':24,'max_results_examined':100,
          'seed':4940429,'request_budget':350,'interval_seconds':3,
          'label_warning':'source labels; not human-adjudicated; not deployment evidence',
          'positive':'public phishing-tag candidate AND urlscan phishing verdict AND HTTP 2xx',
          'negative':'official allowlisted root URL AND same final hostname AND HTTP 2xx AND no malicious verdict',
          'new_scan_submissions':0,'historical_candidates_queried':0}

def digest(b): return hashlib.sha256(b).hexdigest()
def dump(p,x): p.write_text(json.dumps(x,indent=2,allow_nan=False)+'\n')

def source_label(result, expected, domain=None):
    task=result.get('task',{}); page=result.get('page',{})
    if task.get('visibility')!='public': return None
    try:
        start=urlsplit(normalized_url(task['url'])); end=urlsplit(normalized_url(page['url']))
        status=int(page.get('status',0))
    except (ValueError,KeyError,CaptureError): return None
    if not 200<=status<300: return None
    verdicts=result.get('verdicts',{}); us=verdicts.get('urlscan',{})
    if expected==1:
        return 1 if us.get('malicious') is True and 'phishing' in us.get('categories',[]) else None
    allowed={domain,'www.'+domain}
    if (start.hostname not in allowed or end.hostname not in allowed or start.path not in ('','/')
            or start.query or start.fragment): return None
    if any(v.get('malicious') is True for v in verdicts.values() if isinstance(v,dict)): return None
    return 0

def run(work,publish,recipient,client,*,positive_only=False):
    if work.exists() or publish.exists(): raise ValueError('fresh_output_required')
    public_key(recipient.read_bytes());work.mkdir(parents=True,mode=0o700)
    policy=dict(POLICY,positive_only=positive_only)
    dump(work/'policy.json',policy)
    counts=Counter();attempts=[];records=[];seen=set();stop=None
    try:
        candidates=[]
        for domain in (() if positive_only else BENIGN):
            q='task.domain:('+domain+' OR www.'+domain+') AND task.visibility:public'
            found=json_object(client.get('/api/v1/search/?'+urlencode({'q':q,'size':3})))
            dump(work/('search-'+domain+'.json'),found)
            # At most one accepted scan per official domain, so classes retain groups.
            for hit in found.get('results',[]): candidates.append((0,domain,hit))
        q=('task.tags:phishing AND task.visibility:public AND page.status:200 AND date:[2026-11-10 TO 2026-11-27] AND NOT task.domain:edgeone.dev' if positive_only else 'task.tags:phishing AND task.visibility:public AND NOT task.domain:edgeone.dev')
        policy['phishing_query']=q
        dump(work/'policy.json',policy)
        found=json_object(client.get('/api/v1/search/?'+urlencode({'q':q,'size':100})))
        dump(work/'search-phishing.json',found)
        candidates += [(1,None,x) for x in sorted(found.get('results',[]),key=lambda x:digest((str(POLICY['seed'])+x['_id']).encode()))]
        used_domains=set();examined=0
        for expected,domain,hit in candidates:
            if counts[str(expected)]>=POLICY['max_per_class'] or (domain and domain in used_domains): continue
            if examined>=POLICY['max_results_examined']:break
            uid=scan_id(hit['_id'])
            if uid in seen:continue
            seen.add(uid);examined+=1;attempt={'id':uid,'source_class':expected,'status':'attempted'}
            attempts.append(attempt)
            result=json_object(client.get('/api/v1/result/'+uid+'/'))
            if result.get('task',{}).get('uuid')!=uid:raise ValueError('scan_identity_mismatch')
            attempt['main_status']=result.get('page',{}).get('status')
            attempt['provider_phishing']=result.get('verdicts',{}).get('urlscan',{}).get('malicious') is True and 'phishing' in result.get('verdicts',{}).get('urlscan',{}).get('categories',[])
            if source_label(result,expected,domain)!=expected:
                attempt['status']='source_label_or_page_quality_not_supported';continue
            # Cap positive registered domains at two; retain every rejected attempt.
            from phishing_url.url_cleaning import registered_domain
            dom=registered_domain(result['page']['url'])
            if expected==1 and sum(r['domain']==dom for r in records)>=2:
                attempt['status']='domain_cap';continue
            folder=work/uid;folder.mkdir();artifacts={}
            payloads={'result':json.dumps(result).encode()}
            for kind,path in [('dom','/dom/'+uid+'/'),('screenshot','/screenshots/'+uid+'.png')]:
                try:
                    data=client.get(path).body
                    if kind=='screenshot':validate_png(data)
                    elif b'<' not in data or len(data)>2*1024*1024:raise ValueError('dom_size_or_markup')
                    payloads[kind]=data
                except CaptureError as exc:
                    if exc.status in (401,403,429) or exc.code in ('request_budget_exhausted','retry_deferred'):raise
                    attempt[kind+'_error']=exc.code
                except ValueError:attempt[kind+'_error']='invalid_artifact'
            for kind,data in payloads.items():
                filename={'result':'result.json','dom':'dom.html','screenshot':'screenshot.png'}[kind]
                (folder/filename).write_bytes(data);artifacts[kind]={'file':filename,'sha256':digest(data),'bytes':len(data)}
            record={'id':uid,'label':expected,'label_source':'urlscan_phishing_verdict' if expected else 'official_root_assumed_benign',
                'human_reviewed':False,'url':result['task']['url'],'final_url':result['page']['url'],'domain':dom,
                'captured_at':result['task']['time'],'retrieved_at':datetime.now(timezone.utc).isoformat(),'artifacts':artifacts}
            dump(folder/'capture.json',record);records.append(record);counts[str(expected)]+=1
            if domain:used_domains.add(domain)
            attempt['status']='complete' if len(artifacts)==3 else 'partial'
            print(json.dumps({'accepted':dict(counts),'requests':client.requests}),flush=True)
    except CaptureError as exc:stop={'code':exc.code,'http_status':exc.status}
    finally:
        dump(work/'attempts.json',attempts)
        dump(work/'records.json',records)
        publish.mkdir(parents=True,mode=0o700)
        receipt=seal_directory(work,publish/'evidence.enc',recipient);dump(publish/'encryption_receipt.json',receipt)
        summary={'policy':policy,'counts':dict(counts),'attempts':len(attempts),'requests':client.requests,
                 'attempt_states':dict(Counter(x['status'] for x in attempts)),'stop':stop,
                 'complete':sum(len(r['artifacts'])==3 for r in records),'test_evaluated':False}
        dump(publish/'acquisition_summary.json',summary)
    return summary

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--work',type=Path,required=True);p.add_argument('--publish',type=Path,required=True);p.add_argument('--positive-only',action='store_true');a=p.parse_args()
    client=Client(os.environ.pop('URLSCAN_API_KEY',''),request_limit=350,interval=3,attempts=2)
    print(json.dumps(run(a.work,a.publish,Path('research/urlscan_v1/config/evidence-recipient.pem'),client,positive_only=a.positive_only)))
