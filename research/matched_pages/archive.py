"""Read existing public archives into an encrypted, score-blind collection packet."""
import itertools
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode, urlsplit

from phishing_url.url_cleaning import registered_domain
from research.full_model_v1.acquire import source_label
from research.urlscan_v1.client import Client, CaptureError, scan_id
from research.urlscan_v1.secure_store import seal_directory
from research.submission_v3.challenge import digest, structure

QUERIES = [
    (0, 'page.domain:edu AND filename:login'), (0,'page.domain:gov AND filename:login'),
    (0, 'page.domain:edu AND page.url:login'), (0,'page.domain:gov AND page.url:login'),
    (0, 'page.domain:edu AND stats.requests:[1 TO 22]'),
    (0, 'page.domain:gov AND stats.requests:[1 TO 22]'),
    (1, 'task.source:openphish'), (1,'task.source:phishtank'),
    (1, 'task.source:openphish AND stats.requests:[1 TO 35]'),
    (1, 'task.source:phishtank AND stats.requests:[1 TO 35]')]

def eligible_control(url):
    p=urlsplit(url)
    domain=registered_domain(url)
    if not domain or not domain.endswith(('.edu','.gov')) or p.username or p.password:
        return False
    return p.hostname in (domain,'www.'+domain) or bool(re.match(
        r'^(?:cas|idp|login|auth|weblogin|identity|sso|portal|signin|accounts|shibboleth|webmail)[.-]',p.hostname or ''))

def main(out):
    root=out/'raw'
    root.mkdir(parents=True)
    cli=Client(os.environ['URLSCAN_API_KEY'],request_limit=300,interval=.45,attempts=1)
    candidates=[{},{}]
    counts=Counter()
    try:
        for y,query in QUERIES:
            data=json.loads(cli.get('/api/v1/search/?'+urlencode(dict(q=query+' AND page.status:200 AND task.visibility:public',size=100))).body)
            for hit in data.get('results',[]):
                uid=hit['_id']
                page=hit['page']['url']
                d=registered_domain(page)
                if not d or (not y and not eligible_control(page)):
                    continue
                candidates[y][uid]=(page, d, hit['page'].get('title',''))
        pools=[]
        for y, hits in enumerate(candidates):
            seen=set()
            ordered=[]
            for uid,(page,d,title) in sorted(hits.items(),key=lambda x:(
                    not bool(re.search(r'log.?in|sign.?in|webmail|authentica',x[1][2],re.I)),digest(x[0]))):
                if d not in seen:
                    ordered.append(uid)
                    seen.add(d)
            pools.append(ordered)
        for both in itertools.zip_longest(*pools):
            for y,uid in enumerate(both):
                if not uid or counts['accepted_'+str(y)]>=44:
                    continue
                scan_id(uid)
                counts['tried_'+str(y)]+=1
                try:
                    j=json.loads(cli.get('/api/v1/result/'+uid+'/').body)
                    t,p=j['task'],j['page']
                    if t.get('uuid')!=uid or t.get('visibility')!='public' or int(p.get('status',0))!=200:
                        continue
                    if registered_domain(p['url'])!=registered_domain(t['url']):
                        continue
                    if y and source_label(j,1)!=1:
                        continue
                    if not y and (not all(eligible_control(u) for u in (p['url'],t['url'])) or
                            any(v.get('malicious') for v in j.get('verdicts',{}).values() if isinstance(v,dict))):
                        continue
                    if not j.get('data',{}).get('requests'):
                        continue
                    markup=cli.get('/dom/'+uid+'/').body
                    if len(markup)>2*1024**2:
                        continue
                    s=markup.decode('utf-8-sig')
                    if structure(s)[1]>=200 and 'password' not in s.lower():
                        continue
                    png=cli.get('/screenshots/'+uid+'.png').body
                    if not png.startswith(b'\x89PNG'):
                        continue
                    folder=root/uid
                    folder.mkdir()
                    (folder/'dom.txt').write_bytes(markup)
                    (folder/'shot.png').write_bytes(png)
                    (folder/'result.json').write_text(json.dumps(j))
                    (folder/'label.txt').write_text(str(y))
                    counts['accepted_'+str(y)]+=1
                except CaptureError as exc:
                    if exc.status in (401,403,429) or exc.code=='request_budget_exhausted':
                        raise
                    counts[exc.code]+=1
                except (KeyError,ValueError,UnicodeError):
                    counts['malformed']+=1
    except CaptureError as exc:
        counts['stop_'+exc.code]+=1
    counts['requests']=cli.requests
    (root/'receipt.json').write_text(json.dumps(counts))
    print(json.dumps(counts))
    seal_directory(root,out/'matched.enc',Path('research/matched_pages/public.pem'))
if __name__=='__main__':
    main(Path(sys.argv[1]))
