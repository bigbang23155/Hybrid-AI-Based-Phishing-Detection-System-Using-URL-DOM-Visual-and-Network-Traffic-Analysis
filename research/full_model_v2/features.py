"""Versioned passive features. Never reads verdicts, source labels or reputation."""
from collections import Counter
from html.parser import HTMLParser
from urllib.parse import urlsplit,urljoin
import io,math,re
import numpy as np
from PIL import Image,ImageOps
from phishing_url.features import extract_features,FEATURE_NAMES
from phishing_url.dom_features import extract_dom_features,DOM_FEATURE_NAMES
from research.assignment04_v1.visual import extract as visual_v1,NAMES as VN
from research.multimodal_v1.network_http import extract as http_v1,NAMES as HN,get
from phishing_url.url_cleaning import registered_domain

URL_EXTRA=('host_entropy','path_entropy','percent_ratio','host_digit_ratio','longest_host_token','host_token_count','path_segment_count','max_path_segment_length','query_parameter_count','url_nonascii_ratio','punycode_host','host_hyphen_ratio')
DOM_EXTRA=('html_log_bytes','text_log_chars','text_to_html_ratio','title_length','email_inputs','submit_controls','input_per_form','password_per_input','form_per_tag','script_per_tag','resource_per_tag','inline_script_ratio','empty_action_ratio','cross_registered_form_ratio','cross_registered_resource_ratio','login_word_density','copyright_present','image_per_tag')
VIS_EXTRA=tuple(f'block_{i}_{s}' for i in range(16) for s in ('gray_std','edge_density'))+('aspect_log','gray_std','saturation_mean','white_ratio','dark_ratio','edge_density','horizontal_edge_ratio','center_edge_ratio')
HTTP_EXTRA=('url_coverage','status_coverage','mime_coverage','bytes_coverage','observed_3xx_ratio','observed_4xx_ratio','observed_5xx_ratio','observed_js_ratio','observed_image_ratio','observed_html_ratio','request_domain_count','cross_registered_request_ratio','request_domain_entropy','bytes_log_total','bytes_log_mean','bytes_log_std','largest_request_share','main_csp','main_hsts','main_frame_policy','main_nosniff','main_secure_transport')
FEATURES={'url':list(FEATURE_NAMES)+list(URL_EXTRA),'dom':list(DOM_FEATURE_NAMES)+list(DOM_EXTRA),'visual':list(VN)+list(VIS_EXTRA),'http':list(HN)+list(HTTP_EXTRA)}
BASE_WIDTH={'url':len(FEATURE_NAMES),'dom':len(DOM_FEATURE_NAMES),'visual':len(VN),'http':len(HN)}
def ratio(a,b):return a/b if b else 0.
def entropy(s):
 c=Counter(s);n=sum(c.values());return -sum(v/n*math.log2(v/n) for v in c.values()) if n else 0.
def url_features(url):
 p=urlsplit(url);h=p.hostname or '';tokens=re.split(r'[.\-]',h);segments=[s for s in p.path.split('/') if s]
 values=[entropy(h),entropy(p.path),ratio(url.count('%'),len(url)),ratio(sum(c.isdigit() for c in h),len(h)),max(map(len,tokens),default=0),len(tokens),len(segments),max(map(len,segments),default=0),len(p.query.split('&')) if p.query else 0,ratio(sum(ord(c)>127 for c in url),len(url)),int('xn--' in h),ratio(h.count('-'),len(h))]
 return dict(extract_features(url),**dict(zip(URL_EXTRA,values)))
class Parser(HTMLParser):
 def __init__(self):super().__init__(convert_charrefs=True);self.tags=[];self.text=[];self.title=[];self.inside_title=False;self.skip=0
 def handle_starttag(self,tag,attrs):
  self.tags.append((tag,dict(attrs)));self.inside_title|=tag=='title'
  if tag in ('script','style'):self.skip+=1
 def handle_endtag(self,tag):
  if tag=='title':self.inside_title=False
  if tag in ('script','style'):self.skip=max(0,self.skip-1)
 def handle_data(self,data):
  if not self.skip:self.text.append(data)
  if self.inside_title:self.title.append(data)
def dom_features(html,url):
 if len(html.encode())>2*1024*1024:raise ValueError('html_size_limit')
 p=Parser();p.feed(html);base=extract_dom_features(html,url);n=max(1,len(p.tags));text=' '.join(p.text);words=re.findall(r'\w+',text.lower());forms=[a for t,a in p.tags if t=='form'];inputs=[a for t,a in p.tags if t=='input'];scripts=[a for t,a in p.tags if t=='script'];resources=[a.get('src') or a.get('href') for t,a in p.tags if t in ('script','img','iframe','link') and (a.get('src') or a.get('href'))];root=registered_domain(url)
 def outside(x):
  u=urljoin(url,x);return urlsplit(u).scheme in ('http','https') and registered_domain(u)!=root
 values=[math.log1p(len(html.encode())),math.log1p(len(text)),ratio(len(text),len(html)),len(''.join(p.title)),sum((a.get('type') or '').strip().lower()=='email' for a in inputs),sum(t=='button' or (t=='input' and (a.get('type') or '').strip().lower() in ('submit','button')) for t,a in p.tags),ratio(len(inputs),len(forms)),ratio(base['password_input_count'],len(inputs)),len(forms)/n,len(scripts)/n,len(resources)/n,ratio(sum(not a.get('src') for a in scripts),len(scripts)),ratio(sum(not a.get('action') or a.get('action')=='#' for a in forms),len(forms)),ratio(sum(outside(a['action']) for a in forms if a.get('action')),len(forms)),ratio(sum(outside(x) for x in resources),len(resources)),ratio(sum(w in ('login','signin','password','verify','account','secure','verification') for w in words),len(words)),int('copyright' in text.lower() or '©' in text),sum(t=='img' for t,a in p.tags)/n]
 return dict(base,**dict(zip(DOM_EXTRA,values)))
def visual_features(data):
 base=visual_v1(data)['values'] # validates byte/pixel/frame limits first
 with Image.open(io.BytesIO(data)) as im:
  w,h=im.size;im=ImageOps.exif_transpose(im).convert('RGB');im=ImageOps.fit(im,(128,128),method=Image.Resampling.BILINEAR,centering=(.5,0));a=np.asarray(im,dtype=float)/255
 gray=a@np.array([.299,.587,.114]);dy,dx=np.gradient(gray);mag=np.hypot(dx,dy);edge=mag>.06;v=[]
 for y in range(4):
  for x in range(4):v.extend([gray[y*32:(y+1)*32,x*32:(x+1)*32].std(),edge[y*32:(y+1)*32,x*32:(x+1)*32].mean()])
 mx=a.max(2);mn=a.min(2);sat=(mx-mn)/np.maximum(mx,1e-6)
 v.extend([math.log(w/h),gray.std(),sat.mean(),(gray>.95).mean(),(gray<.1).mean(),edge.mean(),ratio(float(np.abs(dy).sum()),float(np.abs(dx).sum()+np.abs(dy).sum())),ratio(float(edge[32:96,32:96].sum()),float(edge.sum()))])
 return dict(base,**dict(zip(VIS_EXTRA,map(float,v))))
def http_features(j):
 base=http_v1(j)['values'];req=get(j,'data','requests')
 if not isinstance(req,list):return dict(base,**dict.fromkeys(HTTP_EXTRA))
 n=len(req);urls=[get(r,'request','request','url') for r in req];valid=[u for u in urls if isinstance(u,str) and urlsplit(u).scheme in ('http','https') and urlsplit(u).hostname]
 statuses=[get(r,'response','response','status') for r in req];statuses=[x for x in statuses if type(x) is int and 100<=x<=599]
 mimes=[get(r,'response','response','mimeType') for r in req];mimes=[x.lower().split(';')[0] for x in mimes if isinstance(x,str) and x]
 sizes=[get(r,'response','encodedDataLength') for r in req];sizes=[x for x in sizes if type(x) in (int,float) and np.isfinite(x) and 0<=x<=2**53-1]
 ds=[registered_domain(u) for u in valid];root=registered_domain(j.get('page',{}).get('url',''));primary=[r for r in req if get(r,'request','primaryRequest') is True]
 main=primary[-1] if primary else None;headers=get(main,'response','response','headers');headers={k.lower():v for k,v in headers.items()} if isinstance(headers,dict) else None
 values=[ratio(len(valid),n),ratio(len(statuses),n),ratio(len(mimes),n),ratio(len(sizes),n)]
 values += [sum(x//100==k for x in statuses)/len(statuses) if statuses else None for k in (3,4,5)]
 values += [sum(predicate(x) for x in mimes)/len(mimes) if mimes else None for predicate in (lambda x:'javascript' in x,lambda x:x.startswith('image/'),lambda x:x=='text/html')]
 values += [len(set(ds)) if valid else None,ratio(sum(d!=root for d in ds),len(ds)) if valid and root else None,entropy(ds) if valid else None]
 values += [math.log1p(sum(sizes)) if sizes else None,float(np.log1p(sizes).mean()) if sizes else None,float(np.log1p(sizes).std()) if sizes else None,ratio(max(sizes),sum(sizes)) if sizes else None]
 values += [int(k in headers) if headers is not None else None for k in ('content-security-policy','strict-transport-security','x-frame-options','x-content-type-options')]
 state=get(main,'response','response','securityState');values += [int(state=='secure') if isinstance(state,str) else None]
 return dict(base,**dict(zip(HTTP_EXTRA,values)))
def vector(mod,d):return [d.get(n) for n in FEATURES[mod]]
