"""Core-v2 local inference and portable result viewer."""
import argparse,json,html
from pathlib import Path
import joblib
from research.full_model_v1.server import PAGE
from research.full_model_v1.cli import demo
from research.full_model_v1.core import write_json
from .features import FEATURES,vector,url_features,dom_features
from .prepare import SCHEMA
from .model import predict

def input_record(url,source=''):
 from urllib.parse import urlsplit
 if not isinstance(url,str) or len(url)>8192 or urlsplit(url).scheme not in ('http','https') or not urlsplit(url).hostname:raise ValueError('invalid_url')
 if not isinstance(source,str) or len(source.encode())>2*1024*1024:raise ValueError('html_limit')
 f={m:[None]*len(v) for m,v in FEATURES.items()};f['url']=vector('url',url_features(url))
 if source.strip():f['dom']=vector('dom',dom_features(source,url))
 return {'schema':SCHEMA,'id':'interactive-input','partition':'inference','features':f}

def handler(bundle, predict_batch=predict):
 from http.server import BaseHTTPRequestHandler
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*args):pass
  def respond(self,status,data,kind='application/json'):
   self.send_response(status);self.send_header('Content-Type',kind+'; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data)
  def do_GET(self):self.respond(200,PAGE.encode(),'text/html') if self.path=='/' else self.respond(404,b'{}')
  def do_POST(self):
   if self.path!='/predict':self.respond(404,b'{}');return
   try:
    n=int(self.headers.get('Content-Length','0'))
    if not 0<n<=3_000_000:raise ValueError('request_size')
    j=json.loads(self.rfile.read(n));r=input_record(j.get('url'),j.get('html',''));self.respond(200,json.dumps(predict_batch(bundle,[r])[0],allow_nan=False).encode())
   except (ValueError,TypeError,KeyError,AttributeError):self.respond(400,b'{"error":"invalid_request_or_features"}')
 return Handler

def render(run,out):
 rows=[json.loads(x) for x in (run/'predictions.jsonl').read_text().splitlines()];receipt=json.loads((run/'receipt.json').read_text())
 for r in rows:
  r.update({'input_scope':str(r.get('label_source'))+' / '+r['partition'],'family':r['selected_model'],'fusion':r['selected_model']+(' / missing-modality fallback' if r['fallback'] else '')+' / decision threshold '+format(r['threshold'],'.3f'),'available_modalities':list(r['individual_scores']),'untrained_modalities':[]})
 out.write_text(demo(rows,{'scope':'core-v2-development-validation-not-independent-test','trained_models':receipt.get('candidate_models_total',receipt['base_models_v2'])+receipt['meta_models']}))
if __name__=='__main__':
 p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
 q=sub.add_parser('predict');q.add_argument('--records',type=Path,required=True);q.add_argument('--bundle',type=Path,required=True);q.add_argument('--policy',choices=['url','dom','visual','http','weighted_fusion','stacked_fusion','equal_fusion','url_dom','url_dom_visual','all_four']);q.add_argument('--output',type=Path,required=True)
 q=sub.add_parser('predict-url');q.add_argument('--url',required=True);q.add_argument('--html',type=Path);q.add_argument('--bundle',type=Path,required=True);q.add_argument('--policy',choices=['url','dom','visual','http','weighted_fusion','stacked_fusion','equal_fusion','url_dom','url_dom_visual','all_four']);q.add_argument('--output',type=Path,required=True)
 q=sub.add_parser('demo');q.add_argument('--run',type=Path,required=True);q.add_argument('--output',type=Path,required=True)
 q=sub.add_parser('serve');q.add_argument('--bundle',type=Path,required=True);q.add_argument('--policy',choices=['url','dom','visual','http','weighted_fusion','stacked_fusion','equal_fusion','url_dom','url_dom_visual','all_four']);q.add_argument('--port',type=int,default=8765)
 a=p.parse_args()
 if hasattr(a,'output') and a.output.exists():raise ValueError('fresh_output_required')
 if a.command=='demo':render(a.run,a.output)
 else:
  bundle=joblib.load(a.bundle)
  if bundle.get('schema')!=SCHEMA:raise ValueError('bundle_schema')
  if a.policy:bundle['selected']=a.policy
  if a.command=='serve':
   from http.server import ThreadingHTTPServer
   print('Local inference: http://127.0.0.1:'+str(a.port),flush=True);ThreadingHTTPServer(('127.0.0.1',a.port),handler(bundle)).serve_forever()
  else:
   rows=[json.loads(x) for x in a.records.read_text().splitlines()] if a.command=='predict' else [input_record(a.url,a.html.read_text() if a.html else '')]
   write_json(a.output,predict(bundle,rows))
