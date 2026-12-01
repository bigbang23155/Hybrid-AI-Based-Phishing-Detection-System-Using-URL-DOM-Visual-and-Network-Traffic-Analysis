"""Loopback-only live prediction demo. No target-site browsing or outbound requests."""
import argparse,json
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit
import joblib
from phishing_url.features import extract_features
from phishing_url.dom_features import extract_dom_features,MAX_HTML_BYTES
from .core import SCHEMA,predict
from .intake import blank,vector

PAGE='''<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Phishing model · Live local inference</title><style>body{font:17px system-ui;background:#101926;color:#e9eef6;max-width:850px;margin:40px auto;padding:20px}input,textarea,button{box-sizing:border-box;font:inherit;padding:12px;width:100%;margin:10px 0}textarea{height:180px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#1c2b3e;padding:20px}a{color:#8dc2ff}</style><h1>Live local model inference</h1><p>Enter a URL and, optionally, its saved HTML. This demo does not visit the website. Screenshot and HTTP evidence stay missing unless supplied through a verified capture in the CLI.</p><form id="form"><label>URL<input id="url" type="url" required placeholder="https://example.com/"></label><label>Saved HTML (optional)<textarea id="html" placeholder="Paste the saved HTML source"></textarea></label><button>Run model</button></form><pre id="result">Ready</pre><p>Research prototype. Scores are uncalibrated. A model's benign prediction does not establish that a website is safe.</p><script>document.querySelector('#form').onsubmit=async e=>{e.preventDefault();let o=document.querySelector('#result');o.textContent='Running…';try{let r=await fetch('/predict',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url:document.querySelector('#url').value,html:document.querySelector('#html').value})});o.textContent=JSON.stringify(await r.json(),null,2)}catch(e){o.textContent='Inference unavailable'}}</script>'''

def build_input(url,html=''):
    if not isinstance(url,str) or len(url)>8192 or urlsplit(url).scheme not in ('http','https') or not urlsplit(url).hostname:raise ValueError('invalid_url')
    if not isinstance(html,str) or len(html.encode())>MAX_HTML_BYTES:raise ValueError('html_size_limit')
    f=blank();f['url']=vector('url',extract_features(url))
    if html.strip():f['dom']=vector('dom',extract_dom_features(html,url))
    return {'schema':SCHEMA,'id':'interactive-input','partition':'inference','features':f}

def handler(bundle):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self,*args):pass
        def respond(self,status,data,kind='application/json'):
            self.send_response(status);self.send_header('Content-Type',kind+'; charset=utf-8');self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.end_headers();self.wfile.write(data)
        def do_GET(self):
            if self.path!='/':self.respond(404,b'{"error":"not_found"}');return
            self.respond(200,PAGE.encode(),'text/html')
        def do_POST(self):
            if self.path!='/predict':self.respond(404,b'{"error":"not_found"}');return
            try:
                size=int(self.headers.get('Content-Length','0'))
                if not 0<size<=3_000_000:raise ValueError('request_size')
                value=json.loads(self.rfile.read(size));record=build_input(value.get('url'),value.get('html',''))
                result=predict(bundle,[record])[0];self.respond(200,json.dumps(result,allow_nan=False).encode())
            except (ValueError,TypeError,AttributeError,KeyError):self.respond(400,b'{"error":"invalid_request_or_features"}')
    return Handler

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--bundle',type=Path,required=True);p.add_argument('--port',type=int,default=8765);a=p.parse_args()
    bundle=joblib.load(a.bundle)
    if bundle.get('schema')!=SCHEMA:raise ValueError('bundle_schema')
    server=ThreadingHTTPServer(('127.0.0.1',a.port),handler(bundle));print('Local demo ready on http://127.0.0.1:'+str(a.port),flush=True)
    server.serve_forever()
