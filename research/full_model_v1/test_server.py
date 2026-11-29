import threading,unittest,json
from urllib.request import Request,urlopen
from http.server import ThreadingHTTPServer
from .server import build_input,handler
from .core import fit_one,SCHEMA
from .test_core import rows
class ServerTests(unittest.TestCase):
    def test_reject_nonweb_url(self):
        with self.assertRaises(ValueError):build_input('file:///etc/passwd')
    def test_no_fake_http(self):
        r=build_input('https://example.com/');self.assertTrue(all(v is None for v in r['features']['http']))
    def test_real_http_inference(self):
        e=fit_one(rows(),('url',),'random_forest');b={'schema':SCHEMA,'selected_family':'random_forest','entries':{'random_forest__url':e}}
        s=ThreadingHTTPServer(('127.0.0.1',0),handler(b));t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
        try:
            req=Request('http://127.0.0.1:'+str(s.server_port)+'/predict',data=json.dumps({'url':'https://example.com/'}).encode(),headers={'Content-Type':'application/json'})
            result=json.load(urlopen(req));self.assertEqual(result['used_modalities'],['url']);self.assertIsNotNone(result['score'])
        finally:s.shutdown();s.server_close();t.join()
if __name__=='__main__':unittest.main()
