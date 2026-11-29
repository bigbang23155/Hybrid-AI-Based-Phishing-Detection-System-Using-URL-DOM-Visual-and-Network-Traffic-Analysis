"""Browser checks on generated local HTML; no external requests are allowed."""
import argparse,json
from pathlib import Path
from playwright.sync_api import sync_playwright

def run(source,output):
    output.mkdir(parents=True,exist_ok=False);checks=[]
    with sync_playwright() as p:
        browser=p.chromium.launch(headless=True)
        for name,width,height in [('desktop',1200,900),('mobile',390,844)]:
            page=browser.new_page(viewport={'width':width,'height':height});external=[];errors=[]
            def route(r):
                if r.request.url.startswith(('http:','https:')):external.append(r.request.url);r.abort()
                else:r.continue_()
            page.route('**/*',route);page.on('pageerror',lambda e:errors.append(str(e)))
            page.goto(source.resolve().as_uri(),wait_until='load')
            count=page.locator('#sample option').count();assert count>0
            assert page.locator('#rows tr').count()==4
            page.select_option('#sample',str(min(3,count-1)))
            assert page.locator('#decision').inner_text() in ('Phishing','Benign','Abstained')
            assert page.evaluate('document.documentElement.scrollWidth<=innerWidth')
            with page.expect_download() as download:page.locator('#download').click()
            d=download.value;obj=json.loads(Path(d.path()).read_text());assert obj['id']
            assert not external and not errors
            page.screenshot(path=str(output/(name+'.png')),full_page=True)
            checks.append({'viewport':name,'sample_count':count,'modality_rows':4,'download_verified':True,'external_requests':0,'js_errors':0,'overflow':False})
            page.close()
        browser.close()
    (output/'checks.json').write_text(json.dumps(checks,indent=2)+'\n')
if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',type=Path,required=True);p.add_argument('--output',type=Path,required=True);a=p.parse_args();run(a.source,a.output)
