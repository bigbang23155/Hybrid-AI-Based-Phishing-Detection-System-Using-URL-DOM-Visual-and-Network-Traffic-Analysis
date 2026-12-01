"""Core fitting, prediction and self-contained evidence demo."""
import argparse
import html
import json
from pathlib import Path
import joblib
from phishing_url.features import extract_features
from phishing_url.dom_features import extract_dom_features
from .core import SCHEMA,FEATURES,run,predict,write_json
from .intake import blank,vector

def read_records(path):return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]

def demo(predictions,receipt):
    payload=json.dumps(predictions,ensure_ascii=True).replace('<','\\u003c').replace('>','\\u003e').replace('&','\\u0026')
    return '''<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Phishing detection · Core prototype</title>
<style>*{box-sizing:border-box}main{min-width:0;overflow-wrap:anywhere}.card{min-width:0}body{font:16px system-ui;color:#e9eef6;background:#101926;margin:0;padding:24px}main{max-width:1050px;margin:auto}h1{font-size:32px}small,.muted{color:#a9b8ca}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:16px}.card{background:#1c2b3e;border:1px solid #314761;border-radius:12px;padding:20px;margin:15px 0}.value{font-size:28px;font-weight:bold}select,button{padding:12px;font:inherit;border-radius:7px;max-width:100%}table{width:100%;min-width:560px;border-collapse:collapse}td,th{padding:12px;text-align:left;border-bottom:1px solid #314761}.scroll{overflow-x:auto}#warning{border-left:4px solid #e5ac52;padding:14px;background:#302b24}p{line-height:1.6}</style>
<main><small>PROJECT 494 / CORE PROTOTYPE</small><h1>Phishing detection with available evidence</h1>
<p id="warning">Exploratory model outputs. Uncalibrated scores, not a production security verdict. This page displays saved outputs and does not fetch websites.</p>
<p>Experiment: '''+html.escape(receipt['scope'])+''' · Trained model candidates: '''+str(receipt['trained_models'])+''' · Independent test evaluations: 0</p>
<label for="sample">Saved sample</label> <select id="sample"></select>
<div class="cards"><div class="card"><small>MODEL OUTPUT</small><div class="value" id="decision"></div></div><div class="card"><small>PHISHING SCORE</small><div class="value" id="score"></div></div><div class="card"><small>MODALITIES USED</small><div class="value" id="count"></div></div></div>
<div class="card"><div class="scroll"><table><thead><tr><th>Modality</th><th>Evidence available</th><th>Model trained</th><th>Score</th></tr></thead><tbody id="rows"></tbody></table></div></div>
<p id="detail"></p><button id="download">Download this prediction JSON</button><p class="muted">URL / DOM / visual descriptors / HTTP metadata. HTTP metadata does not represent packet-level traffic. Missing evidence remains missing.</p></main>
<script>const data='''+payload+''';const picker=document.querySelector('#sample');data.forEach((r,i)=>{let o=document.createElement('option');o.value=i;o.textContent=r.id+(r.known_training_group?' — training-linked':' — not in training groups');picker.append(o)});
function show(){let r=data[Number(picker.value)];document.querySelector('#decision').textContent=r.prediction===null?'Abstained':r.prediction?'Phishing':'Benign';document.querySelector('#score').textContent=r.score===null?'Unavailable':r.score.toFixed(4);document.querySelector('#count').textContent=r.used_modalities.length+' / 4';let body=document.querySelector('#rows');body.replaceChildren();['url','dom','visual','http'].forEach(m=>{let tr=document.createElement('tr');[m,r.available_modalities.includes(m)?'Yes':'Missing',r.untrained_modalities.includes(m)?'No':'Yes',r.individual_scores[m]===undefined?'Unavailable':r.individual_scores[m].toFixed(4)].forEach(v=>{let td=document.createElement('td');td.textContent=v;tr.append(td)});body.append(tr)});document.querySelector('#detail').textContent='Source: '+r.input_scope+'. Fusion: '+r.fusion+'. '+(r.known_training_group?'This sample or a linked group was used for fitting; this output is not validation.':'No training-group match; no confirmed label is implied.');}
picker.addEventListener('change',show);document.querySelector('#download').onclick=()=>{let r=data[Number(picker.value)];let a=document.createElement('a');let u=URL.createObjectURL(new Blob([JSON.stringify(r,null,2)],{type:'application/json'}));a.href=u;a.download='prediction-'+r.id+'.json';a.click();URL.revokeObjectURL(u)};show();</script></html>'''

def main():
    p=argparse.ArgumentParser();sub=p.add_subparsers(dest='command',required=True)
    t=sub.add_parser('train');t.add_argument('--records',type=Path,required=True);t.add_argument('--output',type=Path,required=True);t.add_argument('--scope',required=True)
    t=sub.add_parser('predict');t.add_argument('--records',type=Path,required=True);t.add_argument('--bundle',type=Path,required=True);t.add_argument('--output',type=Path,required=True)
    t=sub.add_parser('predict-url');t.add_argument('--url',required=True);t.add_argument('--html',type=Path);t.add_argument('--bundle',type=Path,required=True);t.add_argument('--output',type=Path,required=True)
    t=sub.add_parser('demo');t.add_argument('--run',type=Path,required=True);t.add_argument('--output',type=Path,required=True)
    a=p.parse_args()
    if a.output.exists():raise ValueError('fresh_output_required')
    if a.command=='train':run(read_records(a.records),a.output,a.scope)
    elif a.command=='demo':a.output.write_text(demo(read_records(a.run/'predictions.jsonl'),json.loads((a.run/'receipt.json').read_text())))
    else:
        # Only load joblib files produced locally or from a trusted verified archive.
        bundle=joblib.load(a.bundle)
        if a.command=='predict':records=read_records(a.records)
        else:
            features=blank();features['url']=vector('url',extract_features(a.url))
            if a.html:features['dom']=vector('dom',extract_dom_features(a.html.read_text(),a.url))
            records=[{'schema':SCHEMA,'id':'user-input','partition':'inference','features':features}]
        write_json(a.output,predict(bundle,records))
if __name__=='__main__':main()
