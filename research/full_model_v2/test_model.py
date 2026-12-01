import copy,unittest
import numpy as np
from .features import FEATURES,http_features,url_features,dom_features
from .prepare import SCHEMA
from .model import fit,score,validate,meta_x,weighted,threshold
class ModelGuards(unittest.TestCase):
 def rows(self):
  return [{'schema':SCHEMA,'id':str(i),'partition':'train','group':str(i),'label':i%2,'label_source':'synthetic_test_only','features':{m:[float(i%2)]*len(v) for m,v in FEATURES.items()}} for i in range(12)]
 def test_test_partition_and_nonfinite_rejected(self):
  rows=self.rows();rows[0]['partition']='test'
  with self.assertRaises(ValueError):validate(rows)
  rows=self.rows();rows[0]['features']['http'][0]=float('inf')
  with self.assertRaises(ValueError):validate(rows)
 def test_unobserved_modality_abstains(self):
  rows=self.rows();entry=fit(rows,('url','dom'),'logistic_regression');rows[0]['features']['dom']=[None]*len(FEATURES['dom']);self.assertTrue(np.isnan(score(entry,rows)[0]))
 def test_validation_values_do_not_change_training_imputer(self):
  rows=self.rows();rows[0]['features']['url'][0]=None;entry=fit(rows,('url',),'logistic_regression');before=entry['model'].steps[0][1].statistics_.copy();rows[0]['features']['url'][0]=1e9;score(entry,rows);np.testing.assert_equal(before,entry['model'].steps[0][1].statistics_)
 def test_missing_weight_normalization_and_no_evidence(self):
  x=np.array([[.8,np.nan,.2,np.nan],[np.nan]*4]);p=weighted(x,np.array([3.,1.,1.,1.]));self.assertAlmostEqual(p[0],.65);self.assertTrue(np.isnan(p[1]));self.assertEqual(meta_x(x).shape,(2,14))
 def test_verdicts_do_not_enter_features_and_partial_coverage(self):
  j={'task':{'url':'https://example.com'},'page':{'url':'https://example.com','status':200},'data':{'requests':[{'request':{'request':{'url':'https://example.com','method':'GET'},'primaryRequest':True},'response':{'response':{'status':200,'mimeType':'text/html','headers':{}},'encodedDataLength':100}},{}]}}
  a=http_features(j);j['verdicts']={'urlscan':{'score':100,'malicious':True}};b=http_features(j);self.assertEqual(a,b);self.assertEqual(a['status_coverage'],.5);self.assertIsNone(a['response_4xx_ratio']);self.assertEqual(a['observed_4xx_ratio'],0)
 def test_passive_dom_and_fixed_width(self):
  a=dom_features('<form action="https://evil.example/"><input type="password"></form><script>fetch("https://evil.example")</script>','https://example.org')
  self.assertEqual(a['cross_registered_form_ratio'],1);self.assertEqual(len(a),len(FEATURES['dom']));self.assertEqual(len(url_features('https://example.org/a?x=1')),len(FEATURES['url']))

 def test_near_image_groups_remain_connected_across_domains(self):
  from .prepare import near_image_groups
  from research.full_model_v1.split import assign_groups
  rows=[{'id':'a','domain':'one.example','near_image_hash':0},{'id':'b','domain':'two.example','near_image_hash':3},{'id':'c','domain':'three.example','near_image_hash':2**64-1}]
  near_image_groups(rows);assign_groups(rows)
  self.assertEqual(rows[0]['group'],rows[1]['group']);self.assertNotEqual(rows[0]['group'],rows[2]['group'])
 def test_pattern_route_uses_only_available_evidence(self):
  from unittest.mock import patch
  from .model import predict
  bundle={'selected':'dom','thresholds':{'dom':.65,'url':.5,'weighted_fusion':.5},'availability_routes':{'url+visual+http':{'model':'url','threshold':.6}},'train_groups':[],'train_ids':[]}
  tables={'dom':np.array([np.nan]),'url':np.array([.8]),'weighted_fusion':np.array([.2])};p=np.array([[.8,np.nan,.1,.1]])
  with patch('research.full_model_v2.model.outputs',return_value=(tables,p)):
   out=predict(bundle,[{'id':'unseen','partition':'inference'}])[0]
  self.assertEqual(out['used_policy'],'url');self.assertEqual(out['used_modalities'],['url']);self.assertEqual(out['prediction'],1)
 def test_route_learning_rejects_nontraining_rows(self):
  import pandas as pd
  from .availability import learn
  with self.assertRaises(ValueError):learn({'train_ids':['allowed']},pd.DataFrame([{'id':'validation-id','group':'g','label':1,'model':'url','score':.9}]))
