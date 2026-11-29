import copy
from pathlib import Path
import tempfile
import unittest
import numpy as np
from .core import *

def rows(n=12,all_modalities=False):
    # Synthetic features are exclusively software fixtures, never experimental evidence.
    return [{'schema':SCHEMA,'id':str(i),'group':'g'+str(i),'partition':'train','label':i%2,
             'label_source':'SYNTHETIC_TEST_ONLY','features':{m:[float(i%2)]*len(names) if all_modalities or m in ('url','dom') else [None]*len(names) for m,names in FEATURES.items()}} for i in range(n)]
class CoreTests(unittest.TestCase):
    def test_test_input_rejected(self):
        r=rows()[0];r['partition']='test'
        with self.assertRaises(ValueError):validate_record(r)
    def test_nonfinite_rejected(self):
        r=rows()[0];r['features']['url'][0]=float('inf')
        with self.assertRaises(ValueError):validate_record(r)
    def test_missing_modality_cannot_fit(self):self.assertIsNone(fit_one(rows(),('http',),'random_forest'))
    def test_missing_is_not_zero(self):
        r=rows()[0];self.assertTrue(available(r,'url'));self.assertFalse(available(r,'http'))
    def test_one_class_cannot_fit(self):self.assertIsNone(fit_one(rows()[::2],('url',),'random_forest'))
    def test_train_only_imputer(self):
        r=rows();r[0]['features']['url'][0]=None;e=fit_one(r,('url',),'logistic_regression')
        before=e['model'][0].statistics_.copy();v=copy.deepcopy(r);v[0]['features']['url'][0]=1e9;score(e,v)
        np.testing.assert_array_equal(before,e['model'][0].statistics_)
    def test_group_leakage_rejected(self):
        r=rows();v=copy.deepcopy(r[0]);v['id']='v';v['partition']='validation'
        with tempfile.TemporaryDirectory() as td:
            with self.assertRaises(ValueError):run(r+[v],Path(td)/'out','test')
    def test_all_missing_abstains(self):
        r=rows();e=fit_one(r,('url',),'random_forest');b={'selected_family':'random_forest','entries':{'random_forest__url':e}}
        v=copy.deepcopy(r[0]);v['partition']='inference';v['features']={m:[None]*len(n) for m,n in FEATURES.items()}
        self.assertIsNone(predict(b,[v])[0]['score'])
    def test_only_observed_model_contributes(self):
        r=rows();e=fit_one(r,('url',),'random_forest');b={'selected_family':'random_forest','entries':{'random_forest__url':e}}
        p=predict(b,r)[0];self.assertEqual(p['used_modalities'],['url']);self.assertEqual(p['score'],p['individual_scores']['url'])
    def test_untrained_combination_reports_only_selected_inputs(self):
        r=rows(all_modalities=True)
        b={'selected_family':'random_forest','entries':{ 'random_forest__'+m:fit_one(r,(m,),'random_forest') for m in ('url','http')}}
        v=copy.deepcopy(r[0]);v['features']['dom']=[None]*len(FEATURES['dom']);v['features']['visual']=[None]*len(FEATURES['visual'])
        p=predict(b,[v])[0];self.assertEqual(p['used_modalities'],['url']);self.assertEqual(p['late_equal_modalities'],['url','http']);self.assertEqual(p['fusion'],'feature_concatenation_with_available_subset_fallback')
    def test_all_four_model_executes(self):
        r=rows(all_modalities=True);e=fit_one(r,tuple(FEATURES),'hist_gradient_boosting')
        self.assertEqual(len(score(e,r)),len(r));self.assertTrue(np.isfinite(score(e,r)).all())
    def test_feature_schema_width(self):
        r=rows()[0];r['features']['dom'].pop()
        with self.assertRaises(ValueError):validate_record(r)
    def test_full_suite_serialization_and_validation(self):
        r=rows(20,True)
        for x in r[12:]:x['partition']='validation'
        with tempfile.TemporaryDirectory() as td:
            receipt=run(r,Path(td)/'out','SYNTHETIC_SOFTWARE_CHECK_ONLY')
            self.assertEqual(receipt['trained_models'],len(FAMILIES)*len(COMBINATIONS))
            self.assertEqual(receipt['paired_four_modality_validation_rows'],8)
            self.assertTrue(receipt['serialization_verified'])
    def test_metrics_confusion(self):
        m=metrics([0,0,1,1],[.1,.8,.2,.9]);self.assertEqual((m['tn'],m['fp'],m['fn'],m['tp']),(1,1,1,1))
if __name__=='__main__':unittest.main()
