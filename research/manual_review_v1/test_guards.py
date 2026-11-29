"""Reject review tampering, held rows, duplicate conflicts and test use."""
import copy
import tempfile
import unittest
import json
from pathlib import Path
from .train_pilot import validate, sha, read_csv

class Guards(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.path=Path(self.tmp.name)
        self.rows=[];self.queue={};self.manifest={}
        for i,label in [('a','0'),('b','1')]:
            (self.path/(i+'.html.txt')).write_text('<html>'+i+'</html>')
            (self.path/(i+'.txt')).write_text('\nURL: hxxps://example.com/'+i+'\n')
            h=sha(self.path/(i+'.html.txt'))
            r=dict(review_id=i,sample_id=i,html_sha256=h,original_partition='validation',original_group=i,
                snapshot_file=i+'.html.txt',reading_note_sha256=sha(self.path/(i+'.txt')),url_defanged='hxxps://example.com/'+i,
                human_label=label,assistant_recommended_label=label,hold_reason='',policy_version='single-human-assisted-pilot-v1',
                formal_training_eligible='false',pilot_label=label,pilot_training_eligible='true',pilot_fit_included='true',duplicate_of_review_id='')
            self.rows.append(r);self.queue[i]=dict(sample_id=i,html_sha256=h);self.manifest[i]=dict(partition='validation',final_group=i)
        self.public=copy.deepcopy({r['review_id']:r for r in self.rows})
    def tearDown(self):self.tmp.cleanup()
    def call(self):return validate(self.rows,self.public,self.queue,self.manifest,self.path)
    def test_valid(self):self.assertEqual(len(self.call()),2)
    def test_tampered_snapshot(self):
        (self.path/'a.html.txt').write_text('changed')
        with self.assertRaisesRegex(ValueError,'snapshot integrity'):self.call()
    def test_test_partition_rejected(self):
        self.manifest['a']['partition']='test'
        with self.assertRaisesRegex(ValueError,'historical validation'):self.call()
    def test_label_overwrite(self):
        self.rows[0]['pilot_label']='1';self.public['a']['pilot_label']='1'
        with self.assertRaisesRegex(ValueError,'label overwritten'):self.call()
    def test_uncertain_cannot_fit(self):
        self.rows[0]['human_label']='uncertain';self.public['a']['human_label']='uncertain'
        with self.assertRaisesRegex(ValueError,'eligibility mismatch'):self.call()
    def test_private_public_mismatch(self):
        self.rows[0]['assistant_recommended_label']='1'
        with self.assertRaisesRegex(ValueError,'decision mismatch'):self.call()
    def test_duplicate_conflicting_labels(self):
        (self.path/'b.html.txt').write_bytes((self.path/'a.html.txt').read_bytes());h=sha(self.path/'a.html.txt')
        self.rows[1]['html_sha256']=h;self.public['b']['html_sha256']=h;self.queue['b']['html_sha256']=h
        with self.assertRaisesRegex(ValueError,'duplicate label conflict'):self.call()

class RetainedBatch(unittest.TestCase):
    def test_receipt_and_batch(self):
        folder=Path(__file__).parent
        r=json.loads((folder/'training_receipt.json').read_text())
        rows=read_csv(folder/'batch_v1.csv')
        self.assertEqual(len(rows),54)
        self.assertEqual(len({x['review_id'] for x in rows}),54)
        self.assertEqual(sum(x['pilot_fit_included']=='true' for x in rows),28)
        self.assertEqual(sum(x['pilot_training_eligible']=='false' for x in rows),25)
        self.assertTrue(all(x['formal_training_eligible']=='false' for x in rows))
        self.assertEqual(r['input_hashes']['public_csv'],sha(folder/'batch_v1.csv'))
        self.assertEqual(r['input_hashes']['implementation'],sha(folder/'train_pilot.py'))
        self.assertEqual(r['fitted_rows'],28)
        self.assertEqual(r['fitted_classes'],{'0':18,'1':10})
        self.assertEqual(r['validation_evaluations']+r['test_evaluations'],0)
        self.assertIsNone(r['metrics'])

if __name__=='__main__':unittest.main()
