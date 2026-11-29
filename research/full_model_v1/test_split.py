import copy
from pathlib import Path
import tempfile
import unittest
from .split import grouped_split
from .test_core import rows
class SplitTests(unittest.TestCase):
    def test_disjoint_and_locked(self):
        r=rows(40,True)
        for i,x in enumerate(r):x['domain']='site'+str(i)+'.example'
        r[2]['html_sha256']=r[4]['html_sha256']='same'
        with tempfile.TemporaryDirectory() as d:
            receipt=grouped_split(r,Path(d)/'out')
            self.assertEqual(r[2]['partition'],r[4]['partition'])
            self.assertEqual(receipt['test_evaluations'],0)
            self.assertTrue((Path(d)/'out/locked_test/test.jsonl').exists())
            import json
            dev=[json.loads(x) for x in (Path(d)/'out/development.jsonl').read_text().splitlines()]
            self.assertFalse(any(x['partition']=='test' for x in dev))
    def test_mixed_label_domain_stays_together(self):
        r=rows(40)
        for i,x in enumerate(r):x['domain']='site'+str(i)+'.example'
        r[0]['domain']=r[1]['domain']='same.example'
        with tempfile.TemporaryDirectory() as d:
            grouped_split(r,Path(d)/'out')
            self.assertEqual(r[0]['partition'],r[1]['partition'])
    def test_small_cohort_fails(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(ValueError):grouped_split(rows(8),Path(d)/'out')
if __name__=='__main__':unittest.main()
