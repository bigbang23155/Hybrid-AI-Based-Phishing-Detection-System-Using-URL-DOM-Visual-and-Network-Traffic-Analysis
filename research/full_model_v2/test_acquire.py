import unittest
from .acquire import accepted_label,diverse
class Guards(unittest.TestCase):
 def base(self):return {'task':{'url':'https://python.org/docs/login','visibility':'public'},'page':{'url':'https://python.org/docs/login','status':200},'verdicts':{}}
 def test_inner_page_requires_allowlist_and_same_host(self):
  j=self.base();self.assertEqual(accepted_label(j,0,'python.org'),0)
  self.assertIsNone(accepted_label(j,0,'unknown.example'))
  j['page']['url']='https://evil.example/';self.assertIsNone(accepted_label(j,0,'python.org'))
 def test_provider_conflict_or_private_is_rejected(self):
  j=self.base();j['verdicts']={'community':{'malicious':True}};self.assertIsNone(accepted_label(j,0,'python.org'))
  j=self.base();j['task']['visibility']='private';self.assertIsNone(accepted_label(j,0,'python.org'))
 def test_round_robin_prevents_first_domain_exhausting_budget(self):
  hits=[(1,None,{'_id':str(i),'page':{'url':'https://a.example.com/'+str(i)}}) for i in range(10)]
  hits.append((1,None,{'_id':'other','page':{'url':'https://different.org/'}}))
  result=list(diverse(hits,{'0'}));self.assertIn('other',[x[2]['_id'] for x in result[:2]]);self.assertNotIn('0',[x[2]['_id'] for x in result])
