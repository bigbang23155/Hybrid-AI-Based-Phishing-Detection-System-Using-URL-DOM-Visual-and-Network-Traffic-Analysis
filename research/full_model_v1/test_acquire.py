import unittest
from .acquire import source_label
class PolicyTests(unittest.TestCase):
    def example(self):return {'task':{'visibility':'public','url':'https://python.org/'},'page':{'url':'https://www.python.org/','status':200},'verdicts':{}}
    def test_official_root(self):self.assertEqual(source_label(self.example(),0,'python.org'),0)
    def test_redirect_rejected(self):
        r=self.example();r['page']['url']='https://evil.example/'
        self.assertIsNone(source_label(r,0,'python.org'))
    def test_no_verdict_is_not_phishing(self):self.assertIsNone(source_label(self.example(),1))
    def test_positive_requires_phishing(self):
        r=self.example();r['verdicts']={'urlscan':{'malicious':True,'categories':['phishing']}}
        self.assertEqual(source_label(r,1),1);self.assertIsNone(source_label(r,0,'python.org'))
    def test_error_page_rejected(self):
        r=self.example();r['page']['status']=404;self.assertIsNone(source_label(r,0,'python.org'))
    def test_nonpublic_rejected(self):
        r=self.example();r['task']['visibility']='unlisted';self.assertIsNone(source_label(r,0,'python.org'))
if __name__=='__main__':unittest.main()
