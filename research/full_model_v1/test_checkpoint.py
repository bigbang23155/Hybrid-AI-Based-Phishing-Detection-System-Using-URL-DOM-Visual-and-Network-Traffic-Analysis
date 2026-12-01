import json,tempfile,unittest
from pathlib import Path
from research.multimodal_v1.test_multimodal import FakeClient,CANDIDATE,AS_OF
from research.urlscan_v1.collector import capture
from research.assignment04_v1.integration import upgrade
from .checkpoint import to_record
from .core import available
class CheckpointTests(unittest.TestCase):
    def test_fresh_stale_and_tampered(self):
        with tempfile.TemporaryDirectory() as t:
            d=Path(t);raw=capture(FakeClient(),CANDIDATE,d);p=d/'record.json';p.write_text(json.dumps(raw))
            r=to_record(upgrade(p,as_of=AS_OF,max_age_seconds=7200));self.assertTrue(all(available(r,m) for m in ('url','dom','visual','http')))
            r=to_record(upgrade(p,as_of=AS_OF,max_age_seconds=0));self.assertTrue(available(r,'url'));self.assertFalse(any(available(r,m) for m in ('dom','visual','http')))
            (d/raw['artifacts']['screenshot']['file']).write_bytes(b'broken')
            r=to_record(upgrade(p,as_of=AS_OF,max_age_seconds=7200));self.assertFalse(available(r,'visual'))
if __name__=='__main__':unittest.main()
