import json
import tempfile
import unittest
from pathlib import Path

from PIL import Image

from .features import HTTP_NAMES, SEMANTIC_NAMES
from .predict import record
from .review_feedback import HEADS, NAMES, feature_row
from .train_review_feedback import train


class FeedbackRegression(unittest.TestCase):
    def test_partial_capture_artifacts(self):
        with tempfile.TemporaryDirectory() as tmp:
            cap = Path(tmp) / "offline-fixture"
            cap.mkdir()
            scan = {
                "task": {"uuid": cap.name, "url": "https://first.example/"},
                "page": {"url": "https://second.example/"},
                "data": {"requests": []},
            }
            (cap / "result.json").write_text(json.dumps(scan))
            empty = record(None, capture=cap)
            self.assertTrue(all(v is None for v in empty["features"]["dom"]))
            self.assertTrue(all(v is None for v in empty["features"]["visual"]))
            self.assertNotEqual(empty["submitted_sha256"], empty["domain_sha256"])
            (cap / "dom.html").write_text(
                "<html><title>Home</title><p>Example</p></html>"
            )
            html = record(None, capture=cap)
            self.assertIn("sem", html)
            self.assertTrue(all(v is None for v in html["features"]["visual"]))
            (cap / "dom.html").unlink()
            Image.new("RGB", (64, 48), "navy").save(cap / "screenshot.png")
            image = record(None, capture=cap)
            self.assertTrue(all(v is None for v in image["features"]["dom"]))
            self.assertTrue(any(v is not None for v in image["features"]["visual"]))

    def test_training_rejects_cross_partition_group(self):
        with tempfile.TemporaryDirectory() as tmp:
            data = Path(tmp) / "design.json"
            data.write_text(
                json.dumps(
                    {
                        "features": NAMES,
                        "rows": [
                            dict(case="a", group="g", pool="old_fit", role="fit", y=0),
                            dict(
                                case="b", group="g", pool="hard", role="evaluation", y=1
                            ),
                        ],
                    }
                )
            )
            with self.assertRaisesRegex(ValueError, "fitted group"):
                train(data, Path(tmp) / "out")

    def test_only_observed_relationships_and_features_are_used(self):
        scores = dict.fromkeys(HEADS, 0.6)
        row = {"sem": [0] * len(SEMANTIC_NAMES), "net": [0] * len(HTTP_NAMES)}
        self.assertIsNone(feature_row(row, scores)[-1])
        row.update(submitted_sha256="a", domain_sha256="a")
        self.assertEqual(feature_row(row, scores)[-1], 0)
        row["domain_sha256"] = "b"
        self.assertEqual(feature_row(row, scores)[-1], 1)
        self.assertIsNone(feature_row(row, {}))
        row["net"] = [None] * len(HTTP_NAMES)
        self.assertIsNone(feature_row(row, scores))


if __name__ == "__main__":
    unittest.main()
