import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pandas as pd

from research.full_model_v2.model import validate

from .challenge import stratum
from .pipeline import routed_scores
from .release import formal, sha


class Guards(unittest.TestCase):
    def test_frozen_strata(self):
        self.assertEqual(
            [stratum(x) for x in [199, 200, 1054, 1055]],
            ["simple", "middle", "middle", "complex"],
        )

    def test_routing_and_missing_modalities(self):
        raw = pd.DataFrame(
            {
                "dom": [0.3, 0.2, 0.5],
                "url": [0.9, 0.6, 0.1],
                "visual": [0.1, np.nan, np.nan],
            }
        )
        hs = np.array([0.5, np.nan, np.nan])
        rs = [{"features": {"dom": [50]}} for _ in range(3)]
        scores, cut = routed_scores(
            rs,
            raw,
            hs,
            np.array([0.8, 0.45, 0.61]),
            0.5,
            {"simple": 0.6},
            np.array([0.3, 0.1, 0.3]),
            0.65,
            True,
        )
        np.testing.assert_allclose(
            scores, [0.8 * 0.3 + 0.2 * (2 * 0.9 + 0.1 + 2 * 0.5) / 5, 0.45, 0.61]
        )
        np.testing.assert_allclose(cut, [0.8 * 0.65 + 0.2 * 0.5, 0.6, 0.6])

    def test_heldout_guard_and_one_time_evaluator(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = [
                {
                    "schema": "core-multimodal-v2",
                    "id": str(i),
                    "partition": "test",
                    "group": "gg" + str(i),
                    "label": i % 2,
                    "features": {"dom": [0]},
                }
                for i in range(4)
            ]
            holdout = root / "dummy.jsonl"
            holdout.write_text("".join(json.dumps(r) + "\n" for r in rows))
            spec = {
                "holdout_sha256": sha(holdout),
                "model_sha256": "fixture",
                "policy": "fixture",
                "locked_n": 4,
                "expected_test_groups": {r["id"]: r["group"] for r in rows},
                "development_ids": [],
                "development_groups": [],
            }
            (root / "freeze.json").write_text(json.dumps(spec))
            with self.assertRaises(ValueError):
                validate(rows)

            def predict_fixture(_bundle, inputs):
                self.assertTrue(
                    all(
                        "label" not in r and r["partition"] == "inference"
                        for r in inputs
                    )
                )
                return np.array([0.25, 0.75, 0.25, 0.75]), 0.5

            with (
                patch(__package__ + ".release.read_bundle", return_value=(spec, {})),
                patch(
                    __package__ + ".release.infer", side_effect=predict_fixture
                ) as mock,
            ):
                formal(root, holdout)
                with self.assertRaises(FileExistsError):
                    formal(root, holdout)
                mock.assert_called_once()
                result = json.loads((root / "formal_test/result.json").read_text())
                self.assertEqual(result["metrics"]["f1"], 1.0)

    def test_modified_holdout_rejected_before_inference(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            p = root / "test"
            p.write_text("changed")
            with (
                patch(
                    __package__ + ".release.read_bundle",
                    return_value=({"holdout_sha256": "0" * 64}, {}),
                ),
                self.assertRaisesRegex(ValueError, "frozen test differs"),
            ):
                formal(root, p)
            self.assertFalse((root / "formal_test").exists())
