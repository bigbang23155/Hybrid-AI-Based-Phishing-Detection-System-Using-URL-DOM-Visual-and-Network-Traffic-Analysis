import unittest

from research.full_model_v2.features import dom_features
from research.submission_v3.paired_archive import is_control_home

from .cohort import Duplicates
from .features import HTTP_NAMES, SEMANTIC_NAMES, page, traffic
from .model import inference_rows


class OfflineFeatureTests(unittest.TestCase):
    def test_publisher_homepage_match(self):
        roots = {"example.com"}
        self.assertTrue(is_control_home("https://www.example.com/", roots))
        self.assertTrue(is_control_home("https://example.com:443", roots))
        for u in (
            "http://example.com/",
            "https://example.com/account",
            "https://example.com/?redirect=elsewhere",
            "https://other.example.com/",
            "https://example.com.invalid/",
            "https://example.com:bad/",
            "https://user@example.com/",
        ):
            self.assertFalse(is_control_home(u, roots), u)

    def test_nullable_input_type(self):
        self.assertEqual(
            dom_features('<input type><input type=" PASSWORD ">', "https://a.example/")[
                "password_input_count"
            ],
            1,
        )

    def test_external_base_and_sensitive_form(self):
        signals, *_ = page(
            '<base href="https://bank.invalid/base/"><form action="/login"><input type=password></form>',
            "https://example.org/",
        )
        f = dict(zip(SEMANTIC_NAMES, signals))
        self.assertEqual(f["sensitive_form_external"], 1)
        self.assertEqual(f["external_base"], 1)

    def test_same_site_identity_and_empty_http(self):
        signals, *_ = page(
            '<form action="account"><input type=password></form>',
            "https://example.org/",
        )
        self.assertEqual(signals[SEMANTIC_NAMES.index("sensitive_form_external")], 0)
        self.assertEqual(traffic({"data": {"requests": []}}), [None] * len(HTTP_NAMES))

    def test_duplicate_sketch(self):
        d = Duplicates()
        d.add("t", list(range(50)), 400)
        self.assertTrue(d.near(list(range(50)), 412))
        self.assertFalse(d.near(list(range(100, 150)), 400))

    def test_training_and_inference_guard(self):
        with self.assertRaisesRegex(ValueError, "test forbidden"):
            inference_rows([{"partition": "test"}])
        with self.assertRaisesRegex(ValueError, "invalid supplemental"):
            inference_rows(
                [
                    {
                        "partition": "inference",
                        "sem": [float("nan")] * len(SEMANTIC_NAMES),
                    }
                ]
            )
