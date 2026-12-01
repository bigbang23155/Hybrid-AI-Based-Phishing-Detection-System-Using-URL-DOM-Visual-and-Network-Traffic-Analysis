# Manual review pilot v1

The user requested an initial CSV and training batch from the assisted chat review.
All 54 supplied HTML files match the historical review queue hashes and belong to
the original **validation** partition. This adds a separate, explicitly provisional
fit-only experiment. It does not edit the original partition or promote labels
through the existing two-independent-human adjudication gate.

## Decision policy: single-human-assisted-pilot-v1

- Preserve the user's final explicit label, including later corrections. Human
  statements in the private CSV are paraphrases. AI recommendations are a separate
  field, never a second human vote. Exact individual review times and capture times
  are unknown and remain blank. Compilation time is not review/capture time.
- A binary label is provisionally usable only when the human decision and static
  review recommendation agree and no evidence/content/scope hold remains.
- Uncertain, disagreements, unresolved fake-shop scope, parking, placeholders,
  error/challenge pages and incomplete impersonation snapshots remain held.
- Exact duplicate HTML is retained in the CSV but contributes only one training
  row, chosen by sorted review ID. Conflicting duplicate labels fail closed.
- This policy authorizes only this user's requested exploratory pilot; it does not
  relax the frozen research protocol or certify a new dataset. A single human's
  AI-assisted decision is not independent blind adjudication.

Counts: 54 reviewed (human labels: 25 normal, 20 phishing, 9 uncertain); 29 provisional
consensus decisions; 25 held; one duplicate removed; **28 fitted rows: 18 normal,
10 phishing**. `ec980b0956f4be427aed65e4` and `f149d4c1d25b1794de418cc7` have identical
HTML; the latter remains linked to the representative in `duplicate_of_review_id`.

## Reproduce privately

Use the repository's pinned `requirements.txt`, plus the full `human_review_v1.csv`
and its 54 original HTML/reading-note pairs from the private handoff:

```bash
PYTHONPATH=src:. python research/manual_review_v1/train_pilot.py \
  --root . --reviews /private/human_review_v1.csv \
  --snapshots /private/snapshots --output /private/new-pilot-run
PYTHONPATH=src:. python -m unittest research.manual_review_v1.test_guards -v
```

The runner checks public/private decisions, immutable queue membership, hashes,
partition/group binding and all frozen-file hashes. It uses existing URL (18) and
DOM (23) feature definitions, with six fixed fits: Random Forest and Gradient
Boosting, each on URL, DOM and URL+DOM. Seed 4941401 and model settings are reused
from A03; there is no tuning. Extraction is passive: no browsing, form submission,
HTML execution or external URL requests. Feature matrices and models stay private.

`training_receipt.json` records the actual **local executor** run. Model reload
checks only serialization; no accuracy, validation or test score is calculated.
These records cannot validate models trained on them. This is not the 3,461-row
baseline refit, a replacement deployed detector, or four-modality training.

The public CSV is a de-identified decision manifest: IDs, hashes, grouping, labels,
eligibility and hold codes. The full Chinese notes, URLs, snapshots, feature rows
and fitted models are retained only in the private handoff. Both versions preserve
all 54 records. Public files contain no original URL or raw HTML.

Next: resolve held rows incrementally, obtain independent review/capture evidence
where required, rebuild a representative development cohort and group disjoint
evaluation set before reporting model quality. Do not reuse this batch as validation.
