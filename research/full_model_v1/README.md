# Core model completion

This package connects four feature extractors to real estimators, prediction,
comparison outputs and an offline HTML demo. It does not enable additional
forensics, sandbox execution, brand recognition or packet capture.

## Data scopes

- `single-human-assisted-pilot-v1`: 54 reviewed historical snapshots, 28 unique
  provisional fit rows (18 benign / 10 phishing), 26 original groups. Pending,
  conflicting and duplicate decisions are not fitted. All available original
  evidence is URL + DOM. Original capture times, screenshots and HTTP are missing.
- `public-source-pilot-v1`: separately acquired public urlscan captures. Each
  accepted row binds URL, DOM, screenshot and HTTP to the same scan UUID/time.
  Positive labels require the provider's phishing verdict; negatives are assumed
  benign official root pages. These are **source assertions**, not human labels.
  Neither source proves deployment generalization. Missing acquisitions are retained.

Existing A03 results and the consumed test are unchanged. The original assisted
review runner remains fit-only. `crossvalidate` is a separate, explicitly
post-exposure exploratory experiment, not a new independent test or a reuse of
old validation metrics. It never selects the final assisted-review model.

## Model protocol

Schema `core-multimodal-v1`: URL18, DOM23, Visual104 and HTTP20 = 165 fields.
The Visual descriptor and HTTP definitions come from the existing A04 registry.
No provider verdict, tag, domain string, ID or label-source field enters a model.

Fixed seed 4940429; fixed threshold 0.5; six candidates:

| Family | Main settings |
|---|---|
| Logistic regression | C=0.5; balanced weights; max_iter=2000 |
| Random forest | 200 trees; depth=8; leaf>=2; balanced weights |
| Extra Trees | 200 trees; depth=8; leaf>=2; balanced weights |
| HistGradientBoosting | 100 iterations; 7 leaves; leaf>=3; L2=2; balanced weights; no internal early stopping |
| RBF SVM | C=1; gamma=scale; balanced weights; libsvm training-only probability fit; fixed seed |
| k-nearest neighbors | k=3; distance weights; Euclidean distance |

Combinations: URL, DOM, Visual, HTTP, URL+DOM, URL+DOM+Visual, all four.
A combination trains only on rows where each requested modality is observed and
both classes have at least two rows. Otherwise its status is explicitly blocked;
we never train an all-missing placeholder model. Median imputation, missing-value
indicators and scaling fit on training rows only. Columns completely absent in
training are removed. A true observed zero remains a value.

Inference uses the richest available trained feature combination in a fixed
order: all four, URL+DOM+Visual, URL+DOM, URL, DOM, Visual, HTTP. An alternative
`late_equal_score` averages only available single-modality model outputs. When an exact combination has no trained model, primary inference uses the richest
trained subset and reports exactly which modalities contributed. Equal averaging
is retained as an alternative comparison; it is not the default fallback. Scores
are uncalibrated. All-missing input abstains. The default assisted-review family
is RF, declared before its OOF comparison. On a new public cohort a family may be
selected by all-four validation F1 on the common complete-case rows; selected
scores are exploratory validation, never final-test results.

Grouping unions registered submitted/final domains and exact HTML/image/template
hashes. Previously exposed identifiers can be forced into train. Exact grouping
does not certify independence against unknown campaigns/near-duplicate templates.
New holdout records live separately in `locked_test`, and all fitting/prediction
commands reject records declared `test`. This is an accidental-use guard, not an
OS-level access control or a guarantee against falsely labeled input files.

## Run

Python 3.12, repository root; install in an isolated environment:

```bash
python -m pip install -r research/full_model_v1/requirements.txt
export PYTHONPATH=src:.
export OMP_NUM_THREADS=2
export OPENBLAS_NUM_THREADS=2
python -m unittest discover -s research/full_model_v1 -t . -p 'test_*.py' -v
python -m research.full_model_v1.intake --reviews /private/human_review_v1.csv \
  --snapshots /private/snapshots --output /private/manual_records.jsonl
python -m research.full_model_v1.cli train --records /private/manual_records.jsonl \
  --output /private/manual_run --scope assisted_manual_historical_fit_only
python -m research.full_model_v1.crossvalidate --records /private/manual_records.jsonl \
  --output /private/manual_oof
python -m research.full_model_v1.cli demo --run /private/manual_run \
  --output /private/manual_run/demo.html
python -m research.full_model_v1.cli predict-url --url https://example.com/ \
  --bundle /private/manual_run/models/bundle.joblib --output /private/example.json
```

Use fresh output paths. `predict-url` performs lexical inference without visiting
any website; an optional local `--html` is parsed passively. Screenshot/HTTP
inference uses verified capture intake and `cli predict --records ...`.
Only load joblib models from a trusted verified archive: joblib is executable
serialization, not a safe format for arbitrary downloaded models.

Each run writes model bundles, individual model files, feature registry, coverage,
model-status report, comparison CSV/JSON, prediction CSV/JSONL, validation scores,
input/code/package provenance and serialization checks. OOF adds fold assignments,
per-fold fit receipts and out-of-fold predictions. Inspect actual counts in the
retained execution receipt; synthetic tests establish software behavior only.

Raw captures, private feature rows and models are not committed. The repository
contains code, aggregate receipts and de-identified comparison results only.

## Live local demo

```bash
PYTHONPATH=src:. python -m research.full_model_v1.server \
  --bundle /private/manual_run/models/bundle.joblib --port 8765
```

Open `http://127.0.0.1:8765`. The form runs actual URL or URL+saved-HTML inference.
It does not fetch the target, execute its scripts, or invent screenshots/HTTP.
For the four-modality route, use verified archived capture intake and `cli predict`.
The static `demo.html` is a portable viewer for all saved actual predictions.

## New capture preparation and missing-modality comparison

```bash
PYTHONPATH=src:. python -m research.full_model_v1.prepare \
  --captures /private/decrypted-captures --manual-records /private/manual_records.jsonl \
  --output /private/new-cohort
PYTHONPATH=src:. python -m research.full_model_v1.cli train \
  --records /private/new-cohort/development.jsonl --output /private/new-run \
  --scope public_source_plus_manual_development
PYTHONPATH=src:. python -m research.full_model_v1.stress \
  --bundle /private/new-run/models/bundle.joblib \
  --records /private/new-cohort/development.jsonl --output /private/missingness
```

Preparation fails if grouped partitions cannot retain both classes. Do not weaken
the holdout guard to manufacture a score. A fit-only run remains possible on
explicitly provisional training data, but must report no independent evaluation.
The missingness report compares all 16 modality-presence patterns on the SAME
complete-case validation rows and reports abstention denominators.

For existing verified Collector checkpoints, the adapter also enforces the original
integrity, same-scan and freshness contract. Unknown/stale DOM, Visual and HTTP
fields remain unavailable; URL-only fallback is allowed when supported:

```bash
PYTHONPATH=src:. python -m research.full_model_v1.checkpoint \
  --checkpoint /private/record.json --as-of 2026-11-29T00:00:00Z \
  --max-age-seconds 86400 --bundle /private/new-run/models/bundle.joblib \
  --output /private/prediction.json
```

The age limit is a caller policy, not a calibrated research threshold. Historical
training snapshots are interpreted at their capture time, not asserted to be live
observations. `prepare --development-only` explicitly produces a pilot fit cohort
without claiming to create a new independent holdout.
