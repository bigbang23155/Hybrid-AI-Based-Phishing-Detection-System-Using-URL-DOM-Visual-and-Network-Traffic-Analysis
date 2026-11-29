# Core v2: paired diversity and complementary evidence

Adds paginated public scan discovery, per-registered-domain caps, same-scan
artifact validation, official inner pages, fixed passive feature extensions and
training-only cross-fitted fusion. Public source assertions remain separate from
28 validated provisional human-review fit rows. Unknown/conflicting human labels
are never adopted automatically.

`protocol.json` fixes the sampling, grouping, model and selection protocol before
new-cohort results are inspected. Test features are saved under `locked_test`;
model commands reject test records. Domain, exact-content, structural-template,
historical and near-image components stay together. dHash grouping is a
conservative near-duplicate check, not complete campaign independence.

Visual extensions retain spatial texture and edge density with aspect-preserving
crop; they are not semantic embeddings or brand recognition. HTTP observed-field
statistics include explicit coverage; original strict aggregates remain available.
No verdict, task source, tag, reputation or domain identity becomes a feature.

The v1 and v2 feature models train on identical rows and evaluate on identical
complete validation rows. Each single/early model is selected using training OOF
class-balanced Brier across both old and extended feature representations. Thresholds are selected on training OOF only. Stacking is
fitted to base OOF outputs with modality masks, never base in-sample scores.
Validation chooses the final inference policy; its score is consequently a
selection score, not independent performance. The source-label holdout remains
unevaluated. Paired bootstrap intervals do not remove selection or label bias.

Use Python 3.12 and `research/full_model_v1/requirements.txt`. From repo root:

```bash
export PYTHONPATH=src:.
export OMP_NUM_THREADS=2
export OPENBLAS_NUM_THREADS=2
python -m unittest discover -s research/full_model_v2 -t . -p 'test_*.py' -v
python -m research.full_model_v2.prepare --captures /private/old-public /private/new-public \
  --old-development /private/old-integrated/development.jsonl \
  --reviews /private/human_review_v1.csv --snapshots /private/snapshots \
  --output /private/v2-cohort
python -m research.full_model_v2.model --records /private/v2-cohort/development.jsonl --output /private/v2-run
python -m research.full_model_v2.diagnostics --run /private/v2-run
python -m research.full_model_v2.inference demo --run /private/v2-run --output /private/v2-demo.html
python -m research.full_model_v2.inference serve --bundle /private/v2-run/models/bundle.joblib
```

The local form performs URL / saved-HTML inference without fetching target sites.
For complete capture records use `inference predict --records ... --bundle ...
--output ...`. Output includes selected policy, fallback, actual modalities and
threshold. No-evidence input abstains. Only load verified trusted joblib files.
The portable Demo displays saved outputs. Preserve private records/models outside
Git; publish only aggregate comparisons and execution receipts.

Acquisition references: https://docs.urlscan.io/pages/search-api-reference and
https://docs.urlscan.io/apis/urlscan-openapi/search . Search history is subject to
the account's reported limit; no rate limit or access control is bypassed. The
workflow authenticates GETs only, encrypts before upload and removes plaintext.

## Availability routing revision

`availability.py` fits a route for each nonempty incomplete modality pattern,
using only the existing training OOF table and common observed rows. It may select
a single head, a supported early-fusion subset, or availability-normalized weighted
fusion; each candidate threshold comes from training OOF. The revision was
motivated by a missing-DOM error observed in development validation. Its subsequent
validation therefore remains explicitly exploratory. Original v2 artifacts are
preserved. Use the matching revised bundle to enable these routes.

```bash
python -m research.full_model_v2.availability --run /private/v2-run --output /private/v21-run
python -m research.full_model_v2.inference predict --bundle /private/v21-run/models/bundle.joblib \
  --records /private/v2-cohort/development.jsonl --policy stacked_fusion --output /private/stack-predictions.json
```

`--policy` also works for `serve` and `predict-url`. It overrides only the inference
choice in memory and does not refit or rewrite the saved bundle. Without an override,
the development-selected primary policy is retained. A four-modality fusion score
is not automatically more accurate than the strongest individual modality.
