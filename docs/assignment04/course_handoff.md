# Assignment 04 multimodal phishing detection

The system extracts URL, DOM, screenshot and HTTP metadata from saved observations. Start with the paired core cohort. The later login study evaluates transfer to unfamiliar domains in separate development panels.

[Read the five-page progress report](Assignment04_Progress_Report.pdf). The report includes the class coverage table, the matched comparison figure and the final evaluation plan.

## Run the demonstration

Open [demo.html](demo.html) in a browser after downloading the repository. Select any of the 25 validation cases and switch between the DOM-led default and stacked fusion. The page shows each available model score, the decision threshold, the source label and the fallback route. It runs offline. To rebuild the file from the anonymized saved predictions, run this command from the repository root.

```bash
python research/assignment04_handoff/build_demo.py results/assignment04/course/demo_cases.json docs/assignment04/demo.html
```

## Reproduce the model results

Use Python 3.12 and the course evidence package. Set DATA to the extracted Assignment04 folder. All commands below run from the repository root.

```bash
python -m pip install -r research/multimodal_dev/requirements.txt
export PYTHONPATH=src:.
python -m research.full_model_v2.inference predict --bundle "$DATA/core/final_model/models/bundle.joblib" --records "$DATA/core/validation.jsonl" --policy stacked_fusion --output replay.json
python -m research.full_model_v2.model --records "$DATA/core/cohort/development.jsonl" --output core_fit
python -m research.full_model_v2.availability --run core_fit --output core_routed
python research/assignment04_unseen/train_replay.py "$DATA/unseen"
python research/assignment04_unseen/form_train.py "$DATA/unseen"
```

The first command using the bundle performs inference. The next two rebuild core models and availability routes. The login study reads its own frozen numeric design and writes results under its data root. Work on a copy to preserve the included reference outputs. The basic demonstration needs neither Python nor model weights.

## Evidence map

| Question | Evidence |
|---|---|
| What changed after A03, including test access and 464 training rows? | [A03 audit](README.md) and [size and exposure sensitivity](development_sensitivity.md) |
| Which modalities and labels are available? | [Class coverage](../../results/assignment04/course/modality_coverage.csv), [split receipt](../../results/assignment04/core_v2/split_receipt.json), [feature extraction](../../research/full_model_v2/features.py) |
| Are the classifiers comparable on identical validation cases? | [Matched core results](../../results/assignment04/core_v2/fusion_comparison.csv) and [all-validation results](../../results/assignment04/core_v2/all_validation_comparison.csv) |
| How did human feedback and unfamiliar domains affect performance? | [Review ablation](../../results/assignment04/review_feedback/human_training_ablation.csv), [unseen-domain metrics](../../results/assignment04/unseen/subgroup_metrics.csv), [strictly matched control](../../results/assignment04/unseen/hard_control_metrics.csv) |
| What happens when evidence is missing or experts disagree? | [Availability experiment](../../results/assignment04/core_v2/availability_validation_comparison.csv) and [referral costs](../../results/assignment04/unseen/referral_cost.csv) |

The core contains 152 training, 25 validation and 25 separately locked test records. The course package contains training and validation feature vectors. The independent test remains sealed. New challenges, matched login panels and assisted reviews are development analyses. The planned final evaluation will freeze one policy and threshold, record one holdout run, and report errors and modality coverage. Source labels, shared templates and archive selection limit generalization.
