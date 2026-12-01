# Multimodal development data, trained weights and predictions

The study directories contain public-source research models, frozen cutoffs, feature tables, per-case predictions and metrics. `visual_complement/` contains the registered visual-margin sensitivity analysis and the paired changes in decisions. `upstream.json` identifies the source runs. `SHA256.json` covers the package and `replay_receipt.json` records the independent inference checks. No reserved test page is included.

| Directory | Contents |
|---|---|
| `static/` | Rebuilt publisher URL/DOM cohort and four component heads |
| `temporal/` | Earlier and later full-capture cohorts, HTTP/visual/DOM/URL heads and fixed fusion |
| `lexical/` | Separate UCI plus PhreshPhish URL-only model and source-specific evaluation |
| `visual/` | New source-paired URL and image feature vectors, visual-only and URL/image heads |
| `http/` | Train-only HTTP block, learner and threshold selection, with paired predictions on all three challenges |
| `blend/` | Training-fold source-fusion policy, ordinary metrics and per-domain comparisons |
| `homepage/` | Separately acquired benign-labelled external homepage challenge |
| `complex/` | Separately acquired archive-verdict complex phishing challenge |

Use Python 3.12 in the project repository. Set `PYTHONPATH=src:.`. Install `research/multimodal_dev/requirements.txt`. The following command assumes the unpacked ZIP is at `$RUN`.

```bash
python -m research.multimodal_dev.public_predict --static "$RUN/static" --native "$RUN/temporal" --blend "$RUN/blend" --lexical "$RUN/lexical" --visual "$RUN/visual" --http-policy "$RUN/http" --records "$RUN/temporal/validation.jsonl" --output replay.jsonl
```

The source-fusion score is the default full-capture output for the supplied blend. The optional `--visual-margin` switch selects the pre-registered signed-margin comparator. On URL-only input, passing `--lexical` selects the multisource URL model. Passing `--capture` accepts a saved same-scan evidence directory. Passing `--url` with an optional saved `--html` enables offline feature extraction.

Use the existing project evidence key to open the separate blinded reviewer packet locally.

```bash
python -m research.urlscan_v1.secure_store decrypt --input blinded-review.enc --private-key "$EVIDENCE_KEY_PATH" --output blind-review
```

The earlier laboratory comparison on 433 domains used additional private historical near-template checks. Its receipt and aggregate comparison are separate from these downloadable public fits. Its weights are identified by the fingerprint in `lab_model_fingerprint.json`. The blinded reviewer package and encrypted raw evidence are separate. Publisher and platform labels are provisional. The hard-page challenges estimate class-specific errors on enriched samples.
