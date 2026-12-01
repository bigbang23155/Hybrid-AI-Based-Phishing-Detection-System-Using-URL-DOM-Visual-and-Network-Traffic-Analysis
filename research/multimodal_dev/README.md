# Multimodal development experiment

The training, diagnostic and confirmation stages are offline. The independent 25-page test remains reserved. Development methods and numerical results are in `docs/assignment04/multimodal_development.md`.

## Use the frozen development candidate

Run from the repository root with Python 3.12. Set `RUN` to the extracted result archive and `PYTHONPATH=src:.`. Set `OMP_NUM_THREADS=2` and `OPENBLAS_NUM_THREADS=2` for the recorded thread limits.

```bash
python -m pip install -r research/multimodal_dev/requirements.txt
python -m research.multimodal_dev.predict --model "$RUN/model" --url https://example.org/ --html saved-page.html --output local-predictions.jsonl
python -m research.multimodal_dev.predict --model "$RUN/model" --records "$RUN/data/new_native.jsonl" --output paired-predictions.jsonl
```

Add `--policy guarded` to retain the earlier fusion for complete captures while using the improved URL/DOM route. This conservative combination was defined after the ordinary development regression and before new native scoring.

The predicted score, operating threshold, selected route and class are written per case. `--capture` accepts a same-scan evidence folder instead of URL/HTML. Its folder name must equal the scan identifier in `result.json`. It must contain the archived `dom.html`, `result.json` and `screenshot.png`. The command performs no site visits. Missing new evidence follows the earlier availability route. A wholly empty record abstains.

## Reproduce the two training stages

Set `OLD` to the extracted Core Model V2 package and `PREVIOUS` to the extracted November 29 v3.1 submission package. The following commands use the exact feature rows in the research result archive. Every training command requires a new output folder.

```bash
python -m research.multimodal_dev.model --static "$RUN/data/static.jsonl" --native "$RUN/data/native_history.jsonl" --previous "$PREVIOUS/release" --output first-fit
python -m research.multimodal_dev.refine --first first-fit --native "$RUN/data/native_history.jsonl" --output second-fit
python -m research.multimodal_dev.ablation --static "$RUN/data/static.jsonl" --release first-fit --output matched-ablation
python -m research.multimodal_dev.evaluate --model second-fit --static "$RUN/data/static.jsonl" --native "$RUN/data/native_history.jsonl" --previous "$PREVIOUS" --previous-shards prior-shards --fresh "$RUN/data/new_native.jsonl" --output native-replay
```

The 24 previously inspected four-modality challenge cases are excluded from second-stage evaluation and included in fitting. For earlier development comparisons, run the same evaluation command without `--fresh`. The `--previous` directory in that command must contain `supplement.jsonl`. The two original PhreshPhish files `train-002.parquet` and `train-055.parquet` belong under `prior-shards`.

## Audit raw-material provenance

`fetch.py` downloads four pinned PhreshPhish **train** shards. The ingest step uses three for earlier training and the fourth for later development validation. `cohort.py` records partition, source row, publisher date and digests. Rebuilding exact exclusions also requires the original V2 captures and the three previous V3 native-capture directories. The earlier V3.1 delivery contains the encrypted native evidence. Feature-only replay above does not require an evidence decryption key.

The GitHub acquisition job makes GET requests to the archive using the frozen request index. Retrieving a later live search need not yield byte-identical results. `native.py confirm` checks the stored artifact hashes, scan identity, feature re-extraction and overlap exclusions. The experiment reports enriched-domain validation and keeps unknown campaign or label uncertainty explicit.

## Public replication artifacts

The public temporal workflow fits eight component models on the earlier capture window. It evaluates their fixed probabilities and a pre-specified fusion at 0.5 on a later group-disjoint window. Both use archive verdicts for phishing, with institutional and independently sourced homepage controls. The public-only static rebuild uses the historical digest registry and the four pinned publisher shards. The private historical near-template sketches used in the original lab experiment are unavailable in the public rebuild. Treat the two sets of results as distinct.

Download the numeric features and weights from the named workflow artifacts. Per-row predictions include the model, score, operating threshold and class. Refit the temporal models on the packaged feature rows with the following commands from the repository root.

```bash
export PYTHONPATH=src:.
export OPENBLAS_NUM_THREADS=2
export OMP_NUM_THREADS=2
python -m research.multimodal_dev.public_fit --data public-temporal-output --output temporal-refit
python -m research.multimodal_dev.public_static --shards publisher-shards --output static-refit
python -m research.multimodal_dev.blend --static public-static-output --temporal public-temporal-output --output blend-refit
```

The source blend registers weights 0.25, 0.50 and 0.75 on the externally trained static model. For each weight, grouped out-of-fold native scores in the earlier window determine the threshold. The same cutoff grid is applied separately to each comparator. Prior source exposure is checked on registered-domain, HTML and structural digests. The later window provides the paired case comparison. Wilson intervals in the separate homepage analysis describe false alarms among observed benign-source controls. The independent 25-case test remains reserved.

To replay the cloud weights on a saved public URL/HTML pair or the paired feature file, use the public entry point below. The separate lexical weights are optional. Supplying `--lexical` explicitly selects the multisource candidate on URL-only input. The output contains all eligible head scores and the route selected by the supplied policies.

```bash
python -m research.multimodal_dev.public_predict --static public-static-output --native public-temporal-output --blend blend-output --records public-temporal-output/validation.jsonl --output replay.jsonl
python -m research.multimodal_dev.public_predict --static public-static-output --url https://example.org/ --html saved-page.html --output static-prediction.jsonl
python -m research.multimodal_dev.public_predict --static public-static-output --lexical multisource-url-output --url https://example.org/ --output url-prediction.jsonl
```

## Human-feedback development candidate

The review experiment fits an optional correction after the frozen component models.
To refit from the de-identified numerical design in the companion results archive,
run the following from the repository root with the research dependencies installed.

```bash
export PYTHONPATH=src:.
python -m research.multimodal_dev.train_review_feedback --design "$RESULTS/development_design.json" --output refit-review
python -m research.multimodal_dev.public_predict --records "$RESULTS/example_record.jsonl" \
  --static "$RESULTS/frozen/static" --native "$RESULTS/frozen/temporal" \
  --visual "$RESULTS/frozen/visual" --blend "$RESULTS/frozen/blend" --visual-margin \
  --review-feedback refit-review --output review-predictions.jsonl
```

The correction requires the recorded base weights, fusion policy and complete
evidence. Partial inputs keep their existing modality routes. Removing the
`--review-feedback` option selects the earlier policy. The results archive
contains the three development panels, source-only comparison, split audit and
paired changes. The challenger missed the prespecified difficult-page criteria.
