# Journal development experiment

The training, diagnostic and confirmation stages are offline. The independent 25-page test remains reserved. Development methods and numerical results are in `docs/assignment04/journal_development.md`.

## Use the frozen development candidate

Run from the repository root with Python 3.12. Set `RUN` to the extracted result archive and `PYTHONPATH=src:.`. Set `OMP_NUM_THREADS=2` and `OPENBLAS_NUM_THREADS=2` for the recorded thread limits.

```bash
python -m pip install -r research/journal_dev/requirements.txt
python -m research.journal_dev.predict --model "$RUN/model" --url https://example.org/ --html saved-page.html --output local-predictions.jsonl
python -m research.journal_dev.predict --model "$RUN/model" --records "$RUN/data/new_native.jsonl" --output paired-predictions.jsonl
```

Add `--policy guarded` to retain the earlier fusion for complete captures while using the improved URL/DOM route. This conservative combination was defined after the ordinary development regression and before new native scoring.

The predicted score, operating threshold, selected route and class are written per case. `--capture` accepts a same-scan evidence folder instead of URL/HTML. Its folder name must equal the scan identifier in `result.json`. It must contain the archived `dom.html`, `result.json` and `screenshot.png`. The command performs no site visits. Missing new evidence follows the earlier availability route. A wholly empty record abstains.

## Reproduce the two training stages

Set `OLD` to the extracted Core Model V2 package and `PREVIOUS` to the extracted November 29 v3.1 submission package. The following commands use the exact feature rows in the research result archive. Every training command requires a new output folder.

```bash
python -m research.journal_dev.model --static "$RUN/data/static.jsonl" --native "$RUN/data/native_history.jsonl" --previous "$PREVIOUS/release" --output first-fit
python -m research.journal_dev.refine --first first-fit --native "$RUN/data/native_history.jsonl" --output second-fit
python -m research.journal_dev.ablation --static "$RUN/data/static.jsonl" --release first-fit --output matched-ablation
python -m research.journal_dev.evaluate --model second-fit --static "$RUN/data/static.jsonl" --native "$RUN/data/native_history.jsonl" --previous "$PREVIOUS" --previous-shards prior-shards --fresh "$RUN/data/new_native.jsonl" --output native-replay
```

The 24 previously inspected four-modality challenge cases are excluded from second-stage evaluation and included in fitting. For earlier development comparisons, run the same evaluation command without `--fresh`. The `--previous` directory in that command must contain `supplement.jsonl`. The two original PhreshPhish files `train-002.parquet` and `train-055.parquet` belong under `prior-shards`.

## Audit raw-material provenance

`fetch.py` downloads four pinned PhreshPhish **train** shards. The ingest step uses three for earlier training and the fourth for later development validation. `cohort.py` records partition, source row, publisher date and digests. Rebuilding exact exclusions also requires the original V2 captures and the three previous V3 native-capture directories. The earlier V3.1 delivery contains the encrypted native evidence. Feature-only replay above does not require an evidence decryption key.

The GitHub acquisition job makes GET requests to the archive using the frozen request index. Retrieving a later live search need not yield byte-identical results. `native.py confirm` checks the stored artifact hashes, scan identity, feature re-extraction and overlap exclusions. The experiment reports enriched-domain validation and keeps unknown campaign or label uncertainty explicit.
