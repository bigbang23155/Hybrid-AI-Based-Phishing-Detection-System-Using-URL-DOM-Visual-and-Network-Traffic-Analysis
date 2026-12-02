# Assignment 05 · Final independent evaluation

[Offline case viewer](demo.html) · [Frozen protocol and registry](protocol.md) · [Preliminary report outline](outline.md) · [Recorded results](../../results/assignment05)

On 25 complete locked captures, the final stacked policy detected 11 of 14 phishing pages and cleared all 11 benign pages. URL + DOM detected 12 of 14 and cleared all 11. Stacking corrected two baseline errors and introduced three. On the 14 external pages matched on observed form type and tag band, all final decisions used the URL + DOM fallback; its six true positives and three false alarms give F1 0.750.

## Replay the recorded results

Open the downloaded demo.html in a browser and switch datasets and pages. To regenerate the tables and viewer from the public ledger, run from this repository root with Python 3.12:

```bash
python -m pip install numpy==2.2.6 pandas==2.3.2
python research/assignment05/summarize.py results/assignment05/predictions.csv replay_tables
python research/assignment05/demo.py results/assignment05/predictions.csv replay_demo.html
```

The public ledger contains seven decisions per page. Single heads abstain when evidence is missing. The paired table uses common decided rows for fixed/harmed counts; F1 differences are supplied only for comparisons scoring every page in that panel. The metrics file contains 95% intervals for precision, recall, F1, coverage and nondecision rate. Rows named all and shared4/shared3 describe overlapping analysis populations; do not add them together.

## Reproduce the archived predictions

Use the course submission package for the fitted weights and feature records. Only load the trusted original bundle. Run from the repository root. Set KIT to the extracted A05 submission folder. The integrity check verifies the exact A04 bundle before loading it.

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r research/assignment05/requirements.txt
export PYTHONPATH=src:.
export OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1
python -m research.assignment05.evaluate --a04 "$KIT/inputs/a04" --sealed "$KIT/inputs/sealed" --out reproduction
sha256sum reproduction/predictions.csv
```

Expected ledger SHA-256: 7dfb06f3e026a5707c3f0fac1f6384eec841dd959857f8e9e25c42ff5440fa89. This is a replay of the recorded evaluation. The original run used one feature-scoring batch per set, fixed branch thresholds, and separate outcome labels. The scorer verifies 50 historical validation route/score records first and requires a fresh output directory.

## Reconstruct challenge selection

The supplied input records suffice for model reproduction. For an audit starting from source, use the verified public [LNU-Phish Full-snippet ZIP](https://lnu-phish.github.io/) and the original project archives. The publisher describes 100 pages; the five JSON lists contain 99 records. Set STUDIES to the directory containing the A04 Login False Positive Correction, Simple Page Correction, and Unseen Domain Hybrid Development ZIPs. Set ORIGINAL to Core_Model_V2_Results_20261128.zip, A04 to the extracted original Assignment04 submission folder, and SNIPPET to LNU-Phish_snippet.zip.

```bash
python -m research.assignment05.cohort --a04 "$A04" --original "$ORIGINAL" --snippet "$SNIPPET" --studies "$STUDIES" --out rebuilt_inputs
```

Redirects without a verifiable final identity and non-200 responses were excluded. For host-only URLs, scheme-dependent lexical attributes were marked missing, while the other URL attributes were computed with the existing extractor. In both classes, HTML and screenshot fingerprints were checked against the available reference keys. One representative per independent component entered pairing. Content and campaign independence beyond the archived keys cannot be established.
