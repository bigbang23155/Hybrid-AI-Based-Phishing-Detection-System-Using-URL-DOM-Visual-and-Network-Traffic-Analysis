# Assignment 04 · Phishing detection development results

The final candidate combines a four-modality model with an HTTP model on complete captures. On URL/DOM-only input it uses the expanded-domain fusion. The original independent test has **25 reserved records and zero evaluations**.

## Model performance

| Evaluation and method | N | Accuracy | Precision | Recall | F1 | FP / FN |
|---|---:|---:|---:|---:|---:|---:|
| Original validation · strongest DOM-first | 25 | 96.00% | 100.00% | 93.75% | 96.77% | 0 / 1 |
| Original validation · final fusion | 25 | 96.00% | 100.00% | 93.75% | 96.77% | 0 / 1 |
| Stratified URL/DOM · strongest DOM-first | 120 | 83.33% | 88.46% | 76.67% | 82.14% | 6 / 14 |
| Stratified URL/DOM · final fusion | 120 | 83.33% | 80.30% | 88.33% | 84.13% | 13 / 7 |
| New four-modality challenge · earlier frozen fusion | 24 | 16.67% | 16.67% | 16.67% | 16.67% | 10 / 10 |
| New four-modality challenge · strongest evaluated DOM (refit_dom) | 24 | 45.83% | 47.83% | 91.67% | 62.86% | 12 / 1 |
| New four-modality challenge · final fusion | 24 | 58.33% | 56.25% | 75.00% | 64.29% | 7 / 3 |

The two original validation denominators serve different purposes. On the 24 pages with complete captures, both the earlier best DOM model and the final fusion correctly classified 24/24. The remaining validation page lacked DOM evidence and the final model missed it. On the stratified 120-record cohort, fusion and the strongest DOM-first comparator both classified 100/120 correctly. Fusion detected seven additional phishing pages and raised seven additional false alarms.

The disjoint confirmation batches together supplied **12 simple benign-source pages and 12 complex phishing-verdict pages** on 24 additional registered domains. The final model detected 9/12 phishing pages and correctly cleared 5/12 benign pages. On these same cases the earlier fusion detected 2/12 and cleared 2/12. The standalone updated HTTP head had F1 74.07%, compared with 66.67% for the earlier 20-feature head and 59.26% for the rebalanced 42-feature logistic head.

## Why the first fusion model was revised

The original validation contained zero simple benign and zero complex phishing pages. In an initial, separately collected four-modality challenge with eight simple benign and 12 complex phishing pages, the first frozen fusion detected **1/12** phishing pages and correctly cleared **5/8** benign pages (F1 12.50%). The refitted DOM comparator reached F1 51.85% and the earlier 20-feature HTTP head reached 70.00%. These results exposed the risk of letting the archive DOM head contribute 80% of the complete-capture score.

After documenting that failure, the 20 cases became explicit **development feedback** for the corrective fit. Its native training cohort consisted of 116 original complete captures and the 20 feedback cases, for 136 total. We fitted Random Forest, Extra Trees, logistic regression and histogram gradient boosting models. We weighted training examples by a mix of their observed frequency and equal weighting of the six label-by-complexity cells. Grouped five-fold out-of-fold predictions selected the complete-capture model by mean cell accuracy, ordinary accuracy and worst-cell accuracy. The final score gives equal weight to a joint four-modality ensemble (Random Forest and gradient boosting) and an HTTP ensemble (20- and 42-feature logistic regressions and Extra Trees). The cutoff is 0.45. Incomplete records use the earlier availability routes.

The corrective model and cutoff were committed before scoring the second archive window. Registered domains of submitted and final URLs, HTML, canonical DOM structures and near-duplicate screenshots were screened against the previous captures and the supplemental features where available. Historical registered-domain and HTML fingerprints were also checked. For each accepted new capture we checked three raw-file hashes, replayed extraction of all four feature vectors, and checked the scan identifier, timestamp and source-label evidence. The positive batch from November 2–15 produced no eligible simple benign controls. Before pooling, a separate negative-only request screened public archived pages from domains in the U.S. government registry and excluded every registered domain and near-duplicate screenshot from the positive batch. That follow-up was prompted by the missing class, with model scores and cutoffs fixed. The assembled case mix supports a conditional comparison. Both confirmation batches contributed zero training rows. [Official .gov registry data](https://get.gov/about/data/) Campaign independence beyond these checks is unknown.

## HTTP features and validation coverage

On all 25 original validation pages, the updated standalone 20-feature logistic model raised F1 from **93.75% to 96.77%** by removing one false alarm at the same recall. On the complete 24 it reached 100.00%, compared with 96.77% for the earlier 20-feature model and 90.91% for the reweighted 42-feature logistic model. Earlier matched ablations also tested a 27-feature traffic-only variant, a header-only addition, and score blends. The 27-feature version matched the older 20-feature decisions on the 24 and lowered Brier score from 0.0395 to 0.0335. The full expansion helps some development subsets, including an earlier group-purged refit, but its standalone false-positive rate is less stable. The standalone mode therefore keeps 20 inputs. The multimodal ensemble retains the expanded model as one component.

Two previously unused PhreshPhish train shards supplied **360 URL/DOM pairs on 360 new registered domains**, including 180 phishing-labelled domains. Domain hashing assigned 240 to training and 120 to supplementary validation before scoring. That validation contains 20 records in each of six label-by-complexity cells. We kept the original cutoffs of fewer than 199.5 tags for simple and at least 1,055 for complex. In these 120 records the final policy flagged **12/20 simple benign** pages and missed **2/20 complex phishing** pages. The strongest DOM-first comparator flagged 5/20 and missed 3/20, respectively. This leaves a 60% simple-benign false-positive rate on URL/DOM-only input. [Pinned PhreshPhish dataset](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eabec4b7a66324b79cc8a0ad856d1731dc26fe1a/data)

The earlier training pool contained 392 rows, including 28 eligible human-assisted reviews. The final development training inputs comprise 412 distinct rows across both stages; each head uses only the modalities available to it. The 360 PhreshPhish pairs carry publisher labels. New native captures use official-site assumptions for benign pages and archive phishing verdicts for positive pages. Neither source constitutes additional human review. The targeted strata and label balance differ from live traffic.

## Reproducibility and scope

The first-stage 360-record feature file was byte-identical on reconstruction. Repeating the corrective fit reproduced all 1,550 recorded development comparison decisions and cutoffs. The final bundle replayed all 145 original and supplemental validation outputs and was exercised over 16 modality masks on 24 complete pages. The separate regression suite passed 51 checks, including the formal evaluator's duplicate-execution guard on synthetic data. CSVs contain per-row scores, thresholds and exact confusion counts. Model scores have not been calibrated for deployment prevalence.

All reported results are development comparisons. The native windows are small, deliberately enriched challenges. The original and stratified validation sets were used in development. The 20 first-window cases belonged to the evaluation of the earlier model and the subsequent training of the corrective model; they supply no held-out performance estimate for the corrective version.
