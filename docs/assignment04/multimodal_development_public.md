# Multisource phishing detection development study

**November 29, 2026.** The strongest supported change is improved URL/DOM performance on later, previously unseen domains. The added visual signal corrected two false alarms on external homepages. Five of six simple homepages were still flagged. The study does not support a general claim that extended HTTP features or a late-fusion policy outperform the strongest individual model. All experiments are development work. The reserved 25-record test has zero evaluations.

[Download model weights, paired features, case scores, training selections, checksums and hard-page diagnostics](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/actions/runs/46247586839/artifacts/15304757399) · [Download the encrypted blinded reviewer packet and separately encrypted analyst key](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/actions/runs/46245819021/artifacts/15303899936)

## Cohorts and model provenance

| Experiment | Training | Evaluation |
|---|---|---|
| Historical laboratory corrective fit | 1,403 fresh URL/DOM domains and 160 native captures for the respective heads | 433 later URL/DOM domains plus ordinary and previously inspected development comparisons |
| Public-only static reconstruction | 1,407 domains from the same publisher shards | 437 later domains. The private historical near-template filter was unavailable in this reconstruction |
| Public native temporal replication | 35 domains, 16 benign and 19 phishing, October 30–November 12 | 17 later domains, 13 benign and four phishing, November 16–28 |
| Multisource lexical correction | 6,407 records, including 2,500 UCI domains per class | 5,000 disjoint UCI domains and the 437-domain PhreshPhish validation |
| Multisource image correction | 246 new screenshot-source domains plus the 35 earlier native cases | 81 held screenshot-source domains and the already inspected 17 native cases |
| Full-capture difficult-page checks | Models and thresholds fixed before scoring these challenges | 30 HTTPS homepages and seven complex phishing pages from separate enriched acquisitions |

The historical static intake retained 1,836 unique domains across training and validation, including 786 phishing domains. The public reconstruction reuses the same four PhreshPhish shards. Its counts cannot be added as new data. The screenshot expansion retained 327 URL/image pairs on distinct registered domains, including 119 phishing domains. Of 420 attempted pairs, 93 were excluded as duplicate or near-duplicate images. The captured URL, final domain, publisher flags, acquisition date and image bytes were checked. Screenshot-source records contribute URL and Visual evidence. Native records align URL, DOM, screenshot and HTTP in one scan. The existing laboratory fallback retains the earlier human-assisted training. New rows in this study use publisher, platform or institutional control labels. [PhreshPhish](https://arxiv.org/abs/2507.10854) · [UCI PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) · [Pinned screenshot source](https://huggingface.co/datasets/shresthsamyak/phishing-website-screenshots/tree/757b719a5f348e393103ec0eee9f41f5bd26c0ad)

The earlier lab corrective weights have SHA-256 `c9491548e6551b0af86fa60953a2427d5e8f6e7d3c2f4190da0d7afe4fae9839`. The original compute environment became unavailable before the 51-case and 16-case acquisitions could be combined and scored with these exact weights. An initial 26-homepage pilot was also retained. The original encrypted archives are hash-verified. Public replication weights, predictions and separate acquisition windows are identified throughout this report. The 26-homepage pilot may overlap with the scored homepage challenge. [Original laboratory results](multimodal_development.md) · [Three preserved pilot archives](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/actions/runs/46245819021/artifacts/15303554318)

## Feature and algorithm comparisons

| Development comparison | Result |
|---|---|
| Laboratory URL/DOM policy on 433 new domains | F1 79.40% → 88.75%. Precision 77.33% → 87.95%. Recall 81.60% → 89.57%. Paired F1 difference +9.35 points, 95% domain-bootstrap interval +4.90 to +13.94 |
| Simple benign and complex phishing static cases | Simple benign false positives 32/90 → 14/90. Complex phishing misses 9/31 → 3/31 |
| Matched static feature ablation | With histogram gradient boosting fixed, adding 34 context features lifted F1 by 0.47 points on 433 domains at threshold 0.5 (95% interval −2.59 to +3.74). The public rebuild gave 89.16% for 71 features and 88.75% for 105 |
| Adapted URL-only on the matched 5,000-domain UCI sample | F1 38.18% → 89.16%, FPR 92.05% → 4.40%, final precision 87.08%. On the matched 437-domain PhreshPhish sample F1 fell from 81.16% to 78.75%. Both publishers contributed training data to the adapted Extra Trees model |
| Visual on 81 screenshot-source domains | Native-only visual training F1 52.63%. Multisource Visual F1 60.87%, with 19 FP and eight FN. Multisource URL plus Visual F1 68.97%, with nine FP and nine FN |
| Comparable native HTTP on 17 domains | Fixed-cutoff logistic F1 was 44.44% with 20 features, 57.14% with 42 and 50.00% with 54. Extra Trees on the same 54 features reached 72.73%. Repeated training-fold selection chose 54-feature logistic at 0.5 |
| Full versus DOM on 17 domains | Standalone native DOM F1 72.73%, joint-feature Extra Trees 80.00% and fixed late fusion 66.67%. The training-selected static/native blend also reached 66.67%, corrected zero of the native DOM errors and introduced one. Its precision was 50.00%, recall 100% |

The adapted URL result uses an explicit PhreshPhish-only public URL comparator. The earlier cross-publisher diagnostic in the laboratory report used different frozen heads and domains. The adapted URL result measures transfer to new domains from publishers present in training. Excluding the explicit scheme feature does not remove all possible source shortcuts.

The ordinary 25-case development set showed a regression of one to four misses for the original corrective policy. Its guarded availability alternative retained the earlier complete-capture classifier, restoring F1 from 85.71% to 96.77%. Neither figure uses the separate independent test.

## External hard pages and model disagreements

| Policy | False alarms on 30 benign-source homepages | Misses on seven complex phishing pages |
|---|---:|---:|
| Native DOM at 0.5 | 5 | 2 |
| HTTP logistic, 20 inputs | 11 | 2 |
| HTTP logistic, 42 inputs | 12 | 1 |
| Training-selected HTTP logistic, 54 inputs | 11 | 1 |
| Fixed native late fusion | 7 | 2 |
| Training-selected static/native blend | 8 | 1 |
| Same blend with 15% visual signed-margin contribution | 6 | 1 |

The 15% sensitivity analysis was specified before inspecting either hard-page result. It corrected two homepage errors and introduced none across the 37 cases. Its homepage FPR was 20.00% (Wilson 95% interval 9.51%–37.31%). The complex phishing miss rate was 14.29% (2.57%–51.31%). Recruitment deliberately differed by class. Report these conditional rates with denominators. A pooled F1 from this mix would reflect the recruitment quotas.

Five of the six simple homepages were false alarms. All five had zero observed forms and zero password fields. The one missed complex phishing page also had neither. The visual-margin policy had zero errors on 12 middle-complexity homepages and one on 12 complex homepages. These observations motivate review of the page's apparent purpose, claimed identity and visible destination or redirect context. Form absence alone cannot resolve both error types. Every score and supporting feature is recorded in `hard_page_diagnostics/case_evidence_and_scores.csv`.

## Reproducibility and adjudication

The download includes distinct model weights for static features, temporal native heads, lexical adaptation and screenshot adaptation, with the learned combination policies. The public inference entry point reproduced all 37 visual-margin decisions and all 37 selected HTTP decisions, as well as a standalone URL replay. Completely missing evidence produced an abstention. The checksum index covers the numeric datasets, weights and outputs. The combined GitHub download has a 90-day retention setting. The versioned methods, source revisions and aggregate tables are also kept in this branch. Availability differences, threshold choices and the site-level sampling frame are documented in the reproduction instructions. [Inference and training commands](../../research/multimodal_dev/README.md)

The encrypted blind packet contains seven complex examples per class, using archived screenshots and defanged origin or form evidence. Its analyst key is separate. A second review index identifies 12 simple pages, mixing both classes across the homepage and temporal cohorts. The reviewer copy can be assembled from the archived image hashes after local decryption. Both sets await independent human judgments. The study has zero new human judgments and no agreement estimate. [Encrypted homepage and complex evidence](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/actions/runs/46245819021/artifacts/15303974438) · [Encrypted temporal evidence](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/actions/runs/46244146592/artifacts/15303713541)

The remaining evaluation gap is generalization to a larger, independently adjudicated, later cohort that includes simple commercial or organizational pages and complex attacks. The stronger static result and two paired homepage corrections justify keeping these research candidates. The remaining false alarms and sparse positive strata limit a general fusion-superiority claim.
