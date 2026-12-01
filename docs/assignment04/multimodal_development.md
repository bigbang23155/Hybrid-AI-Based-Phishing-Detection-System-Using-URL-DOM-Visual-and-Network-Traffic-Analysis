# Multimodal development checkpoint

The [multisource follow-up and downloadable development models](multimodal_development_public.md) reports the subsequent paired temporal, homepage and complex-phishing evaluations.

The goal is to measure false positives on simple benign pages and missed complex phishing pages while preserving the new 25-case independent test. The ordinary 25-case **development** validation set is a different partition. No final evaluation was run.

## New training and static validation

Four pinned PhreshPhish publisher training shards (003, 014, 041 and 046, revision eabec4b7a66324b79cc8a0ad856d1731dc26fe1a) contributed 35,558 source rows. Domain, content, normalized visible-text and approximate structural checks retained 1,836 distinct registered domains, including 786 phishing-labelled domains. Of those, 1,403 trained the new static head, including 623 positives. The later 433-domain validation included 163 positives. Its 270 benign pages include 90 per complexity level. Its 163 phishing pages contain 59 simple, 73 middle and 31 complex cases. These are publisher labels. Exact campaign independence is unverified.

| Development comparison | Earlier F1 | Research candidate F1 | False positives, earlier → candidate | Misses, earlier → candidate |
|---|---:|---:|---:|---:|
| Later URL/DOM, 433 distinct domains | 79.40% | 88.75% | 39 → 20 | 30 → 17 |
| Previously inspected stratified URL/DOM, 120 | 84.13% | 91.38% | 13 → 3 | 7 → 7 |
| Previously inspected ordinary validation, 25 | 96.77% | 85.71% | 0 → 0 | 1 → 4 |

On the 433-domain cohort the research candidate corrected 46 old errors and introduced 14. The paired domain bootstrap F1 change was +9.35 percentage points, 95% interval +4.90 to +13.94 (3,000 resamples). Candidate precision was 87.95% and recall was 89.57%. False positives on simple benign pages fell from 32/90 to 14/90 (15.56%, Wilson 95% interval 9.50% to 24.43%). Complex phishing misses fell from 9/31 to 3/31.

On the same 1,403 training and 433 validation cases, a learner-matched histogram gradient boosting comparison changed only the feature input, from 71 URL/DOM features to 105. At a common 0.5 threshold F1 rose from 88.15% to 88.62%, a difference of 0.47 points (paired interval −2.59 to +3.74). With training-derived thresholds selected separately, the difference was +2.86 points (−0.58 to +6.28). These results support improvement of the complete static route. They do not establish an independent contribution of the new 34-feature block. The training extraction also repairs a crash on valueless HTML input types.

## HTTP, visual and fused decisions

Static training used three earlier publisher shards with dates in July–December 2024. The fourth supplied validation cases dated July–September 2025. Both arms share a publisher. A 136-case complete-capture fit was followed by a corrective fit using these 136 plus 24 previously inspected challenge cases. Once incorporated into training, the 24 provide no independent generalization evidence. The corrective fit used three seeds and five grouped folds. The selected native policy combines joint Extra Trees, an HTTP ensemble and a native DOM model. It uses a cutoff of 0.525. The selected standalone HTTP logistic classifier has 54 inputs and a training-derived cutoff of 0.65. The static boosting cutoff was 0.425. A guarded policy registered before fresh native scoring retains the old full-capture route and uses the new static head. It recovered ordinary development F1 of 96.77%.

Model freeze commit b88e9d16af01904772c1ae35f2b176cda4d83d4b. Corrective bundle SHA-256 c9491548e6551b0af86fa60953a2427d5e8f6e7d3c2f4190da0d7afe4fae9839. Repeating both training stages reproduced 458 decisions and thresholds with maximum score difference 1.11e−16. The software suite passed 56 checks. A previous raw capture replayed offline, and fully missing observations produced an abstention.

The first archived acquisition returned 51 new same-scan URL, DOM, screenshot and HTTP records. Postcollection screening retained 46 from this wave. A CPU-dependent change of 2.31e−6 in two normalized image-orientation bins on one capture motivated strict raw hash verification, a bounded tolerance only on these bins, and a histogram-conservation check. Scoring uses re-extracted values. A second positive-only acquisition returned 16 additional captures before cross-wave checks. Its selection used narrower request-count windows to enrich the sparse strata. The 67 acquisition records cannot be used as a denominator for completed validation. The blinded protocol was specified before native scoring.

## External URL-only source diagnostic

On a preliminary 5,000-domain draw from UCI PhiUSIIL, the deployed availability fallback scored F1 34.83%, recall 46.96% and FPR 40.16%. The research URL head scored F1 54.77%, recall 92.94% and FPR 47.94%. The scheme/path-matched 1,000-domain sensitivity comparison also produced high false-alarm rates (37.2% and 47.4%). The samples overlap. They test URL-only transfer using source-provided labels. The FPR increase precludes a blanket improvement claim. The preliminary comparison excluded the project history and first native wave. Controls from subsequent acquisitions are not part of this frozen external snapshot.

The original archive controls were government or academic sites. Popularity and an archive's non-malicious verdict alone are weak labels. An additional score-blind check of HTTPS homepages in commercial and organization domains uses UCI publisher labels plus same-origin archived observations. Separate blinded human adjudication, acquisition from later windows, and confirmation of a paired advantage over standalone DOM/HTTP remain outstanding for a generalization claim.

[PhreshPhish source](https://huggingface.co/datasets/phreshphish/phreshphish/tree/eabec4b7a66324b79cc8a0ad856d1731dc26fe1a/data) · [UCI PhiUSIIL source](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset)
