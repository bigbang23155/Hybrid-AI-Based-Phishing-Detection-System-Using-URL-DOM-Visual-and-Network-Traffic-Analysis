# Assignment 05 prospective evaluation protocol

The core-v2.1 stacked policy is the final multimodal candidate because it is the packaged policy that explicitly combines the four training-fold head scores on complete captures. The A04 default DOM-led route is a secondary operational comparator. Preserve the fitted A04 bundle and routing thresholds, with no new model selection. Repository base cbe1dc3335760aad13e1383b0ebddcbdc6930fae. Training used 152 development pages in 115 groups; 25 validation pages informed system development. The A03 test and every A04 challenge and login panel are historical exposure.

| Estimand | A04 fitted model and representation | Training support | Cutoff |
|---|---|---:|---:|
| URL | Random forest, expanded 30 | 152 | .500 |
| DOM | Random forest, original 23 | 147 | .650 |
| Visual | Extra Trees, expanded 144 | 118 | .550 |
| HTTP | Logistic regression, expanded 42 | 124 | .600 |
| URL + DOM | Random forest, original 18 + 23 | 147 | .475 |
| Stacked final | Logistic meta-head on out-of-fold component scores, availability and disagreement | 152 eligible for masked OOF fits | .500 complete |
| DOM-led secondary | Core-v2.1 packaged default | DOM head on 147; fallback trained on OOF | .650 on DOM |

Use exact stored floating thresholds and inclusive comparisons. Pure heads abstain when their input is unavailable. Both operational policies retain the frozen availability routes. Referral means no binary decision; record structural missingness separately from any explicit human-review workflow. Independent comparison uses both sets below.

* The locked 25 pages are identified by their pre-existing SHA-256 below. Read only after this protocol is committed.
* External challenge source: the public LNU-Phish 100-page full snippet (source labels, archived HTML, URL and screenshot). Do not access target sites. Use its publisher checksum. HTTP request metadata is unavailable and DNS information cannot substitute. Accept only records with usable archived URL, HTML and screenshot. Remove overlap with both core partitions and all accessible historical fingerprints by registered domain, exact content/template, image or 64-bit dHash Hamming distance at most four, whenever those reference keys are available. Keep one per linked component, discarding conflicting or exposed components. No scores may be consulted during construction.
* Match one benign page to one phishing page without replacement. Match exactly on observable form type (password, other form, no form) and A04 tag band (<199.5, 199.5 to <1055, >=1055). Within a cell, prefer closest log(1+tags) distance; break ties by identifiers. Use up to 20 pairs, taking the smallest distance first. Record path/root and source imbalance separately. A password field is a page-type proxy. Report the attained sample even when small.
* Report each set separately. Primary all-four complete-case comparison where possible; otherwise compare all supported heads and the routed system on identical URL/DOM/visual pages and identify the actual route. Also report the full-denominator operational policies and each head's native coverage. Positive class is phishing; confusion, precision, recall and F1 use decided cases. Rates of decisions and nondecisions use all eligible pages. Undefined metrics are missing. Report corrected, harmed and jointly wrong pages against URL + DOM. Agreement with another head is descriptive, not causal attribution.
* Percentile 95% intervals for metrics and paired F1 differences via 10,000 fixed-seed (49405) bootstrap draws of the original split groups for the holdout and matched pairs for the challenge. Drop undefined replicates, report effective counts; boundary-degenerate intervals do not imply certainty. Provide a Wilson interval for recall to contextualize small positive counts (page-level approximation). No inference about deployment prevalence.
* Inspect two or three deterministic errors after scoring: first stacked false positive, first stacked false negative, then first complementary disagreement by dataset (locked first) and ID, avoiding duplicate pages. Show source label, observable evidence availability, score, threshold and route. No changes to the frozen decisions after inspection.

Integrity anchors (SHA-256):
- bundle.joblib: 3616076b2518181b615a9a8e4fe5721c3bc8cd4683b1c3e28de519c7f838054b
- development.jsonl: 65e7e2f5afb48837ec800baeba154173011ce25cf26a1fff1f1c17c6afc6ca3f
- feature registry: 8616bb4d532b7cc5efc70245e2f0c150ee27edd60cbb39f7585b7932c37cc604
- locked test.jsonl: 94ecb5c3414ae2e7ddd0d67590c576b2e8290804089363fb34b83dd5bfcb3f54
- LNU-Phish_snippet.zip: 9228db6d8ce2ffb9870ba3425003c8d79392b1ee416295bea1122709311986b0

Source: https://lnu-phish.github.io/ (public Full-snippet release).
