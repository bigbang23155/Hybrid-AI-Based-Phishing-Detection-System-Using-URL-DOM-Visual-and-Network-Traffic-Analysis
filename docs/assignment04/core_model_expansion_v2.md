# 專題 494：配對資料擴充與模型互補性更新

本輪完成新增資料擷取、同次掃描配對、分組隔離、四模態重訓、舊模型對照、融合與缺失模態路由。資料多樣性已明顯增加；準確率與 precision 有改善，但仍有 recall 的取捨，不能宣稱所有新特徵或融合方式都優於原版。

## 資料的實際增加

| 項目 | 上一輪 | 本輪累計 |
|---|---:|---:|
| 公開來源紀錄 | 15 | 174 |
| 四模態完整且可擷取特徵 | 14 | 165 |
| 公開釣魚來源 registered domains | 2 | 63 |
| 已採納人工 fit rows | 28 | 28 |
| 全部建模資料 | 43 | 202 |

本次新增 159 筆（80 筆正常來源假設、79 筆平台判定釣魚），151 筆檔案完整；新增釣魚來源涵蓋 61 個 registered domains。擷取檢查 2,100 個搜尋命中、實際複查 350 個候選，使用 689 次 GET，未提交新掃描。191 個候選因來源判定或頁面品質不符而未採納。

正常來源涵蓋官方內頁，不再只允許首頁；但來源分布仍不等於真實使用者流量。公開掃描標籤是平台／來源判定，不是新增人工確認。原人工 54 筆仍只有 28 筆符合既有採納條件，其餘 26 筆保持 held。

分組同時考慮 submitted／final registered domain、相同 HTML／圖片／結構 template、歷史關聯與近似圖片。與歷史曝光或舊 development 關聯的群組固定留在 train。結果為：

| Partition | 正常 | 釣魚 | 合計 | 群組 |
|---|---:|---:|---:|---:|
| Train | 88 | 64 | 152 | 115 |
| Validation | 9 | 16 | 25 | 18 |
| Locked test | 11 | 14 | 25 | 24 |

三個 partition 沒有群組交集。**新 test 的 25 筆已分開保存，本輪沒有進行 test 預測或評估。** 這是來源標籤的保留組，仍不代表人工確認、完全 campaign 獨立的最終基準。原 A03 的 75 個凍結檔案也保持一致。

## 模型與功能

- 特徵由 165 欄擴為 257 欄：URL 30、DOM 41、Visual 144、HTTP 42。
- URL 增加 hostname／path 結構；DOM 增加正規化比例與表單資訊；Visual 增加版面區塊、邊緣與色彩統計；HTTP 增加可觀測欄位統計、覆蓋率與安全標頭。沒有將平台 verdict、tags、label source 或 domain 身分當特徵。
- 六種演算法、七種組合，共 42 個擴充特徵模型及 42 個舊特徵對照；另有一個 stacking 模型。訓練內四折 grouped OOF 共執行 336 次擬合。
- 各模態依 train OOF 選擇演算法及新／舊特徵表示。DOM 最後保留舊特徵 RF，沒有強制採用更多特徵。
- 融合比較包括 early fusion、等權平均、可靠度加權與 stacking。Stacking 使用基礎模型的 OOF 分數、可用性與分數差異，不使用基礎模型對 train 的原位預測。
- v2.1 另外使用 train OOF 學習 14 種不完整、非空模態組合的路由與 threshold；全無資料時拒絕預測。這項修正由 development 的缺 DOM 錯誤啟發，必須視為探索性修正。

最終各組合實際 fit rows：URL 152、DOM 147、Visual 118、HTTP 124、URL＋DOM 147、URL＋DOM＋Visual 116、四模態 116。人工資料沒有 screenshot／HTTP，因此不會被補零後假裝成四模態訓練資料。

## 完整 25 筆 validation：包含缺失資料

以下都在同一份新 validation 比較；上一版使用原來已凍結的 bundle，沒有重新訓練。

| 模型／策略 | Accuracy | Precision | Recall | F1 | FP／FN |
|---|---:|---:|---:|---:|---:|
| 上一版凍結模型 | 92.00% | 88.89% | 100.00% | 94.12% | 2／0 |
| 新版預設：DOM 主判斷＋缺失路由 | **96.00%** | **100.00%** | 93.75% | **96.77%** | 0／1 |
| 新版完整融合模式：stacking＋缺失路由 | 92.00% | 93.75% | 93.75% | 93.75% | 1／1 |

新版預設減少 2 筆誤判，但增加 1 筆漏判。完整融合模式提高 precision，卻沒有提高整體 F1。**不能把「完整 25 筆」與「完整配對 24 筆」混為同一個分母。**

## 共同 24 筆四模態完整資料

| 模型／策略 | Precision | Recall | F1 | FP／FN |
|---|---:|---:|---:|---:|
| 新版 URL 單模態 | 100.00% | 80.00% | 88.89% | 0／3 |
| 新版 DOM 單模態 | 100.00% | 100.00% | 100.00% | 0／0 |
| 新版 Visual 單模態 | 93.33% | 93.33% | 93.33% | 1／1 |
| 新版 HTTP 單模態 | 88.24% | 100.00% | 93.75% | 2／0 |
| Stacking | 93.75% | 100.00% | 96.77% | 1／0 |
| 可靠度加權／等權平均 | 93.75% | 100.00% | 96.77% | 1／0 |

Stacking 相較 URL 補回 3 筆漏判，新增 1 筆誤判，淨減少 2 個錯誤；相較 Visual 補回其 2 個錯誤、另新增 1 個，淨減少 1 個錯誤。但 DOM 在此小批資料已全對，融合尚未勝過最佳單模態。Stacking、加權與等權平均在這裡分類結果相同；stacking 的 Brier 較低，仍不能據此宣稱分數已校準。

以相同演算法、相同 train／validation、固定 threshold 0.5 比較新舊特徵：

| 模態與演算法 | 舊特徵 F1 | 擴充特徵 F1 |
|---|---:|---:|
| URL／RF | 81.48% | 88.89% |
| DOM／RF | 96.77% | 100.00% |
| Visual／Extra Trees | 86.67% | 93.33% |
| HTTP／LR | **96.77%** | 90.91% |
| 四模態／HGB | 87.50% | 93.33% |

HTTP 的新增特徵在此對照退步。它在 train OOF 被選中，不代表一定會勝過新 domain 上的舊表示；本輪完整保留這個負面結果。上述演算法列為實際選中或既有代表模型，不代表所有六種演算法都同方向改善。完整 84 個候選結果在 ZIP 的 `original_v2_run/comparison.csv`。

## 缺失情境與尚未解決的偏差

在同一批 25 筆 validation 上，對 15 種非空缺失情境等權計算平均 F1，stacking 從 v2 的 90.26% 提升到 v2.1 的 92.99%；預設策略從 94.59% 到 94.79%。這是人工遮蔽壓力測試，並非真實缺失頻率下的整體 F1。兩種策略 × 16 種情境 × 25 筆共有 800 筆原始推論；全缺失的 50 次都拒絕預測。原本缺 DOM 的那筆漏判仍未修正。

Validation 仍有明顯組成缺口：依 train 的 tag-count 四分位門檻，「簡單正常頁」為 0 筆、「複雜釣魚頁」為 0 筆；含 password input 的正常頁也為 0 筆。因此目前高分可能仍受頁面複雜度／來源差異影響，尚不能證明 A03 的偏差問題已解決。

只有 24–25 筆 validation，且用於選模、啟發路由修正，所有分數均是 development 結果。Group bootstrap 已輸出，但其區間不涵蓋選擇偏差、來源標籤錯誤或未知 campaign；全對模型的退化 bootstrap 區間也不能解讀為零風險。

## 交付與操作

ZIP 內：

- `final_model/models/bundle.joblib`：v2.1，含 84 個基礎候選、stacking 與缺失路由；預設 DOM 主判斷。
- `final_model/predictions.csv`：177 筆 development 輸出，包含 train 回放與 validation，請依 partition 分開解讀。
- `final_model/multimodal_predictions.csv`：同一批資料的 stacking 模式輸出。
- `final_model/missingness_predictions.jsonl`：800 筆壓力測試輸出。
- `original_v2_run`：原 v2 模型、全部候選比較、OOF、互補／子群／分數可靠度／bootstrap 結果。
- `cohort/locked_test/test.jsonl`：25 筆未評估保留資料。不要當作 development 輸入。
- 原始／新增公開 capture、人工 CSV 與原始快照：保留來源與重現所需資料。HTML 只應以離線文字／解析器讀取。
- `EXECUTION.json`、receipts、`CHECKSUMS.json`：執行、版本與完整性追蹤。不含私鑰。

程式在 [PR #23](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/pull/23)，尚未合併。基礎模型訓練版本為 `4ee6fb2268c612302b70d7f5baca94eafa10a31f`；缺失路由與介面版本為 `ba10f33740148dbeb2f51c287010d8d065893450`。

在 repository 根目錄，使用 Python 3.12：

```bash
python -m pip install -r research/full_model_v1/requirements.txt
export PYTHONPATH=src:.
export OMP_NUM_THREADS=2
export OPENBLAS_NUM_THREADS=2
python -m research.full_model_v2.inference serve \
  --bundle /absolute/path/final_model/models/bundle.joblib \
  --policy stacked_fusion --port 8765
```

開啟 `http://127.0.0.1:8765` 可做 URL／已保存 HTML 的真正模型推論；不會連線目標網站。完整四模態需提供已配對的 feature records，使用 `inference predict --records ... --bundle ... --policy stacked_fusion --output ...`。省略 `--policy` 使用預設 DOM 策略。HTML Demo 是實際已保存結果的檢視器，不是網站擷取器。

下一個資料重點已由錯誤分析確認：補足人工確認的簡單正常頁、複雜釣魚頁與正常登入頁，並保留目前 test 隔離。這些尚待補齊，不能用本輪高分替代。
