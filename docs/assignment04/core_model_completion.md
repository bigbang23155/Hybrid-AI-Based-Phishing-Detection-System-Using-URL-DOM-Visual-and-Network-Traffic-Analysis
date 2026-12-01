# 專題 494：核心模型實作與訓練結果

日期：2026-11-28（America/Chicago）

核心的資料檢查 → URL／DOM／Visual／HTTP 特徵 → 模型訓練 → 融合與缺失處理 → 逐筆推論 → 結果展示已實際跑通。四種模態都有實際訓練模型，但現有資料不足以宣稱所有模組的辨識品質已完善，亦尚未達成新的獨立 test 評估條件。

## 這次完成的內容

| 項目 | 實際產出 |
|---|---|
| 特徵 | URL 18、DOM 23、Visual 104、HTTP 20，共 165 欄 |
| 模型家族 | Logistic Regression、Random Forest、Extra Trees、HistGradientBoosting、RBF SVM、kNN |
| 特徵組合 | URL、DOM、Visual、HTTP、URL＋DOM、URL＋DOM＋Visual、四模態 |
| 最終整合訓練 | 6 家族 × 7 組合＝42 個已擬合模型，另附可直接載入的 bundle |
| 人工資料獨立版本 | 18 個 URL／DOM／URL＋DOM 模型，保留預先指定的 RF |
| 融合推論 | 完整資料使用四模態；缺資料時使用可用且已訓練的子組合，輸出實際採用模態 |
| 缺失測試 | 同一批 14 筆完整資料 × 16 種缺失情境＝224 筆 OOF 推論；全缺失時 14／14 拒絕預測 |
| 可見輸出 | 模型檔、逐筆 CSV／JSON、特徵資料、fold 紀錄、比較表、portable HTML Demo、執行與雜湊紀錄 |
| 軟體驗證 | 核心與原有 foundation 雲端 CI 成功；桌面／手機 Demo 範本檢查通過；實際模型的本機 HTTP 推論通過 |

本次刻意不加入 YARA、JS 解混淆、動態沙箱、品牌識別與其他額外功能。Network 模態是 HTTP 層特徵，不是 PCAP。

## 使用的資料與界線

人工檔案共 54 筆：25 筆正常、20 筆釣魚、9 筆 uncertain。依既有採納條件，29 筆符合 provisional agreement，其中 1 筆為完全重複，實際採納 28 筆（18 正常／10 釣魚）。其餘 26 筆原始列保留並產生推論，沒有擅自改標籤或放入訓練。這是單人、AI 輔助的初版複核，不是兩位獨立人工審查。

這 28 筆只有原始 URL／HTML，沒有同一次擷取的 screenshot／HTTP。為了真正訓練四模態，另行取得 15 筆公開 urlscan 掃描紀錄（10 正常來源假設／5 平台判定釣魚），其中 14 筆四模態完整，1 筆沒有 screenshot。四模態使用同一 scan UUID／時間的證據，不將歷史 HTML 與新頁面截圖拼接。來源標籤與人工標籤保留區分。

兩批共 43 筆、38 個連通群組。URL／DOM 模型使用 43 筆，HTTP 模型使用 15 筆，Visual 與含 Visual 的組合使用 14 筆。**不是所有 42 個模型都用 43 筆訓練。**

兩次公開資料擷取共檢查 200 個候選、256 次 GET，接納 15 筆，未提交新的掃描。釣魚資料僅涵蓋兩個 registered domain；15 筆中 9 筆與歷史曝光識別有關聯。未曝光的釣魚資料只剩一個 domain group，無法合理建立同時有兩類且分組獨立的 validation 與 test，因此這批資料明確定位為 development pilot。這些已參與 OOF／選模的資料不能在未來改稱獨立 test。

## 實際結果如何解讀

所有比較採四折 grouped OOF，固定 seed 4940429、threshold 0.5，前處理僅於各折 train 擬合。群組同時考慮 domain、相同 HTML／圖片／結構 template 與歷史關聯；不能據此保證所有未知 campaign 都已排除。

| 比較資料 | 模型／模態 | F1 | 解讀 |
|---|---|---:|---|
| 人工 28 筆 | RF URL＋DOM | 90.00% | 1 FP、1 FN；探索性結果，非獨立 test |
| 人工 28 筆 | Extra Trees URL＋DOM | 90.00% | 同樣 1 FP、1 FN |
| 公開來源共同 14 筆 | HGB URL | 100.00% | 小樣本與來源差異很大，不能推論真實環境準確率 |
| 公開來源共同 14 筆 | HGB DOM | 80.00% | 1 FP、1 FN |
| 公開來源共同 14 筆 | Visual 最佳（LR／Extra Trees） | 25.00% | 只抓到 1／5 個釣魚樣本 |
| 公開來源共同 14 筆 | HTTP 六種模型 | 0.00% | 全部漏掉 5／5 個釣魚樣本 |
| 公開來源共同 14 筆 | HGB 四模態 | 100.00% | 同一份 OOF 用於選模，分數含選擇偏差 |

整合版本暫選 HistGradientBoosting。四模態分數沒有超越 URL-only，**目前沒有證據顯示 Visual／HTTP 提升泛化能力**。SVM 與 kNN 已實際加入比較，但沒有解決 Visual／HTTP 的弱表現。資料來源差異與每類 domain 多樣性不足是目前的重要限制；不能單靠更換演算法宣稱解決。

主推論採用已訓練且可用的最完整子組合。沒有對應組合時可忽略部分可用模態，例如 DOM＋HTTP 會使用 DOM；輸出 `used_modalities` 會明確顯示。等權 late fusion 保留為比較欄位，不強制將弱模態平均進主輸出。預測分數尚未校準。

43 筆整合模型的 `final_run/predictions.csv` 是訓練資料回放，不能當效能評估。效能比較請使用 `manual_oof`／`source_oof` 的 OOF 表。54 筆人工資料推論在 `final_run/all_manual_review_predictions.json`，預測不代表人工標籤已被採納。

## 開啟與重現

- `Core_Model_Demo_20261128.html`：瀏覽實際儲存的 43 筆模型輸出，切換樣本並下載單筆 JSON。這是結果檢視器，不會自動抓取網站。
- ZIP 中 `final_run/models/bundle.joblib`：整合原型；`manual_run/models/bundle.joblib`：人工資料 URL／DOM 版本。
- `public_captures`：實際公開掃描證據；原始 HTML 是不可信網頁內容，請以文字／離線解析器讀取，不應執行。
- `EXECUTION.json`、各 run 的 `receipt.json`、`CHECKSUMS.json`：執行與完整性追蹤。
- `source_oof/receipt.json` 的 `used_for_final_model_selection=false` 是原始 CV 命令當時的狀態；後續確實使用其結果選模，請以 `final_run/selection_receipt.json` 與 `EXECUTION.json` 為準。該 CV receipt 的通用人工審查說明僅適用人工資料；公開來源不是人工標籤。

程式位於 [PR #23](https://github.com/bigbang23155/Hybrid-AI-Based-Phishing-Detection-System-Using-URL-DOM-Visual-and-Network-Traffic-Analysis/pull/23)，訓練程式 commit：`77e8c0f329db8a7c6a10d03497b277ee02b323e6`。訓練在本機 Python 3.12 執行環境完成；公開資料擷取與 CI／瀏覽器範本檢查在 GitHub Actions 執行。PR 保持 draft，尚未合併。

在該版本 repository 根目錄安裝 `research/full_model_v1/requirements.txt`，將下列路徑換成解壓後的實際絕對路徑：

```bash
python -m pip install -r research/full_model_v1/requirements.txt
export PYTHONPATH=src:.
export OMP_NUM_THREADS=2
export OPENBLAS_NUM_THREADS=2
python -m research.full_model_v1.server --bundle /absolute/path/final_run/models/bundle.joblib --port 8765
```

開啟 `http://127.0.0.1:8765`，可輸入 URL 與選填的已保存 HTML 做真正即時模型推論。它不會連線目標網站；完整四模態推論需先提供已驗證的 capture／feature record，再執行：

```bash
python -m research.full_model_v1.cli predict --bundle /absolute/path/final_run/models/bundle.joblib --records /absolute/path/source_cohort/development.jsonl --output /absolute/path/predictions.json
```

原始 A03 的 75 個凍結檔案雜湊一致；本次 test 評估次數為 0。新的獨立 test 尚未建立。尚待完成的品質條件是足量、跨 domain／campaign、人工確認的真實配對資料，以及在凍結模型後執行獨立 test；目前交付的是能運行、能訓練、能輸出的完整核心原型。
