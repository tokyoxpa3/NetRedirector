# NetRedirector v2.1.3

## 自動更新「下載完成卻換不上」的修復

v2.1.2 發佈後立刻踩到：點「更新重啟」會產生 `IntegratedApp.dist.new`，但重啟後
**仍是舊版**，`.new` 原封不動留在那裡。

日誌只有這幾行，而且每次**剛好卡 15 秒**：

```
12:54:38  app exited
12:54:47  old cleared
12:55:02  swap ok=False     ← 15 次重試全失敗
```

三個缺陷疊在一起，任何一個單獨修都修不好。

---

## 一、只等「進程消失」，沒等「exe 解鎖」

舊腳本是這樣等的：

```powershell
while (Get-Process -Name $ExeName) { Start-Sleep 1 }
```

`Get-Process` 回空**不代表 exe 檔案可寫**。Defender、Search Indexer 在進程退出後
仍持有 exe 的映像數秒，這段時間去 rename 整個目錄，Windows 直接回 `ACCESS_DENIED`。

**這也是這個 bug 特別難查的原因**：用 `handle.exe` 去查是誰鎖著，會得到
`No matching handles found` —— 因為那**不是句柄，而是 image section**，
句柄工具看不見。⇒ **「查不到句柄」不等於「沒人鎖」。**

**修法**：進程消失後，用**獨佔方式實際試開 exe**，開得動才算解鎖，最多等 30 秒。

```powershell
$fs = [System.IO.File]::Open($Exe, 'Open', 'ReadWrite', 'None')
```

這是唯一可靠的判據。

---

## 二、錯誤被完全吞掉

```powershell
$ErrorActionPreference = 'SilentlyContinue'
Rename-Item $Dist $OldDir -Force -ErrorAction SilentlyContinue
```

真實原因（拒絕存取？目標已存在？路徑不存在？）全部消失，日誌只剩 `swap ok=False`。
**報了失敗卻不報原因，這本身就是缺陷。**

**修法**：

- 改用 `[System.IO.Directory]::Move()` + `try/catch`，把真實訊息寫進日誌。
  （順帶一提：`Rename-Item` 對被鎖的目錄會誤報「找不到路徑」，
  `Directory.Move` 才正確報「拒絕存取路徑」——診斷一律用 .NET 版。）
- 失敗時**逐個檔案試開**，把「到底哪個檔案還被鎖」寫進日誌。

---

## 三、給下一次埋的地雷：CWD 鎖

重啟時用的是 `$psi.WorkingDirectory = $Dist`。只要進程的**當前工作目錄**在 dist 裡，
該目錄就無法 rename —— 而 **CWD 同樣不是句柄，`handle.exe` 一樣查不到**。

就算前兩個修好了，下一次更新還會再中一次。

**修法**：`WorkingDirectory` 改成 dist 的**父目錄**。

---

## 其他

- 重試次數 15 → 20。
- 失敗時額外記錄三個目錄的存在狀態（`dist` / `new` / `old`），讓下次的日誌能直接定位。

## 測試

- 產生的 PowerShell 腳本**純 ASCII**（0 個非 ASCII 字元）—— 這是硬性要求，
  否則 PowerShell 5.1 會把 UTF-8 誤讀成 ANSI 造成亂碼。
- `updater.py` 語法檢查通過；四處修改以字串比對確認全部落地。
- 六個 C 宿主測試套件仍全 **ALL PASS**（本次未動 C 程式碼）。

## 升級方式

⚠️ **這一版無法靠內建更新升上去** —— 壞掉的正是更新器本身。

請直接下載本頁 zip，**完全關閉程式**後整個目錄覆蓋（保留 `config.json`、
`vpn_history.json`）。從 2.1.3 開始，自動更新就恢復正常。
