# NetRedirector v2.1.2

## 讓「卡頓」在日誌裡看得見

這一版沒有新功能，也沒有改變任何連線行為 —— **只增加診斷**。起因是一個查了很久的
現象：透過代理看影片會週期性卡頓，但引擎日誌一個字都沒提。

追下去發現三處「該說話的時候完全沉默」的地方，每一個都會把真正的原因藏起來：

- 連不上代理時，錯誤碼**恆為 `0`**，看不出是「手機沒在聽」還是「手機完全沒回應」。
- 握手失敗時，代理回的原因碼被壓成 `-1`，看不出是「代理自己沒路」還是「代理關了連線」。
- **已建立的轉發完全靜默** —— 卡住時日誌沒有任何一行，這是卡頓無法歸因的根本原因。

三處都只動日誌與回傳值，不改任何資料路徑。

---

## 一、`(WSA error 0)` —— 錯誤碼恆為零

**現象**：連不上代理時日誌印

```
Dropped connection to 1.2.3.4:443: cannot reach proxy 192.168.1.178:1080 (WSA error 0)
```

`0` 在 Winsock 裡的意思是「成功」，所以這行等於什麼都沒說。

**根因**：`connect_with_timeout()` 內部用非阻塞 `connect` + `select` +
`getsockopt(SO_ERROR)` 取得真正的原因，但取到之後**直接丟掉**，回傳只有
`TRUE`/`FALSE`。呼叫端於是 `WSAGetLastError()` —— 而這個值早就被
`getsockopt` 消耗掉了，永遠是 `0`。

**修法**：`connect_with_timeout()` 新增 `int *out_error` 出參（可為 `NULL`），
把 `SO_ERROR` 原樣帶出；`select` 逾時則明確填 `WSAETIMEDOUT`。新增
`wsa_error_text()` 把代碼翻成短名（靜態字串，執行緒安全）。

現在同一行會說清楚：

```
(WSA error 10061: connection refused)   ← 手機沒在聽 1080
(WSA error 10060: timed out)            ← 手機完全沒回應（Wi-Fi 掉了）
(WSA error 10065: no route to host)     ← 路由不可達
```

---

## 二、`handshake ... failed (result=-1)` —— 代理的答覆被壓成一個數字

**現象**：SOCKS5 握手失敗時一律印 `result=-1`。

**根因**：`socks5_connect_with_config()` 的每一個失敗分支都 `return -1`。
但 SOCKS5 的 REP 欄位（RFC 1928 §6）本身就是答案：`REP=4` 是「代理的
上游沒有路」—— 那是**手機／蜂巢側**的問題，跟代理程式本身無關；`REP=5` 是
「連線被拒」；`REP=3` 是「網路不可達」。全壓成 `-1` 之後，這三種完全不同的
處置被混為一談。

**修法**：

- 新增 `SOCKS5_RESULT_OK / _IO / _METHOD / _AUTH / _MALFORMED` 具名代碼，
  **正整數保留給代理回傳的 REP 原值**（不重新編號，直接透傳）。
- 新增 `socks5_result_text()` 對照表（`static const char *const`，不用
  `snprintf` 共用緩衝區 —— `connection_handler` 是多執行緒的）。
- 日誌改為：

```
Dropped connection to example.com:443: SOCKS5 handshake with proxy
192.168.1.178:1080 failed (result=4, REP=4 (host unreachable))
```

`result` 為正整數 1~8 時就是代理回的原因碼；`-1` 收窄為「送收失敗，代理關掉了連線」。

---

## 三、已建立的轉發完全靜默（卡頓無法歸因的真正原因）

**現象**：握手成功之後，日誌不再有任何一行。影片卡 60 秒，日誌空白。

**根因**：握手完成後 `SO_RCVTIMEO` 與 `SO_SNDTIMEO` 都被設成無限，
`transfer_handler()` 就是一個純粹的 `recv → send` 搬運迴圈。對端一旦黑掉
（電信商重綁 PDN、代理的 socket 死掉），執行緒就**永遠卡在 `recv()`**，
不報錯、不計時、不記錄。

⇒ 「影片一直轉圈」與「影片正常」在日誌上**完全無法區分**，只能靠旁邊掛一支
外部探針才看得出差異。這就是為什麼這個問題查了這麼久。

**修法**：在每次 `recv()` 前加一個 **1 秒 `select()`**，把靜默變成兩行：

```
Relay stalled 47s on download: 2001:ee0:2801:bd:fff0::1 (moved 175 KB before it stopped)
Relay resumed after 47s on download: 2001:ee0:2801:bd:fff0::1
```

- **只記錄已經搬過 128 KB 的連線**，所以 HTTP keep-alive、SSE、閒置的瀏覽器
  socket 這些「本來就該安靜」的連線不會洗版。
- 停滯與恢復用**兩個獨立的節流槽**，恢復那一行不會被併進它對應的停滯行。
- ⚠️ **沒有用 `SO_RCVTIMEO`**：MSDN 明確指出 `recv` 逾時後 socket 狀態不確定。
  `select()` 輪詢是唯一安全的做法，成本在 1 Gbps 下也測不出來。
- 這是**純日誌變更**：不關閉、不限速、不改變任何連線。

---

## 測試

- **`pytest` 282 passed**。
- C 測試 **10 個檔案、318 項、0 FAIL**（`tests/test_socks5_reply.c` 由 4 項增為 6 項）。
  新增兩項：假代理回 `0x05 0x04 ...`，驗證 `REP=4` **原樣透傳**（不可壓成 `-1`）、
  且 `socks5_result_text(4)` 回 `REP=4 (host unreachable)`。
- `flake8` **淨變化為 0**。
- `NetRedirector.dll` 重新建置，**24 個匯出符號與前一版完全一致**（純內部變更，
  ABI 未動）。

## 升級方式

使用內建自動更新即可，版本號從 2.1.1 → **2.1.2**。

> ⚠️ 這一版改的是 C 核心（`NetRedirector.dll`）。若你跑的是打包版，
> **只替換 `.py` 不會生效**，請用釋出的 zip 覆蓋，並**完全關閉程式再重開**
> （只按「停止／啟動」不會重新載入 DLL）。
