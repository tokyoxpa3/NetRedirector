# NetRedirector v2.1.1

## 兩個「明明通了卻判定失敗」的缺陷

這一版沒有新功能，只修兩個會讓人誤判為「代理壞了 / 網路壞了」的問題。兩個都不大，
但都會在關鍵時刻給出錯誤結論 —— 一個在 GUI 說代理連不上，一個在底層悄悄吃掉
連線的前兩個位元組。

---

## 一、查 IP 顯示「遠端主機已強制關閉一個現存的連線」（WinError 10054）

**現象**：批次測速對 `MyPhone`（SOCKS5 `192.168.1.178:1080`）回報
`失敗: [WinError 10054] 遠端主機已強制關閉一個現存的連線`，但同一台機器上
`curl --proxy socks5h://...` 完全正常。

**根因**：舊版 `check_proxy_connection()` 用「一直 `recv` 到 EOF」的方式讀回應。
這個代理在送完回應後以 **RST（abortive close）** 收尾，而 Windows 收到 RST 時
會**丟棄接收緩衝區裡還沒讀出的資料**，並讓 `recv` 拋出 10054 —— 於是那份已經
完整到手的 `200 OK` 與出口 IP 被整個丟掉，判定失敗。

curl / requests 之所以沒事，是因為它們在 `Content-Length` 收滿就關閉，根本不會
走到 RST 那一步。⇒ **「curl 通、NR 不通」不等於代理端有問題**，要先看兩邊的
收尾方式。

**修法**：

- `recv` 迴圈改為「讀滿 `Content-Length` 即結束」，並把「已經收到資料之後才發生
  的 RST / TLS 錯誤」視為正常結束（**完全沒收到資料才拋錯**，避免空回應被當成功）。
- 回應驗證從「body 長度 7~15」改成**必須是 IP 字面值**（`ipaddress.ip_address()`）。
  舊規則其實是拿長度猜 IP，端點被劫持回 HTML 或廣告頁時反而可能誤判成成功。
- 端點改為**兩個備援**：`api.ipify.org` + `ipv4.icanhazip.com`，任一成功即回報，
  並套用 **8 秒總預算**（單端點連線／讀取各 4 秒），避免全失敗時把 UI 卡住。
  `ipv4.` 前綴是刻意的：手機 5G 帶 IPv6，不指定會拿回 IPv6 出口，讓「出口 IP」
  的語義前後不一致。
- 探測走 **http/80** 而非 https。實測這條 relay 對 Python/OpenSSL 的 TLS 很不穩定
  （HTTPS 2/10、HTTP 9~10/10 成功），而本探測只問「通不通、出口 IP 是多少」，
  不需要 TLS。

> ⚠️ **這不代表代理端沒問題。** RST 收尾對小回應無害，但對大 body 有真實的截斷
> 風險（客戶端還沒讀完就被丟棄）。另外實測該代理**並發 20 條隧道只成 18 條**，
> 2 條 0 byte 直接被 RST —— 那是代理端的獨立缺陷，與本修正無關。

---

## 二、SOCKS5 CONNECT 回覆解析會吞掉隧道的前 2 個位元組

**位置**：`NetRedirector/NR_Protocol.c` 的 `socks5_connect_with_config()`。

舊版先讀 4 bytes 回覆標頭，解析出 ATYP，再依 ATYP 讀「尾段」——但尾段是**讀回
`buf[0..]`**，把剛才解析過的標頭覆寫掉了，之後卻又拿 `buf[3]`／`buf[4]` 判斷
ATYP 與域名長度。

- `ATYP=1`（IPv4）：因為 `bind` 位址是 `0.0.0.0`，`buf[4]` 恰好還是 1，**僥倖正確**。
- `ATYP=3`（域名）：`buf[4]` 拿到的是**上一個 request 留下的域名長度**，於是多讀
  `name_len + 2` bytes，總共消耗 `4+3+(name_len+2)` 而正解是 `4+1+name_len+2`
  ⇒ **吃掉隧道 payload 的前 2 bytes，TLS ClientHello 直接被截斷**。
- 保留的 ATYP（非 1/3/4）舊版會誤判成成功。

**修法**：ATYP 先存進區域變數，域名分支先讀 1 byte 長度再算 `len+2`，並補上
`reply_rest > sizeof(buf)` 的上界檢查；保留 ATYP 一律回 `-1`。

本代理回 `ATYP=1`，所以這個缺陷在目前環境**從未觸發** —— 換一個回域名的代理
（或代理回 `bind` 域名）就會踩到，且症狀是「握手成功但連線立刻斷」，極難追。

---

## 測試

- **`pytest` 282 passed**（v2.1.0 基準 278，新增 4 個代理探測測試）。
- 新增 `tests/test_app_helpers_proxy_check.py`：以假 SOCKS5 代理 + `SO_LINGER(1,0)`
  造出真實 RST，覆蓋「RST 後仍成功 / 主端點掛掉自動換備選 / 全失敗才失敗 /
  HTML 不可當 IP」四種情境。
- 新增 `NetRedirector/tests/test_socks5_reply.c`：loopback 假代理，把「握手回覆」
  與「隧道 payload」背靠背送出，直接驗證 payload 一字不差。
  **新版 4/4 通過；同一份測試對舊版只有 2/4**（域名握手回 `-1`、保留 ATYP 被誤放行）。
- `app_helpers.py` flake8 **淨變化為負**（21 項 → 3 項）。
- 真實代理實測：3/3 回 `(True, ~550ms, '49.215.148.79')`。

## 升級方式

使用內建自動更新即可，版本號從 2.1.0 → **2.1.1**。若更新流程本身有問題，
直接下載本頁 zip 手動覆蓋（`NetRedirector.dll` 必須與執行檔同目錄）。

> 提醒：這次兩個修正一個在 Python 端（`app_helpers.py`）、一個在 C 核心
> （`NR_Protocol.c` → `NetRedirector.dll`）。若你跑的是打包版，**只替換 `.py`
> 原始檔不會生效**，請用釋出的 zip 覆蓋（或自行重新建置）。
