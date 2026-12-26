# -*- coding: utf-8 -*-
"""系統日誌過濾器：把 DLL 引擎的原始技術日誌翻成使用者看得懂的重要事件。

## 為什麼要這支

引擎的 `log_message()` 每一行都會落到 `NetRedirector.engine.log`（完整、供除錯），
同時也全部經由回呼送進主視窗的「系統日誌」。兩者的讀者不同：

- 檔案是給開發者看的：Relay stalled/resumed、流程歸因失敗、設定 dump、埠探測…
  一行都不能少，否則真正出問題時沒有證據。
- 視窗是給使用者看的：多數訊息（停滯探測、歸因失敗、例行設定）對使用者沒有
  可執行的意義，真正該看到的是「代理連不上」「規則指到的代理不存在」「驅動
  起不來」這類**有影響、看得懂、能採取行動**的事件。

所以過濾只發生在 UI 這一層：引擎與檔案完全不動。未列出的訊息一律不顯示
（詳細內容仍在檔案裡），同一類事件在冷卻時間內只顯示一次並累計次數，避免
代理斷線時整頁被同一句話洗掉。

本模組只依賴標準函式庫，方便在無 GUI 的環境做單元測試。
"""

import re
import time

# 這些事件彼此獨立、各有明確原因，冷卻時間內重複出現只會洗版。
DEFAULT_COOLDOWN_MS = 60_000

_THROTTLE_SUFFIX_RE = re.compile(r"\s*\(\+\d+ more in the last \d+ ms\)\s*$")

# --- 引擎訊息格式（與 NetRedirector/NR_*.c 的 log_message 文案對應）---

_RE_UNREACHABLE = re.compile(
    r"^Dropped connection to .+?: cannot reach proxy (?P<proxy>.+):(?P<port>\d+) "
    r"\(WSA error (?P<code>-?\d+): (?P<detail>.*?)\)$"
)

_RE_HANDSHAKE = re.compile(
    r"^Dropped connection to .+?: (?P<proto>SOCKS5|HTTP) handshake with proxy "
    r"(?P<proxy>.+):(?P<port>\d+) failed \(result=(?P<result>-?\d+), (?P<detail>.*)\)$"
)

_RE_PROXY_HOST_UNRESOLVED = re.compile(
    r"^Dropped connection to .+?: proxy hostname '(?P<host>[^']*)' "
    r"\(id=(?P<id>\d+)\) did not resolve$"
)

_RE_NO_USABLE_PROXY = re.compile(
    r"^Dropped connection to .+?: rule selected PROXY but no usable proxy config exists"
)

_RE_DOWNGRADE_WITH_ID = re.compile(
    r"^Rule requested PROXY with proxy_id=\d+, which is (?:not registered|disabled); "
    r"downgrading this flow to DIRECT$"
)

_RE_DOWNGRADE_NO_DEFAULT = re.compile(
    r"^Rule requested PROXY with no proxy_id and no default proxy configured.*; "
    r"downgrading this flow to DIRECT$"
)

_RE_UDP_ASSOC_FAIL = re.compile(
    r"^UDP relay: UDP ASSOCIATE failed \((?:IPv6, )?proxy id (?P<id>\d+), "
    r"(?P<ip>[^,]+):(?P<port>\d+)\) - "
)

_RE_UDP_NO_PROXY = re.compile(
    r"^UDP relay: no usable proxy config \((?:IPv6, )?proxy id (?P<id>\d+)\)$"
)

_RE_UDP_NO_REPLY = re.compile(
    r"^UDP relay: no reply for (?P<ms>\d+) ms after (?P<n>\d+) datagrams"
    r"(?: \(IPv6\))? - dropping association \(proxy id (?P<id>\d+)\)"
)

_RE_UDP_SEND_FAIL = re.compile(
    r"^UDP relay: sendto proxy failed(?: \(IPv6\))? \d+ times in a row.*dropping association$"
)

_RE_WINDIVERT_OPEN = re.compile(r"^Failed to open WinDivert \((?P<code>\d+)\)")

_RE_LOCAL_PORT_IN_USE = re.compile(r"^Local relay port (?P<port>\d+) is in use")
_RE_UDP_PORT_IN_USE = re.compile(r"^UDP relay port (?P<port>\d+) is in use")

_RE_FIREWALL_FAIL = re.compile(r"^防火牆規則: (無法啟動 netsh|netsh 回傳)")

_RE_ENGINE_START_FAIL = re.compile(
    r"^(?:Failed to create local proxy thread|Failed to create UDP relay thread|"
    r"Failed to initialize flow queues|Failed to create packet receiver thread|"
    r"Failed to create flow worker thread|Failed to allocate flow queue|"
    r"Local relay port probe: socket\(\) failed|UDP relay port probe: socket\(\) failed)"
)

_RE_STARTED = re.compile(r"^NetRedirector started\. Relay: (?P<port>\d+)$")
_RE_STOPPED = re.compile(r"^NetRedirector stopped$")
_RE_NO_ROUTE = re.compile(r"^Network context: NO usable default route")

# --- 錯誤碼 → 使用者看得懂的原因 ---

_WSA_REASONS = {
    10060: "連線逾時，代理沒有回應",
    10061: "連線被拒，代理服務可能沒有在執行",
    10051: "網路不可達",
    10064: "主機不可達",
    10065: "主機不可達",
}

_SOCKS5_REP_REASONS = {
    1: "代理一般性失敗",
    2: "代理規則不允許這條連線",
    3: "代理端網路不可達",
    4: "代理端連不上目標伺服器（host unreachable）",
    5: "目標伺服器拒絕連線（connection refused）",
    6: "TTL 到期",
    7: "代理不支援這個命令",
    8: "代理不支援這種位址類型",
}

# 代理在握手期間直接關閉連線（沒有回覆 REP）時，結果碼是負數。
_SOCKS5_NEG_REASONS = {
    -1: "代理在握手期間關閉了連線",
    -2: "代理拒絕了提供的驗證方式",
    -3: "代理拒絕了帳號或密碼",
    -4: "代理回傳格式錯誤的回應",
}

_WINDIVERT_GUIDANCE = {
    2: "找不到 WinDivert64.sys，可能被防毒軟體隔離了。請把 WinDivert64.sys 與 "
       "NetRedirector.dll 加入防毒白名單，再重新解壓縮程式",
    5: "權限不足，請以系統管理員身分執行本程式",
    577: "WinDivert64.sys 的簽章驗證失敗，檔案可能損毀或被安全軟體阻擋，請重新解壓縮",
    1058: "舊的 WinDivert 服務項目被停用。請刪除登錄機碼 "
          r"HKLM\SYSTEM\CurrentControlSet\Services\WinDivert 後再試一次",
    1275: "WinDivert64.sys 被 Windows 安全原則或防毒軟體阻擋，請加入白名單",
}


def _strip_throttle_suffix(msg):
    """去掉引擎節流附加的「(+N more in the last N ms)」尾巴。"""
    return _THROTTLE_SUFFIX_RE.sub("", msg)


class SystemLogFilter:
    """把引擎原始日誌轉成 UI 系統日誌要顯示的行。

    `feed()` 回傳要顯示的文字；回傳 None 代表這行不顯示（只留在檔案）。
    同一個 key 的事件在冷卻時間內只顯示第一次，之後的次數會被累計，下次
    真的顯示時附在句尾，資訊不會憑空消失。
    """

    def __init__(self, cooldown_ms=DEFAULT_COOLDOWN_MS, clock=None):
        self._cooldown_ms = cooldown_ms
        self._clock = clock or (lambda: int(time.monotonic() * 1000))
        # key -> [上次顯示時間, 期間被摺疊的次數]
        self._seen = {}

    def feed(self, msg):
        if not msg:
            return None
        text = _strip_throttle_suffix(str(msg).strip())
        if not text:
            return None

        result = self._translate(text)
        if result is None:
            return None
        key, line = result
        return self._dedup(key, line)

    def _dedup(self, key, line):
        now = self._clock()
        entry = self._seen.get(key)
        if entry is not None:
            last_shown, suppressed = entry
            elapsed = now - last_shown
            if 0 <= elapsed < self._cooldown_ms:
                entry[1] = suppressed + 1
                return None
            if suppressed > 0:
                line = f"{line}（期間又發生 {suppressed} 次）"
        self._seen[key] = [now, 0]
        return line

    # ------------------------------------------------------------ 翻譯規則

    def _translate(self, text):
        """回傳 (dedup_key, 顯示文字) 或 None（不顯示）。"""
        m = _RE_UNREACHABLE.match(text)
        if m:
            return self._unreachable(m)

        m = _RE_HANDSHAKE.match(text)
        if m:
            return self._handshake(m)

        m = _RE_PROXY_HOST_UNRESOLVED.match(text)
        if m:
            host = m.group("host")
            return (
                ("proxy_host", host),
                f"⚠ 無法解析代理主機位址「{host}」，請檢查代理設定是否正確",
            )

        if _RE_NO_USABLE_PROXY.match(text):
            return (
                ("no_usable_proxy",),
                "⚠ 規則指定的代理不存在或已停用，連線已被放棄。請到代理設定檢查",
            )

        if _RE_DOWNGRADE_WITH_ID.match(text) or _RE_DOWNGRADE_NO_DEFAULT.match(text):
            return (
                ("proxy_downgrade",),
                "⚠ 規則指定的代理不存在或已停用，這條連線改走直連（未經代理）。"
                "請檢查規則與代理設定",
            )

        m = _RE_UDP_ASSOC_FAIL.match(text)
        if m:
            addr = f"{m.group('ip')}:{m.group('port')}"
            return (
                ("udp_assoc_fail", addr),
                f"⚠ 代理 {addr} 無法建立 UDP 轉送（SOCKS5 UDP ASSOCIATE 失敗）。"
                "需要 UDP 的遊戲或語音可能連不上",
            )

        m = _RE_UDP_NO_PROXY.match(text)
        if m:
            pid = m.group("id")
            return (
                ("udp_no_proxy", pid),
                f"⚠ UDP 轉送找不到可用的代理設定（代理 id={pid} 可能已停用）",
            )

        m = _RE_UDP_NO_REPLY.match(text)
        if m:
            pid = m.group("id")
            return (
                ("udp_no_reply", pid),
                "⚠ 代理的 UDP 轉送一直沒有回應，已重置這條 UDP 連線；"
                "遊戲或語音可能短暫中斷",
            )

        if _RE_UDP_SEND_FAIL.match(text):
            return (
                ("udp_send_fail",),
                "⚠ UDP 轉送連續失敗，已重置代理的 UDP 連線；遊戲或語音可能短暫中斷",
            )

        m = _RE_WINDIVERT_OPEN.match(text)
        if m:
            code = int(m.group("code"))
            guidance = _WINDIVERT_GUIDANCE.get(
                code, "請確認以系統管理員身分執行，且 WinDivert64.sys 與程式放在同一資料夾"
            )
            return (
                ("windivert", code),
                f"⚠ 無法啟動流量攔截驅動（錯誤 {code}）：{guidance}",
            )

        m = _RE_LOCAL_PORT_IN_USE.match(text)
        if m:
            port = m.group("port")
            return (
                ("local_port", port),
                f"⚠ 本機轉送埠 {port} 已被其他程式占用，代理無法啟動。"
                "請關閉占用該埠的程式（或重開機）後再試",
            )

        m = _RE_UDP_PORT_IN_USE.match(text)
        if m:
            port = m.group("port")
            return (
                ("udp_port", port),
                f"⚠ UDP 轉送埠 {port} 已被其他程式占用，代理無法啟動。"
                "請關閉占用該埠的程式（或重開機）後再試",
            )

        if _RE_FIREWALL_FAIL.match(text):
            return (
                ("firewall",),
                "⚠ 無法更新 Windows 防火牆規則，代理流量可能被防火牆阻擋",
            )

        if _RE_ENGINE_START_FAIL.match(text):
            return (
                ("engine_start_fail",),
                "⚠ 代理引擎啟動失敗，請重新啟動程式；若持續失敗請查看詳細日誌",
            )

        if _RE_NO_ROUTE.match(text):
            return (
                ("no_route",),
                "⚠ 找不到可用的預設網路閘道，代理可能無法正常運作，請檢查網路連線",
            )

        m = _RE_STARTED.match(text)
        if m:
            return (("engine_started",), f"代理引擎已啟動（本機轉送埠 {m.group('port')}）")

        if _RE_STOPPED.match(text):
            return (("engine_stopped",), "代理引擎已停止")

        # 其餘皆為技術細節（停滯探測、歸因失敗、設定 dump、例行探測…），
        # 只留在 NetRedirector.engine.log。
        return None

    def _unreachable(self, m):
        proxy = m.group("proxy")
        port = m.group("port")
        try:
            code = int(m.group("code"))
        except ValueError:
            code = 0
        reason = _WSA_REASONS.get(code)
        if reason is None:
            detail = m.group("detail").strip()
            reason = f"錯誤 {code}" + (f"（{detail}）" if detail else "")
        addr = f"{proxy}:{port}"
        return (
            ("unreachable", addr, code),
            f"⚠ 無法連上代理 {addr}：{reason}。走代理的程式目前連不出去，"
            "請確認代理端（例如手機）仍在線上且代理已開啟",
        )

    def _handshake(self, m):
        proxy = m.group("proxy")
        port = m.group("port")
        proto = m.group("proto")
        try:
            result = int(m.group("result"))
        except ValueError:
            result = 0
        if proto == "SOCKS5":
            reason = _SOCKS5_REP_REASONS.get(result) or _SOCKS5_NEG_REASONS.get(result)
            if reason is None:
                detail = m.group("detail").strip()
                reason = detail or f"結果碼 {result}"
        else:
            reason = "代理拒絕了 CONNECT 請求"
        addr = f"{proxy}:{port}"
        return (
            ("handshake", addr, result),
            f"⚠ 代理 {addr} 無法連線到目標伺服器：{reason}。"
            "通常是代理端（例如手機）的網路或上游問題",
        )
