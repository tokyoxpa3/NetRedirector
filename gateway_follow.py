# -*- coding: utf-8 -*-
"""gateway_follow.py — 自動跟隨預設閘道 IP（手機熱點上的代理）

Android 熱點每次開關都會換一組隨機網段（例如 10.186.24.218），跑在手機上的
SOCKS5 代理位址也跟著變。對勾選了「自動使用預設閘道 IP」的代理，本模組負責：

1. `get_default_gateway()`：找出目前連線中實體網卡的 IPv4 預設閘道
   （優先 Wi-Fi；排除 VPN/虛擬網卡與 169.254.x.x）。
2. `get_current_wifi_ssid()`：讀目前連線的 Wi-Fi SSID（供「限定熱點」用）。
3. `verify_proxy()`：切換前先對 gateway:port 做 SOCKS5 握手，確認真的是
   代理才切換（一般家用路由器的閘道不會通過，因此保留舊 IP）。
4. `GatewayFollower`：把上述判斷包成可測試的決策邏輯 —— 只處理勾選
   auto_gateway 的代理、比對 SSID、節流失敗重試、回傳要套用的更新。

本模組不依賴 Qt 與 DLL，可獨立測試；UI/執行緒整合在 IntegratedApp.py。
"""

import ipaddress
import re
import socket
import struct
import subprocess
import time
from typing import NamedTuple

import network_utils


class GatewayInfo(NamedTuple):
    ip: str
    interface: str
    is_wifi: bool


def _is_usable_gateway(ip):
    if not ip:
        return False
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_loopback or addr.is_multicast:
        return False
    if ip.startswith("169.254."):
        return False
    return True


def pick_gateway(interfaces):
    """從 `network_utils.get_system_interfaces()` 的結果挑出預設閘道。

    優先序：連線中、非 VPN、有合法 IPv4 閘道；Wi-Fi 介面優先於其他實體介面。
    沒有可用者回傳 None。
    """
    candidates = []
    for name, info in (interfaces or {}).items():
        if not info.get('connected') or info.get('is_vpn'):
            continue
        gw = info.get('gateway')
        if not _is_usable_gateway(gw):
            continue
        is_wifi = info.get('if_type') == network_utils.IF_TYPE_IEEE80211
        candidates.append((0 if is_wifi else 1, name, gw, is_wifi))
    if not candidates:
        return None
    candidates.sort(key=lambda c: (c[0], c[1]))
    _, name, gw, is_wifi = candidates[0]
    return GatewayInfo(gw, name, is_wifi)


def get_default_gateway():
    """取得目前連線介面的預設閘道（找不到回傳 None）。"""
    try:
        interfaces = network_utils.get_system_interfaces()
    except Exception:
        return None
    return pick_gateway(interfaces)


# --------------------------------------------------------------- Wi-Fi SSID

_SSID_RE = re.compile(r'^\s*SSID\s*:\s*(.*?)\s*$')


def parse_netsh_ssid(text):
    """從 `netsh wlan show interfaces` 輸出解析目前連線的 SSID。

    只比對行首的 SSID，避免誤抓 BSSID；找不到（未連 Wi-Fi）回傳空字串。
    """
    for line in (text or "").splitlines():
        m = _SSID_RE.match(line)
        if m:
            return m.group(1).strip()
    return ""


def _decode_console(raw):
    for enc in ("utf-8", "mbcs", "gbk", "cp950"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", "ignore")


def get_current_wifi_ssid():
    """回傳目前連線的 Wi-Fi SSID；未連線或讀取失敗回傳空字串。"""
    try:
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        result = subprocess.run(
            ["netsh", "wlan", "show", "interfaces"],
            capture_output=True, timeout=4, creationflags=flags)
    except Exception:
        return ""
    return parse_netsh_ssid(_decode_console(result.stdout or b""))


# ------------------------------------------------------------- 握手驗證

def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("連線中途關閉")
        buf += chunk
    return buf


def verify_socks5(ip, port, user="", pwd="", timeout=2.5):
    """只做 SOCKS5 握手（方法協商 + 必要時的帳密驗證），不發 CONNECT。

    成功代表 ip:port 確實是一個可用的 SOCKS5 服務（且帳密若需要是對的），
    足以把「手機熱點閘道」與「一般家用路由器的閘道」區分開來。
    回傳 (成功, 失敗原因)。
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        try:
            sock.connect((ip, int(port)))
        except socket.timeout:
            return False, "連線逾時"
        except OSError as e:
            return False, f"無法連線 ({e})"
        try:
            if user or pwd:
                sock.sendall(b"\x05\x02\x00\x02")
            else:
                sock.sendall(b"\x05\x01\x00")
            resp = _recv_exact(sock, 2)
            if resp[0] != 0x05:
                return False, "不是 SOCKS5 服務（版本不符）"
            method = resp[1]
            if method == 0xFF:
                return False, "代理拒絕所有驗證方式"
            if method == 0x02:
                if not user:
                    return False, "代理要求帳密但未設定"
                payload = (b"\x01" + bytes([len(user)]) + user.encode("utf-8")
                           + bytes([len(pwd)]) + pwd.encode("utf-8"))
                sock.sendall(payload)
                auth = _recv_exact(sock, 2)
                if len(auth) < 2 or auth[1] != 0x00:
                    return False, "帳號或密碼錯誤"
            elif method != 0x00:
                return False, f"不支援的驗證方式 ({method})"
            return True, ""
        except socket.timeout:
            return False, "握手逾時"
        except (OSError, ConnectionError, struct.error) as e:
            return False, f"握手失敗 ({e})"
    finally:
        try:
            sock.close()
        except OSError:
            pass


def verify_proxy(ip, port, ptype="SOCKS5", user="", pwd="", timeout=2.5):
    """依代理類型驗證端點；SOCKS5 做完整握手，其他類型只確認 TCP 可連。"""
    if ptype == "SOCKS5":
        return verify_socks5(ip, port, user, pwd, timeout)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, int(port)))
        return True, ""
    except socket.timeout:
        return False, "連線逾時"
    except OSError as e:
        return False, f"無法連線 ({e})"
    finally:
        try:
            sock.close()
        except OSError:
            pass


# ------------------------------------------------------------- 決策邏輯

class GatewayFollower:
    """決定哪些勾選 auto_gateway 的代理要換 IP（不碰 UI、不修改傳入的 dict）。

    - 只處理 auto_gateway 為 True 的代理。
    - 有設定 gateway_ssid 者，只在目前 Wi-Fi SSID 完全相同時才更新。
    - 閘道 IP 與代理目前 IP 相同 → 不做事（避免重複驗證/寫入）。
    - 切換前呼叫 verify；失敗保留舊 IP、記錄原因，且同一 (代理, 閘道)
      在 retry_interval 秒內不重複嘗試（避免每輪網路更新都卡 2.5 秒）。
    """

    def __init__(self, resolve_gateway=get_default_gateway,
                 get_ssid=get_current_wifi_ssid, verify=verify_proxy,
                 clock=time.time, retry_interval=30.0):
        self._resolve_gateway = resolve_gateway
        self._get_ssid = get_ssid
        self._verify = verify
        self._clock = clock
        self._retry_interval = retry_interval
        self._failures = {}  # (proxy_id, gateway_ip) -> 上次失敗時間
        self._last_no_gateway_log = None

    def forget(self, proxy_id):
        """使用者手動改了某個代理 → 清掉它的失敗紀錄，允許立即重試。"""
        for key in [k for k in self._failures if k[0] == proxy_id]:
            del self._failures[key]

    def check(self, proxies):
        """回傳 (updates, logs)。

        updates: [(proxy_id, new_ip, old_ip)]，交由呼叫端套用到 DLL 與設定。
        logs:    要顯示給使用者的訊息（成功、失敗原因、SSID 不符等）。
        """
        updates, logs = [], []
        targets = [p for p in (proxies or []) if p.get('auto_gateway')]
        if not targets:
            return updates, logs

        gateway = self._resolve_gateway()
        if not gateway:
            now = self._clock()
            if (self._last_no_gateway_log is None
                    or now - self._last_no_gateway_log
                    >= self._retry_interval):
                self._last_no_gateway_log = now
                logs.append("自動閘道：找不到可用的預設閘道 IP，維持現有設定")
            return updates, logs

        gw_ip = gateway.ip
        ssid_cache = None
        now = self._clock()

        for p in targets:
            pid = p.get('id')
            name = p.get('name', str(pid))
            want_ssid = (p.get('gateway_ssid') or '').strip()
            if want_ssid:
                if ssid_cache is None:
                    ssid_cache = (self._get_ssid() or '').strip()
                if ssid_cache != want_ssid:
                    logs.append(
                        f"自動閘道：{name} 限定熱點「{want_ssid}」，"
                        f"目前 Wi-Fi「{ssid_cache or '（未連線）'}」不符，略過")
                    continue

            old_ip = p.get('ip', '')
            if old_ip == gw_ip:
                continue

            key = (pid, gw_ip)
            last_fail = self._failures.get(key)
            if (last_fail is not None
                    and now - last_fail < self._retry_interval):
                continue

            try:
                ok, reason = self._verify(
                    gw_ip, int(p.get('port', 0)),
                    p.get('type', 'SOCKS5'),
                    p.get('user', ''), p.get('pass', ''))
            except Exception as e:  # noqa: BLE001 — 單一代理驗證失敗不應中斷其他代理
                ok, reason = False, f"驗證例外 ({e})"

            if ok:
                self._failures.pop(key, None)
                updates.append((pid, gw_ip, old_ip))
                logs.append(
                    f"自動閘道：{name} 驗證成功（介面 {gateway.interface}），"
                    f"IP {old_ip or '（未設定）'} → {gw_ip}")
            else:
                self._failures[key] = now
                logs.append(
                    f"自動閘道：{name} 偵測到閘道 {gw_ip}，但驗證失敗（{reason}），"
                    f"保留舊 IP {old_ip or '（未設定）'}")

        return updates, logs
