"""
app_helpers.py — GUI 輔助元件 (自 IntegratedApp.py 抽出)

包含:
- check_proxy_connection: 測試 SOCKS5/HTTP 代理連線
- SignalLogHandler: 把 logging 記錄轉發到 Qt signal
- NetworkMonitorWorker: 網路介面監控執行緒
- RedirectorSignals: NetRedirector 事件信號
"""

import base64
import ipaddress
import logging
import socket
import ssl
import struct
import time
from urllib.parse import urlsplit

import network_utils
from PySide6.QtCore import QObject, QThread, Signal


# --- 出口 IP 探測端點 ------------------------------------------------------
# 比照 5G Proxy Pro（PublicIPChecker.echoEndpoints）的備選設計：兩個端點就
# 夠 —— 多一個端點就多一段最壞情況的等待，而這兩家分屬不同營運商，同時被
# 擋的機率已經很低。`ipv4.` 前綴是刻意的：手機 5G 帶 IPv6，不指定就會拿回
# IPv6 出口，讓「出口 IP」的語義前後不一致（實測 icanhazip.com 回
# 2402:7500:95a:12f9::bf86，ipv4.icanhazip.com 才是 IPv4）。
#
# 這裡走 http/80 而不是 App 的 https：App 是在手機本地探測，不經過自己的
# relay；而實測這條 relay 對 Python/OpenSSL 的 TLS 很不穩定（HTTPS 2/10、
# HTTP 9-10/10 成功），本探測只問「通不通、出口 IP 是多少」，不需要 TLS。
IP_ECHO_ENDPOINTS = (
    "http://api.ipify.org/?format=text",
    "http://ipv4.icanhazip.com/",
)
IP_ECHO_CONNECT_TIMEOUT = 4.0
IP_ECHO_READ_TIMEOUT = 4.0
IP_ECHO_TOTAL_BUDGET = 8.0
IP_ECHO_USER_AGENT = "NetRedirector"


def _recv_exact(sock, n):
    """讀滿 n bytes（recv 可能只回一部分）。"""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise Exception("代理連線中途關閉")
        buf += chunk
    return buf


def _open_proxy_socket(proxy_conf, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((proxy_conf['ip'], int(proxy_conf['port'])))
    except Exception:
        sock.close()
        raise
    return sock


def _socks5_tunnel(sock, host, port, user, pwd):
    """在已連線的 socket 上交換 SOCKS5 握手並 CONNECT 到 host:port。"""
    # [修正] 只要有帳或密，就同時提供 no-auth + user/pass 兩種方法，讓伺服器
    # 決定；避免「只送 no-auth、伺服器要求認證」被回 0xFF
    if user or pwd:
        sock.sendall(b'\x05\x02\x00\x02')
    else:
        sock.sendall(b'\x05\x01\x00')
    resp = _recv_exact(sock, 2)
    if resp[0] != 0x05:
        raise Exception("無效的 SOCKS5 回應")
    if resp[1] == 0x02:
        if not user:
            raise Exception("代理需要驗證但未提供帳密")
        payload = (b'\x01' + bytes([len(user)]) + user.encode()
                   + bytes([len(pwd)]) + pwd.encode())
        sock.sendall(payload)
        auth = _recv_exact(sock, 2)
        if auth[1] != 0x00:
            raise Exception("帳號或密碼錯誤")
    elif resp[1] != 0x00:
        raise Exception("不支援的驗證方式")

    cmd = (b'\x05\x01\x00\x03' + bytes([len(host)]) + host.encode()
           + struct.pack("!H", port))
    sock.sendall(cmd)
    resp = _recv_exact(sock, 4)
    if resp[1] != 0x00:
        raise Exception(f"SOCKS5 連線目標失敗 (Code: {resp[1]})")
    addr_type = resp[3]
    if addr_type == 1:
        _recv_exact(sock, 4)
    elif addr_type == 3:
        _recv_exact(sock, _recv_exact(sock, 1)[0])
    elif addr_type == 4:
        _recv_exact(sock, 16)
    _recv_exact(sock, 2)


def _http_connect_tunnel(sock, host, port, user, pwd):
    """HTTP 代理的 CONNECT 隧道（僅 https 端點需要）。"""
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if user and pwd:
        token = base64.b64encode(f"{user}:{pwd}".encode()).decode()
        lines.append(f"Proxy-Authorization: Basic {token}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

    head = b""
    while b"\r\n\r\n" not in head:
        chunk = sock.recv(1)
        if not chunk:
            raise Exception("代理未回應 CONNECT")
        head += chunk
    status = head.split(b"\r\n", 1)[0].decode(errors="ignore")
    if " 200" not in status:
        raise Exception(f"HTTP CONNECT 失敗: {status}")


def _content_length(head):
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"content-length":
            try:
                return int(value.strip())
            except ValueError:
                return None
    return None


def _read_http_response(sock, deadline):
    """讀到 body 收滿（Content-Length）或連線結束。

    不能只靠「讀到 EOF」：部分代理（實測 5G Proxy Pro）送完回應後用 RST 收
    尾，Windows 會丟棄接收緩衝區中尚未讀出的資料，讓 recv 拋 10054 —— 資料
    其實已經全部到手。所以先依 Content-Length 判斷收滿，並把「已收到資料之
    後才發生的 RST」視為正常結束。
    """
    buf = b""
    while True:
        remaining = deadline - time.time()
        if remaining <= 0:
            break
        sock.settimeout(min(remaining, IP_ECHO_READ_TIMEOUT))
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            if not buf:
                raise
            break
        except OSError:
            # ConnectionResetError / ssl.SSLError：資料已到手就當結束
            if not buf:
                raise
            break
        if not chunk:
            break
        buf += chunk

        head, sep, body = buf.partition(b"\r\n\r\n")
        if sep:
            length = _content_length(head)
            if length is not None and len(body) >= length:
                break
    return buf


def _extract_ip(raw):
    """回應必須是 200，且 body 第一行是 IP 字面值。

    端點被劫持／改寫時會回 HTML 或廣告頁，那種值拿去顯示只會誤導。
    """
    if not raw:
        return None
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        return None
    status = head.split(b"\r\n", 1)[0].decode(errors="ignore")
    if " 200" not in status:
        return None
    for line in body.decode(errors="ignore").splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        try:
            return str(ipaddress.ip_address(candidate))
        except ValueError:
            return None
    return None


def _probe_echo(proxy_conf, endpoint, deadline):
    """經由代理向單一端點查詢出口 IP；回傳 IP 字串，或 None（回應無效）。"""
    parts = urlsplit(endpoint)
    secure = parts.scheme == "https"
    host = parts.hostname or ""
    port = parts.port or (443 if secure else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    user = proxy_conf.get('user', '')
    pwd = proxy_conf.get('pass', '')
    ptype = proxy_conf.get('type', 'SOCKS5')

    budget = max(0.5, deadline - time.time())
    sock = _open_proxy_socket(
        proxy_conf, min(IP_ECHO_CONNECT_TIMEOUT, budget))
    try:
        if ptype == "HTTP" and not secure:
            # 明文 HTTP 經 HTTP 代理：用 absolute-URI，不必建隧道
            target = endpoint
        else:
            if ptype == "HTTP":
                _http_connect_tunnel(sock, host, port, user, pwd)
            else:
                _socks5_tunnel(sock, host, port, user, pwd)
            target = path
            if secure:
                sock = ssl.create_default_context().wrap_socket(
                    sock, server_hostname=host)

        request = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: {IP_ECHO_USER_AGENT}\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: close\r\n\r\n"
        )
        sock.sendall(request.encode())
        return _extract_ip(_read_http_response(sock, deadline))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def check_proxy_connection(proxy_conf, endpoints=None):
    """
    經由代理向多個 echo 端點查詢出口 IP，任一成功即回報。

    端點清單比照 5G Proxy Pro 的備選設計（見 IP_ECHO_ENDPOINTS），並套用
    總時間預算，避免多個端點全失敗時把 UI 卡住。
    回傳 (成功, 耗時 ms, 出口 IP 或錯誤說明)。
    """
    targets = tuple(endpoints) if endpoints else IP_ECHO_ENDPOINTS
    started = time.time()
    deadline = started + IP_ECHO_TOTAL_BUDGET
    errors = []

    for endpoint in targets:
        if time.time() >= deadline:
            errors.append("超出總預算")
            break
        name = urlsplit(endpoint).hostname or endpoint
        try:
            ip = _probe_echo(proxy_conf, endpoint, deadline)
        except Exception as e:
            errors.append(f"{name}: {e}")
            continue
        if ip:
            return True, int((time.time() - started) * 1000), ip
        errors.append(f"{name}: 回應不是 IP")

    return False, 0, "; ".join(errors)


# --- 日誌處理 ---
class SignalLogHandler(logging.Handler, QObject):
    log_signal = Signal(str)

    def __init__(self):
        logging.Handler.__init__(self)
        QObject.__init__(self)

    def emit(self, record):
        msg = self.format(record)
        self.log_signal.emit(msg)


# --- 網路監控 ---
class NetworkMonitorWorker(QThread):
    data_updated = Signal(dict)

    def __init__(self, ping_target=network_utils.PING_TARGET):
        super().__init__()
        self.running = True
        self.ping_target = ping_target
        self.ping_enabled = True      # 是否測延遲 (由主視窗依當前分頁控制)
        self._last_latency = None      # 最近一次延遲結果，停用 ping 期間沿用

    def set_ping_target(self, target):
        self.ping_target = target

    def set_ping_enabled(self, enabled):
        self.ping_enabled = enabled

    def run(self):
        while self.running:
            interfaces = network_utils.get_system_interfaces()

            # 每輪只 ping 一次目標 (延遲對所有網卡一致，因 ping_address 未綁定來源 IP)；
            # 僅在分頁需要顯示延遲時才 ping，否則沿用上次結果，避免整輪阻塞。
            if self.ping_enabled:
                self._last_latency = network_utils.ping_address("", self.ping_target)
            latency = self._last_latency

            for name, details in interfaces.items():
                details['latency'] = latency if (latency is not None and details['connected']) else 9999

            self.data_updated.emit(interfaces)
            for _ in range(30):
                if not self.running: break
                time.sleep(0.1)

    def stop(self):
        self.running = False
        self.wait()


# --- NetRedirector 信號 ---
class RedirectorSignals(QObject):
    log_received = Signal(str)
    # [系統日誌分離] 應用程式自己寫給使用者的日誌走這條，不經過 DLL 日誌過濾器；
    # log_received 只保留給引擎回呼，讓過濾器可以安全地隱藏未知的技術訊息。
    user_log = Signal(str)
    traffic_received = Signal(str, int, str, int, str)
