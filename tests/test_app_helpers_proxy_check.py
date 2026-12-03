"""app_helpers.check_proxy_connection 的回歸測試。

兩個回歸案例：

1. 2026-12-04 收尾方式：5G Proxy Pro 送完 HTTP 回應後用 RST 收尾（不是 FIN）。
   Windows 收到 RST 會丟棄接收緩衝區中尚未讀出的資料，並讓 recv 拋 10054，
   於是「已經拿到 IP」的連線被判成失敗（GUI 顯示「失敗: [WinError 10054]
   遠端主機已強制關閉一個現存的連線」），而 curl / requests 因為在
   Content-Length 收滿就關閉，看起來一切正常。

2. 備選端點：比照 5G Proxy Pro 的 PublicIPChecker，主端點失敗要自動換下一個；
   全部失敗才回報失敗，且回應不是 IP 字面值（被劫持回 HTML）不可當成功。
"""

import socket
import struct
import threading

from app_helpers import check_proxy_connection

ENDPOINTS = ("http://127.0.0.1/one", "http://127.0.0.1/two")


def _recv_at_least(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def _fake_proxy(scenarios):
    """啟動最小 SOCKS5 代理；scenarios 逐一對應每次連線的行為。

    "ok"   : 回 200 + IP，然後以 RST 收尾（模擬 5G Proxy Pro）
    "drop" : CONNECT 回成功後立刻斷線（模擬該端點不通）
    "html" : 回 200 但 body 是 HTML（模擬被劫持／改寫）
    """
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(len(scenarios))
    port = srv.getsockname()[1]

    def serve():
        for behavior in scenarios:
            try:
                conn, _ = srv.accept()
            except OSError:
                break
            try:
                conn.settimeout(5)
                _recv_at_least(conn, 3)                  # greeting
                conn.sendall(b"\x05\x00")
                _recv_at_least(conn, 10)                 # CONNECT request
                conn.sendall(b"\x05\x00\x00\x01" + b"\x00" * 6)
                if behavior == "drop":
                    continue
                _recv_at_least(conn, 10)                 # HTTP request
                if behavior == "html":
                    body = b"<html><body>blocked by proxy</body></html>"
                    head = (b"HTTP/1.1 200 OK\r\nContent-Length: "
                            + str(len(body)).encode() + b"\r\n\r\n")
                    conn.sendall(head + body)
                else:
                    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 13"
                                 b"\r\n\r\n49.215.148.79")
                    # SO_LINGER on/0 秒 = close() 時送 RST 而非 FIN
                    conn.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER,
                                    struct.pack("ii", 1, 0))
            finally:
                conn.close()
        srv.close()

    t = threading.Thread(target=serve, daemon=True)
    t.start()
    return port, t


def _conf(port):
    return {"ip": "127.0.0.1", "port": port, "type": "SOCKS5",
            "user": "", "pass": ""}


def test_reset_after_response_still_succeeds():
    """回應已到手後才被 RST 收尾，仍應判定成功並回報出口 IP。"""
    port, t = _fake_proxy(["ok"])
    ok, _ms, body = check_proxy_connection(_conf(port), endpoints=ENDPOINTS[:1])
    t.join(timeout=5)
    assert ok is True
    assert body == "49.215.148.79"


def test_falls_back_to_second_endpoint():
    """主端點不通時，自動改用備選端點。"""
    port, t = _fake_proxy(["drop", "ok"])
    ok, _ms, body = check_proxy_connection(_conf(port), endpoints=ENDPOINTS)
    t.join(timeout=5)
    assert ok is True
    assert body == "49.215.148.79"


def test_all_endpoints_failing_reports_failure():
    """全部端點都失敗才算失敗，且錯誤訊息要指出是哪個端點。"""
    port, t = _fake_proxy(["drop", "drop"])
    ok, ms, body = check_proxy_connection(_conf(port), endpoints=ENDPOINTS)
    t.join(timeout=5)
    assert ok is False
    assert ms == 0
    assert "127.0.0.1" in body


def test_html_body_is_not_reported_as_ip():
    """回應不是 IP 字面值（例如被劫持的 HTML）不可當成功。"""
    port, t = _fake_proxy(["html", "html"])
    ok, _ms, _body = check_proxy_connection(_conf(port), endpoints=ENDPOINTS)
    t.join(timeout=5)
    assert ok is False
