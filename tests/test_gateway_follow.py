# -*- coding: utf-8 -*-
"""gateway_follow 單元測試 — 閘道挑選、SSID 解析、SOCKS5 握手、決策邏輯"""
import os
import socket
import sys
import threading

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import gateway_follow
from gateway_follow import GatewayFollower, GatewayInfo


# ----------------------------------------------------------- pick_gateway

def test_pick_gateway_prefers_wifi_over_ethernet():
    interfaces = {
        "Ethernet": {"connected": True, "is_vpn": False,
                     "gateway": "192.168.1.1", "if_type": 6},
        "Wi-Fi": {"connected": True, "is_vpn": False,
                  "gateway": "10.186.24.218", "if_type": 71},
    }
    gw = gateway_follow.pick_gateway(interfaces)
    assert gw == GatewayInfo("10.186.24.218", "Wi-Fi", True)


def test_pick_gateway_skips_vpn_disconnected_and_invalid():
    interfaces = {
        "VPN - VPN Client": {"connected": True, "is_vpn": True,
                             "gateway": "10.211.254.254", "if_type": 71},
        "Wi-Fi": {"connected": False, "is_vpn": False,
                  "gateway": "10.0.0.1", "if_type": 71},
        "Ethernet 2": {"connected": True, "is_vpn": False,
                       "gateway": "169.254.1.1", "if_type": 6},
        "Ethernet 3": {"connected": True, "is_vpn": False,
                       "gateway": None, "if_type": 6},
    }
    assert gateway_follow.pick_gateway(interfaces) is None


def test_pick_gateway_falls_back_to_physical_ethernet():
    interfaces = {
        "Ethernet": {"connected": True, "is_vpn": False,
                     "gateway": "192.168.1.2", "if_type": 6},
    }
    assert gateway_follow.pick_gateway(interfaces) == GatewayInfo(
        "192.168.1.2", "Ethernet", False)


# ----------------------------------------------------------- SSID parser

def test_parse_netsh_ssid_ignores_bssid():
    text = (
        "\r\n    Name                   : Wi-Fi\r\n"
        "    Description            : Intel(R) Wi-Fi 6 AX201\r\n"
        "    State                  : connected\r\n"
        "    SSID                   : MyPhone\r\n"
        "    BSSID                  : aa:bb:cc:dd:ee:ff\r\n"
    )
    assert gateway_follow.parse_netsh_ssid(text) == "MyPhone"


def test_parse_netsh_ssid_empty_when_disconnected():
    text = "    State                  : disconnected\r\n"
    assert gateway_follow.parse_netsh_ssid(text) == ""


# ----------------------------------------------------------- SOCKS5 verify

def _fake_socks5_server(reply, expected_greeting=None):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    seen = {}

    def run():
        conn, _ = srv.accept()
        try:
            conn.settimeout(3)
            seen["greeting"] = conn.recv(16)
            if reply:
                conn.sendall(reply)
        finally:
            conn.close()
            srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return port, t, seen


def test_verify_socks5_accepts_no_auth():
    port, t, seen = _fake_socks5_server(b"\x05\x00")
    ok, reason = gateway_follow.verify_socks5("127.0.0.1", port, timeout=2)
    t.join(2)
    assert ok is True, reason
    assert seen["greeting"] == b"\x05\x01\x00"


def test_verify_socks5_rejects_non_socks_service():
    port, t, _ = _fake_socks5_server(b"HTTP")
    ok, reason = gateway_follow.verify_socks5("127.0.0.1", port, timeout=2)
    t.join(2)
    assert ok is False
    assert "不是 SOCKS5" in reason


def test_verify_socks5_reports_no_acceptable_method():
    port, t, _ = _fake_socks5_server(b"\x05\xff")
    ok, reason = gateway_follow.verify_socks5("127.0.0.1", port, timeout=2)
    t.join(2)
    assert ok is False
    assert "拒絕" in reason


def test_verify_socks5_connection_refused():
    # 先取一個空閒埠再關掉，連線必定被拒
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    ok, reason = gateway_follow.verify_socks5("127.0.0.1", port, timeout=1)
    assert ok is False
    assert reason


# ----------------------------------------------------------- GatewayFollower

def _proxy(**kw):
    base = {"id": 1, "name": "Phone", "type": "SOCKS5", "ip": "10.0.0.5",
            "port": 1080, "user": "", "pass": "", "auto_gateway": True,
            "gateway_ssid": ""}
    base.update(kw)
    return base


def test_follower_ignores_proxies_without_auto_gateway():
    calls = []
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.9.9.9", "Wi-Fi", True),
        verify=lambda *a, **k: calls.append(a) or (True, ""))
    updates, logs = f.check([_proxy(auto_gateway=False)])
    assert updates == [] and logs == [] and calls == []


def test_follower_updates_when_handshake_succeeds():
    verified = []

    def verify(ip, port, ptype, user, pwd):
        verified.append((ip, port, ptype))
        return True, ""

    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.186.24.218", "Wi-Fi", True),
        verify=verify)
    updates, logs = f.check([_proxy()])
    assert updates == [(1, "10.186.24.218", "10.0.0.5")]
    assert verified == [("10.186.24.218", 1080, "SOCKS5")]
    assert any("10.186.24.218" in line for line in logs)


def test_follower_keeps_old_ip_when_verification_fails():
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("192.168.1.1", "Wi-Fi", True),
        verify=lambda *a, **k: (False, "不是 SOCKS5 服務（版本不符）"))
    updates, logs = f.check([_proxy()])
    assert updates == []
    assert any("保留舊 IP 10.0.0.5" in line for line in logs)
    assert any("不是 SOCKS5" in line for line in logs)


def test_follower_skips_when_ip_already_matches_gateway():
    calls = []
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.0.0.5", "Wi-Fi", True),
        verify=lambda *a, **k: calls.append(a) or (True, ""))
    updates, logs = f.check([_proxy(ip="10.0.0.5")])
    assert updates == [] and logs == [] and calls == []


def test_follower_throttles_retry_after_failure_then_retries():
    now = [1000.0]
    attempts = []

    def verify(*a, **k):
        attempts.append(1)
        return False, "連線逾時"

    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.1.1.1", "Wi-Fi", True),
        verify=verify, clock=lambda: now[0], retry_interval=30.0)
    p = [_proxy()]

    f.check(p)
    assert len(attempts) == 1
    now[0] += 10
    f.check(p)
    assert len(attempts) == 1          # 30 秒內不重試
    now[0] += 25
    f.check(p)
    assert len(attempts) == 2          # 超過節流間隔後重試


def test_follower_ssid_binding_skips_when_ssid_mismatch():
    calls = []
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.1.1.1", "Wi-Fi", True),
        get_ssid=lambda: "HomeRouter",
        verify=lambda *a, **k: calls.append(a) or (True, ""))
    updates, logs = f.check([_proxy(gateway_ssid="MyPhone")])
    assert updates == [] and calls == []
    assert any("SSID" in line or "熱點" in line for line in logs)


def test_follower_ssid_binding_updates_when_match():
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.1.1.1", "Wi-Fi", True),
        get_ssid=lambda: "MyPhone",
        verify=lambda *a, **k: (True, ""))
    updates, _ = f.check([_proxy(gateway_ssid="MyPhone")])
    assert updates == [(1, "10.1.1.1", "10.0.0.5")]


def test_follower_no_gateway_returns_nothing():
    f = GatewayFollower(resolve_gateway=lambda: None)
    updates, logs = f.check([_proxy()])
    assert updates == []
    assert any("找不到" in line for line in logs)


def test_follower_forget_allows_immediate_retry():
    now = [1000.0]
    attempts = []
    f = GatewayFollower(
        resolve_gateway=lambda: GatewayInfo("10.1.1.1", "Wi-Fi", True),
        verify=lambda *a, **k: attempts.append(1) or (False, "逾時"),
        clock=lambda: now[0], retry_interval=30.0)
    p = [_proxy()]
    f.check(p)
    f.check(p)
    assert len(attempts) == 1
    f.forget(1)
    f.check(p)
    assert len(attempts) == 2
