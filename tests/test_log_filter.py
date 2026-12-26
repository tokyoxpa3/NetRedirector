# -*- coding: utf-8 -*-
"""系統日誌過濾器測試 — 只顯示有影響、看得懂的事件，其餘留在引擎日誌檔。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from log_filter import SystemLogFilter  # noqa: E402


class FakeClock:
    def __init__(self):
        self.now = 1_000_000

    def __call__(self):
        return self.now

    def advance(self, ms):
        self.now += ms


def _feed(filt, msg):
    return filt.feed(msg)


# --- 噪音：必須隱藏（完整內容仍在 engine.log）---

def test_noise_messages_are_hidden():
    f = SystemLogFilter()
    noise = [
        "Relay stalled 5s on upload: 8.222.163.102:56211 [torchlight_infinite.exe pid=126916] "
        "(moved 416 KB before it stopped)",
        "Relay resumed after 14s on upload: 8.222.163.102:56211 [torchlight_infinite.exe]",
        "Flow 10.211.1.58:49916 -> 8.8.8.8:53 (family 2, UDP) could not be attributed to a "
        "process; DNS with dns_via_proxy on, so the rules are evaluated with an empty process name",
        "UDP ASSOCIATE established with SOCKS5 proxy ID 1 (192.168.1.178:1080)",
        "WinDivert filter: excluding 3 proxy endpoint(s) from capture",
        "SeDebugPrivilege: enabled",
        "DNS resolver cache flushed: new domain rule needs an on-the-wire resolve to learn its IP mapping",
        "Added proxy config ID: 3",
        "Proxy config: id=3 name='Hub_Port_1' 192.168.1.178:1080 type=1 enabled=yes",
        "Rule: id=1 process='game.exe' hosts='*' ports='*' proto=3 action=1",
        "Classification inputs: 2 proxy config(s), 3 rule(s); default route present",
        "Network context: default route via 192.168.1.1 on interface 12",
        "PID map: 120/200 process lookups served from socket events (60.0%)",
        "Local relay listening on port 33100 (IPv4 ok/IPv6 ok)",
        "UDP relay listening on port 33101 (IPv4 ok/IPv6 ok)",
        "UDP relay: response no matching connection (1.2.3.4:5353)",
        "UDP relay: sendto proxy failed, error=10055 - keeping association",
        "Failed to receive packet (10004)",
        "Process name lookup failed for pid 123 (OpenProcess err=5); matching this flow on pid "
        "and wildcard rules only",
        "Proxy config ID 3: remote DNS (socks5h) enabled",
        "Domain rules present: flushed the Windows DNS resolver cache at startup",
    ]
    for msg in noise:
        assert _feed(f, msg) is None, f"應該隱藏: {msg}"


# --- 重要事件：必須顯示、且使用者看得懂 ---

def test_proxy_timeout_is_shown_with_address_and_reason():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 47.241.35.211:443: cannot reach proxy "
                   "192.168.1.178:1080 (WSA error 10060: timed out - nothing answered)")
    assert out is not None
    assert "192.168.1.178:1080" in out
    assert "沒有回應" in out
    assert "WSA error" not in out  # 原始技術字樣不直接丟給使用者


def test_proxy_refused_is_distinguished_from_timeout():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 1.2.3.4:443: cannot reach proxy "
                   "192.168.1.178:1080 (WSA error 10061: connection refused - nothing listening)")
    assert out is not None
    assert "沒有在執行" in out


def test_handshake_rep4_is_explained():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 43.169.32.91:443: SOCKS5 handshake with proxy "
                   "192.168.1.178:1080 failed (result=4, REP=4 (host unreachable))")
    assert out is not None
    assert "192.168.1.178:1080" in out
    assert "連不上目標伺服器" in out


def test_handshake_negative_result_is_explained():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 1.2.3.4:443: SOCKS5 handshake with proxy "
                   "192.168.1.178:1080 failed (result=-1, proxy closed the tunnel during "
                   "the handshake)")
    assert out is not None
    assert "關閉了連線" in out


def test_http_handshake_failure_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 1.2.3.4:443: HTTP handshake with proxy "
                   "10.0.0.2:8080 failed (result=-1, proxy refused CONNECT)")
    assert out is not None
    assert "10.0.0.2:8080" in out


def test_udp_associate_failure_is_shown_once_per_proxy():
    clock = FakeClock()
    f = SystemLogFilter(clock=clock)
    msg = ("UDP relay: UDP ASSOCIATE failed (proxy id 1, 192.168.1.178:1080) - "
           "retry held for the backoff window")
    first = _feed(f, msg)
    assert first is not None
    assert "192.168.1.178:1080" in first and "UDP" in first
    assert _feed(f, msg) is None  # 冷卻期內不重複洗版
    clock.advance(61_000)
    again = _feed(f, msg)
    assert again is not None
    assert "又發生 1 次" in again


def test_udp_no_reply_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "UDP relay: no reply for 15000 ms after 12 datagrams - dropping "
                   "association (proxy id 1) so the next datagram re-dials it")
    assert out is not None
    assert "UDP" in out


def test_rule_with_missing_proxy_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "Rule requested PROXY with proxy_id=4, which is disabled; "
                   "downgrading this flow to DIRECT")
    assert out is not None
    assert "直連" in out and "代理" in out


def test_no_usable_proxy_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 1.2.3.4:443: rule selected PROXY but no usable "
                   "proxy config exists (proxy_id=3, default proxy=':0')")
    assert out is not None
    assert "代理" in out


def test_proxy_hostname_unresolved_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "Dropped connection to 1.2.3.4:443: proxy hostname 'my.proxy.local' "
                   "(id=2) did not resolve")
    assert out is not None
    assert "my.proxy.local" in out


def test_windivert_failures_carry_actionable_guidance():
    f = SystemLogFilter()
    denied = _feed(f, "Failed to open WinDivert (5): access denied. The app must run as "
                      "Administrator - the WinDivert driver cannot be loaded otherwise.")
    assert denied is not None and "系統管理員" in denied
    missing = _feed(f, "Failed to open WinDivert (2): WinDivert64.sys not found. Antivirus "
                       "commonly quarantines or deletes it")
    assert missing is not None and "防毒" in missing


def test_port_in_use_is_shown():
    f = SystemLogFilter()
    out = _feed(f, "Local relay port 33100 is in use (10048); Start aborted")
    assert out is not None and "33100" in out and "占用" in out


def test_engine_started_and_stopped_are_shown():
    f = SystemLogFilter()
    started = _feed(f, "NetRedirector started. Relay: 33100")
    assert started is not None and "33100" in started
    stopped = _feed(f, "NetRedirector stopped")
    assert stopped is not None and "停止" in stopped


# --- 去重與冷卻 ---

def test_repeated_unreachable_is_collapsed_then_counted():
    clock = FakeClock()
    f = SystemLogFilter(clock=clock)
    msg = ("Dropped connection to 1.2.3.4:443: cannot reach proxy 192.168.1.178:1080 "
           "(WSA error 10060: timed out - nothing answered) (+7 more in the last 5000 ms)")
    first = _feed(f, msg)
    assert first is not None
    assert "又發生" not in first
    # 引擎每 5 秒丟一次；冷卻 60 秒內都不該再顯示
    for _ in range(11):
        clock.advance(5_000)
        assert _feed(f, msg) is None
    clock.advance(5_000)
    again = _feed(f, msg)
    assert again is not None
    assert "又發生 11 次" in again


def test_different_proxies_are_not_collapsed_together():
    f = SystemLogFilter()
    a = _feed(f, "Dropped connection to 1.2.3.4:443: cannot reach proxy 192.168.1.178:1080 "
                 "(WSA error 10060: timed out - nothing answered)")
    b = _feed(f, "Dropped connection to 1.2.3.4:443: cannot reach proxy 10.0.0.9:1080 "
                 "(WSA error 10060: timed out - nothing answered)")
    assert a is not None and b is not None
    assert "192.168.1.178" in a and "10.0.0.9" in b


def test_unknown_messages_are_hidden():
    f = SystemLogFilter()
    assert _feed(f, "some brand new internal diagnostic we never classified") is None
    assert _feed(f, "") is None
    assert _feed(f, None) is None
