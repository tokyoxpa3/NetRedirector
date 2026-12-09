// --- test_socks5_reply.c: SOCKS5 CONNECT 回覆解析 (ATYP 分支與邊界) ---
//
// 回歸案例 (2026-12-04): 舊版把回覆尾段 recv 回 buf[0..]，之後又用 buf[3]/buf[4]
// 判斷 ATYP 與域名長度。ATYP_IPV4 因為 bind=0.0.0.0 而僥倖正確；ATYP_DOMAIN 則
// 會多讀 2 bytes —— 把隧道 payload 的前 2 bytes 吃掉 (TLS ClientHello 直接截斷)。
// 這裡用 loopback 假代理，讓「握手」與「payload」背靠背送出，再驗證 payload 完整。
#include "test_framework.h"
#include "NR_Protocol.h"

typedef struct {
    SOCKET listen_sock;
    const UINT8 *reply;
    int reply_len;
    const char *payload;
    int payload_len;
} SRV_CTX;

static DWORD WINAPI server_thread(LPVOID param) {
    SRV_CTX *ctx = (SRV_CTX *)param;
    SOCKET c = accept(ctx->listen_sock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;

    char tmp[64];
    recv(c, tmp, 3, 0);                  // greeting: 05 01 00
    send(c, "\x05\x00", 2, 0);           // no-auth accepted
    recv(c, tmp, sizeof(tmp), 0);        // CONNECT request (ATYP_IPV4 -> 10 bytes)
    send(c, (const char *)ctx->reply, ctx->reply_len, 0);
    send(c, ctx->payload, ctx->payload_len, 0);   // 緊接著就是隧道資料
    Sleep(100);
    closesocket(c);
    return 0;
}

// 跑一次完整握手；回傳 1 = 握手成功且 payload 一字不差
static int run_case(const UINT8 *reply, int reply_len, const char *label) {
    static const char payload[] = "PAYLOAD-0123456789";   // 18 bytes
    int payload_len = (int)sizeof(payload) - 1;

    SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0) return 0;
    if (listen(srv, 1) != 0) { closesocket(srv); return 0; }
    int addr_len = sizeof(addr);
    getsockname(srv, (struct sockaddr *)&addr, &addr_len);

    SRV_CTX ctx;
    ctx.listen_sock = srv;
    ctx.reply = reply;
    ctx.reply_len = reply_len;
    ctx.payload = payload;
    ctx.payload_len = payload_len;
    HANDLE th = CreateThread(NULL, 0, server_thread, &ctx, 0, NULL);

    int ok = 0;
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    DWORD timeout_ms = 3000;             // 有 bug 時 recv_n 會卡住, 靠這個收斂
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout_ms, sizeof(timeout_ms));

    if (connect(c, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
        PROXY_CONFIG cfg;
        memset(&cfg, 0, sizeof(cfg));
        cfg.proxy_type = PROXY_TYPE_SOCKS5;
        cfg.send_domain_to_proxy = FALSE;      // 走 ATYP_IPV4 請求

        static const UINT8 dest[4] = {93, 184, 216, 34};   // example.com
        if (socks5_connect_with_config(c, AF_INET, dest, 80, &cfg) == 0) {
            char got[64];
            int need = payload_len;
            int have = 0;
            while (have < need) {
                int r = recv(c, got + have, need - have, 0);
                if (r <= 0) break;
                have += r;
            }
            ok = (have == need) && (memcmp(got, payload, payload_len) == 0);
            if (!ok) {
                printf("  [info] %s: payload %d/%d bytes\n", label, have, need);
            }
        } else {
            printf("  [info] %s: handshake returned -1\n", label);
        }
    }
    closesocket(c);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(srv);
    return ok;
}

int main(void) {
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    init_locks();

    printf("== socks5_connect_with_config: 回覆 ATYP 分支 ==\n");

    // ATYP_IPV4: 05 00 00 01 + bind 0.0.0.0 + port 0
    static const UINT8 rep_ipv4[] = {
        0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    CHECK(run_case(rep_ipv4, (int)sizeof(rep_ipv4), "ipv4"),
          "ATYP_IPV4 回覆: 握手成功且 payload 完整");

    // ATYP_DOMAIN: 05 00 00 03 + len(9) + "ipify.org" + port 80
    static const UINT8 rep_domain[] = {
        0x05, 0x00, 0x00, 0x03, 0x09,
        'i', 'p', 'i', 'f', 'y', '.', 'o', 'r', 'g',
        0x00, 0x50
    };
    CHECK(run_case(rep_domain, (int)sizeof(rep_domain), "domain"),
          "ATYP_DOMAIN 回覆: 握手成功且 payload 完整 (不多讀 2 bytes)");

    // ATYP_IPV6: 05 00 00 04 + ::1 + port 8080
    static const UINT8 rep_ipv6[] = {
        0x05, 0x00, 0x00, 0x04,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
        0x1F, 0x90
    };
    CHECK(run_case(rep_ipv6, (int)sizeof(rep_ipv6), "ipv6"),
          "ATYP_IPV6 回覆: 握手成功且 payload 完整");

    // 保留 ATYP (0x02): 必須被判為失敗, 不可當成功放行
    static const UINT8 rep_bad[] = {
        0x05, 0x00, 0x00, 0x02, 0x00, 0x00
    };
    {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        bind(srv, (struct sockaddr *)&a, sizeof(a));
        listen(srv, 1);
        int alen = sizeof(a);
        getsockname(srv, (struct sockaddr *)&a, &alen);

        SRV_CTX ctx;
        ctx.listen_sock = srv;
        ctx.reply = rep_bad;
        ctx.reply_len = (int)sizeof(rep_bad);
        ctx.payload = "";
        ctx.payload_len = 0;
        HANDLE th = CreateThread(NULL, 0, server_thread, &ctx, 0, NULL);

        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        DWORD tmo = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo));
        int rc = -2;
        if (connect(c, (struct sockaddr *)&a, sizeof(a)) == 0) {
            PROXY_CONFIG cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.proxy_type = PROXY_TYPE_SOCKS5;
            static const UINT8 dest[4] = {1, 2, 3, 4};
            rc = socks5_connect_with_config(c, AF_INET, dest, 443, &cfg);
        }
        closesocket(c);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        closesocket(srv);
        CHECK(rc == SOCKS5_RESULT_MALFORMED, "保留 ATYP (0x02): 回覆被拒, 不當成功");
    }

    // REP 碼必須原樣透傳, 不可壓成 -1。
    //
    // 動機 (2026-12-09): 舊版只要 buf[1] != 0 就 return -1, 於是「代理回報
    // host unreachable (REP=4)」與「代理直接把連線關掉」在日誌裡長得一模一樣,
    // 兩者其實是完全不同的診斷 (前者是代理自己的上游沒路, 後者是代理行程死掉)。
    // 這裡用 loopback 假代理回 REP=4, 驗證呼叫端拿得到 4 這個數字。
    static const UINT8 rep_unreach[] = {
        0x05, 0x04, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
    };
    {
        SOCKET srv = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        bind(srv, (struct sockaddr *)&a, sizeof(a));
        listen(srv, 1);
        int alen = sizeof(a);
        getsockname(srv, (struct sockaddr *)&a, &alen);

        SRV_CTX ctx;
        ctx.listen_sock = srv;
        ctx.reply = rep_unreach;
        ctx.reply_len = (int)sizeof(rep_unreach);
        ctx.payload = "";
        ctx.payload_len = 0;
        HANDLE th = CreateThread(NULL, 0, server_thread, &ctx, 0, NULL);

        SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        DWORD tmo = 3000;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tmo, sizeof(tmo));
        int rc = -99;
        if (connect(c, (struct sockaddr *)&a, sizeof(a)) == 0) {
            PROXY_CONFIG cfg;
            memset(&cfg, 0, sizeof(cfg));
            cfg.proxy_type = PROXY_TYPE_SOCKS5;
            static const UINT8 dest[4] = {1, 2, 3, 4};
            rc = socks5_connect_with_config(c, AF_INET, dest, 443, &cfg);
        }
        closesocket(c);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        closesocket(srv);
        CHECK(rc == 4, "REP=4 原樣透傳 (不可壓成 -1)");
        CHECK(strcmp(socks5_result_text(4), "REP=4 (host unreachable)") == 0,
              "socks5_result_text(4) 說得出 host unreachable");
    }

    WSACleanup();
    return test_summary("test_socks5_reply");
}
