// --- START OF FILE NR_Protocol.h ---
#ifndef NR_PROTOCOL_H
#define NR_PROTOCOL_H

#include "NR_Common.h"
#include "NR_Utils.h"

// SOCKS5 Protocol Constants
#define SOCKS5_VERSION 0x05
#define SOCKS5_CMD_CONNECT 0x01
#define SOCKS5_CMD_UDP_ASSOCIATE 0x03
#define SOCKS5_ATYP_IPV4 0x01
#define SOCKS5_ATYP_DOMAIN 0x03
#define SOCKS5_ATYP_IPV6 0x04
#define SOCKS5_AUTH_NONE 0x00

// Handshake result codes.
//
// socks5_connect_with_config() returns 0 on success and one of the values
// below otherwise. Positive values are the SOCKS5 REP code the proxy itself
// sent back, passed through verbatim: REP=4 ("host unreachable") is the proxy
// saying its own upstream has no route, which is a completely different
// diagnosis from a bare close and used to be reported as the same -1.
#define SOCKS5_RESULT_OK          0
#define SOCKS5_RESULT_IO         -1  // send/recv failed: proxy closed the tunnel
#define SOCKS5_RESULT_METHOD     -2  // proxy rejected every auth method offered
#define SOCKS5_RESULT_AUTH       -3  // proxy rejected the username/password
#define SOCKS5_RESULT_MALFORMED  -4  // reply was not valid SOCKS5

// Human-readable form of a socks5_connect_with_config() result, for logs.
const char *socks5_result_text(int result);

// Protocol Implementations
int socks5_connect_with_config(SOCKET s, int family, const UINT8 *dest_addr, UINT16 dest_port, const PROXY_CONFIG* proxy_config);
int http_connect_with_config(SOCKET s, int family, const UINT8 *dest_addr, UINT16 dest_port, const PROXY_CONFIG* proxy_config);
int socks5_udp_associate_with_config(SOCKET s, struct sockaddr_in *relay_addr, const PROXY_CONFIG* proxy_config);
UDP_ASSOCIATION* establish_udp_associate_with_config(const PROXY_CONFIG* proxy_config);

#endif // NR_PROTOCOL_H