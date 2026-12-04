#pragma once
// =============================================================================
// Shared WinSock2 HTTP IPC Client for UniMount Legacy CLI & GUI
// Distinguishes HTTP 401/403/500 daemon rejections from connection-refused.
// =============================================================================

#include "json_util.h"
#include "unimount_core.h"

#include <cstdlib>
#include <string>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#endif

namespace unimount {
namespace ipc {

inline std::string call_daemon_or_local(const std::string& action, const std::string& payload) {
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            DWORD timeout = 8000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));

            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(static_cast<u_short>(unimount::API_PORT));

            if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                std::string body = (payload.empty() || payload == "{}")
                                       ? ("{\"action\":" + json::quote(action) + "}")
                                       : ("{\"action\":" + json::quote(action) + "," + payload.substr(1));
                std::string tok = read_api_token();
                std::string tok_hdr = tok.empty() ? "" : ("X-UniMount-Token: " + tok + "\r\n");
                std::string req =
                    "POST /api HTTP/1.1\r\n"
                    "Host: 127.0.0.1:19845\r\n"
                    "Content-Type: application/json\r\n" +
                    tok_hdr +
                    "Content-Length: " + std::to_string(body.size()) + "\r\n"
                    "Connection: close\r\n\r\n" + body;

                size_t sent_total = 0;
                bool send_ok = true;
                while (sent_total < req.size()) {
                    int w = send(s, req.c_str() + sent_total, static_cast<int>(req.size() - sent_total), 0);
                    if (w <= 0) { send_ok = false; break; }
                    sent_total += static_cast<size_t>(w);
                }

                std::string resp;
                if (send_ok) {
                    char buf[8192];
                    int n = 0;
                    size_t hdr_end = std::string::npos;
                    size_t expected_len = 0;
                    bool has_cl = false;
                    while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
                        resp.append(buf, static_cast<size_t>(n));
                        if (hdr_end == std::string::npos) {
                            hdr_end = resp.find("\r\n\r\n");
                            if (hdr_end != std::string::npos) {
                                std::string head = resp.substr(0, hdr_end);
                                for (char& c : head) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                                size_t cl_pos = head.find("content-length:");
                                if (cl_pos != std::string::npos) {
                                    expected_len = static_cast<size_t>(std::strtoull(head.c_str() + cl_pos + 15, nullptr, 10));
                                    has_cl = true;
                                }
                            }
                        }
                        if (has_cl && hdr_end != std::string::npos && resp.size() >= hdr_end + 4 + expected_len) {
                            break;
                        }
                    }
                }

                closesocket(s);
                WSACleanup();

                size_t bp = resp.find("\r\n\r\n");
                if (bp != std::string::npos) {
                    std::string body_out = resp.substr(bp + 4);
                    // Always return daemon's response (including 401/403/500 errors) — never hide auth failure!
                    if (!body_out.empty()) return body_out;
                }
                return json::result(false, "UniMountService returned an empty HTTP response.");
            }
            closesocket(s);
        }
        WSACleanup();
    }
#endif
    // Daemon offline/unreachable -> fall back cleanly to in-process core dispatcher
    return unimount::handle_action_json(action, payload);
}

} // namespace ipc
} // namespace unimount
