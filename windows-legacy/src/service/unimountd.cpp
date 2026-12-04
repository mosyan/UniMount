// =============================================================================
// UniMount Legacy / Classic Daemon (`unimountd.exe`)
// Windows NT 5.1 (XP SP3) -> Windows 11 (x86 32-bit & x64 64-bit)
// Features:
//   - Windows SCM Service (`SERVICE_ACCEPT_SHUTDOWN` on XP, `PRESHUTDOWN` on Vista+)
//   - Non-blocking HandlerEx stopping cleanly with SCM checkpoints
//   - Hardened WinSock2 local HTTP JSON API (`SO_EXCLUSIVEADDRUSE`, Content-Length
//     looped framing, 1MB cap, Host/Origin/POST/Token checks, worker threads)
// =============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif

#include "../core/json_util.h"
#include "../core/unimount_core.h"

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

static std::atomic<bool> g_stop_server(false);
static std::atomic<int> g_active_workers(0);

#ifdef _WIN32
static SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
static SERVICE_STATUS g_svc_status{};

static void set_svc_state(DWORD state, DWORD wait_hint = 0, DWORD checkpoint = 0) {
    if (!g_svc_handle) return;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWaitHint = wait_hint;
    g_svc_status.dwCheckPoint = checkpoint;
    if (state == SERVICE_RUNNING) {
        g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        if (!unimount::is_nt5_xp()) {
            g_svc_status.dwControlsAccepted |= 0x00000100; // SERVICE_ACCEPT_PRESHUTDOWN
        }
    } else {
        g_svc_status.dwControlsAccepted = 0;
    }
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

static DWORD WINAPI service_ctrl_handler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN || ctrl == 0x0000000F) {
        set_svc_state(SERVICE_STOP_PENDING, 45000, 1);
        g_stop_server.store(true);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static std::string extract_http_header(const std::string& head, const std::string& name_lower) {
    size_t pos = 0;
    while (pos < head.size()) {
        size_t eol = head.find("\r\n", pos);
        std::string line = (eol == std::string::npos) ? head.substr(pos) : head.substr(pos, eol - pos);
        size_t colon = line.find(':');
        if (colon != std::string::npos) {
            std::string k = line.substr(0, colon);
            for (char& c : k) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
            if (k == name_lower) {
                std::string v = line.substr(colon + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.erase(v.begin());
                while (!v.empty() && (v.back() == ' ' || v.back() == '\t')) v.pop_back();
                return v;
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 2;
    }
    return "";
}

static bool is_allowed_host(const std::string& host) {
    if (host.empty()) return true;
    std::string low = host;
    for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return low == "127.0.0.1:19845" || low == "127.0.0.1" ||
           low == "localhost:19845" || low == "localhost";
}

static void handle_client_socket(SOCKET client, const std::string& api_token) {
    struct WorkerGuard {
        SOCKET s;
        ~WorkerGuard() {
            closesocket(s);
            g_active_workers.fetch_sub(1);
        }
    } guard{client};

    DWORD sock_timeout = 5000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&sock_timeout), sizeof(sock_timeout));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sock_timeout), sizeof(sock_timeout));

    constexpr size_t MAX_HDR_BYTES = 16384;
    constexpr size_t MAX_BODY_BYTES = 1024 * 1024; // 1 MB limit

    std::string raw;
    char buf[8192];
    size_t hdr_end = std::string::npos;
    int n = 0;

    while (raw.size() < MAX_HDR_BYTES && (n = recv(client, buf, sizeof(buf), 0)) > 0) {
        raw.append(buf, static_cast<size_t>(n));
        hdr_end = raw.find("\r\n\r\n");
        if (hdr_end != std::string::npos) break;
    }
    if (raw.empty() || hdr_end == std::string::npos) {
        return;
    }

    std::string head = raw.substr(0, hdr_end);
    size_t req_line_end = head.find("\r\n");
    std::string req_line = (req_line_end == std::string::npos) ? head : head.substr(0, req_line_end);

    std::string method, target_path;
    size_t sp1 = req_line.find(' ');
    if (sp1 != std::string::npos) {
        method = req_line.substr(0, sp1);
        size_t sp2 = req_line.find(' ', sp1 + 1);
        target_path = (sp2 == std::string::npos)
                          ? req_line.substr(sp1 + 1)
                          : req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    }

    std::string host = extract_http_header(head, "host");
    std::string origin = extract_http_header(head, "origin");
    std::string token = extract_http_header(head, "x-unimount-token");
    std::string cl_str = extract_http_header(head, "content-length");

    size_t content_length = 0;
    if (!cl_str.empty()) {
        char* endp = nullptr;
        unsigned long long parsed_len = std::strtoull(cl_str.c_str(), &endp, 10);
        if (endp == cl_str.c_str() || parsed_len > MAX_BODY_BYTES) {
            const char* resp_413 =
                "HTTP/1.1 413 Payload Too Large\r\nContent-Type: application/json\r\nContent-Length: 43\r\nConnection: close\r\n\r\n"
                "{\"success\":false,\"message\":\"Body too large\"}";
            send(client, resp_413, static_cast<int>(std::strlen(resp_413)), 0);
            return;
        }
        content_length = static_cast<size_t>(parsed_len);
    }

    size_t body_offset = hdr_end + 4;
    while (raw.size() - body_offset < content_length) {
        int r = recv(client, buf, sizeof(buf), 0);
        if (r <= 0) break;
        raw.append(buf, static_cast<size_t>(r));
        if (raw.size() - body_offset > MAX_BODY_BYTES) break;
    }

    std::string body = (raw.size() > body_offset)
                           ? raw.substr(body_offset, (std::min)(content_length > 0 ? content_length : raw.size() - body_offset, MAX_BODY_BYTES))
                           : "";

    std::string status_line = "HTTP/1.1 200 OK\r\n";
    std::string resp_body = "{}";

    if (!is_allowed_host(host) || !unimount::is_allowed_origin(origin)) {
        status_line = "HTTP/1.1 403 Forbidden\r\n";
        resp_body = "{\"success\":false,\"message\":\"Forbidden Host/Origin\"}";
        unimount::log_msg("WARN", "[SECURITY] Blocked Host/Origin request: host=" + host + " origin=" + origin);
    } else if (method == "OPTIONS") {
        resp_body = "{}";
    } else if (target_path != "/api" && target_path != "/api/") {
        status_line = "HTTP/1.1 404 Not Found\r\n";
        resp_body = "{\"success\":false,\"message\":\"Not Found\"}";
    } else if (!unimount::constant_time_eq(token, api_token)) {
        status_line = "HTTP/1.1 401 Unauthorized\r\n";
        resp_body = "{\"success\":false,\"message\":\"Unauthorized: valid X-UniMount-Token required\"}";
        unimount::log_msg("WARN", "[SECURITY] Rejected /api call with missing or invalid token");
    } else if (method != "POST") {
        status_line = "HTTP/1.1 405 Method Not Allowed\r\n";
        resp_body = "{\"success\":false,\"message\":\"POST required\"}";
    } else {
        std::string action = unimount::json::get_string(body, "action", "status");
        resp_body = unimount::handle_action_json(action, body);
    }

    std::string cors_line = (!origin.empty() && unimount::is_allowed_origin(origin))
                                ? ("Access-Control-Allow-Origin: " + origin + "\r\n")
                                : "";
    std::string http_resp =
        status_line +
        "Content-Type: application/json; charset=utf-8\r\n" +
        cors_line +
        "Access-Control-Allow-Methods: POST, OPTIONS\r\n"
        "Access-Control-Allow-Headers: Content-Type, X-UniMount-Token\r\n"
        "Content-Length: " + std::to_string(resp_body.size()) + "\r\n"
        "Connection: close\r\n\r\n" + resp_body;

    size_t sent = 0;
    while (sent < http_resp.size()) {
        int w = send(client, http_resp.c_str() + sent, static_cast<int>(http_resp.size() - sent), 0);
        if (w <= 0) break;
        sent += static_cast<size_t>(w);
    }
}

static void run_winsock_http_server(bool boot_mount, bool unmount_on_stop) {
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        unimount::log_msg("ERROR", "WSAStartup failed.");
        return;
    }

    SOCKET listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (listen_sock == INVALID_SOCKET) {
        WSACleanup();
        return;
    }

    // Security (CRIT-10): Prevent local loopback port hijacking on 127.0.0.1:19845!
    int excl = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, reinterpret_cast<const char*>(&excl), sizeof(excl));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<u_short>(unimount::API_PORT));

    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, 16) == SOCKET_ERROR) {
        unimount::log_msg("ERROR", "Failed binding local HTTP API exclusively on 127.0.0.1:19845");
        closesocket(listen_sock);
        WSACleanup();
        return;
    }

    std::string api_token = unimount::generate_and_store_api_token();
    unimount::log_msg("INFO", "UniMount Legacy Daemon started on http://127.0.0.1:19845/api (TokenAuth: ON, ExclusiveBind, " +
                                  unimount::get_windows_version_label() + ")");

    if (boot_mount) {
        std::thread([]() {
            Sleep(1500);
            if (!g_stop_server.load()) unimount::mount_all_on_boot();
        }).detach();
    }

    while (!g_stop_server.load()) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(listen_sock, &rfds);
        timeval tv{0, 250000};
        int sel = select(0, &rfds, nullptr, nullptr, &tv);
        if (sel <= 0) continue;

        SOCKET client = accept(listen_sock, nullptr, nullptr);
        if (client == INVALID_SOCKET) continue;

        if (g_active_workers.load() >= 8) {
            const char* busy =
                "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 35\r\nConnection: close\r\n\r\n"
                "{\"success\":false,\"message\":\"Busy\"}";
            send(client, busy, static_cast<int>(std::strlen(busy)), 0);
            closesocket(client);
            continue;
        }
        g_active_workers.fetch_add(1);
        std::thread(handle_client_socket, client, api_token).detach();
    }

    closesocket(listen_sock);

    // Wait briefly for in-flight workers, then perform safe shutdown unmount cleanly off HandlerEx!
    if (unmount_on_stop) {
        set_svc_state(SERVICE_STOP_PENDING, 45000, 2);
        unimount::unmount_all_on_shutdown();
        set_svc_state(SERVICE_STOP_PENDING, 10000, 3);
    }

    for (int i = 0; i < 20 && g_active_workers.load() > 0; ++i) {
        Sleep(100);
    }

    unimount::delete_api_token();
    WSACleanup();
    unimount::log_msg("INFO", "UniMount Legacy Daemon stopped cleanly.");
}

static void WINAPI service_main(DWORD, LPSTR*) {
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_handle = RegisterServiceCtrlHandlerExA(unimount::SERVICE_NAME, service_ctrl_handler, nullptr);
    if (!g_svc_handle) return;

    set_svc_state(SERVICE_RUNNING);
    run_winsock_http_server(true, true);
    set_svc_state(SERVICE_STOPPED);
}

static int install_service() {
    char exe_path[MAX_PATH] = {0};
    GetModuleFileNameA(nullptr, exe_path, MAX_PATH);
    std::string cmd = std::string("\"") + exe_path + "\" --service";

    SC_HANDLE scm = OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        std::cerr << "Run as Administrator to install UniMountService.\n";
        return 1;
    }
    SC_HANDLE svc = CreateServiceA(
        scm, unimount::SERVICE_NAME, "UniMount Privileged Disk & Multi-Boot Guard Service",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        cmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (svc) {
        if (!unimount::is_nt5_xp()) {
            DWORD preshutdown_ms = 60000;
            ChangeServiceConfig2A(svc, 7 /* SERVICE_CONFIG_PRESHUTDOWN_INFO */, &preshutdown_ms);
        }
        StartServiceA(svc, 0, nullptr);
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        std::cout << "UniMountService installed and started.\n";
        return 0;
    }
    CloseServiceHandle(scm);
    std::cerr << "Failed creating UniMountService (may already exist).\n";
    return 1;
}

static int uninstall_service() {
    SC_HANDLE scm = OpenSCManagerA(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 1;
    SC_HANDLE svc = OpenServiceA(scm, unimount::SERVICE_NAME, SERVICE_STOP | DELETE);
    if (svc) {
        SERVICE_STATUS st{};
        ControlService(svc, SERVICE_CONTROL_STOP, &st);
        DeleteService(svc);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    std::cout << "UniMountService removed.\n";
    return 0;
}
#endif

int main(int argc, char** argv) {
    std::string cmd = (argc > 1) ? argv[1] : "--daemon";

    if (cmd == "--version" || cmd == "-v") {
        std::cout << "unimountd v" << unimount::VERSION << " (" << unimount::get_windows_version_label() << ")\n";
        return 0;
    }
    if (cmd == "status") {
        std::cout << unimount::handle_action_json("status", "{}") << "\n";
        return 0;
    }
    if (cmd == "mount-all") {
        std::cout << unimount::handle_action_json("mount_all", "{}") << "\n";
        return 0;
    }
    if (cmd == "unmount-all") {
        std::cout << unimount::handle_action_json("unmount_all", "{}") << "\n";
        return 0;
    }

#ifdef _WIN32
    if (cmd == "--install-service") return install_service();
    if (cmd == "--uninstall-service") return uninstall_service();
    if (cmd == "--service") {
        SERVICE_TABLE_ENTRYA table[] = {
            {const_cast<LPSTR>(unimount::SERVICE_NAME), service_main},
            {nullptr, nullptr}
        };
        if (!StartServiceCtrlDispatcherA(table)) {
            return 1;
        }
        return 0;
    }
    run_winsock_http_server(false, false);
    return 0;
#else
    std::cerr << "unimountd Windows Service requires Windows build.\n";
    return 0;
#endif
}
