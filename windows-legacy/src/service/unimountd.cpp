// =============================================================================
// UniMount Legacy / Classic Daemon (`unimountd.exe`)
// Windows NT 5.1 (XP SP3) -> Windows 11 (x86 32-bit & x64 64-bit)
// Features:
//   - Windows SCM Service (`SERVICE_ACCEPT_SHUTDOWN` on XP, `PRESHUTDOWN` on Vista+)
//   - WinSock2 local HTTP JSON API on `http://127.0.0.1:19845/api`
//   - Boot Auto-Mount & Safe Shutdown Unmount Guard
// =============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif

#include "../core/json_util.h"
#include "../core/unimount_core.h"

#include <atomic>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <thread>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

static std::atomic<bool> g_stop_server(false);

#ifdef _WIN32
static SERVICE_STATUS_HANDLE g_svc_handle = nullptr;
static SERVICE_STATUS g_svc_status{};

static void set_svc_state(DWORD state, DWORD wait_hint = 0) {
    if (!g_svc_handle) return;
    g_svc_status.dwCurrentState = state;
    g_svc_status.dwWaitHint = wait_hint;
    if (state == SERVICE_RUNNING) {
        // SERVICE_ACCEPT_PRESHUTDOWN (0x100) is accepted on Vista+; XP accepts STOP | SHUTDOWN
        OSVERSIONINFOA vi{};
        vi.dwOSVersionInfoSize = sizeof(vi);
#pragma warning(push)
#pragma warning(disable : 4996)
        GetVersionExA(&vi);
#pragma warning(pop)
        g_svc_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
        if (vi.dwMajorVersion >= 6) {
            g_svc_status.dwControlsAccepted |= 0x00000100; // SERVICE_ACCEPT_PRESHUTDOWN
        }
    } else {
        g_svc_status.dwControlsAccepted = 0;
    }
    SetServiceStatus(g_svc_handle, &g_svc_status);
}

static DWORD WINAPI service_ctrl_handler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    if (ctrl == SERVICE_CONTROL_STOP || ctrl == SERVICE_CONTROL_SHUTDOWN || ctrl == 0x0000000F) {
        set_svc_state(SERVICE_STOP_PENDING, 45000);
        unimount::unmount_all_on_shutdown();
        g_stop_server.store(true);
        return NO_ERROR;
    }
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static std::string extract_http_header(const std::string& req, const std::string& name_lower) {
    size_t hdr_end = req.find("\r\n\r\n");
    std::string head = (hdr_end != std::string::npos) ? req.substr(0, hdr_end) : req;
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
                return v;
            }
        }
        if (eol == std::string::npos) break;
        pos = eol + 2;
    }
    return "";
}

static void run_winsock_http_server(bool boot_mount) {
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

    int opt = 1;
    setsockopt(listen_sock, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&opt), sizeof(opt));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons(static_cast<u_short>(unimount::API_PORT));

    if (bind(listen_sock, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == SOCKET_ERROR ||
        listen(listen_sock, 16) == SOCKET_ERROR) {
        unimount::log_msg("ERROR", "Failed binding local HTTP API on 127.0.0.1:19845");
        closesocket(listen_sock);
        WSACleanup();
        return;
    }

    std::string api_token = unimount::generate_and_store_api_token();
    unimount::log_msg("INFO", "UniMount Legacy Daemon started on http://127.0.0.1:19845/api (TokenAuth: ON, " +
                                  unimount::get_windows_version_label() + ")");

    if (boot_mount) {
        std::thread([]() {
            Sleep(2000);
            unimount::mount_all_on_boot();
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

        // Prevent slowloris local DoS by capping socket receive/send timeouts to 3s
        DWORD sock_timeout = 3000;
        setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&sock_timeout), sizeof(sock_timeout));
        setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&sock_timeout), sizeof(sock_timeout));

        char buf[32768];
        int n = recv(client, buf, sizeof(buf) - 1, 0);
        if (n > 0) {
            buf[n] = '\0';
            std::string req(buf, static_cast<size_t>(n));
            std::string origin = extract_http_header(req, "origin");
            std::string token = extract_http_header(req, "x-unimount-token");

            std::string status_line = "HTTP/1.1 200 OK\r\n";
            std::string resp_body = "{}";
            if (!unimount::is_allowed_origin(origin)) {
                status_line = "HTTP/1.1 403 Forbidden\r\n";
                resp_body = "{\"success\":false,\"message\":\"Forbidden Origin\"}";
                unimount::log_msg("WARN", "[SECURITY] Blocked cross-origin request from: " + origin);
            } else if (req.rfind("OPTIONS ", 0) == 0) {
                resp_body = "{}";
            } else if (!unimount::constant_time_eq(token, api_token)) {
                status_line = "HTTP/1.1 401 Unauthorized\r\n";
                resp_body = "{\"success\":false,\"message\":\"Unauthorized: valid X-UniMount-Token required\"}";
                unimount::log_msg("WARN", "[SECURITY] Rejected /api call with missing or invalid token");
            } else {
                size_t body_pos = req.find("\r\n\r\n");
                std::string body = (body_pos != std::string::npos) ? req.substr(body_pos + 4) : "";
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
                "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
                "Access-Control-Allow-Headers: Content-Type, X-UniMount-Token\r\n"
                "Content-Length: " + std::to_string(resp_body.size()) + "\r\n"
                "Connection: close\r\n\r\n" + resp_body;
            send(client, http_resp.c_str(), static_cast<int>(http_resp.size()), 0);
        }
        closesocket(client);
    }

    closesocket(listen_sock);
    WSACleanup();
    unimount::log_msg("INFO", "UniMount Legacy Daemon stopped cleanly.");
}

static void WINAPI service_main(DWORD, LPSTR*) {
    g_svc_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svc_handle = RegisterServiceCtrlHandlerExA(unimount::SERVICE_NAME, service_ctrl_handler, nullptr);
    if (!g_svc_handle) return;

    set_svc_state(SERVICE_RUNNING);
    run_winsock_http_server(true);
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
    run_winsock_http_server(false);
    return 0;
#else
    std::cerr << "unimountd Windows Service requires Windows build.\n";
    return 0;
#endif
}

