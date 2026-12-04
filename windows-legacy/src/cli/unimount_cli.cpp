// =============================================================================
// UniMount Legacy / Classic Official CLI (`unimount.exe`)
// Runs natively from Windows XP SP3 (32-bit/64-bit) through Windows 11.
// 100% command & exit-code parity (`0`-`5`, `--json`, `--quiet`).
// =============================================================================

#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0501
#endif

#include "../core/json_util.h"
#include "../core/unimount_core.h"

#include <algorithm>
#include <cstdio>
#include <iostream>
#include <string>
#include <vector>

#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#pragma comment(lib, "ws2_32.lib")
#endif

constexpr int EXIT_OK = 0;
constexpr int EXIT_ERROR = 1;
constexpr int EXIT_INVALID_ARGS = 2;
constexpr int EXIT_LOCKED = 3;
constexpr int EXIT_WRITE_BLOCKED = 4;
constexpr int EXIT_MISSING_ENG = 5;

static std::string call_api(const std::string& action, const std::string& payload) {
#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s != INVALID_SOCKET) {
            DWORD timeout = 5000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(static_cast<u_short>(unimount::API_PORT));
            if (connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0) {
                std::string body = payload.empty() || payload == "{}"
                                       ? ("{\"action\":" + unimount::json::quote(action) + "}")
                                       : ("{\"action\":" + unimount::json::quote(action) + "," + payload.substr(1));
                std::string tok = unimount::read_api_token();
                std::string tok_hdr = tok.empty() ? "" : ("X-UniMount-Token: " + tok + "\r\n");
                std::string req =
                    "POST /api HTTP/1.1\r\n"
                    "Host: 127.0.0.1\r\n"
                    "Content-Type: application/json\r\n" +
                    tok_hdr +
                    "Content-Length: " + std::to_string(body.size()) + "\r\n"
                    "Connection: close\r\n\r\n" + body;
                send(s, req.c_str(), static_cast<int>(req.size()), 0);
                std::string resp;
                char buf[4096];
                int n;
                while ((n = recv(s, buf, sizeof(buf), 0)) > 0) {
                    resp.append(buf, static_cast<size_t>(n));
                }
                closesocket(s);
                WSACleanup();
                size_t bp = resp.find("\r\n\r\n");
                if (bp != std::string::npos) return resp.substr(bp + 4);
            } else {
                closesocket(s);
            }
        }
        WSACleanup();
    }
#endif
    return unimount::handle_action_json(action, payload);
}

static int emit(const std::string& res, bool json_mode, bool quiet) {
    bool ok = unimount::json::get_bool(res, "success", false);
    if (json_mode) {
        std::cout << res << "\n";
    } else if (!quiet) {
        std::string msg = unimount::json::get_string(res, "message", ok ? "Done." : "Failed.");
        std::cout << (ok ? "[OK] " : "[ERR] ") << msg << "\n";
    }
    if (ok) return EXIT_OK;
    if (unimount::json::get_bool(res, "write_blocked", false)) return EXIT_WRITE_BLOCKED;
    if (!unimount::json::get_string(res, "missing_driver").empty()) return EXIT_MISSING_ENG;
    return EXIT_ERROR;
}

static void print_help() {
    std::cout
        << "UniMount Classic/Legacy CLI v" << unimount::VERSION
        << " (" << unimount::get_windows_version_label() << ")\n"
        << "Created by Mochamad Syaiful Anwar (https://mosyans.web.id)\n\n"
        << "USAGE:\n  unimount <command> [args] [--json] [--quiet]\n\n"
        << "COMMANDS:\n"
        << "  ls | list                 List partitions & mount status\n"
        << "  status                    Show daemon, engines, and partitions summary\n"
        << "  mount <id> [--rw|--ro]    Mount partition\n"
        << "  unmount <id> [--force]    Safe unmount partition\n"
        << "  mount-all | unmount-all   Mount or safely unmount all non-OS partitions\n"
        << "  write-blocker <id> on|off Toggle Forensic 0-Bit Read-Only Write-Blocker\n"
        << "  doctor [id] | repair <id> System diagnostics or partition health/repair\n"
        << "  image mount|unmount|inspect|ls <file>\n"
        << "  bench <id>                Quick I/O Speed Benchmark\n"
        << "  profile [normal|forensic|minimalist]\n"
        << "  debug-bundle | logs | engines | about | version | help\n";
}

int main(int argc, char** argv) {
    bool json_mode = false;
    bool quiet = false;
    std::vector<std::string> args;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json_mode = true;
        else if (a == "--quiet" || a == "-q") quiet = true;
        else if (a == "--no-color") {}
        else args.push_back(a);
    }

    std::string cmd = args.empty() ? "help" : args[0];

    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        print_help();
        return EXIT_OK;
    }
    if (cmd == "version" || cmd == "--version" || cmd == "-v") {
        if (json_mode) {
            std::cout << "{\"name\":\"unimount\",\"version\":" << unimount::json::quote(unimount::VERSION)
                      << ",\"platform\":\"windows\",\"edition\":\"legacy_classic\"}\n";
        } else {
            std::cout << "unimount v" << unimount::VERSION << " (Windows Classic/Legacy XP SP3+)\n";
        }
        return EXIT_OK;
    }
    if (cmd == "about") {
        if (json_mode) {
            std::cout << "{\"name\":\"UniMount\",\"version\":" << unimount::json::quote(unimount::VERSION)
                      << ",\"author\":\"Mochamad Syaiful Anwar\",\"edition\":\"legacy_classic\"}\n";
        } else {
            std::cout << "UniMount Classic v" << unimount::VERSION
                      << " — Windows XP SP3 -> Windows 11 (x86/x64, Strict Non-WSL)\n"
                      << "Created by Mochamad Syaiful Anwar (https://mosyans.web.id)\n";
        }
        return EXIT_OK;
    }
    if (cmd == "status") {
        std::cout << call_api("status", "{}") << "\n";
        return EXIT_OK;
    }
    if (cmd == "ls" || cmd == "list") {
        if (json_mode) {
            std::cout << call_api("status", "{}") << "\n";
            return EXIT_OK;
        }
        auto parts = unimount::scan_partitions(false);
        std::printf("%-10s %-18s %-8s %-12s %-10s %s\n",
                    "DISK", "NAME", "FS", "STATUS", "W-BLOCKER", "MOUNTPOINT");
        std::printf("------------------------------------------------------------------------\n");
        for (const auto& p : parts) {
            const char* st = p.mounted ? (p.read_write ? "Mounted R/W" : "Mounted R/O") : "Unmounted";
            const char* wb = p.rule.write_blocker ? "STRICT R/O" : "off";
            std::printf("%-10s %-18s %-8s %-12s %-10s %s\n",
                        p.bsd_name.c_str(), p.resolved_name.c_str(), p.filesystem.c_str(),
                        st, wb, p.mounted ? p.mount_point.c_str() : "-");
        }
        return EXIT_OK;
    }
    if (cmd == "mount") {
        if (args.size() < 2) { std::cerr << "Usage: unimount mount <id> [--rw|--ro]\n"; return EXIT_INVALID_ARGS; }
        std::string mode = "rw";
        for (const auto& a : args) if (a == "--ro") mode = "ro";
        return emit(call_api("mount", "{\"id\":" + unimount::json::quote(args[1]) + ",\"mode\":" + unimount::json::quote(mode) + "}"), json_mode, quiet);
    }
    if (cmd == "unmount" || cmd == "eject") {
        if (args.size() < 2) { std::cerr << "Usage: unimount unmount <id> [--force]\n"; return EXIT_INVALID_ARGS; }
        bool force = std::find(args.begin(), args.end(), "--force") != args.end();
        return emit(call_api("unmount", "{\"id\":" + unimount::json::quote(args[1]) + ",\"force\":" + unimount::json::bool_str(force) + "}"), json_mode, quiet);
    }
    if (cmd == "mount-all") return emit(call_api("mount_all", "{}"), json_mode, quiet);
    if (cmd == "unmount-all") return emit(call_api("unmount_all", "{}"), json_mode, quiet);
    if (cmd == "write-blocker") {
        if (args.size() < 3) { std::cerr << "Usage: unimount write-blocker <id> <on|off>\n"; return EXIT_INVALID_ARGS; }
        bool en = (args[2] == "on" || args[2] == "true");
        return emit(call_api("toggle_write_blocker", "{\"id\":" + unimount::json::quote(args[1]) + ",\"enabled\":" + unimount::json::bool_str(en) + "}"), json_mode, quiet);
    }
    if (cmd == "doctor" || cmd == "health") {
        if (args.size() >= 2) {
            std::cout << call_api("health", "{\"id\":" + unimount::json::quote(args[1]) + "}") << "\n";
        } else {
            std::cout << unimount::detect_engines_json() << "\n";
        }
        return EXIT_OK;
    }
    if (cmd == "repair") {
        if (args.size() < 2) { std::cerr << "Usage: unimount repair <id>\n"; return EXIT_INVALID_ARGS; }
        return emit(call_api("repair", "{\"id\":" + unimount::json::quote(args[1]) + "}"), json_mode, quiet);
    }
    if (cmd == "bench" || cmd == "benchmark") {
        if (args.size() < 2) { std::cerr << "Usage: unimount bench <id>\n"; return EXIT_INVALID_ARGS; }
        return emit(call_api("benchmark_partition", "{\"id\":" + unimount::json::quote(args[1]) + "}"), json_mode, quiet);
    }
    if (cmd == "profile") {
        if (args.size() < 2) {
            std::cout << unimount::load_config().global_settings.mount_profile << "\n";
            return EXIT_OK;
        }
        return emit(call_api("set_mount_profile", "{\"profile\":" + unimount::json::quote(args[1]) + "}"), json_mode, quiet);
    }
    if (cmd == "image") {
        std::string sub = (args.size() >= 2) ? args[1] : "ls";
        if (sub == "inspect" && args.size() >= 3) {
            std::string res = call_api("inspect_image", "{\"file_path\":" + unimount::json::quote(args[2]) + "}");
            std::cout << (json_mode ? res : unimount::json::get_string(res, "report", res)) << "\n";
            return unimount::json::get_bool(res, "success", false) ? EXIT_OK : EXIT_ERROR;
        }
        if (sub == "mount" && args.size() >= 3) {
            std::string mode = (std::find(args.begin(), args.end(), "--rw") != args.end()) ? "rw" : "ro";
            return emit(call_api("mount_image", "{\"file_path\":" + unimount::json::quote(args[2]) + ",\"mode\":" + unimount::json::quote(mode) + "}"), json_mode, quiet);
        }
        if (sub == "unmount" && args.size() >= 3) {
            return emit(call_api("unmount_image", "{\"id\":" + unimount::json::quote(args[2]) + "}"), json_mode, quiet);
        }
        if (sub == "ls") {
            for (const auto& m : unimount::load_mounted_images()) {
                std::cout << m.id << "  " << m.file_name << "  [" << m.format << "]  " << m.mount_point << "\n";
            }
            return EXIT_OK;
        }
        std::cerr << "Usage: unimount image <mount|unmount|inspect|ls> [file]\n";
        return EXIT_INVALID_ARGS;
    }
    if (cmd == "debug-bundle") return emit(call_api("export_debug_bundle", "{}"), json_mode, quiet);
    if (cmd == "logs") {
        for (const auto& l : unimount::read_recent_logs(60)) std::cout << l << "\n";
        return EXIT_OK;
    }
    if (cmd == "engines") {
        std::cout << unimount::detect_engines_json() << "\n";
        return EXIT_OK;
    }

    std::cerr << "Unknown command '" << cmd << "'. Run 'unimount help' for usage.\n";
    return EXIT_INVALID_ARGS;
}

