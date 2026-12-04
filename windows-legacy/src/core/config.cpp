// =============================================================================
// Atomic Config, Audit Logging (2MB Rotation + O(1) 32KB Tail) & Recent Images
// Compatible with Windows XP SP3 (`%ALLUSERSPROFILE%\UniMount`) through Win 11.
// =============================================================================

#include "json_util.h"
#include "unimount_core.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <fstream>
#include <mutex>
#include <sstream>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#include <direct.h>
#else
#include <sys/stat.h>
#endif

namespace unimount {

static std::mutex g_log_mutex;
static std::mutex g_cfg_mutex;

static void ensure_dir(const std::string& path) {
    if (path.empty()) return;
    std::string cur;
    for (size_t i = 0; i < path.size(); ++i) {
        char c = path[i];
        cur.push_back(c);
        if (c == '\\' || c == '/') {
            if (cur.size() > 3) {
#ifdef _WIN32
                _mkdir(cur.c_str());
#else
                mkdir(cur.c_str(), 0755);
#endif
            }
        }
    }
#ifdef _WIN32
    _mkdir(cur.c_str());
#else
    mkdir(cur.c_str(), 0755);
#endif
}

std::string get_data_dir() {
    const char* custom = std::getenv("UNIMOUNT_DATA_DIR");
    if (custom && custom[0] != '\0') {
        ensure_dir(custom);
        return custom;
    }
#ifdef _WIN32
    // ProgramData exists on Vista+; ALLUSERSPROFILE exists on XP SP3 (`C:\Documents and Settings\All Users`)!
    const char* base = std::getenv("ProgramData");
    if (!base || !base[0]) base = std::getenv("ALLUSERSPROFILE");
    if (!base || !base[0]) base = "C:\\UniMountData";
    std::string dir = std::string(base) + "\\UniMount";
#else
    std::string dir = "/tmp/unimount-legacy-dev";
#endif
    ensure_dir(dir);
    return dir;
}

std::string get_log_path() {
    std::string dir = get_data_dir() +
#ifdef _WIN32
                      "\\logs";
#else
                      "/logs";
#endif
    ensure_dir(dir);
    return dir +
#ifdef _WIN32
           "\\unimountd.log";
#else
           "/unimountd.log";
#endif
}

static std::string now_timestamp() {
#ifdef _WIN32
    SYSTEMTIME st{};
    GetLocalTime(&st);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u",
                  static_cast<unsigned>(st.wYear), static_cast<unsigned>(st.wMonth),
                  static_cast<unsigned>(st.wDay), static_cast<unsigned>(st.wHour),
                  static_cast<unsigned>(st.wMinute), static_cast<unsigned>(st.wSecond));
    return buf;
#else
    std::time_t t = std::time(nullptr);
    std::tm tm_val{};
    localtime_r(&t, &tm_val);
    char buf[80];
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d %02d:%02d:%02d",
                  tm_val.tm_year + 1900, tm_val.tm_mon + 1, tm_val.tm_mday,
                  tm_val.tm_hour, tm_val.tm_min, tm_val.tm_sec);
    return buf;
#endif
}

void log_msg(const std::string& level, const std::string& msg) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::string path = get_log_path();
    std::string line = "[" + now_timestamp() + "] [" + level + "] " + msg;

    // 2 MB log rotation (keep last 64 KB)
    std::ifstream check(path, std::ios::binary | std::ios::ate);
    if (check.is_open() && check.tellg() > 2 * 1024 * 1024) {
        std::streamoff sz = check.tellg();
        std::streamoff keep = 65536;
        check.seekg(sz - keep, std::ios::beg);
        std::string chunk(static_cast<size_t>(keep), '\0');
        check.read(&chunk[0], keep);
        check.close();
        size_t nl = chunk.find('\n');
        if (nl != std::string::npos) chunk = chunk.substr(nl + 1);
        std::ofstream trunc(path, std::ios::binary | std::ios::trunc);
        trunc << chunk;
    }

    std::ofstream out(path, std::ios::app);
    if (out.is_open()) {
        out << line << "\n";
    }
}

std::vector<std::string> read_recent_logs(size_t limit) {
    std::lock_guard<std::mutex> lock(g_log_mutex);
    std::vector<std::string> lines;
    std::ifstream f(get_log_path(), std::ios::binary | std::ios::ate);
    if (!f.is_open()) return lines;

    std::streamoff sz = f.tellg();
    std::streamoff start = (sz > 32768) ? (sz - 32768) : 0;
    f.seekg(start, std::ios::beg);
    std::string buf(static_cast<size_t>(sz - start), '\0');
    if (!buf.empty()) f.read(&buf[0], static_cast<std::streamsize>(buf.size()));

    size_t pos = 0;
    if (start > 0) {
        size_t nl = buf.find('\n');
        if (nl != std::string::npos) pos = nl + 1;
    }
    std::istringstream iss(buf.substr(pos));
    std::string l;
    while (std::getline(iss, l)) {
        if (!l.empty() && l.back() == '\r') l.pop_back();
        lines.push_back(l);
    }
    if (lines.size() > limit) {
        lines.erase(lines.begin(), lines.begin() + static_cast<std::ptrdiff_t>(lines.size() - limit));
    }
    return lines;
}

static std::string config_file_path() {
    return get_data_dir() +
#ifdef _WIN32
           "\\config.json";
#else
           "/config.json";
#endif
}

static std::string mounted_images_file_path() {
    return get_data_dir() +
#ifdef _WIN32
           "\\mounted_images.json";
#else
           "/mounted_images.json";
#endif
}

UniMountConfig load_config() {
    std::lock_guard<std::mutex> lock(g_cfg_mutex);
    UniMountConfig cfg;
    std::ifstream f(config_file_path());
    if (!f.is_open()) return cfg;
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string raw = ss.str();

    cfg.global_settings.auto_mount_on_boot = json::get_bool(raw, "auto_mount_on_boot", true);
    cfg.global_settings.safe_unmount_on_shutdown = json::get_bool(raw, "safe_unmount_on_shutdown", true);
    cfg.global_settings.anti_junk = json::get_bool(raw, "anti_windows_junk", true);
    cfg.global_settings.mount_profile = json::get_string(raw, "mount_profile", "normal");

    // Parse recent_images array using quote-aware bracket matching
    size_t rcolon = json::find_key_colon(raw, "recent_images");
    if (rcolon != std::string::npos) {
        size_t arr_start = json::skip_ws(raw, rcolon + 1);
        size_t arr_end = json::find_matching_delim(raw, arr_start, '[', ']');
        if (arr_end != std::string::npos) {
            size_t cur = arr_start + 1;
            while (cur < arr_end) {
                while (cur < arr_end && raw[cur] != '{') ++cur;
                if (cur >= arr_end) break;
                size_t obj_e = json::find_matching_delim(raw, cur, '{', '}');
                if (obj_e == std::string::npos || obj_e > arr_end) break;
                std::string obj = raw.substr(cur, obj_e - cur + 1);
                RecentImage img;
                img.file_path = json::get_string(obj, "file_path");
                img.file_name = json::get_string(obj, "file_name");
                img.format = json::get_string(obj, "format");
                img.pinned = json::get_bool(obj, "pinned", false);
                img.last_mounted_at = json::get_string(obj, "last_mounted_at");
                if (!img.file_path.empty()) cfg.recent_images.push_back(img);
                cur = obj_e + 1;
            }
        }
    }

    // Parse partition_rules map using quote-aware brace matching
    size_t pcolon = json::find_key_colon(raw, "partition_rules");
    if (pcolon != std::string::npos) {
        size_t map_start = json::skip_ws(raw, pcolon + 1);
        size_t map_end = json::find_matching_delim(raw, map_start, '{', '}');
        if (map_end != std::string::npos) {
            size_t cur = map_start + 1;
            while (cur < map_end) {
                while (cur < map_end && raw[cur] != '{') ++cur;
                if (cur >= map_end) break;
                size_t inner_e = json::find_matching_delim(raw, cur, '{', '}');
                if (inner_e == std::string::npos || inner_e > map_end) break;
                std::string entry = raw.substr(cur, inner_e - cur + 1);
                std::string uuid = json::get_string(entry, "gpt_uuid");
                if (!uuid.empty()) {
                    PartitionRule r;
                    r.gpt_uuid = uuid;
                    r.filesystem = json::get_string(entry, "filesystem");
                    r.enabled = json::get_bool(entry, "enabled", true);
                    r.auto_mount_boot = json::get_bool(entry, "auto_mount_boot", true);
                    r.mount_mode = json::get_string(entry, "mount_mode", "rw");
                    r.naming_mode = json::get_string(entry, "naming_mode", "auto_gparted");
                    r.custom_name = json::get_string(entry, "custom_name");
                    r.drive_letter = json::get_string(entry, "drive_letter");
                    r.custom_icon = json::get_string(entry, "custom_icon", "auto");
                    r.ignored = json::get_bool(entry, "ignored", false);
                    r.write_blocker = json::get_bool(entry, "write_blocker", false);
                    r.symlink_path = json::get_string(entry, "symlink_path");
                    r.anti_junk = json::get_bool(entry, "anti_macos_junk", true);
                    cfg.partition_rules[uuid] = r;
                }
                cur = inner_e + 1;
            }
        }
    }

    return cfg;
}

bool save_config(const UniMountConfig& cfg) {
    std::lock_guard<std::mutex> lock(g_cfg_mutex);
    std::ostringstream out;
    out << "{\n"
        << "  \"app_name\": \"UniMount by Mosyans (Classic/Legacy)\",\n"
        << "  \"version\": " << json::quote(VERSION) << ",\n"
        << "  \"global_settings\": {\n"
        << "    \"auto_mount_on_boot\": " << json::bool_str(cfg.global_settings.auto_mount_on_boot) << ",\n"
        << "    \"safe_unmount_on_shutdown\": " << json::bool_str(cfg.global_settings.safe_unmount_on_shutdown) << ",\n"
        << "    \"anti_windows_junk\": " << json::bool_str(cfg.global_settings.anti_junk) << ",\n"
        << "    \"anti_macos_junk\": " << json::bool_str(cfg.global_settings.anti_junk) << ",\n"
        << "    \"mount_profile\": " << json::quote(cfg.global_settings.mount_profile) << "\n"
        << "  },\n"
        << "  \"partition_rules\": {\n";

    size_t idx = 0;
    for (const auto& kv : cfg.partition_rules) {
        const auto& r = kv.second;
        out << "    " << json::quote(kv.first) << ": {"
            << "\"gpt_uuid\":" << json::quote(r.gpt_uuid)
            << ",\"filesystem\":" << json::quote(r.filesystem)
            << ",\"enabled\":" << json::bool_str(r.enabled)
            << ",\"auto_mount_boot\":" << json::bool_str(r.auto_mount_boot)
            << ",\"mount_mode\":" << json::quote(r.mount_mode)
            << ",\"naming_mode\":" << json::quote(r.naming_mode)
            << ",\"custom_name\":" << json::quote(r.custom_name)
            << ",\"drive_letter\":" << json::quote(r.drive_letter)
            << ",\"custom_icon\":" << json::quote(r.custom_icon)
            << ",\"ignored\":" << json::bool_str(r.ignored)
            << ",\"write_blocker\":" << json::bool_str(r.write_blocker)
            << ",\"symlink_path\":" << json::quote(r.symlink_path)
            << ",\"anti_macos_junk\":" << json::bool_str(r.anti_junk)
            << "}";
        if (++idx < cfg.partition_rules.size()) out << ",";
        out << "\n";
    }
    out << "  },\n  \"recent_images\": [\n";
    for (size_t i = 0; i < cfg.recent_images.size(); ++i) {
        const auto& img = cfg.recent_images[i];
        out << "    {\"file_path\":" << json::quote(img.file_path)
            << ",\"file_name\":" << json::quote(img.file_name)
            << ",\"format\":" << json::quote(img.format)
            << ",\"pinned\":" << json::bool_str(img.pinned)
            << ",\"last_mounted_at\":" << json::quote(img.last_mounted_at) << "}";
        if (i + 1 < cfg.recent_images.size()) out << ",";
        out << "\n";
    }
    out << "  ]\n}\n";

    std::string target = config_file_path();
    std::string tmp = target + ".tmp";
    {
        std::ofstream f(tmp, std::ios::binary | std::ios::trunc);
        if (!f.is_open()) return false;
        f << out.str();
    }
#ifdef _WIN32
    if (MoveFileExA(tmp.c_str(), target.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return true;
    }
#endif
    std::remove(target.c_str());
    return std::rename(tmp.c_str(), target.c_str()) == 0;
}

static std::string api_token_file_path() {
    return get_data_dir() +
#ifdef _WIN32
           "\\api.token";
#else
           "/api.token";
#endif
}

std::string generate_and_store_api_token() {
    unsigned char buf[32] = {0};
#ifdef _WIN32
    HCRYPTPROV hProv = 0;
    if (CryptAcquireContextA(&hProv, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        CryptGenRandom(hProv, sizeof(buf), buf);
        CryptReleaseContext(hProv, 0);
    } else {
        std::srand(static_cast<unsigned>(std::time(nullptr)) ^ GetCurrentProcessId());
        for (size_t i = 0; i < sizeof(buf); ++i) buf[i] = static_cast<unsigned char>(std::rand() & 0xFF);
    }
#else
    std::ifstream urand("/dev/urandom", std::ios::binary);
    if (urand.is_open()) {
        urand.read(reinterpret_cast<char*>(buf), sizeof(buf));
    }
#endif
    static const char HEX[] = "0123456789abcdef";
    std::string tok;
    tok.reserve(64);
    for (unsigned char b : buf) {
        tok.push_back(HEX[(b >> 4) & 0xF]);
        tok.push_back(HEX[b & 0xF]);
    }
    std::ofstream f(api_token_file_path(), std::ios::binary | std::ios::trunc);
    if (f.is_open()) f << tok;
    return tok;
}

std::string read_api_token() {
    std::ifstream f(api_token_file_path());
    if (!f.is_open()) return "";
    std::string tok;
    std::getline(f, tok);
    while (!tok.empty() && (tok.back() == '\r' || tok.back() == '\n' || tok.back() == ' ')) tok.pop_back();
    return (tok.size() == 64) ? tok : "";
}

void delete_api_token() {
    std::remove(api_token_file_path().c_str());
}

bool constant_time_eq(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

bool is_allowed_origin(const std::string& origin) {
    if (origin.empty()) return true;
    std::string low = origin;
    std::transform(low.begin(), low.end(), low.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return low == "http://127.0.0.1:19845" ||
           low == "http://localhost:19845" ||
           low == "http://tauri.localhost" ||
           low == "https://tauri.localhost";
}

int run_process_no_shell(const std::string& exe, const std::vector<std::string>& args) {
#ifdef _WIN32
    auto quote_arg = [](const std::string& a) -> std::string {
        if (a.find_first_of(" \t\"") == std::string::npos) return a;
        std::string out = "\"";
        for (char c : a) {
            if (c == '"') out += "\\\"";
            else out.push_back(c);
        }
        out += "\"";
        return out;
    };
    std::string cmdline = quote_arg(exe);
    for (const auto& a : args) {
        cmdline += " ";
        cmdline += quote_arg(a);
    }
    std::vector<char> mutable_cmd(cmdline.begin(), cmdline.end());
    mutable_cmd.push_back('\0');

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    PROCESS_INFORMATION pi{};
    if (!CreateProcessA(nullptr, mutable_cmd.data(), nullptr, nullptr, FALSE,
                        CREATE_NO_WINDOW, nullptr, nullptr, &si, &pi)) {
        return -1;
    }
    WaitForSingleObject(pi.hProcess, 120000);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return static_cast<int>(exit_code);
#else
    (void)exe;
    (void)args;
    return -1;
#endif
}

void record_recent_image(const std::string& file_path, const std::string& fmt) {
    UniMountConfig cfg = load_config();
    bool was_pinned = false;
    for (const auto& i : cfg.recent_images) {
        if (i.file_path == file_path) {
            was_pinned = i.pinned;
            break;
        }
    }
    cfg.recent_images.erase(
        std::remove_if(cfg.recent_images.begin(), cfg.recent_images.end(),
                       [&](const RecentImage& i) { return i.file_path == file_path; }),
        cfg.recent_images.end());

    size_t slash = file_path.find_last_of("/\\");
    std::string fname = (slash == std::string::npos) ? file_path : file_path.substr(slash + 1);
    std::string fmt_u = fmt;
    std::transform(fmt_u.begin(), fmt_u.end(), fmt_u.begin(), [](unsigned char c) {
        return static_cast<char>(std::toupper(c));
    });

    cfg.recent_images.insert(cfg.recent_images.begin(),
                             {file_path, fname, fmt_u, was_pinned, now_timestamp()});

    std::vector<RecentImage> pinned, unpinned;
    for (const auto& i : cfg.recent_images) {
        if (i.pinned) pinned.push_back(i);
        else unpinned.push_back(i);
    }
    size_t max_u = (pinned.size() >= 10) ? 0 : (10 - pinned.size());
    if (unpinned.size() > max_u) unpinned.resize(max_u);
    cfg.recent_images = pinned;
    cfg.recent_images.insert(cfg.recent_images.end(), unpinned.begin(), unpinned.end());
    save_config(cfg);
}

std::vector<MountedImage> load_mounted_images() {
    std::vector<MountedImage> list;
    std::ifstream f(mounted_images_file_path());
    if (!f.is_open()) return list;
    std::ostringstream ss;
    ss << f.rdbuf();
    std::string raw = ss.str();
    size_t cur = 0;
    while (cur < raw.size()) {
        size_t s = raw.find('{', cur);
        if (s == std::string::npos) break;
        size_t e = json::find_matching_delim(raw, s, '{', '}');
        if (e == std::string::npos) break;
        std::string obj = raw.substr(s, e - s + 1);
        MountedImage m;
        m.id = json::get_string(obj, "id");
        m.file_path = json::get_string(obj, "file_path");
        m.file_name = json::get_string(obj, "file_name");
        m.format = json::get_string(obj, "format");
        m.engine = json::get_string(obj, "engine");
        m.mount_point = json::get_string(obj, "mount_point");
        m.dev_node = json::get_string(obj, "dev_node");
        m.staging_dir = json::get_string(obj, "staging_dir");
        m.mode = json::get_string(obj, "mode", "ro");
        m.overlay = json::get_bool(obj, "overlay", false);
        m.overlay_path = json::get_string(obj, "overlay_path");
        m.mounted_at = json::get_string(obj, "mounted_at");
        if (!m.id.empty()) list.push_back(m);
        cur = e + 1;
    }
    return list;
}

void save_mounted_images(const std::vector<MountedImage>& items) {
    std::ostringstream out;
    out << "[\n";
    for (size_t i = 0; i < items.size(); ++i) {
        const auto& m = items[i];
        out << "  {\"id\":" << json::quote(m.id)
            << ",\"file_path\":" << json::quote(m.file_path)
            << ",\"file_name\":" << json::quote(m.file_name)
            << ",\"format\":" << json::quote(m.format)
            << ",\"engine\":" << json::quote(m.engine)
            << ",\"mount_point\":" << json::quote(m.mount_point)
            << ",\"dev_node\":" << json::quote(m.dev_node)
            << ",\"staging_dir\":" << json::quote(m.staging_dir)
            << ",\"mode\":" << json::quote(m.mode)
            << ",\"overlay\":" << json::bool_str(m.overlay)
            << ",\"overlay_path\":" << json::quote(m.overlay_path)
            << ",\"mounted_at\":" << json::quote(m.mounted_at) << "}";
        if (i + 1 < items.size()) out << ",";
        out << "\n";
    }
    out << "]\n";
    std::ofstream f(mounted_images_file_path(), std::ios::binary | std::ios::trunc);
    if (f.is_open()) f << out.str();
}

} // namespace unimount
