#pragma once
// =============================================================================
// Minimal Zero-Dependency JSON Escape & Field Extraction Helpers (C++17)
// Keeps Windows XP SP3 binaries tiny (<400 KB) with zero third-party deps.
// =============================================================================

#include <cstdio>
#include <string>
#include <vector>

namespace unimount {
namespace json {

inline std::string esc(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b";  break;
            case '\f': out += "\\f";  break;
            case '\n': out += "\\n";  break;
            case '\r': out += "\\r";  break;
            case '\t': out += "\\t";  break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

inline std::string quote(const std::string& s) {
    return "\"" + esc(s) + "\"";
}

inline std::string bool_str(bool v) {
    return v ? "true" : "false";
}

/// Extract a top-level or first matching string value for `"key":"value"`
inline std::string get_string(const std::string& raw, const std::string& key,
                              const std::string& def_val = "") {
    std::string needle = "\"" + key + "\"";
    size_t pos = raw.find(needle);
    if (pos == std::string::npos) return def_val;
    pos = raw.find(':', pos + needle.size());
    if (pos == std::string::npos) return def_val;
    ++pos;
    while (pos < raw.size() && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\n')) {
        ++pos;
    }
    if (pos >= raw.size() || raw[pos] != '"') return def_val;
    ++pos;
    std::string out;
    while (pos < raw.size()) {
        char c = raw[pos++];
        if (c == '\\' && pos < raw.size()) {
            char n = raw[pos++];
            switch (n) {
                case '"':  out.push_back('"');  break;
                case '\\': out.push_back('\\'); break;
                case 'n':  out.push_back('\n'); break;
                case 'r':  out.push_back('\r'); break;
                case 't':  out.push_back('\t'); break;
                default:   out.push_back(n);    break;
            }
        } else if (c == '"') {
            break;
        } else {
            out.push_back(c);
        }
    }
    return out;
}

inline bool get_bool(const std::string& raw, const std::string& key, bool def_val = false) {
    std::string needle = "\"" + key + "\"";
    size_t pos = raw.find(needle);
    if (pos == std::string::npos) return def_val;
    pos = raw.find(':', pos + needle.size());
    if (pos == std::string::npos) return def_val;
    ++pos;
    while (pos < raw.size() && (raw[pos] == ' ' || raw[pos] == '\t' || raw[pos] == '\r' || raw[pos] == '\n')) {
        ++pos;
    }
    if (raw.compare(pos, 4, "true") == 0) return true;
    if (raw.compare(pos, 5, "false") == 0) return false;
    return def_val;
}

inline std::string result(bool success, const std::string& message,
                          const std::string& extra_fields = "") {
    std::string out = "{\"success\":" + bool_str(success) + ",\"message\":" + quote(message);
    if (!extra_fields.empty()) {
        out += "," + extra_fields;
    }
    out += "}";
    return out;
}

} // namespace json
} // namespace unimount

