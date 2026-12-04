#pragma once
// =============================================================================
// Zero-Dependency JSON Escape, Quote-Aware Delimiter & Field Helpers (C++17)
// Keeps Windows XP SP3 binaries tiny (<400 KB) with zero third-party deps.
// =============================================================================

#include <cctype>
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

/// Find matching closing delimiter (`}` for `{`, `]` for `[`) skipping JSON strings/escapes.
inline size_t find_matching_delim(const std::string& s, size_t open_pos,
                                  char open_ch, char close_ch) {
    if (open_pos >= s.size() || s[open_pos] != open_ch) return std::string::npos;
    int depth = 0;
    bool in_str = false;
    bool escaped = false;
    for (size_t i = open_pos; i < s.size(); ++i) {
        char c = s[i];
        if (in_str) {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == '"') {
                in_str = false;
            }
            continue;
        }
        if (c == '"') {
            in_str = true;
        } else if (c == open_ch) {
            ++depth;
        } else if (c == close_ch) {
            --depth;
            if (depth == 0) return i;
        }
    }
    return std::string::npos;
}

/// Skip whitespace starting from `pos`.
inline size_t skip_ws(const std::string& s, size_t pos) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t' || s[pos] == '\r' || s[pos] == '\n')) {
        ++pos;
    }
    return pos;
}

/// Find `"key":` outside of JSON string values (only matches key tokens at object property positions).
inline size_t find_key_colon(const std::string& raw, const std::string& key, size_t start = 0) {
    std::string needle = "\"" + key + "\"";
    bool in_str = false;
    bool escaped = false;
    for (size_t i = 0; i < raw.size(); ++i) {
        char c = raw[i];
        if (in_str) {
            if (escaped) escaped = false;
            else if (c == '\\') escaped = true;
            else if (c == '"') in_str = false;
            continue;
        }
        if (c == '"') {
            if (i >= start && raw.compare(i, needle.size(), needle) == 0) {
                size_t after = skip_ws(raw, i + needle.size());
                if (after < raw.size() && raw[after] == ':') {
                    return after;
                }
            }
            in_str = true;
        }
    }
    return std::string::npos;
}

inline std::string get_string(const std::string& raw, const std::string& key,
                              const std::string& def_val = "") {
    size_t colon = find_key_colon(raw, key);
    if (colon == std::string::npos) return def_val;
    size_t pos = skip_ws(raw, colon + 1);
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
    size_t colon = find_key_colon(raw, key);
    if (colon == std::string::npos) return def_val;
    size_t pos = skip_ws(raw, colon + 1);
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
