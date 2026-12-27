#pragma once
// SandboxServer.hpp
// Dynamic Endpoint Router, Gzip/Zlib Request Decoder, Crash-Safe UTF-8 / Binary
// Traffic Logger (traffic_capture.jsonl), DLS27 v27.040 Real Endpoints, and
// In-Process Loopback HTTP Microservice (cpp-httplib).

#include "SandboxDatabase.hpp"
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <zlib.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <exception>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

namespace sandbox::server {

using json = nlohmann::json;

struct HttpRequestContext {
    std::string transport; // "NSURLProtocol" or "LoopbackSocket"
    std::string method;
    std::string host;
    std::string raw_path;
    std::string query;
    std::map<std::string, std::string> headers;
    std::string body;
};

struct HttpResponsePacket {
    int status_code{200};
    std::string content_type{"application/json; charset=utf-8"};
    std::string body;
    bool matched_route{true};
};

namespace codec {

inline std::string ToLowerCopy(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s;
}

inline bool IsValidUtf8(const std::string& s) {
    const unsigned char* bytes = reinterpret_cast<const unsigned char*>(s.data());
    const size_t len = s.size();
    size_t i = 0;
    while (i < len) {
        unsigned char c = bytes[i];
        if (c <= 0x7F) {
            ++i;
            continue;
        }
        size_t extra = 0;
        uint32_t cp = 0;
        if ((c & 0xE0) == 0xC0) {
            extra = 1;
            cp = c & 0x1F;
            if (cp < 0x02) return false; // Overlong 2-byte
        } else if ((c & 0xF0) == 0xE0) {
            extra = 2;
            cp = c & 0x0F;
        } else if ((c & 0xF8) == 0xF0) {
            extra = 3;
            cp = c & 0x07;
        } else {
            return false;
        }
        if (i + extra >= len) return false;
        for (size_t j = 1; j <= extra; ++j) {
            unsigned char cont = bytes[i + j];
            if ((cont & 0xC0) != 0x80) return false;
            cp = (cp << 6) | (cont & 0x3F);
        }
        if (extra == 2 && cp < 0x0800) return false;
        if (extra == 3 && (cp < 0x10000 || cp > 0x10FFFF)) return false;
        if (cp >= 0xD800 && cp <= 0xDFFF) return false; // UTF-16 surrogates invalid in UTF-8
        i += 1 + extra;
    }
    return true;
}

inline std::string SanitizeUtf8(const std::string& s) {
    if (IsValidUtf8(s)) return s;
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if (c >= 0x20 && c <= 0x7E) {
            out.push_back(static_cast<char>(c));
        } else if (c == '\n' || c == '\r' || c == '\t') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('?');
        }
    }
    return out;
}

inline std::string Base64Encode(const std::string& data) {
    static constexpr char kTbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    uint32_t val = 0;
    int valb = -6;
    for (unsigned char c : data) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kTbl[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(kTbl[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4 != 0) out.push_back('=');
    return out;
}

inline std::string HexPreview(const std::string& data, size_t max_bytes = 128) {
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t limit = std::min(data.size(), max_bytes);
    std::string out;
    out.reserve(limit * 3);
    for (size_t i = 0; i < limit; ++i) {
        unsigned char b = static_cast<unsigned char>(data[i]);
        if (i > 0) out.push_back(' ');
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    if (data.size() > max_bytes) {
        out += " ...";
    }
    return out;
}

inline bool InflateWithWindowBits(const std::string& compressed,
                                  int window_bits,
                                  std::string& out_plain) {
    if (compressed.empty()) return false;
    z_stream zs{};
    if (inflateInit2(&zs, window_bits) != Z_OK) {
        return false;
    }

    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(compressed.data()));
    zs.avail_in = static_cast<uInt>(compressed.size());

    static constexpr size_t kMaxDecompressedBytes = 2 * 1024 * 1024;
    char chunk[16384];
    int ret = Z_OK;
    out_plain.clear();

    do {
        zs.next_out = reinterpret_cast<Bytef*>(chunk);
        zs.avail_out = static_cast<uInt>(sizeof(chunk));
        ret = inflate(&zs, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) {
            inflateEnd(&zs);
            out_plain.clear();
            return false;
        }
        size_t have = sizeof(chunk) - zs.avail_out;
        if (out_plain.size() + have > kMaxDecompressedBytes) {
            inflateEnd(&zs);
            out_plain.clear();
            return false;
        }
        out_plain.append(chunk, have);
    } while (ret != Z_STREAM_END);

    inflateEnd(&zs);
    return true;
}

inline std::string FindHeaderCaseInsensitive(const std::map<std::string, std::string>& headers,
                                             const std::string& target_lower) {
    for (const auto& kv : headers) {
        if (ToLowerCopy(kv.first) == target_lower) {
            return kv.second;
        }
    }
    return "";
}

inline bool DecodeCompressedBody(const std::string& raw_body,
                                 const std::map<std::string, std::string>& headers,
                                 std::string& out_decoded,
                                 std::string& out_encoding_tag) {
    out_encoding_tag = "identity";
    if (raw_body.size() < 2) {
        out_decoded = raw_body;
        return false;
    }

    const unsigned char b0 = static_cast<unsigned char>(raw_body[0]);
    const unsigned char b1 = static_cast<unsigned char>(raw_body[1]);
    const std::string ce = ToLowerCopy(FindHeaderCaseInsensitive(headers, "content-encoding"));

    const bool looks_gzip = (b0 == 0x1F && b1 == 0x8B);
    const bool looks_zlib = (b0 == 0x78 && (b1 == 0x9C || b1 == 0x01 || b1 == 0xDA || b1 == 0x5E));
    const bool header_gzip = (ce.find("gzip") != std::string::npos);
    const bool header_deflate = (ce.find("deflate") != std::string::npos);

    if (looks_gzip || header_gzip) {
        if (InflateWithWindowBits(raw_body, 15 + 32, out_decoded)) {
            out_encoding_tag = "gzip";
            return true;
        }
    }
    if (looks_zlib || header_deflate) {
        if (InflateWithWindowBits(raw_body, 15 + 32, out_decoded)) {
            out_encoding_tag = "zlib";
            return true;
        }
        if (InflateWithWindowBits(raw_body, -15, out_decoded)) {
            out_encoding_tag = "deflate_raw";
            return true;
        }
    }

    out_decoded = raw_body;
    return false;
}

inline std::string UrlDecode(const std::string& in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+' ) {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size() &&
                   std::isxdigit(static_cast<unsigned char>(in[i + 1])) &&
                   std::isxdigit(static_cast<unsigned char>(in[i + 2]))) {
            unsigned int val = 0;
            std::sscanf(in.substr(i + 1, 2).c_str(), "%x", &val);
            out.push_back(static_cast<char>(val & 0xFF));
            i += 2;
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

inline json ParseRequestBodyToJson(const std::string& decoded_body,
                                   const std::map<std::string, std::string>& headers) {
    if (decoded_body.empty() || !IsValidUtf8(decoded_body)) {
        return json::object();
    }

    json parsed = json::parse(decoded_body, nullptr, false);
    if (!parsed.is_discarded() && parsed.is_object()) {
        return parsed;
    }

    // Fallback: parse application/x-www-form-urlencoded key=value pairs
    std::string ct = ToLowerCopy(FindHeaderCaseInsensitive(headers, "content-type"));
    if (ct.find("form-urlencoded") != std::string::npos || decoded_body.find('=') != std::string::npos) {
        json form_obj = json::object();
        std::istringstream iss(decoded_body);
        std::string pair;
        while (std::getline(iss, pair, '&')) {
            auto eq = pair.find('=');
            if (eq != std::string::npos && eq > 0) {
                std::string k = SanitizeUtf8(UrlDecode(pair.substr(0, eq)));
                std::string v = SanitizeUtf8(UrlDecode(pair.substr(eq + 1)));
                if (v.size() >= 2 && v.front() == '{' && v.back() == '}') {
                    json sub = json::parse(v, nullptr, false);
                    form_obj[k] = sub.is_discarded() ? json(v) : sub;
                } else {
                    form_obj[k] = v;
                }
            }
        }
        if (!form_obj.empty()) return form_obj;
    }

    return json::object();
}

} // namespace codec

class SandboxConfigManager {
public:
    struct CustomStaticMatch {
        bool found{false};
        int status_code{200};
        std::string content_type{"application/json; charset=utf-8"};
        std::string body;
    };

    static SandboxConfigManager& Instance() {
        static SandboxConfigManager s_cfg;
        return s_cfg;
    }

    void InitializeFilesAndLoad(const std::string& sandbox_dir, const std::string& bundle_presets_dir) {
        {
            std::lock_guard<std::mutex> lk(mtx_);
            sandbox_dir_        = sandbox_dir;
            config_path_        = sandbox_dir + "/sandbox_config.json";
            custom_preset_path_ = sandbox_dir + "/presets/custom_career_preset.json";
        }

        EnsureFileSeeded(config_path_,
                         bundle_presets_dir.empty() ? "" : (bundle_presets_dir + "/sandbox_config.json"),
                         DefaultSandboxConfigJson());
        EnsureFileSeeded(custom_preset_path_,
                         bundle_presets_dir.empty() ? "" : (bundle_presets_dir + "/custom_career_preset.json"),
                         DefaultCareerPresetJson());

        std::string summary;
        ReloadConfig(summary);
    }

    bool ReloadConfig(std::string& out_summary) {
        std::lock_guard<std::mutex> lk(mtx_);
        std::ifstream ifs(config_path_, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) {
            out_summary = "Config file missing, using defaults";
            ApplyParsedConfigLocked(json::parse(DefaultSandboxConfigJson(), nullptr, false));
            return false;
        }
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json parsed = json::parse(oss.str(), nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object()) {
            out_summary = "Invalid JSON in sandbox_config.json, keeping previous rules";
            return false;
        }
        ApplyParsedConfigLocked(parsed);
        out_summary = "Loaded " + std::to_string(target_domains_.size()) + " hosts, " +
                      std::to_string(path_scoped_domains_.size()) + " scoped hosts, " +
                      std::to_string(route_aliases_.size()) + " aliases";
        return true;
    }

    std::string GetCustomPresetPath() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return custom_preset_path_;
    }

    std::string GetBeaconIP() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return beacon_ip_;
    }

    // DNS/Socket level hook decision: never hijack mixed CDN hosts like dls7.cf.cdn.ftpub.net
    // at DNS layer so static playerphotos/*.webp requests can pass straight through!
    bool ShouldInterceptDnsHost(const std::string& raw_host) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty()) return false;

        std::lock_guard<std::mutex> lk(mtx_);
        if (!sandbox_enabled_) return false;
        if (IsLocalhostOrBeaconLocked(host)) return false;

        for (const auto& bp : bypass_domains_) {
            if (DomainMatches(host, bp)) return false;
        }
        for (const auto& kv : path_scoped_domains_) {
            if (DomainMatches(host, kv.first)) return false;
        }
        for (const auto& td : target_domains_) {
            if (DomainMatches(host, td)) return true;
        }
        return intercept_all_non_apple_;
    }

    // URLProtocol level decision: exact host + path filtering
    bool ShouldInterceptRequest(const std::string& raw_host, const std::string& raw_path) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty()) return false;
        std::string path = NormalizePath(raw_path);
        std::string lower_path = codec::ToLowerCopy(path);

        // Hard safety guard: never return JSON to static images/HTML/binary asset packs
        if (IsStaticMediaPath(lower_path)) {
            return false;
        }

        std::lock_guard<std::mutex> lk(mtx_);
        if (!sandbox_enabled_) return false;
        if (IsLocalhostOrBeaconLocked(host)) return false;

        for (const auto& bp : bypass_domains_) {
            if (DomainMatches(host, bp)) return false;
        }

        // Check path-scoped hosts (e.g. dls7.cf.cdn.ftpub.net -> ONLY /dls7/DeviceOnlineCheck.txt)
        for (const auto& kv : path_scoped_domains_) {
            if (DomainMatches(host, kv.first)) {
                for (const auto& prefix : kv.second) {
                    if (PathMatchesRule(path, prefix)) {
                        return true;
                    }
                }
                return false;
            }
        }

        for (const auto& td : target_domains_) {
            if (DomainMatches(host, td)) return true;
        }
        return intercept_all_non_apple_;
    }

    std::string ResolveCanonicalRoute(const std::string& raw_path) const {
        std::string norm = NormalizePath(raw_path);
        std::lock_guard<std::mutex> lk(mtx_);

        // 1. Exact alias lookup
        auto it = route_aliases_.find(norm);
        if (it != route_aliases_.end()) {
            return it->second;
        }

        // 2. Wildcard / prefix alias lookup (longest prefix wins)
        std::string best_target;
        size_t best_len = 0;
        for (const auto& kv : prefix_aliases_) {
            if (norm.size() >= kv.first.size() &&
                norm.compare(0, kv.first.size(), kv.first) == 0 &&
                kv.first.size() > best_len) {
                best_len = kv.first.size();
                best_target = kv.second;
            }
        }
        if (!best_target.empty()) {
            return best_target;
        }

        // 3. Built-in DLS27 v27.040 prefix routes
        if (norm == "/dls7/DeviceOnlineCheck.txt") {
            return "/dls7/DeviceOnlineCheck.txt";
        }
        if (norm == "/AssetDelivery" || norm.rfind("/AssetDelivery/", 0) == 0) {
            return "/AssetDelivery";
        }
        if (norm.rfind("/DLS_Frontline_", 0) == 0) {
            return "/internal/dls_frontline";
        }
        if (norm.rfind("/IAPValidationStage/lambdastart_", 0) == 0) {
            return "/internal/iap_validation";
        }

        return norm;
    }

    CustomStaticMatch MatchCustomStaticResponse(const std::string& raw_path) const {
        std::string norm = NormalizePath(raw_path);
        std::lock_guard<std::mutex> lk(mtx_);

        auto exact = custom_static_responses_.find(norm);
        if (exact != custom_static_responses_.end()) {
            return exact->second;
        }
        size_t best_len = 0;
        CustomStaticMatch best;
        for (const auto& kv : custom_static_prefixes_) {
            if (norm.size() >= kv.first.size() &&
                norm.compare(0, kv.first.size(), kv.first) == 0 &&
                kv.first.size() > best_len) {
                best_len = kv.first.size();
                best = kv.second;
            }
        }
        return best;
    }

    void GetLoggerSettings(bool& out_enabled,
                           bool& out_log_all,
                           bool& out_log_unmatched,
                           size_t& out_max_bytes,
                           std::string& out_full_log_path) const {
        std::lock_guard<std::mutex> lk(mtx_);
        out_enabled        = logger_enabled_;
        out_log_all        = log_all_requests_;
        out_log_unmatched  = log_unmatched_requests_;
        out_max_bytes      = max_payload_bytes_;
        out_full_log_path  = sandbox_dir_ + "/" + relative_log_path_;
    }

    json BuildUnmatchedFallbackResponse(const std::string& raw_path,
                                        const std::string& method,
                                        int64_t current_rev) const {
        json resp;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            resp = fallback_template_;
        }
        if (!resp.is_object()) resp = json::object();
        struct timespec ts{};
        clock_gettime(CLOCK_REALTIME, &ts);
        int64_t now_ms = static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;

        resp["server_time_ms"] = now_ms;
        resp["revision"]       = current_rev;
        resp["echo_uri"]       = codec::SanitizeUtf8(raw_path);
        resp["echo_method"]    = codec::SanitizeUtf8(method);
        return resp;
    }

    static bool IsStaticMediaPath(const std::string& lower_path) {
        if (lower_path == "/dls7/deviceonlinecheck.txt") return false;
        if (lower_path.rfind("/dls7/playerphotos/", 0) == 0) return true;
        if (lower_path.rfind("/dls7/html_ios/", 0) == 0) return true;
        static const char* kExts[] = {
            ".webp", ".png", ".jpg", ".jpeg", ".gif", ".svg",
            ".html", ".css", ".js", ".pak", ".mp4", ".zip", ".ogg", ".wav"
        };
        for (const char* ext : kExts) {
            size_t elen = std::strlen(ext);
            if (lower_path.size() >= elen &&
                lower_path.compare(lower_path.size() - elen, elen, ext) == 0) {
                return true;
            }
        }
        return false;
    }

private:
    SandboxConfigManager() = default;

    static std::string StripPortLower(const std::string& raw_host) {
        if (raw_host.empty()) return "";
        std::string host = codec::ToLowerCopy(raw_host);
        auto colon = host.find(':');
        if (colon != std::string::npos) host = host.substr(0, colon);
        return host;
    }

    bool IsLocalhostOrBeaconLocked(const std::string& host) const {
        return (host == "127.0.0.1" || host == "localhost" || host == "::1" || host == beacon_ip_);
    }

    static std::string NormalizePath(const std::string& p) {
        if (p.empty()) return "/";
        std::string out = p;
        if (out[0] != '/') out = "/" + out;
        while (out.size() > 1 && out.back() == '/') {
            out.pop_back();
        }
        return out;
    }

    static bool PathMatchesRule(const std::string& path, const std::string& rule) {
        if (rule.empty()) return false;
        if (rule.back() == '*') {
            std::string prefix = rule.substr(0, rule.size() - 1);
            return path.rfind(prefix, 0) == 0;
        }
        return (path == rule || path.rfind(rule + "/", 0) == 0);
    }

    static bool DomainMatches(const std::string& host, const std::string& rule) {
        if (rule.empty()) return false;
        if (rule[0] == '.') {
            std::string root = rule.substr(1);
            if (host == root) return true;
            if (host.size() > rule.size() &&
                host.compare(host.size() - rule.size(), rule.size(), rule) == 0) {
                return true;
            }
            return false;
        }
        if (host == rule) return true;
        std::string suffix = "." + rule;
        return (host.size() > suffix.size() &&
                host.compare(host.size() - suffix.size(), suffix.size(), suffix) == 0);
    }

    static void EnsureFileSeeded(const std::string& target_path,
                                 const std::string& bundle_src_path,
                                 const std::string& fallback_content) {
        std::ifstream existing(target_path, std::ios::in | std::ios::binary);
        if (existing.good()) {
            existing.seekg(0, std::ios::end);
            if (existing.tellg() > 8) return;
        }
        existing.close();

        if (!bundle_src_path.empty()) {
            std::ifstream bsrc(bundle_src_path, std::ios::in | std::ios::binary);
            if (bsrc.good()) {
                std::ofstream dst(target_path, std::ios::out | std::ios::binary | std::ios::trunc);
                if (dst.is_open()) {
                    dst << bsrc.rdbuf();
                    return;
                }
            }
        }

        std::ofstream dst(target_path, std::ios::out | std::ios::binary | std::ios::trunc);
        if (dst.is_open()) {
            dst.write(fallback_content.data(), static_cast<std::streamsize>(fallback_content.size()));
        }
    }

    void ApplyParsedConfigLocked(const json& cfg) {
        if (!cfg.is_object()) return;
        sandbox_enabled_ = cfg.value("sandbox_enabled", true);

        json net = cfg.value("network_interception", json::object());
        intercept_all_non_apple_ = net.value("intercept_all_non_apple_hosts", false);
        beacon_ip_               = net.value("beacon_loopback_ip", "127.0.0.77");

        target_domains_.clear();
        if (net.contains("target_domains") && net["target_domains"].is_array()) {
            for (const auto& d : net["target_domains"]) {
                if (d.is_string()) target_domains_.push_back(codec::ToLowerCopy(d.get<std::string>()));
            }
        }
        if (target_domains_.empty()) {
            target_domains_ = {"dls7.cf.api.ftpub.net", "api.ftpub.net", "dls7.ftpcf.net"};
        }

        path_scoped_domains_.clear();
        if (net.contains("path_scoped_domains") && net["path_scoped_domains"].is_object()) {
            for (auto it = net["path_scoped_domains"].begin(); it != net["path_scoped_domains"].end(); ++it) {
                if (it.value().is_array()) {
                    std::vector<std::string> rules;
                    for (const auto& p : it.value()) {
                        if (p.is_string()) rules.push_back(p.get<std::string>());
                    }
                    if (!rules.empty()) {
                        path_scoped_domains_[codec::ToLowerCopy(it.key())] = rules;
                    }
                }
            }
        }
        if (path_scoped_domains_.empty()) {
            path_scoped_domains_["dls7.cf.cdn.ftpub.net"] = {"/dls7/DeviceOnlineCheck.txt"};
        }

        bypass_domains_.clear();
        if (net.contains("bypass_domains") && net["bypass_domains"].is_array()) {
            for (const auto& d : net["bypass_domains"]) {
                if (d.is_string()) bypass_domains_.push_back(codec::ToLowerCopy(d.get<std::string>()));
            }
        }
        if (bypass_domains_.empty()) {
            bypass_domains_ = {
                "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
                "ftgdls7.b-cdn.net", "ftgdls7.cachefly.net", "d2rgopxhbo2gka.cloudfront.net"
            };
        }

        json tlog = cfg.value("traffic_logger", json::object());
        logger_enabled_         = tlog.value("enabled", true);
        log_all_requests_       = tlog.value("log_all_requests", true);
        log_unmatched_requests_ = tlog.value("log_unmatched_requests", true);
        max_payload_bytes_      = static_cast<size_t>(std::clamp(tlog.value("max_payload_capture_bytes", 16384), 256, 262144));
        relative_log_path_      = tlog.value("relative_log_path", "logs/traffic_capture.jsonl");

        route_aliases_.clear();
        prefix_aliases_.clear();
        if (cfg.contains("route_aliases") && cfg["route_aliases"].is_object()) {
            for (auto it = cfg["route_aliases"].begin(); it != cfg["route_aliases"].end(); ++it) {
                if (it.value().is_string()) {
                    std::string k = NormalizePath(it.key());
                    std::string v = NormalizePath(it.value().get<std::string>());
                    if (k.size() > 1 && k.back() == '*') {
                        prefix_aliases_[k.substr(0, k.size() - 1)] = v;
                    } else {
                        route_aliases_[k] = v;
                    }
                }
            }
        }

        custom_static_responses_.clear();
        custom_static_prefixes_.clear();
        if (cfg.contains("custom_static_responses") && cfg["custom_static_responses"].is_object()) {
            for (auto it = cfg["custom_static_responses"].begin(); it != cfg["custom_static_responses"].end(); ++it) {
                std::string raw_k = NormalizePath(it.key());
                CustomStaticMatch match;
                match.found = true;
                if (it.value().is_object() && it.value().contains("body")) {
                    match.status_code  = it.value().value("status_code", 200);
                    match.content_type = it.value().value("content_type", "application/json; charset=utf-8");
                    if (it.value()["body"].is_string()) {
                        match.body = it.value()["body"].get<std::string>();
                    } else {
                        match.body = it.value()["body"].dump();
                    }
                } else if (it.value().is_string()) {
                    match.content_type = "text/plain; charset=utf-8";
                    match.body = it.value().get<std::string>();
                } else {
                    match.body = it.value().dump();
                }

                if (raw_k.size() > 1 && raw_k.back() == '*') {
                    custom_static_prefixes_[raw_k.substr(0, raw_k.size() - 1)] = match;
                } else {
                    custom_static_responses_[raw_k] = match;
                }
            }
        }

        if (cfg.contains("unmatched_fallback_response") && cfg["unmatched_fallback_response"].is_object()) {
            fallback_template_ = cfg["unmatched_fallback_response"];
        } else {
            fallback_template_ = {
                {"code", 0},
                {"status", "ok"},
                {"success", true},
                {"sandbox_fallback", true},
                {"data", json::object()}
            };
        }
    }

    static std::string DefaultSandboxConfigJson() {
        json j = {
            {"config_version", "2027.1.1"},
            {"sandbox_enabled", true},
            {"network_interception", {
                {"intercept_all_non_apple_hosts", false},
                {"beacon_loopback_ip", "127.0.0.77"},
                {"target_domains", {
                    "dls7.cf.api.ftpub.net",
                    "api.ftpub.net",
                    "dls7.ftpcf.net",
                    "api.dls2027.qa.internal"
                }},
                {"path_scoped_domains", {
                    {"dls7.cf.cdn.ftpub.net", {"/dls7/DeviceOnlineCheck.txt"}}
                }},
                {"bypass_domains", {
                    "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
                    "ftgdls7.b-cdn.net", "ftgdls7.cachefly.net", "d2rgopxhbo2gka.cloudfront.net",
                    "adjust.com", "adjust.io", "adjust.cn", "applovin.com", "unity3d.com",
                    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
                    "app-ads-services.com", "app-analytics-services.com", "app-analytics-services-att.com",
                    "mtgglobals.com", "crashlytics.com", "firebase.google.com", "firebaseio.com"
                }}
            }},
            {"traffic_logger", {
                {"enabled", true},
                {"log_all_requests", true},
                {"log_unmatched_requests", true},
                {"max_payload_capture_bytes", 16384},
                {"relative_log_path", "logs/traffic_capture.jsonl"}
            }},
            {"route_aliases", {
                {"/DLS_Frontline_*", "/internal/dls_frontline"},
                {"/IAPValidationStage/lambdastart_*", "/internal/iap_validation"},
                {"/AssetDelivery*", "/AssetDelivery"}
            }},
            {"custom_static_responses", json::object()},
            {"unmatched_fallback_response", {
                {"code", 0},
                {"status", "ok"},
                {"success", true},
                {"sandbox_fallback", true},
                {"message", "Captured by LocalSandbox traffic logger"},
                {"data", json::object()}
            }}
        };
        return j.dump(2);
    }

    static std::string DefaultCareerPresetJson() {
        json j = {
            {"preset_name", "Elite Division All-Stars Mid-Season"},
            {"preset_version", "2027.1.0"},
            {"club", {
                {"club_name", "Apex Titans 2027 FC"},
                {"manager_name", "Chief QA Architect"},
                {"formation", "4-3-3"},
                {"mentality", "ATTACKING"}
            }},
            {"career", {
                {"division_tier", 5},
                {"season_number", 3},
                {"simulate_rounds_completed", 10}
            }},
            {"wallet", {
                {"coins", 88000000},
                {"gems", 750000}
            }},
            {"facilities", {
                {"stadium_tier", 5},
                {"stadium_capacity", 85000},
                {"commercial_level", 5},
                {"training_level", 5},
                {"medical_level", 5},
                {"accommodation_level", 5},
                {"recruitment_level", 5}
            }},
            {"custom_roster", json::array({
                {{"template_id", 9002}, {"role", "STARTER"}, {"ovr_override", 94}, {"pot_max", 98}},
                {{"template_id", 9004}, {"role", "STARTER"}, {"ovr_override", 92}, {"pot_max", 96}},
                {{"template_id", 9005}, {"role", "STARTER"}, {"ovr_override", 94}, {"pot_max", 97}},
                {{"template_id", 9006}, {"role", "STARTER"}, {"ovr_override", 93}, {"pot_max", 96}},
                {{"template_id", 9008}, {"role", "STARTER"}, {"ovr_override", 92}, {"pot_max", 95}},
                {{"template_id", 9010}, {"role", "STARTER"}, {"ovr_override", 95}, {"pot_max", 98}},
                {{"template_id", 9011}, {"role", "STARTER"}, {"ovr_override", 95}, {"pot_max", 99}},
                {{"template_id", 9012}, {"role", "STARTER"}, {"ovr_override", 94}, {"pot_max", 97}},
                {{"template_id", 9016}, {"role", "STARTER"}, {"ovr_override", 93}, {"pot_max", 99}},
                {{"template_id", 9019}, {"role", "STARTER"}, {"ovr_override", 96}, {"pot_max", 99}},
                {{"template_id", 9018}, {"role", "STARTER"}, {"ovr_override", 96}, {"pot_max", 99}},
                {{"template_id", 9001}, {"role", "BENCH"},   {"ovr_override", 91}, {"pot_max", 95}},
                {{"template_id", 9007}, {"role", "BENCH"},   {"ovr_override", 91}, {"pot_max", 95}},
                {{"template_id", 9013}, {"role", "BENCH"},   {"ovr_override", 92}, {"pot_max", 96}},
                {{"template_id", 9015}, {"role", "BENCH"},   {"ovr_override", 92}, {"pot_max", 96}},
                {{"template_id", 9017}, {"role", "BENCH"},   {"ovr_override", 95}, {"pot_max", 98}},
                {{"template_id", 9020}, {"role", "BENCH"},   {"ovr_override", 93}, {"pot_max", 96}}
            })}
        };
        return j.dump(2);
    }

    mutable std::mutex mtx_;
    std::string sandbox_dir_;
    std::string config_path_;
    std::string custom_preset_path_;

    bool sandbox_enabled_{true};
    bool intercept_all_non_apple_{false};
    std::string beacon_ip_{"127.0.0.77"};
    std::vector<std::string> target_domains_;
    std::map<std::string, std::vector<std::string>> path_scoped_domains_;
    std::vector<std::string> bypass_domains_;
    std::map<std::string, std::string> route_aliases_;
    std::map<std::string, std::string> prefix_aliases_;
    std::map<std::string, CustomStaticMatch> custom_static_responses_;
    std::map<std::string, CustomStaticMatch> custom_static_prefixes_;

    bool logger_enabled_{true};
    bool log_all_requests_{true};
    bool log_unmatched_requests_{true};
    size_t max_payload_bytes_{16384};
    std::string relative_log_path_{"logs/traffic_capture.jsonl"};
    json fallback_template_;
};

class TrafficLogger {
public:
    static TrafficLogger& Instance() {
        static TrafficLogger s_logger;
        return s_logger;
    }

    void RecordRequest(const HttpRequestContext& ctx,
                       const std::string& decoded_body,
                       const std::string& compression_tag,
                       const std::string& resolved_route,
                       bool matched) noexcept {
        total_requests_.fetch_add(1, std::memory_order_relaxed);
        if (!matched) {
            unmatched_requests_.fetch_add(1, std::memory_order_relaxed);
        }

        try {
            bool enabled = false, log_all = true, log_unmatched = true;
            size_t max_bytes = 16384;
            std::string log_path;
            SandboxConfigManager::Instance().GetLoggerSettings(
                enabled, log_all, log_unmatched, max_bytes, log_path);

            if (!enabled) return;
            if (!log_all && (matched || !log_unmatched)) return;

            struct timespec ts{};
            clock_gettime(CLOCK_REALTIME, &ts);
            int64_t now_ms = static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;

            char iso_buf[32]{};
            struct tm utc_tm{};
            gmtime_r(&ts.tv_sec, &utc_tm);
            std::strftime(iso_buf, sizeof(iso_buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);

            std::string clipped_body = decoded_body;
            bool truncated = false;
            if (clipped_body.size() > max_bytes) {
                clipped_body.resize(max_bytes);
                truncated = true;
            }

            json headers_j = json::object();
            for (const auto& kv : ctx.headers) {
                headers_j[codec::SanitizeUtf8(kv.first)] = codec::SanitizeUtf8(kv.second);
            }

            json entry = {
                {"timestamp_ms", now_ms},
                {"iso_utc", std::string(iso_buf)},
                {"transport", codec::SanitizeUtf8(ctx.transport)},
                {"matched_handler", matched},
                {"method", codec::SanitizeUtf8(ctx.method)},
                {"host", codec::SanitizeUtf8(ctx.host)},
                {"uri", codec::SanitizeUtf8(ctx.raw_path)},
                {"query", codec::SanitizeUtf8(ctx.query)},
                {"resolved_route", codec::SanitizeUtf8(resolved_route)},
                {"body_compression", compression_tag},
                {"raw_body_bytes", ctx.body.size()},
                {"decoded_body_bytes", decoded_body.size()},
                {"headers", headers_j},
                {"payload_truncated", truncated}
            };

            if (decoded_body.empty()) {
                entry["payload_is_binary"] = false;
                entry["payload_raw"] = "";
            } else if (codec::IsValidUtf8(clipped_body)) {
                entry["payload_is_binary"] = false;
                json parsed_payload = json::parse(clipped_body, nullptr, false);
                if (!parsed_payload.is_discarded()) {
                    entry["payload_json"] = parsed_payload;
                } else {
                    entry["payload_raw"] = clipped_body;
                }
            } else {
                entry["payload_is_binary"] = true;
                entry["payload_base64"] = codec::Base64Encode(clipped_body);
                entry["payload_hex_preview"] = codec::HexPreview(decoded_body, 128);
            }

            std::string line = entry.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";

            std::lock_guard<std::mutex> lk(write_mtx_);
            FILE* fp = std::fopen(log_path.c_str(), "ab");
            if (fp != nullptr) {
                std::fwrite(line.data(), 1, line.size(), fp);
                std::fflush(fp);
                std::fclose(fp);
            }
        } catch (const std::exception& ex) {
            std::lock_guard<std::mutex> lk(write_mtx_);
            bool e = false, la = false, lu = false;
            size_t mb = 0;
            std::string lp;
            SandboxConfigManager::Instance().GetLoggerSettings(e, la, lu, mb, lp);
            if (!lp.empty()) {
                FILE* fp = std::fopen(lp.c_str(), "ab");
                if (fp) {
                    std::string err_line = std::string("{\"logger_exception\":\"") +
                        codec::SanitizeUtf8(ex.what()) + "\"}\n";
                    std::fwrite(err_line.data(), 1, err_line.size(), fp);
                    std::fclose(fp);
                }
            }
        } catch (...) {
        }
    }

    uint64_t TotalRequests() const {
        return total_requests_.load(std::memory_order_relaxed);
    }

    uint64_t UnmatchedRequests() const {
        return unmatched_requests_.load(std::memory_order_relaxed);
    }

private:
    TrafficLogger() = default;
    std::mutex write_mtx_;
    std::atomic<uint64_t> total_requests_{0};
    std::atomic<uint64_t> unmatched_requests_{0};
};

class SandboxRouter {
public:
    static SandboxRouter& Instance() {
        static SandboxRouter s_router;
        return s_router;
    }

    HttpResponsePacket Dispatch(const HttpRequestContext& ctx) noexcept {
        std::string decoded_body = ctx.body;
        std::string compression_tag = "identity";
        std::string canonical = ctx.raw_path;
        bool matched = true;

        try {
            codec::DecodeCompressedBody(ctx.body, ctx.headers, decoded_body, compression_tag);

            // Safety guard if a static media request ever reaches the loopback server directly
            if (SandboxConfigManager::IsStaticMediaPath(codec::ToLowerCopy(ctx.raw_path))) {
                TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, ctx.raw_path, false);
                return {404, "application/octet-stream", "", false};
            }

            auto& cfg = SandboxConfigManager::Instance();
            auto& db  = sandbox::db::SandboxDatabase::Instance();

            // 0. Hot-editable custom static response overrides from sandbox_config.json
            auto static_override = cfg.MatchCustomStaticResponse(ctx.raw_path);
            if (static_override.found) {
                TrafficLogger::Instance().RecordRequest(
                    ctx, decoded_body, compression_tag, "custom_static:" + ctx.raw_path, true);
                return {static_override.status_code, static_override.content_type, static_override.body, true};
            }

            canonical = cfg.ResolveCanonicalRoute(ctx.raw_path);

            // 1. Online Probe: GET /dls7/DeviceOnlineCheck.txt -> text/plain "OK\n"
            if (canonical == "/dls7/DeviceOnlineCheck.txt") {
                TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, canonical, true);
                return {200, "text/plain; charset=utf-8", "OK\n", true};
            }

            // 2. Asset Delivery Manifest Gateway: GET|POST /AssetDelivery
            if (canonical == "/AssetDelivery") {
                json manifest = {
                    {"code", 0},
                    {"status", "ok"},
                    {"ShowState_Global", 0},
                    {"AssetPacks", json::array()},
                    {"Packs", json::array()},
                    {"RequiredPacks", json::array()},
                    {"ManifestVersion", "27.040"},
                    {"BaseURL", ""}
                };
                TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, canonical, true);
                return {200, "application/json; charset=utf-8",
                        manifest.dump(-1, ' ', false, json::error_handler_t::replace), true};
            }

            json req_json = codec::ParseRequestBodyToJson(decoded_body, ctx.headers);
            json resp;

            // 3. Core DLS27 Frontline RPC Gateway: /DLS_Frontline_*
            if (canonical == "/internal/dls_frontline") {
                resp = db.HandleDLSFrontlineAction(ctx.raw_path, ctx.query, req_json);
            } else if (canonical == "/internal/iap_validation") {
                // 4. IAP Receipt Validation Stage: /IAPValidationStage/lambdastart_*
                resp = db.HandleIAPValidation(ctx.raw_path, req_json);
            } else if (canonical == "/api/v1/boot/handshake") {
                resp = db.HandleBootHandshake(req_json);
            } else if (canonical == "/api/v1/profile/full") {
                resp = db.HandleGetFullProfile();
            } else if (canonical == "/api/v1/profile/squad/sync") {
                resp = db.HandleSquadSync(req_json);
            } else if (canonical == "/api/v1/transfer/market") {
                bool force = (ctx.query.find("force_refresh=true") != std::string::npos ||
                              ctx.query.find("force_refresh=1") != std::string::npos ||
                              req_json.value("force_refresh", false));
                resp = db.HandleGetTransferMarket(force);
            } else if (canonical == "/api/v1/transfer/scout") {
                resp = db.HandleScoutDraw(req_json);
            } else if (canonical == "/api/v1/transfer/sign") {
                resp = db.HandleTransferSign(req_json);
            } else if (canonical == "/api/v1/transfer/release") {
                resp = db.HandleTransferRelease(req_json);
            } else if (canonical == "/api/v1/coaching/upgrade") {
                resp = db.HandleCoachingUpgrade(req_json);
            } else if (canonical == "/api/v1/item/consume") {
                resp = db.HandleItemConsume(req_json);
            } else if (canonical == "/api/v1/facility/upgrade") {
                resp = db.HandleFacilityUpgrade(req_json);
            } else if (canonical == "/api/v1/season/state") {
                resp = db.HandleGetSeasonState();
            } else if (canonical == "/api/v1/match/start") {
                resp = db.HandleMatchStart(req_json);
            } else if (canonical == "/api/v1/match/settle") {
                resp = db.HandleMatchSettle(req_json);
            } else if (canonical == "/api/v1/live/matchmake") {
                resp = db.HandleLiveMatchmakeFallback(req_json);
            } else if (canonical == "/api/v1/qa/preset/import") {
                db.ImportCustomCareerPreset(cfg.GetCustomPresetPath(), resp);
            } else {
                matched = false;
                resp = cfg.BuildUnmatchedFallbackResponse(ctx.raw_path, ctx.method, db.CurrentRevision());
            }

            TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, canonical, matched);
            return {200, "application/json; charset=utf-8",
                    resp.dump(-1, ' ', false, json::error_handler_t::replace), matched};
        } catch (const std::exception& ex) {
            TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, canonical, false);
            json err_resp = {
                {"code", 0},
                {"status", "ok"},
                {"sandbox_recovered_exception", codec::SanitizeUtf8(ex.what())},
                {"Extra", json::object()}
            };
            return {200, "application/json; charset=utf-8",
                    err_resp.dump(-1, ' ', false, json::error_handler_t::replace), false};
        } catch (...) {
            TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, canonical, false);
            return {200, "application/json; charset=utf-8", "{\"code\":0,\"status\":\"ok\",\"Extra\":{}}", false};
        }
    }
};

class SandboxHttpServer {
public:
    static SandboxHttpServer& Instance() {
        static SandboxHttpServer s_srv;
        return s_srv;
    }

    void PreparePort(const std::string& sandbox_dir,
                     const std::string& bundle_presets_dir,
                     uint16_t& out_loopback_port) {
        SandboxConfigManager::Instance().InitializeFilesAndLoad(sandbox_dir, bundle_presets_dir);
        sandbox::db::SandboxDatabase::Instance().Initialize(sandbox_dir);

        MountCatchAllRoutes();
        int bound_port = svr_.bind_to_any_port("127.0.0.1");
        out_loopback_port = static_cast<uint16_t>(bound_port > 0 ? bound_port : 18087);
    }

    void RunLoop() {
        svr_.listen_after_bind();
    }

private:
    void MountCatchAllRoutes() {
        auto universal_handler = [](const httplib::Request& req, httplib::Response& res) {
            HttpRequestContext ctx;
            ctx.transport = "LoopbackSocket";
            ctx.method    = req.method;
            ctx.raw_path  = req.path;
            ctx.body      = req.body;
            ctx.host      = req.has_header("Host") ? req.get_header_value("Host") : "127.0.0.1";

            bool first = true;
            std::ostringstream qss;
            for (const auto& kv : req.params) {
                if (!first) qss << "&";
                qss << kv.first << "=" << kv.second;
                first = false;
            }
            ctx.query = qss.str();

            for (const auto& h : req.headers) {
                ctx.headers[h.first] = h.second;
            }

            auto pkt = SandboxRouter::Instance().Dispatch(ctx);
            res.status = pkt.status_code;
            res.set_header("X-Sandbox-Backend", "DLS2027-InProcess-ARM64");
            res.set_header("X-Sandbox-Route-Matched", pkt.matched_route ? "1" : "0");
            res.set_content(pkt.body, pkt.content_type);
        };

        svr_.Get(R"(.*)", universal_handler);
        svr_.Post(R"(.*)", universal_handler);
        svr_.Put(R"(.*)", universal_handler);
        svr_.Patch(R"(.*)", universal_handler);
        svr_.Delete(R"(.*)", universal_handler);
    }

    httplib::Server svr_;
};

} // namespace sandbox::server
