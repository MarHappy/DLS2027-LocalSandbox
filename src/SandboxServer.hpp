#pragma once
// SandboxServer.hpp
// v2 Dual-Mode Engine:
//   1) "passthrough_capture" (default): Transparent SSL/Socket passthrough with full
//      HTTP/1.1 request+response stream reconstruction, chunked/gzip decoding,
//      paired JSONL logging, and captures/<sanitized_uri>.bin template extraction.
//   2) "local_sandbox": Non-jailbroken plaintext SecureTransport loopback redirection
//      with real capture-template replay + SQLite stateful fallback.

#include "SandboxDatabase.hpp"
#include "DLS27PrDEngine.hpp"
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <zlib.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <deque>
#include <dirent.h>
#include <exception>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

namespace sandbox::server {

using json = nlohmann::json;

enum class SandboxMode {
    kPassthroughCapture = 0,
    kLocalSandbox = 1,
    kSmartAuto = 2
};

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

inline std::string TrimCopy(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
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
            if (cp < 0x02) return false;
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
        if (cp >= 0xD800 && cp <= 0xDFFF) return false;
        i += 1 + extra;
    }
    return true;
}

inline std::string SanitizeUtf8(const std::string& s) {
    if (IsValidUtf8(s)) return s;
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) {
        if ((c >= 0x20 && c <= 0x7E) || c == '\n' || c == '\r' || c == '\t') {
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

    static constexpr size_t kMaxDecompressedBytes = 4 * 1024 * 1024;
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
        if (in[i] == '+') {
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

inline json BuildSafePayloadFields(const std::string& decoded_body,
                                   size_t max_bytes,
                                   const std::string& prefix) {
    json out = json::object();
    std::string clipped = decoded_body;
    bool truncated = false;
    if (clipped.size() > max_bytes) {
        clipped.resize(max_bytes);
        truncated = true;
    }
    out[prefix + "_bytes"] = decoded_body.size();
    out[prefix + "_truncated"] = truncated;

    if (decoded_body.empty()) {
        out[prefix + "_is_binary"] = false;
        out[prefix + "_raw"] = "";
    } else if (IsValidUtf8(clipped)) {
        out[prefix + "_is_binary"] = false;
        json parsed = json::parse(clipped, nullptr, false);
        if (!parsed.is_discarded()) {
            out[prefix + "_json"] = parsed;
        } else {
            out[prefix + "_raw"] = clipped;
        }
    } else {
        out[prefix + "_is_binary"] = true;
        out[prefix + "_base64"] = Base64Encode(clipped);
        out[prefix + "_hex_preview"] = HexPreview(decoded_body, 128);
    }
    return out;
}

inline std::string SanitizeUriForCaptureFilename(const std::string& uri) {
    std::string path = uri;
    auto qpos = path.find('?');
    if (qpos != std::string::npos) path = path.substr(0, qpos);
    while (!path.empty() && path.front() == '/') path.erase(path.begin());
    if (path.empty()) path = "root";

    std::string out;
    out.reserve(path.size());
    bool last_under = false;
    for (unsigned char c : path) {
        if (std::isalnum(c) || c == '-' || c == '_') {
            out.push_back(static_cast<char>(c));
            last_under = false;
        } else if (!last_under) {
            out.push_back('_');
            last_under = true;
        }
        if (out.size() >= 110) break;
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) out = "root";
    return out;
}

// Format exact English RFC 1123 GMT timestamp ("Sun, 27 Dec 2026 21:52:54 GMT")
// REQUIRED by DLS27 0x1007157e8..0x100715938 & 0x100d8c26c (prevents 0x20 MISSING_DATE / 0x1f INVALID_DATE).
inline std::string BuildHttpRfc1123DateUtc() {
    static constexpr const char* kWdays[7] = {"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
    static constexpr const char* kMons[12] = {
        "Jan", "Feb", "Mar", "Apr", "May", "Jun",
        "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"
    };
    std::time_t now = std::time(nullptr);
    struct tm utc_tm{};
    gmtime_r(&now, &utc_tm);
    int wd = (utc_tm.tm_wday >= 0 && utc_tm.tm_wday < 7) ? utc_tm.tm_wday : 0;
    int mo = (utc_tm.tm_mon >= 0 && utc_tm.tm_mon < 12) ? utc_tm.tm_mon : 0;
    char buf[48]{};
    std::snprintf(buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d GMT",
                  kWdays[wd],
                  utc_tm.tm_mday,
                  kMons[mo],
                  utc_tm.tm_year + 1900,
                  utc_tm.tm_hour,
                  utc_tm.tm_min,
                  utc_tm.tm_sec);
    return std::string(buf);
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
            captures_dir_       = sandbox_dir + "/captures";
        }

        EnsureConfigVersionAndSeeded(config_path_,
                                     bundle_presets_dir.empty() ? "" : (bundle_presets_dir + "/sandbox_config.json"),
                                     DefaultSandboxConfigJson(),
                                     "2027.4.4");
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
        out_summary = std::string("Mode=") + ModeToString(sandbox_mode_) +
                      " | Targets=" + std::to_string(target_domains_.size()) +
                      " | CaptureHosts=" + std::to_string(capture_domains_.size());
        return true;
    }

    SandboxMode GetSandboxMode() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return sandbox_mode_;
    }

    std::string GetSandboxModeString() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return ModeToString(sandbox_mode_);
    }

    bool ToggleSandboxModeAndPersist(std::string& out_new_mode, std::string& out_msg) {
        std::lock_guard<std::mutex> lk(mtx_);
        if (sandbox_mode_ == SandboxMode::kSmartAuto) {
            sandbox_mode_ = SandboxMode::kLocalSandbox;
        } else if (sandbox_mode_ == SandboxMode::kLocalSandbox) {
            sandbox_mode_ = SandboxMode::kPassthroughCapture;
        } else {
            sandbox_mode_ = SandboxMode::kSmartAuto;
        }
        out_new_mode = ModeToString(sandbox_mode_);

        json cfg;
        {
            std::ifstream ifs(config_path_, std::ios::in | std::ios::binary);
            if (ifs.is_open()) {
                std::ostringstream oss;
                oss << ifs.rdbuf();
                cfg = json::parse(oss.str(), nullptr, false);
            }
        }
        if (cfg.is_discarded() || !cfg.is_object()) {
            cfg = json::parse(DefaultSandboxConfigJson(), nullptr, false);
        }
        cfg["sandbox_mode"] = out_new_mode;

        std::string serialized = cfg.dump(2) + "\n";
        std::ofstream ofs(config_path_, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
            out_msg = "Switched in memory, failed to persist sandbox_config.json";
            return false;
        }
        ofs.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
        ofs.flush();
        ofs.close();
        out_msg = "Persisted sandbox_mode=" + out_new_mode;
        return true;
    }

    std::string GetCustomPresetPath() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return custom_preset_path_;
    }

    std::string GetCapturesDir() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return captures_dir_;
    }

    std::string GetBeaconIP() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return beacon_ip_;
    }

    // Official static AssetPack CDNs must NEVER be hijacked, buffered in memory, or redirected to loopback
    // in ANY mode (even LOCAL_SANDBOX), ensuring extra resources (`Comm_Eng`, `PlayerPhotos`, `Facilities`, etc.)
    // always stream directly from FTG's global CDNs.
    static bool IsOfficialAssetCdnHost(const std::string& lower_host) {
        static const char* kAssetCdns[] = {
            "ftgdls7.b-cdn.net",
            "d2rgopxhbo2gka.cloudfront.net",
            "ftgdls7.cachefly.net",
            "dls7.ftpcf.net"
        };
        for (const char* cdn : kAssetCdns) {
            if (DomainMatches(lower_host, cdn)) return true;
        }
        return false;
    }

    // Used in passthrough_capture mode to decide which TLS peer domains to sample & record
    bool ShouldCapturePeerDomain(const std::string& raw_host) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty() || IsOfficialAssetCdnHost(host)) return false;

        std::lock_guard<std::mutex> lk(mtx_);
        if (IsLocalhostOrBeaconLocked(host)) return false;
        for (const auto& cd : capture_domains_) {
            if (DomainMatches(host, cd)) return true;
        }
        return false;
    }

    // Used in local_sandbox mode to decide whether SecureTransport SSLContext should bypass TLS to loopback
    bool ShouldInterceptLocalSandboxDomain(const std::string& raw_host) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty() || IsOfficialAssetCdnHost(host)) return false;

        std::lock_guard<std::mutex> lk(mtx_);
        if (!sandbox_enabled_ || sandbox_mode_ != SandboxMode::kLocalSandbox) return false;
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

    // DNS/Socket level hook decision: strictly disabled in passthrough_capture mode
    bool ShouldInterceptDnsHost(const std::string& raw_host) const {
        return ShouldInterceptLocalSandboxDomain(raw_host);
    }

    // NSURLProtocol entry decision across all 3 modes (smart_auto / local_sandbox / passthrough_capture)
    bool ShouldInterceptUrlProtocol(const std::string& raw_host, const std::string& raw_path) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty() || IsOfficialAssetCdnHost(host)) return false;
        std::string path = NormalizePath(raw_path);
        std::string lower_path = codec::ToLowerCopy(path);

        if (IsStaticMediaPath(lower_path)) return false;

        std::lock_guard<std::mutex> lk(mtx_);
        if (!sandbox_enabled_ || IsLocalhostOrBeaconLocked(host)) return false;

        if (sandbox_mode_ == SandboxMode::kPassthroughCapture) {
            for (const auto& cd : capture_domains_) {
                if (DomainMatches(host, cd)) return true;
            }
            return false;
        }

        if (sandbox_mode_ == SandboxMode::kSmartAuto) {
            for (const auto& td : target_domains_) {
                if (DomainMatches(host, td)) return true;
            }
            for (const auto& cd : capture_domains_) {
                if (DomainMatches(host, cd)) return true;
            }
            for (const auto& kv : path_scoped_domains_) {
                if (DomainMatches(host, kv.first)) {
                    for (const auto& prefix : kv.second) {
                        if (PathMatchesRule(path, prefix)) return true;
                    }
                }
            }
            return false;
        }

        // kLocalSandbox
        for (const auto& bp : bypass_domains_) {
            if (DomainMatches(host, bp)) return false;
        }
        for (const auto& kv : path_scoped_domains_) {
            if (DomainMatches(host, kv.first)) {
                for (const auto& prefix : kv.second) {
                    if (PathMatchesRule(path, prefix)) return true;
                }
                return false;
            }
        }
        for (const auto& td : target_domains_) {
            if (DomainMatches(host, td)) return true;
        }
        return intercept_all_non_apple_;
    }

    // Strict local-only interception decision (used when mode == kLocalSandbox)
    bool ShouldInterceptRequest(const std::string& raw_host, const std::string& raw_path) const {
        std::string host = StripPortLower(raw_host);
        if (host.empty() || IsOfficialAssetCdnHost(host)) return false;
        std::string path = NormalizePath(raw_path);
        std::string lower_path = codec::ToLowerCopy(path);

        if (IsStaticMediaPath(lower_path)) return false;

        std::lock_guard<std::mutex> lk(mtx_);
        if (!sandbox_enabled_ || sandbox_mode_ != SandboxMode::kLocalSandbox) return false;
        if (IsLocalhostOrBeaconLocked(host)) return false;

        for (const auto& bp : bypass_domains_) {
            if (DomainMatches(host, bp)) return false;
        }
        for (const auto& kv : path_scoped_domains_) {
            if (DomainMatches(host, kv.first)) {
                for (const auto& prefix : kv.second) {
                    if (PathMatchesRule(path, prefix)) return true;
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

        auto it = route_aliases_.find(norm);
        if (it != route_aliases_.end()) {
            return it->second;
        }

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

    static const char* ModeToString(SandboxMode mode) {
        if (mode == SandboxMode::kSmartAuto) return "smart_auto";
        if (mode == SandboxMode::kLocalSandbox) return "local_sandbox";
        return "passthrough_capture";
    }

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

    static void EnsureConfigVersionAndSeeded(const std::string& target_path,
                                             const std::string& bundle_src_path,
                                             const std::string& fallback_content,
                                             const std::string& required_version) {
        std::ifstream existing(target_path, std::ios::in | std::ios::binary);
        if (existing.good()) {
            std::ostringstream oss;
            oss << existing.rdbuf();
            existing.close();
            std::string raw = oss.str();
            if (raw.size() > 8) {
                json parsed = json::parse(raw, nullptr, false);
                if (!parsed.is_discarded() && parsed.is_object() &&
                    parsed.value("config_version", "") == required_version) {
                    return;
                }
            }
        } else {
            existing.close();
        }

        if (!bundle_src_path.empty()) {
            std::ifstream bsrc(bundle_src_path, std::ios::in | std::ios::binary);
            if (bsrc.good()) {
                std::ostringstream boss;
                boss << bsrc.rdbuf();
                std::string braw = boss.str();
                json bparsed = json::parse(braw, nullptr, false);
                if (!bparsed.is_discarded() && bparsed.is_object() &&
                    bparsed.value("config_version", "") == required_version) {
                    std::ofstream dst(target_path, std::ios::out | std::ios::binary | std::ios::trunc);
                    if (dst.is_open()) {
                        dst.write(braw.data(), static_cast<std::streamsize>(braw.size()));
                        return;
                    }
                }
            }
        }

        std::ofstream dst(target_path, std::ios::out | std::ios::binary | std::ios::trunc);
        if (dst.is_open()) {
            dst.write(fallback_content.data(), static_cast<std::streamsize>(fallback_content.size()));
        }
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

        std::string mode_str = codec::ToLowerCopy(cfg.value("sandbox_mode", "smart_auto"));
        if (mode_str == "local_sandbox") {
            sandbox_mode_ = SandboxMode::kLocalSandbox;
        } else if (mode_str == "passthrough_capture") {
            sandbox_mode_ = SandboxMode::kPassthroughCapture;
        } else {
            sandbox_mode_ = SandboxMode::kSmartAuto;
        }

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
            target_domains_ = {"dls7.cf.api.ftpub.net", "api.ftpub.net"};
        }

        capture_domains_.clear();
        if (net.contains("capture_domains") && net["capture_domains"].is_array()) {
            for (const auto& d : net["capture_domains"]) {
                if (d.is_string()) capture_domains_.push_back(codec::ToLowerCopy(d.get<std::string>()));
            }
        }
        if (capture_domains_.empty()) {
            capture_domains_ = {"ftpub.net"};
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

        bypass_domains_.clear();
        if (net.contains("bypass_domains") && net["bypass_domains"].is_array()) {
            for (const auto& d : net["bypass_domains"]) {
                if (d.is_string()) bypass_domains_.push_back(codec::ToLowerCopy(d.get<std::string>()));
            }
        }
        if (bypass_domains_.empty()) {
            bypass_domains_ = {
                "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
                "dls7.ftpcf.net", "dls7.cf.cdn.ftpub.net",
                "ftgdls7.b-cdn.net", "ftgdls7.cachefly.net", "d2rgopxhbo2gka.cloudfront.net"
            };
        }

        json tlog = cfg.value("traffic_logger", json::object());
        logger_enabled_         = tlog.value("enabled", true);
        log_all_requests_       = tlog.value("log_all_requests", true);
        log_unmatched_requests_ = tlog.value("log_unmatched_requests", true);
        max_payload_bytes_      = static_cast<size_t>(std::clamp(tlog.value("max_payload_capture_bytes", 524288), 256, 1048576));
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
            {"config_version", "2027.4.4"},
            {"sandbox_enabled", true},
            {"sandbox_mode", "smart_auto"},
            {"network_interception", {
                {"intercept_all_non_apple_hosts", false},
                {"beacon_loopback_ip", "127.0.0.77"},
                {"target_domains", {
                    "dls7.cf.api.ftpub.net",
                    "api.ftpub.net"
                }},
                {"capture_domains", {
                    "ftpub.net"
                }},
                {"path_scoped_domains", json::object()},
                {"bypass_domains", {
                    "apple.com", "icloud.com", "mzstatic.com", "cdn-apple.com",
                    "dls7.ftpcf.net", "dls7.cf.cdn.ftpub.net",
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
                {"max_payload_capture_bytes", 524288},
                {"relative_log_path", "logs/traffic_capture.jsonl"}
            }},
            {"route_aliases", {
                {"/DLS_Frontline_*", "/internal/dls_frontline"},
                {"/IAPValidationStage/lambdastart_*", "/internal/iap_validation"},
                {"/AssetDelivery*", "/AssetDelivery"},
                {"/dls7/DeviceOnlineCheck.txt", "/dls7/DeviceOnlineCheck.txt"}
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
    std::string captures_dir_;

    bool sandbox_enabled_{true};
    SandboxMode sandbox_mode_{SandboxMode::kSmartAuto};
    bool intercept_all_non_apple_{false};
    std::string beacon_ip_{"127.0.0.77"};
    std::vector<std::string> target_domains_;
    std::vector<std::string> capture_domains_;
    std::map<std::string, std::vector<std::string>> path_scoped_domains_;
    std::vector<std::string> bypass_domains_;
    std::map<std::string, std::string> route_aliases_;
    std::map<std::string, std::string> prefix_aliases_;
    std::map<std::string, CustomStaticMatch> custom_static_responses_;
    std::map<std::string, CustomStaticMatch> custom_static_prefixes_;

    bool logger_enabled_{true};
    bool log_all_requests_{true};
    bool log_unmatched_requests_{true};
    size_t max_payload_bytes_{524288};
    std::string relative_log_path_{"logs/traffic_capture.jsonl"};
    json fallback_template_;
};

class BootTraceLogger {
public:
    static BootTraceLogger& Instance() {
        static BootTraceLogger s_boot;
        return s_boot;
    }

    void Initialize(const std::string& log_file_path) noexcept {
        try {
            {
                std::lock_guard<std::mutex> lk(mtx_);
                log_path_ = log_file_path;
            }
            Log("BOOT", "DLS2027LocalSandbox v4.2 BootTraceLogger initialized");
        } catch (...) {
        }
    }

    void IncrementDnsCount() noexcept {
        dns_queries_.fetch_add(1, std::memory_order_relaxed);
    }

    void Log(const std::string& tag, const std::string& message) noexcept {
        try {
            struct timespec ts{};
            clock_gettime(CLOCK_REALTIME, &ts);
            struct tm utc_tm{};
            gmtime_r(&ts.tv_sec, &utc_tm);
            char ts_buf[40]{};
            long ms = ts.tv_nsec / 1000000L;
            std::snprintf(ts_buf, sizeof(ts_buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03ldZ",
                          utc_tm.tm_year + 1900, utc_tm.tm_mon + 1, utc_tm.tm_mday,
                          utc_tm.tm_hour, utc_tm.tm_min, utc_tm.tm_sec, ms);

            std::string clean_tag = codec::SanitizeUtf8(tag);
            std::string clean_msg = codec::SanitizeUtf8(message);
            std::string summary   = "[" + clean_tag + "] " + clean_msg;
            std::string line      = "[" + std::string(ts_buf) + "] " + summary + "\n";

            event_count_.fetch_add(1, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lk(mtx_);
            last_event_ = summary;
            if (!log_path_.empty()) {
                FILE* fp = std::fopen(log_path_.c_str(), "ab");
                if (fp != nullptr) {
                    std::fwrite(line.data(), 1, line.size(), fp);
                    std::fflush(fp);
                    std::fclose(fp);
                }
            }
        } catch (...) {
        }
    }

    uint64_t EventCount() const noexcept {
        return event_count_.load(std::memory_order_relaxed);
    }

    uint64_t DnsQueryCount() const noexcept {
        return dns_queries_.load(std::memory_order_relaxed);
    }

    std::string LastEvent() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return last_event_;
    }

private:
    BootTraceLogger() = default;
    mutable std::mutex mtx_;
    std::string log_path_;
    std::string last_event_{"[BOOT] Waiting..."};
    std::atomic<uint64_t> event_count_{0};
    std::atomic<uint64_t> dns_queries_{0};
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
            size_t max_bytes = 32768;
            std::string log_path;
            SandboxConfigManager::Instance().GetLoggerSettings(
                enabled, log_all, log_unmatched, max_bytes, log_path);

            if (!enabled) return;
            if (!log_all && (matched || !log_unmatched)) return;

            json headers_j = json::object();
            for (const auto& kv : ctx.headers) {
                headers_j[codec::SanitizeUtf8(kv.first)] = codec::SanitizeUtf8(kv.second);
            }

            json entry = {
                {"timestamp_ms", NowMs()},
                {"iso_utc", NowIsoUtc()},
                {"mode", SandboxConfigManager::Instance().GetSandboxModeString()},
                {"transport", codec::SanitizeUtf8(ctx.transport)},
                {"matched_handler", matched},
                {"method", codec::SanitizeUtf8(ctx.method)},
                {"host", codec::SanitizeUtf8(ctx.host)},
                {"uri", codec::SanitizeUtf8(ctx.raw_path)},
                {"query", codec::SanitizeUtf8(ctx.query)},
                {"resolved_route", codec::SanitizeUtf8(resolved_route)},
                {"body_compression", compression_tag},
                {"headers", headers_j}
            };

            json payload_fields = codec::BuildSafePayloadFields(decoded_body, max_bytes, "payload");
            for (auto it = payload_fields.begin(); it != payload_fields.end(); ++it) {
                entry[it.key()] = it.value();
            }

            json zob_plain;
            std::string zob_tx;
            if (sandbox::dls27::DLS27PrDEngine::TryDecodeZobRequest(decoded_body, zob_plain, zob_tx)) {
                entry["decoded_zob_type"] = zob_tx;
                entry["decoded_zob_json"] = std::move(zob_plain);
            }

            AppendJsonLineLocked(log_path, entry);
        } catch (...) {
        }
    }

    void RecordSecureTransportPair(const std::string& peer_domain,
                                   const std::string& method,
                                   const std::string& uri,
                                   const std::map<std::string, std::string>& req_headers,
                                   const std::string& req_decoded_body,
                                   const std::string& req_compression,
                                   int resp_status,
                                   const std::map<std::string, std::string>& resp_headers,
                                   const std::string& resp_decoded_body,
                                   const std::string& resp_compression,
                                   const std::string& saved_capture_file,
                                   const std::string& transport_name = "SecureTransport") noexcept {
        total_requests_.fetch_add(1, std::memory_order_relaxed);
        secure_transport_pairs_.fetch_add(1, std::memory_order_relaxed);

        try {
            bool enabled = false, log_all = true, log_unmatched = true;
            size_t max_bytes = 32768;
            std::string log_path;
            SandboxConfigManager::Instance().GetLoggerSettings(
                enabled, log_all, log_unmatched, max_bytes, log_path);
            if (!enabled) return;

            json req_hdr_j = json::object();
            for (const auto& kv : req_headers) {
                req_hdr_j[codec::SanitizeUtf8(kv.first)] = codec::SanitizeUtf8(kv.second);
            }
            json resp_hdr_j = json::object();
            for (const auto& kv : resp_headers) {
                resp_hdr_j[codec::SanitizeUtf8(kv.first)] = codec::SanitizeUtf8(kv.second);
            }

            json req_block = {
                {"method", codec::SanitizeUtf8(method)},
                {"host", codec::SanitizeUtf8(peer_domain)},
                {"uri", codec::SanitizeUtf8(uri)},
                {"compression", req_compression},
                {"headers", req_hdr_j}
            };
            json req_pf = codec::BuildSafePayloadFields(req_decoded_body, max_bytes, "body");
            for (auto it = req_pf.begin(); it != req_pf.end(); ++it) {
                req_block[it.key()] = it.value();
            }
            json zob_plain;
            std::string zob_tx;
            if (sandbox::dls27::DLS27PrDEngine::TryDecodeZobRequest(req_decoded_body, zob_plain, zob_tx)) {
                req_block["decoded_zob_type"] = zob_tx;
                req_block["decoded_zob_json"] = std::move(zob_plain);
            }

            json resp_block = {
                {"status_code", resp_status},
                {"compression", resp_compression},
                {"headers", resp_hdr_j}
            };
            json resp_pf = codec::BuildSafePayloadFields(resp_decoded_body, max_bytes, "body");
            for (auto it = resp_pf.begin(); it != resp_pf.end(); ++it) {
                resp_block[it.key()] = it.value();
            }

            json entry = {
                {"timestamp_ms", NowMs()},
                {"iso_utc", NowIsoUtc()},
                {"mode", SandboxConfigManager::Instance().GetSandboxModeString()},
                {"transport", transport_name},
                {"capture_template_file", saved_capture_file},
                {"request", req_block},
                {"response", resp_block}
            };

            AppendJsonLineLocked(log_path, entry);
        } catch (...) {
        }
    }

    uint64_t TotalRequests() const {
        return total_requests_.load(std::memory_order_relaxed);
    }

    uint64_t UnmatchedRequests() const {
        return unmatched_requests_.load(std::memory_order_relaxed);
    }

    uint64_t SecureTransportPairs() const {
        return secure_transport_pairs_.load(std::memory_order_relaxed);
    }

private:
    TrafficLogger() = default;

    static int64_t NowMs() {
        struct timespec ts{};
        clock_gettime(CLOCK_REALTIME, &ts);
        return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
    }

    static std::string NowIsoUtc() {
        struct timespec ts{};
        clock_gettime(CLOCK_REALTIME, &ts);
        char iso_buf[32]{};
        struct tm utc_tm{};
        gmtime_r(&ts.tv_sec, &utc_tm);
        std::strftime(iso_buf, sizeof(iso_buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
        return std::string(iso_buf);
    }

    void AppendJsonLineLocked(const std::string& log_path, const json& entry) {
        std::string line = entry.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
        std::lock_guard<std::mutex> lk(write_mtx_);
        FILE* fp = std::fopen(log_path.c_str(), "ab");
        if (fp != nullptr) {
            std::fwrite(line.data(), 1, line.size(), fp);
            std::fflush(fp);
            std::fclose(fp);
        }
    }

    std::mutex write_mtx_;
    std::atomic<uint64_t> total_requests_{0};
    std::atomic<uint64_t> unmatched_requests_{0};
    std::atomic<uint64_t> secure_transport_pairs_{0};
};

// ==================== HTTP/1.1 Stream Parser & Capture Template Store ====================

class SecureTransportCaptureManager {
public:
    struct ParsedHttpRequest {
        std::string method;
        std::string uri;
        std::string host;
        std::map<std::string, std::string> headers;
        std::string raw_body;
    };

    struct ParsedHttpResponse {
        int status_code{200};
        std::map<std::string, std::string> headers;
        std::string raw_body;
    };

    struct ConnectionStream {
        std::string peer_domain;
        std::string tx_buffer;
        std::string rx_buffer;
        std::deque<ParsedHttpRequest> pending_requests;
    };

    static SecureTransportCaptureManager& Instance() {
        static SecureTransportCaptureManager s_mgr;
        return s_mgr;
    }

    void OnWritePlaintext(uintptr_t ctx_key,
                          const std::string& peer_domain,
                          const char* data,
                          size_t len) noexcept {
        if (data == nullptr || len == 0) return;
        try {
            std::lock_guard<std::mutex> lk(mtx_);
            auto& conn = streams_[ctx_key];
            if (!peer_domain.empty()) conn.peer_domain = peer_domain;
            if (conn.tx_buffer.size() + len > kMaxStreamBufferBytes) {
                conn.tx_buffer.clear();
            }
            conn.tx_buffer.append(data, len);

            ParsedHttpRequest req;
            while (TryConsumeHttpRequest(conn.tx_buffer, req)) {
                if (req.host.empty()) req.host = conn.peer_domain;
                conn.pending_requests.push_back(std::move(req));
                if (conn.pending_requests.size() > 32) {
                    conn.pending_requests.pop_front();
                }
            }
        } catch (...) {
        }
    }

    void OnReadPlaintext(uintptr_t ctx_key,
                         const std::string& peer_domain,
                         const char* data,
                         size_t len) noexcept {
        if (data == nullptr || len == 0) return;
        std::vector<std::pair<ParsedHttpRequest, ParsedHttpResponse>> completed_pairs;
        std::string resolved_domain;

        try {
            std::lock_guard<std::mutex> lk(mtx_);
            auto& conn = streams_[ctx_key];
            if (!peer_domain.empty()) conn.peer_domain = peer_domain;
            resolved_domain = conn.peer_domain;

            if (conn.rx_buffer.size() + len > kMaxStreamBufferBytes) {
                conn.rx_buffer.clear();
            }
            conn.rx_buffer.append(data, len);

            ParsedHttpResponse resp;
            while (TryConsumeHttpResponse(conn.rx_buffer, resp)) {
                ParsedHttpRequest req;
                if (!conn.pending_requests.empty()) {
                    req = std::move(conn.pending_requests.front());
                    conn.pending_requests.pop_front();
                } else {
                    req.method = "UNKNOWN";
                    req.uri = "/";
                    req.host = resolved_domain;
                }
                completed_pairs.emplace_back(std::move(req), std::move(resp));
            }
        } catch (...) {
        }

        for (const auto& pair : completed_pairs) {
            PersistCapturedPair(resolved_domain, pair.first, pair.second);
        }
    }

    void OnContextClosed(uintptr_t ctx_key) noexcept {
        std::vector<std::pair<ParsedHttpRequest, ParsedHttpResponse>> flushed;
        std::string resolved_domain;

        try {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = streams_.find(ctx_key);
            if (it == streams_.end()) return;

            resolved_domain = it->second.peer_domain;
            if (!it->second.rx_buffer.empty()) {
                ParsedHttpResponse resp;
                if (TryFlushConnectionCloseResponse(it->second.rx_buffer, resp)) {
                    ParsedHttpRequest req;
                    if (!it->second.pending_requests.empty()) {
                        req = std::move(it->second.pending_requests.front());
                        it->second.pending_requests.pop_front();
                    } else {
                        req.method = "UNKNOWN";
                        req.uri = "/";
                        req.host = resolved_domain;
                    }
                    flushed.emplace_back(std::move(req), std::move(resp));
                }
            }
            streams_.erase(it);
        } catch (...) {
        }

        for (const auto& pair : flushed) {
            PersistCapturedPair(resolved_domain, pair.first, pair.second, "SecureTransport");
        }
    }

    void RecordExternalCapturedPair(const std::string& transport_name,
                                    const std::string& host,
                                    const std::string& method,
                                    const std::string& uri,
                                    const std::map<std::string, std::string>& req_headers,
                                    const std::string& req_raw_body,
                                    int resp_status,
                                    const std::map<std::string, std::string>& resp_headers,
                                    const std::string& resp_raw_body) noexcept {
        ParsedHttpRequest req;
        req.method   = method;
        req.uri      = uri;
        req.host     = host;
        req.headers  = req_headers;
        req.raw_body = req_raw_body;

        ParsedHttpResponse resp;
        resp.status_code = resp_status;
        resp.headers     = resp_headers;
        resp.raw_body    = resp_raw_body;

        PersistCapturedPair(host, req, resp, transport_name);
    }

    size_t CountSavedTemplates() const {
        std::string dir = SandboxConfigManager::Instance().GetCapturesDir();
        if (dir.empty()) return 0;
        DIR* dp = opendir(dir.c_str());
        if (!dp) return 0;
        size_t count = 0;
        struct dirent* ent = nullptr;
        while ((ent = readdir(dp)) != nullptr) {
            std::string name(ent->d_name);
            if (name.size() > 4 && name.compare(name.size() - 4, 4, ".bin") == 0) {
                ++count;
            }
        }
        closedir(dp);
        return count;
    }

    bool TryLoadReplayTemplate(const std::string& raw_path,
                               int& out_status,
                               std::string& out_content_type,
                               std::string& out_body) const {
        try {
            std::string dir = SandboxConfigManager::Instance().GetCapturesDir();
            if (dir.empty()) return false;

            std::string stem = codec::SanitizeUriForCaptureFilename(raw_path);
            std::string bin_path  = dir + "/" + stem + ".bin";
            std::string meta_path = dir + "/" + stem + ".meta.json";

            std::ifstream bifs(bin_path, std::ios::in | std::ios::binary);
            if (!bifs.is_open()) return false;
            std::ostringstream boss;
            boss << bifs.rdbuf();
            std::string raw_bin = boss.str();
            if (raw_bin.empty()) return false;

            out_status = 200;
            out_content_type = "application/octet-stream";

            std::ifstream mifs(meta_path, std::ios::in | std::ios::binary);
            if (mifs.is_open()) {
                std::ostringstream moss;
                moss << mifs.rdbuf();
                json meta = json::parse(moss.str(), nullptr, false);
                if (!meta.is_discarded() && meta.is_object()) {
                    out_status = meta.value("status_code", 200);
                    std::string ct = meta.value("content_type", "");
                    if (!ct.empty()) out_content_type = ct;
                }
            }

            // If the captured payload is valid UTF-8 JSON, inject/sync high-quota sandbox wallet values
            if (codec::IsValidUtf8(raw_bin)) {
                json parsed = json::parse(raw_bin, nullptr, false);
                if (!parsed.is_discarded() && parsed.is_object()) {
                    InjectSandboxQuotaIntoCapturedJson(parsed);
                    out_body = parsed.dump(-1, ' ', false, json::error_handler_t::replace);
                    if (out_content_type == "application/octet-stream") {
                        out_content_type = "application/json; charset=utf-8";
                    }
                    return true;
                }
            }

            // Binary FPMJ or proprietary blob: replay exact 1:1 raw bytes
            out_body = std::move(raw_bin);
            return true;
        } catch (...) {
            return false;
        }
    }

private:
    SecureTransportCaptureManager() = default;

    static constexpr size_t kMaxStreamBufferBytes = 4 * 1024 * 1024;

    static void InjectSandboxQuotaIntoCapturedJson(json& doc) {
        auto prof = sandbox::db::SandboxDatabase::Instance().HandleGetFullProfile();
        int64_t coins = prof["wallet"].value("coins", 50000000LL);
        int64_t gems  = prof["wallet"].value("gems", 500000LL);

        if (doc.contains("Extra") && doc["Extra"].is_object()) {
            doc["Extra"]["Coins"] = std::max<int64_t>(doc["Extra"].value("Coins", 0LL), coins);
            doc["Extra"]["Gems"]  = std::max<int64_t>(doc["Extra"].value("Gems", 0LL), gems);
        }
        if (doc.contains("Coins") && doc["Coins"].is_number_integer()) {
            doc["Coins"] = std::max<int64_t>(doc["Coins"].get<int64_t>(), coins);
        }
        if (doc.contains("Gems") && doc["Gems"].is_number_integer()) {
            doc["Gems"] = std::max<int64_t>(doc["Gems"].get<int64_t>(), gems);
        }
        if (doc.contains("coins") && doc["coins"].is_number_integer()) {
            doc["coins"] = std::max<int64_t>(doc["coins"].get<int64_t>(), coins);
        }
        if (doc.contains("gems") && doc["gems"].is_number_integer()) {
            doc["gems"] = std::max<int64_t>(doc["gems"].get<int64_t>(), gems);
        }
    }

    static bool ParseHeaderMap(const std::string& header_block,
                               std::string& out_start_line,
                               std::map<std::string, std::string>& out_headers) {
        size_t line_end = header_block.find("\r\n");
        if (line_end == std::string::npos) return false;
        out_start_line = header_block.substr(0, line_end);
        out_headers.clear();

        size_t cur = line_end + 2;
        while (cur < header_block.size()) {
            size_t next = header_block.find("\r\n", cur);
            std::string line = (next == std::string::npos)
                                   ? header_block.substr(cur)
                                   : header_block.substr(cur, next - cur);
            auto colon = line.find(':');
            if (colon != std::string::npos && colon > 0) {
                std::string k = codec::TrimCopy(line.substr(0, colon));
                std::string v = codec::TrimCopy(line.substr(colon + 1));
                out_headers[k] = v;
            }
            if (next == std::string::npos) break;
            cur = next + 2;
        }
        return true;
    }

    static bool TryDecodeChunkedBody(const std::string& buf,
                                     size_t body_offset,
                                     std::string& out_unchunked,
                                     size_t& out_total_consumed) {
        size_t pos = body_offset;
        std::string decoded;
        while (true) {
            size_t crlf = buf.find("\r\n", pos);
            if (crlf == std::string::npos) return false;
            std::string size_line = buf.substr(pos, crlf - pos);
            auto semi = size_line.find(';');
            if (semi != std::string::npos) size_line = size_line.substr(0, semi);
            size_line = codec::TrimCopy(size_line);
            if (size_line.empty()) return false;

            char* endptr = nullptr;
            unsigned long chunk_size = std::strtoul(size_line.c_str(), &endptr, 16);
            if (endptr == size_line.c_str() || chunk_size > kMaxStreamBufferBytes) return false;

            pos = crlf + 2;
            if (chunk_size == 0) {
                // Consume trailer headers ending with empty \r\n (or immediate \r\n)
                if (pos + 2 <= buf.size() && buf.compare(pos, 2, "\r\n") == 0) {
                    out_total_consumed = pos + 2;
                    out_unchunked = std::move(decoded);
                    return true;
                }
                size_t trailer_end = buf.find("\r\n\r\n", pos);
                if (trailer_end != std::string::npos) {
                    out_total_consumed = trailer_end + 4;
                    out_unchunked = std::move(decoded);
                    return true;
                }
                return false;
            }

            if (pos + chunk_size + 2 > buf.size()) return false;
            decoded.append(buf, pos, chunk_size);
            pos += chunk_size;
            if (buf.compare(pos, 2, "\r\n") != 0) return false;
            pos += 2;
        }
    }

    static bool TryConsumeHttpRequest(std::string& buf, ParsedHttpRequest& out_req) {
        size_t hdr_end = buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return false;

        std::string start_line;
        std::map<std::string, std::string> hdrs;
        if (!ParseHeaderMap(buf.substr(0, hdr_end), start_line, hdrs)) {
            buf.erase(0, hdr_end + 4);
            return false;
        }

        size_t sp1 = start_line.find(' ');
        size_t sp2 = (sp1 != std::string::npos) ? start_line.find(' ', sp1 + 1) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            buf.erase(0, hdr_end + 4);
            return false;
        }

        std::string method = start_line.substr(0, sp1);
        std::string uri    = start_line.substr(sp1 + 1, sp2 - sp1 - 1);
        size_t body_start  = hdr_end + 4;

        std::string te = codec::ToLowerCopy(codec::FindHeaderCaseInsensitive(hdrs, "transfer-encoding"));
        std::string cl = codec::FindHeaderCaseInsensitive(hdrs, "content-length");

        std::string body;
        size_t consumed = body_start;
        if (te.find("chunked") != std::string::npos) {
            if (!TryDecodeChunkedBody(buf, body_start, body, consumed)) return false;
        } else if (!cl.empty()) {
            long long content_len = std::atoll(cl.c_str());
            if (content_len < 0) content_len = 0;
            size_t ulen = static_cast<size_t>(content_len);
            if (body_start + ulen > buf.size()) return false;
            body = buf.substr(body_start, ulen);
            consumed = body_start + ulen;
        }

        out_req.method   = std::move(method);
        out_req.uri      = std::move(uri);
        out_req.host     = codec::FindHeaderCaseInsensitive(hdrs, "host");
        out_req.headers  = std::move(hdrs);
        out_req.raw_body = std::move(body);
        buf.erase(0, consumed);
        return true;
    }

    static bool TryConsumeHttpResponse(std::string& buf, ParsedHttpResponse& out_resp) {
        size_t hdr_end = buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return false;

        std::string start_line;
        std::map<std::string, std::string> hdrs;
        if (!ParseHeaderMap(buf.substr(0, hdr_end), start_line, hdrs)) {
            buf.erase(0, hdr_end + 4);
            return false;
        }
        if (start_line.rfind("HTTP/", 0) != 0) {
            buf.erase(0, hdr_end + 4);
            return false;
        }

        int status_code = 200;
        size_t sp = start_line.find(' ');
        if (sp != std::string::npos) {
            status_code = std::atoi(start_line.c_str() + sp + 1);
        }

        size_t body_start = hdr_end + 4;
        std::string te = codec::ToLowerCopy(codec::FindHeaderCaseInsensitive(hdrs, "transfer-encoding"));
        std::string cl = codec::FindHeaderCaseInsensitive(hdrs, "content-length");

        std::string body;
        size_t consumed = body_start;
        if (te.find("chunked") != std::string::npos) {
            if (!TryDecodeChunkedBody(buf, body_start, body, consumed)) return false;
        } else if (!cl.empty()) {
            long long content_len = std::atoll(cl.c_str());
            if (content_len < 0) content_len = 0;
            size_t ulen = static_cast<size_t>(content_len);
            if (body_start + ulen > buf.size()) return false;
            body = buf.substr(body_start, ulen);
            consumed = body_start + ulen;
        } else if (status_code == 204 || status_code == 304) {
            consumed = body_start;
        } else {
            // Connection: close response without Content-Length; wait for SSLClose
            return false;
        }

        out_resp.status_code = status_code;
        out_resp.headers     = std::move(hdrs);
        out_resp.raw_body    = std::move(body);
        buf.erase(0, consumed);
        return true;
    }

    static bool TryFlushConnectionCloseResponse(std::string& buf, ParsedHttpResponse& out_resp) {
        size_t hdr_end = buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return false;
        std::string start_line;
        std::map<std::string, std::string> hdrs;
        if (!ParseHeaderMap(buf.substr(0, hdr_end), start_line, hdrs)) return false;
        if (start_line.rfind("HTTP/", 0) != 0) return false;

        int status_code = 200;
        size_t sp = start_line.find(' ');
        if (sp != std::string::npos) status_code = std::atoi(start_line.c_str() + sp + 1);

        out_resp.status_code = status_code;
        out_resp.headers     = std::move(hdrs);
        out_resp.raw_body    = buf.substr(hdr_end + 4);
        buf.clear();
        return true;
    }

    void PersistCapturedPair(const std::string& peer_domain,
                             const ParsedHttpRequest& req,
                             const ParsedHttpResponse& resp,
                             const std::string& transport_name = "SecureTransport") noexcept {
        try {
            std::string decoded_req, req_comp;
            codec::DecodeCompressedBody(req.raw_body, req.headers, decoded_req, req_comp);

            std::string decoded_resp, resp_comp;
            codec::DecodeCompressedBody(resp.raw_body, resp.headers, decoded_resp, resp_comp);

            std::string saved_rel;
            std::string cap_dir = SandboxConfigManager::Instance().GetCapturesDir();
            if (!cap_dir.empty() && !decoded_resp.empty() && resp.status_code >= 200 && resp.status_code < 400) {
                std::string stem = codec::SanitizeUriForCaptureFilename(req.uri);
                json zob_probe;
                std::string zob_tx;
                if (sandbox::dls27::DLS27PrDEngine::TryDecodeZobRequest(decoded_req, zob_probe, zob_tx) &&
                    !zob_tx.empty()) {
                    stem += "_" + codec::SanitizeUriForCaptureFilename(zob_tx);
                }
                std::string bin_path  = cap_dir + "/" + stem + ".bin";
                std::string meta_path = cap_dir + "/" + stem + ".meta.json";

                {
                    std::lock_guard<std::mutex> flk(file_mtx_);
                    FILE* bfp = std::fopen(bin_path.c_str(), "wb");
                    if (bfp != nullptr) {
                        std::fwrite(decoded_resp.data(), 1, decoded_resp.size(), bfp);
                        std::fflush(bfp);
                        std::fclose(bfp);
                    }

                    std::string ct = codec::FindHeaderCaseInsensitive(resp.headers, "content-type");
                    if (ct.empty()) ct = "application/octet-stream";

                    json hdrs_j = json::object();
                    for (const auto& kv : resp.headers) {
                        hdrs_j[codec::SanitizeUtf8(kv.first)] = codec::SanitizeUtf8(kv.second);
                    }

                    bool is_fpmj = (decoded_resp.size() >= 4 && decoded_resp.compare(0, 4, "FPMJ") == 0);
                    bool is_json = false;
                    if (codec::IsValidUtf8(decoded_resp)) {
                        json probe = json::parse(decoded_resp, nullptr, false);
                        is_json = !probe.is_discarded();
                    }

                    json meta = {
                        {"transport", transport_name},
                        {"method", codec::SanitizeUtf8(req.method)},
                        {"host", codec::SanitizeUtf8(peer_domain.empty() ? req.host : peer_domain)},
                        {"uri", codec::SanitizeUtf8(req.uri)},
                        {"status_code", resp.status_code},
                        {"content_type", codec::SanitizeUtf8(ct)},
                        {"decoded_body_bytes", decoded_resp.size()},
                        {"wire_compression", resp_comp},
                        {"is_fpmj", is_fpmj},
                        {"is_json", is_json},
                        {"response_headers", hdrs_j}
                    };
                    std::string mstr = meta.dump(2) + "\n";
                    FILE* mfp = std::fopen(meta_path.c_str(), "wb");
                    if (mfp != nullptr) {
                        std::fwrite(mstr.data(), 1, mstr.size(), mfp);
                        std::fflush(mfp);
                        std::fclose(mfp);
                    }
                }
                saved_rel = "captures/" + stem + ".bin";
            }

            TrafficLogger::Instance().RecordSecureTransportPair(
                peer_domain.empty() ? req.host : peer_domain,
                req.method, req.uri, req.headers, decoded_req, req_comp,
                resp.status_code, resp.headers, decoded_resp, resp_comp,
                saved_rel, transport_name);

            BootTraceLogger::Instance().Log(
                transport_name,
                req.method + " " + (peer_domain.empty() ? req.host : peer_domain) + req.uri +
                " -> HTTP " + std::to_string(resp.status_code) +
                " (" + std::to_string(decoded_resp.size()) + "B)");
        } catch (...) {
        }
    }

    mutable std::mutex mtx_;
    std::mutex file_mtx_;
    std::unordered_map<uintptr_t, ConnectionStream> streams_;
};

// ==================== Local Sandbox Router & Loopback HTTP Server ====================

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

            if (SandboxConfigManager::IsStaticMediaPath(codec::ToLowerCopy(ctx.raw_path))) {
                TrafficLogger::Instance().RecordRequest(ctx, decoded_body, compression_tag, ctx.raw_path, false);
                return {404, "application/octet-stream", "", false};
            }

            auto& cfg = SandboxConfigManager::Instance();
            auto& db  = sandbox::db::SandboxDatabase::Instance();

            // 0. Hot-editable static overrides in sandbox_config.json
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

            // 2. Asset Delivery Manifest Gateway
            if (canonical == "/AssetDelivery") {
                int cap_status = 200;
                std::string cap_ct, cap_body;
                if (SecureTransportCaptureManager::Instance().TryLoadReplayTemplate(
                        ctx.raw_path, cap_status, cap_ct, cap_body)) {
                    TrafficLogger::Instance().RecordRequest(
                        ctx, decoded_body, compression_tag, "replay:" + canonical, true);
                    return {cap_status, cap_ct, cap_body, true};
                }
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

            // 3. Core DLS27 v27.040 Frontline RPC Gateway (`zob` -> authoritative `DLS27PrDEngine` -> `b&z` + exact `el`)
            if (canonical == "/internal/dls_frontline") {
                std::string tx_type;
                std::string resp_body =
                    sandbox::dls27::DLS27PrDEngine::Instance().HandleFrontlineRawRequest(decoded_body, tx_type);
                TrafficLogger::Instance().RecordRequest(
                    ctx, decoded_body, compression_tag, "dls27_prd_engine:" + tx_type, true);
                BootTraceLogger::Instance().Log(
                    "PrDEngine", "TX=" + tx_type + " -> HTTP 200 (" + std::to_string(resp_body.size()) + "B)");
                return {200, "application/json; charset=utf-8", std::move(resp_body), true};
            }

            json req_json = codec::ParseRequestBodyToJson(decoded_body, ctx.headers);
            json resp;

            if (canonical == "/internal/iap_validation") {
                (void)db.HandleIAPValidation(ctx.raw_path, req_json);
                resp = sandbox::dls27::DLS27PrDEngine::Instance().HandleExternalIapValidation(req_json);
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
                int cap_status = 200;
                std::string cap_ct, cap_body;
                if (SecureTransportCaptureManager::Instance().TryLoadReplayTemplate(
                        ctx.raw_path, cap_status, cap_ct, cap_body)) {
                    TrafficLogger::Instance().RecordRequest(
                        ctx, decoded_body, compression_tag, "capture_replay:" + ctx.raw_path, true);
                    return {cap_status, cap_ct, cap_body, true};
                }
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
            res.set_header("Date", codec::BuildHttpRfc1123DateUtc());
            res.set_header("X-Sandbox-Backend", "DLS2027-v4.2-ARM64");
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
