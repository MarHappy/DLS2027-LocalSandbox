#pragma once
// FCMobileCoreEngine.hpp
// Pure C++17 Cross-Platform Core Engine for EA SPORTS FC Mobile v28.0.01 LocalSandbox (v1.0 -> v2.0 foundation).
// Provides:
//   1. W^X-safe __DATA Hook Control Block ABI (0x10c043f40)
//   2. BootTraceLogger (millisecond trace log in Documents/LocalSandbox/logs/boot_trace.log)
//   3. Strict RFC 3629 UTF-8 Validator, Sanitizer, Base64/Hex Encoder & Zlib/Gzip Decoder
//   4. Schema-less Google Protobuf Wire-Format Inspector (extracts field tags & embedded RPC strings)
//   5. Streaming HTTP/1.1 Keep-Alive & Chunked Request/Response Pair Reassembler (for DirtySDK ProtoSSL & SecureTransport)
//   6. Thread-Safe CaptureStorageEngine & RuntimeConfig Persistence

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <unordered_map>
#include <vector>

#include <zlib.h>
#include <nlohmann/json.hpp>

namespace fcmobile {

// Fixed Mach-O virtual addresses in com.ea.ios.fifamobile v28.0.01 (arm64, unslid base 0x100000000)
namespace offsets {
    constexpr uintptr_t kMachOBaseVa              = 0x100000000ULL;
    constexpr uintptr_t kTextCaveTrampolineVa     = 0x1067bc100ULL;
    constexpr uintptr_t kDataHookControlBlockVa   = 0x10c043f40ULL; // 192-byte zeroed RW tail after __bss (0x10c043f30..0x10c044000)

    // DirtySDK ProtoSSL & ConnectionManager HTTP/2 control
    constexpr uintptr_t kProtoSSLConnectVa        = 0x101b71d24ULL;
    constexpr uintptr_t kProtoSSLSendVa           = 0x101b754f0ULL;
    constexpr uintptr_t kProtoSSLRecvVa           = 0x101b75af8ULL;
    constexpr uintptr_t kValToBoolVa              = 0x102770d98ULL; // Called at 0x1052f3e00 in system_setConnectionManagerHttp2Enabled

    // Native Engine Frame Rate & Refresh Rate routines
    constexpr uintptr_t kGetTargetFPSModeVa       = 0x1036b8ee4ULL;
    constexpr uintptr_t kSetTargetFPSModeVa       = 0x1036b8f18ULL; // mode: 3 -> 120 FPS, 1 -> 60 FPS, 2 -> 30 FPS, 0 -> background pause
    constexpr uintptr_t kGetMaxRefreshRateVa      = 0x1036b8f58ULL;
    constexpr uintptr_t kBss120HzFlagVa           = 0x10be5880cULL; // uint8_t: 1 -> 120Hz, 0 -> 60Hz
    constexpr uintptr_t kDeviceSettingsGetVa      = 0x1051bf9b0ULL;

    constexpr uint64_t  kControlBlockMagic        = 0x46434D5342583031ULL; // "FCMSBX01"
} // namespace offsets

// Must strictly match the ARM64 assembly trampolines injected at 0x1067bc100!
struct alignas(16) FCMobileHookControlBlock {
    uint64_t magic;                // +0x00: kControlBlockMagic ("FCMSBX01")
    void*    on_protossl_connect;  // +0x08: int32_t (*)(void* pState, int32_t iSecure, const char* pAddr, uint32_t uAddr, int32_t iPort)
    void*    on_protossl_send;     // +0x10: int32_t (*)(void* pState, const char* pBuffer, int32_t iLength)
    void*    on_protossl_recv;     // +0x18: int32_t (*)(void* pState, char* pBuffer, int32_t iLength)
    uint64_t force_http1_flag;     // +0x20: 1 = force HTTP/1.1 in SetHttp2Enabled, 0 = allow HTTP/2
    uint64_t forced_fps_mode;      // +0x28: 0 = untouched, 3 = 120 FPS, 1 = 60 FPS, 2 = 30 FPS
    uint64_t ultra_unlock_flag;    // +0x30: 1 = unlock flagship GPU/CPU spec & Ultra preset, 0 = default
    uint64_t reserved_slot;        // +0x38: reserved
};
static_assert(sizeof(FCMobileHookControlBlock) == 64, "FCMobileHookControlBlock ABI size mismatch");

inline uint64_t TargetFpsToEngineMode(int target_fps) {
    if (target_fps >= 90) return 3ULL; // 120 FPS engine mode
    if (target_fps >= 45) return 1ULL; // 60 FPS engine mode
    if (target_fps > 0)   return 2ULL; // 30 FPS engine mode
    return 0ULL;
}

namespace util {

inline std::string UtcTimestampIso8601() {
    using namespace std::chrono;
    const auto now = system_clock::now();
    const auto ms = duration_cast<milliseconds>(now.time_since_epoch()) % 1000;
    const std::time_t tt = system_clock::to_time_t(now);
    std::tm tm_utc{};
#if defined(_WIN32)
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[40]{};
    std::snprintf(buf, sizeof(buf), "%04d-%02d-%02dT%02d:%02d:%02d.%03dZ",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec,
                  static_cast<int>(ms.count()));
    return std::string(buf);
}

inline std::string CompactTimestampForFolder() {
    using namespace std::chrono;
    const auto now = system_clock::now();
    const std::time_t tt = system_clock::to_time_t(now);
    std::tm tm_utc{};
#if defined(_WIN32)
    gmtime_s(&tm_utc, &tt);
#else
    gmtime_r(&tt, &tm_utc);
#endif
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "%04d%02d%02d_%02d%02d%02d",
                  tm_utc.tm_year + 1900, tm_utc.tm_mon + 1, tm_utc.tm_mday,
                  tm_utc.tm_hour, tm_utc.tm_min, tm_utc.tm_sec);
    return std::string(buf);
}

inline std::string ToLowerAscii(std::string s) {
    for (char& c : s) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return s;
}

inline std::string TrimAscii(const std::string& s) {
    size_t b = 0;
    while (b < s.size() && (s[b] == ' ' || s[b] == '\t' || s[b] == '\r' || s[b] == '\n')) ++b;
    size_t e = s.size();
    while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t' || s[e - 1] == '\r' || s[e - 1] == '\n')) --e;
    return s.substr(b, e - b);
}

// Strict RFC 3629 UTF-8 check; rejects NUL and binary control characters (< 0x20 except \t\r\n)
inline bool IsValidPrintableUtf8(const std::string& data) {
    const auto* bytes = reinterpret_cast<const uint8_t*>(data.data());
    const size_t len = data.size();
    size_t i = 0;
    while (i < len) {
        const uint8_t b0 = bytes[i];
        if (b0 < 0x80) {
            if (b0 < 0x20 && b0 != '\t' && b0 != '\r' && b0 != '\n') return false;
            if (b0 == 0x7F) return false;
            ++i;
        } else if (b0 >= 0xC2 && b0 <= 0xDF) {
            if (i + 1 >= len) return false;
            if ((bytes[i + 1] & 0xC0) != 0x80) return false;
            i += 2;
        } else if (b0 >= 0xE0 && b0 <= 0xEF) {
            if (i + 2 >= len) return false;
            const uint8_t b1 = bytes[i + 1];
            const uint8_t b2 = bytes[i + 2];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80) return false;
            if (b0 == 0xE0 && b1 < 0xA0) return false; // overlong
            if (b0 == 0xED && b1 >= 0xA0) return false; // UTF-16 surrogate
            i += 3;
        } else if (b0 >= 0xF0 && b0 <= 0xF4) {
            if (i + 3 >= len) return false;
            const uint8_t b1 = bytes[i + 1];
            const uint8_t b2 = bytes[i + 2];
            const uint8_t b3 = bytes[i + 3];
            if ((b1 & 0xC0) != 0x80 || (b2 & 0xC0) != 0x80 || (b3 & 0xC0) != 0x80) return false;
            if (b0 == 0xF0 && b1 < 0x90) return false;
            if (b0 == 0xF4 && b1 >= 0x90) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

inline std::string SanitizeUtf8(const std::string& input) {
    std::string out;
    out.reserve(input.size());
    const auto* bytes = reinterpret_cast<const uint8_t*>(input.data());
    const size_t len = input.size();
    size_t i = 0;
    while (i < len) {
        const uint8_t b0 = bytes[i];
        if (b0 < 0x80) {
            if (b0 >= 0x20 && b0 != 0x7F) {
                out.push_back(static_cast<char>(b0));
            } else if (b0 == '\t' || b0 == '\r' || b0 == '\n') {
                out.push_back(static_cast<char>(b0));
            } else {
                out.push_back('?');
            }
            ++i;
        } else if (b0 >= 0xC2 && b0 <= 0xDF && i + 1 < len && (bytes[i + 1] & 0xC0) == 0x80) {
            out.append(input, i, 2);
            i += 2;
        } else if (b0 >= 0xE0 && b0 <= 0xEF && i + 2 < len &&
                   (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80 &&
                   !(b0 == 0xE0 && bytes[i + 1] < 0xA0) && !(b0 == 0xED && bytes[i + 1] >= 0xA0)) {
            out.append(input, i, 3);
            i += 3;
        } else if (b0 >= 0xF0 && b0 <= 0xF4 && i + 3 < len &&
                   (bytes[i + 1] & 0xC0) == 0x80 && (bytes[i + 2] & 0xC0) == 0x80 &&
                   (bytes[i + 3] & 0xC0) == 0x80 &&
                   !(b0 == 0xF0 && bytes[i + 1] < 0x90) && !(b0 == 0xF4 && bytes[i + 1] >= 0x90)) {
            out.append(input, i, 4);
            i += 4;
        } else {
            out.push_back('?');
            ++i;
        }
    }
    return out;
}

inline std::string Base64Encode(const uint8_t* data, size_t len) {
    static constexpr char kTable[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = (i + 1 < len) ? data[i + 1] : 0;
        const uint32_t b2 = (i + 2 < len) ? data[i + 2] : 0;
        const uint32_t triple = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kTable[(triple >> 18) & 0x3F]);
        out.push_back(kTable[(triple >> 12) & 0x3F]);
        out.push_back((i + 1 < len) ? kTable[(triple >> 6) & 0x3F] : '=');
        out.push_back((i + 2 < len) ? kTable[triple & 0x3F] : '=');
    }
    return out;
}

inline std::string HexPreview(const std::string& data, size_t max_bytes = 128) {
    static constexpr char kHex[] = "0123456789abcdef";
    const size_t n = std::min(data.size(), max_bytes);
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        const uint8_t b = static_cast<uint8_t>(data[i]);
        out.push_back(kHex[(b >> 4) & 0x0F]);
        out.push_back(kHex[b & 0x0F]);
    }
    return out;
}

inline std::string SanitizeFilenameToken(const std::string& raw, size_t max_len = 96) {
    std::string out;
    out.reserve(std::min(raw.size(), max_len));
    for (char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_') {
            out.push_back(c);
        } else {
            if (out.empty() || out.back() != '_') out.push_back('_');
        }
        if (out.size() >= max_len) break;
    }
    while (!out.empty() && (out.front() == '_' || out.front() == '.')) out.erase(out.begin());
    while (!out.empty() && (out.back() == '_' || out.back() == '.')) out.pop_back();
    return out.empty() ? "endpoint" : out;
}

inline bool TryDecompressBody(const std::string& raw,
                              const std::string& content_encoding,
                              std::string& decoded_out,
                              size_t max_output_bytes = 8 * 1024 * 1024) {
    if (raw.empty()) {
        decoded_out.clear();
        return false;
    }
    const std::string enc = ToLowerAscii(content_encoding);
    const uint8_t b0 = static_cast<uint8_t>(raw[0]);
    const uint8_t b1 = raw.size() > 1 ? static_cast<uint8_t>(raw[1]) : 0;
    const bool has_gzip_magic = (raw.size() >= 2 && b0 == 0x1F && b1 == 0x8B);
    const bool has_zlib_magic = (raw.size() >= 2 && b0 == 0x78 &&
                                 (b1 == 0x01 || b1 == 0x5E || b1 == 0x9C || b1 == 0xDA));
    const bool header_indicates = (enc.find("gzip") != std::string::npos ||
                                   enc.find("deflate") != std::string::npos);
    if (!has_gzip_magic && !has_zlib_magic && !header_indicates) {
        decoded_out = raw;
        return false;
    }

    auto run_inflate = [&](int window_bits, std::string& dst) -> bool {
        z_stream zs{};
        zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(raw.data()));
        zs.avail_in = static_cast<uInt>(raw.size());
        if (inflateInit2(&zs, window_bits) != Z_OK) return false;

        dst.clear();
        char chunk[16384];
        int ret = Z_OK;
        while (ret == Z_OK) {
            zs.next_out = reinterpret_cast<Bytef*>(chunk);
            zs.avail_out = sizeof(chunk);
            ret = inflate(&zs, Z_NO_FLUSH);
            if (ret != Z_OK && ret != Z_STREAM_END) {
                inflateEnd(&zs);
                return false;
            }
            const size_t produced = sizeof(chunk) - zs.avail_out;
            if (dst.size() + produced > max_output_bytes) {
                inflateEnd(&zs);
                return false;
            }
            dst.append(chunk, produced);
        }
        inflateEnd(&zs);
        return ret == Z_STREAM_END;
    };

    if (run_inflate(15 + 32, decoded_out)) return true;
    if (header_indicates && run_inflate(-15, decoded_out)) return true;

    decoded_out = raw;
    return false;
}

} // namespace util

// Schema-less Google Protobuf wire scanner for instant Batch / BatchResponse inspection
namespace proto_inspect {

inline bool ReadVarint(const uint8_t* buf, size_t len, size_t& pos, uint64_t& val) {
    val = 0;
    int shift = 0;
    while (pos < len && shift < 64) {
        const uint8_t b = buf[pos++];
        val |= static_cast<uint64_t>(b & 0x7F) << shift;
        if ((b & 0x80) == 0) return true;
        shift += 7;
    }
    return false;
}

inline void ExtractPrintableAsciiTokens(const uint8_t* data,
                                        size_t len,
                                        std::vector<std::string>& out_strings,
                                        size_t max_strings = 24) {
    if (out_strings.size() >= max_strings) return;
    // Check if the entire slice is clean printable UTF-8/ASCII
    std::string candidate(reinterpret_cast<const char*>(data), len);
    if (len >= 3 && len <= 256 && util::IsValidPrintableUtf8(candidate)) {
        bool has_alpha = false;
        for (char c : candidate) {
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                has_alpha = true;
                break;
            }
        }
        if (has_alpha) {
            out_strings.push_back(util::SanitizeUtf8(candidate));
            return;
        }
    }
}

inline nlohmann::json InspectProtobufPayload(const std::string& payload, int depth = 0) {
    nlohmann::json summary = nlohmann::json::object();
    if (payload.empty()) {
        summary["looks_like_protobuf"] = false;
        return summary;
    }
    const auto* buf = reinterpret_cast<const uint8_t*>(payload.data());
    const size_t len = payload.size();
    size_t pos = 0;
    size_t valid_fields = 0;
    std::vector<std::string> field_tags;
    std::vector<std::string> strings_found;

    while (pos < len && valid_fields < 64) {
        uint64_t key = 0;
        if (!ReadVarint(buf, len, pos, key) || key == 0) {
            break;
        }
        const uint64_t field_num = key >> 3;
        const uint64_t wire_type = key & 0x7;
        if (field_num == 0 || field_num > 536870911ULL) {
            valid_fields = 0;
            break;
        }

        if (wire_type == 0) { // Varint
            uint64_t v = 0;
            if (!ReadVarint(buf, len, pos, v)) { valid_fields = 0; break; }
            if (field_tags.size() < 32) {
                field_tags.push_back(std::to_string(field_num) + ":varint(" + std::to_string(v) + ")");
            }
            ++valid_fields;
        } else if (wire_type == 1) { // 64-bit
            if (pos + 8 > len) { valid_fields = 0; break; }
            pos += 8;
            if (field_tags.size() < 32) field_tags.push_back(std::to_string(field_num) + ":fixed64");
            ++valid_fields;
        } else if (wire_type == 2) { // Length-delimited
            uint64_t sub_len = 0;
            if (!ReadVarint(buf, len, pos, sub_len) || pos + sub_len > len) {
                valid_fields = 0;
                break;
            }
            if (field_tags.size() < 32) {
                field_tags.push_back(std::to_string(field_num) + ":len(" + std::to_string(sub_len) + ")");
            }
            ExtractPrintableAsciiTokens(buf + pos, static_cast<size_t>(sub_len), strings_found);
            if (depth < 2 && sub_len >= 2 && sub_len <= 65536 && strings_found.size() < 24) {
                std::string nested(reinterpret_cast<const char*>(buf + pos), static_cast<size_t>(sub_len));
                auto sub_json = InspectProtobufPayload(nested, depth + 1);
                if (sub_json.value("looks_like_protobuf", false) && sub_json.contains("strings")) {
                    for (const auto& s : sub_json["strings"]) {
                        if (strings_found.size() >= 24) break;
                        strings_found.push_back(s.get<std::string>());
                    }
                }
            }
            pos += static_cast<size_t>(sub_len);
            ++valid_fields;
        } else if (wire_type == 5) { // 32-bit
            if (pos + 4 > len) { valid_fields = 0; break; }
            pos += 4;
            if (field_tags.size() < 32) field_tags.push_back(std::to_string(field_num) + ":fixed32");
            ++valid_fields;
        } else {
            valid_fields = 0;
            break;
        }
    }

    const bool consumed_cleanly = (valid_fields > 0 && (pos == len || valid_fields >= 64));
    summary["looks_like_protobuf"] = consumed_cleanly;
    if (consumed_cleanly) {
        summary["field_count_scanned"] = valid_fields;
        summary["fields"] = field_tags;
        if (!strings_found.empty()) {
            summary["strings"] = strings_found;
        }
    }
    return summary;
}

} // namespace proto_inspect

// BootTraceLogger: thread-safe append logger + ring buffer for UI overlay
class BootTraceLogger {
public:
    static BootTraceLogger& Instance() {
        static BootTraceLogger s_inst;
        return s_inst;
    }

    void Initialize(const std::string& log_file_path) {
        std::lock_guard<std::mutex> lk(mtx_);
        log_path_ = log_file_path;
        std::error_code ec;
        const auto parent = std::filesystem::path(log_file_path).parent_path();
        if (!parent.empty()) {
            std::filesystem::create_directories(parent, ec);
        }
    }

    void Log(const std::string& tag, const std::string& message) {
        const std::string ts = util::UtcTimestampIso8601();
        const std::string clean_msg = util::SanitizeUtf8(message);
        const std::string line = "[" + ts + "] [" + tag + "] " + clean_msg;

        std::lock_guard<std::mutex> lk(mtx_);
        ++event_count_;
        last_event_ = "[" + tag + "] " + clean_msg;
        if (!log_path_.empty()) {
            std::ofstream ofs(log_path_, std::ios::out | std::ios::app | std::ios::binary);
            if (ofs.is_open()) {
                ofs << line << "\n";
            }
        }
    }

    uint64_t EventCount() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return event_count_;
    }

    std::string LastEvent() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return last_event_;
    }

private:
    BootTraceLogger() = default;
    mutable std::mutex mtx_;
    std::string log_path_;
    uint64_t event_count_{0};
    std::string last_event_{"ready"};
};

struct RuntimeConfig {
    std::string schema_version = "2.0.7";
    std::string network_mode = "local_sandbox"; // "local_sandbox" | "passthrough_capture"
    bool force_http1_for_capture = true;
    int target_fps = 120; // 120, 60, or 30
    bool ultra_graphics_unlock = true;
    bool bypass_region_lock = true;
    std::string spoof_country_iso2 = "SG";
    std::string spoof_country_iso3 = "SGP";
    std::string spoof_mcc = "525";
    bool block_ads = true;
    bool log_all_requests = false;
    size_t max_capture_body_bytes = 4 * 1024 * 1024;
    std::vector<std::string> sandbox_intercept_domains = {
        "fcm23.prod.eacn.ea.com",
        "fcm23-prod-webevent.prod.eacn.ea.com"
    };
    std::vector<std::string> capture_domains = {
        "ea.com", "eafc.com", "fifamobile.com", "glu.com", "glumobile.com"
    };
    std::vector<std::string> skip_static_extensions = {
        ".png", ".jpg", ".jpeg", ".webp", ".mp3", ".mp4", ".wav", ".ogg", ".ttf", ".otf"
    };

    bool IsLocalSandboxMode() const {
        return network_mode == "local_sandbox" || network_mode == "hybrid_rich_sandbox";
    }

    bool ShouldInterceptForLocalSandbox(const std::string& raw_host) const {
        if (!IsLocalSandboxMode() || raw_host.empty()) return false;
        std::string h = util::ToLowerAscii(util::TrimAscii(raw_host));
        const size_t colon = h.find(':');
        if (colon != std::string::npos) h.resize(colon);
        for (const auto& dom : sandbox_intercept_domains) {
            const std::string ld = util::ToLowerAscii(util::TrimAscii(dom));
            if (ld.empty()) continue;
            if (h == ld) return true;
            if (h.size() > ld.size() &&
                h[h.size() - ld.size() - 1] == '.' &&
                h.compare(h.size() - ld.size(), ld.size(), ld) == 0) {
                return true;
            }
        }
        return false;
    }

    static RuntimeConfig LoadFromFile(const std::string& path) {
        RuntimeConfig cfg;
        std::ifstream ifs(path, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return cfg;
        try {
            nlohmann::json j = nlohmann::json::parse(ifs, nullptr, false);
            if (j.is_discarded() || !j.is_object()) return cfg;
            cfg.schema_version = j.value("schema_version", std::string("1.0.0"));
            cfg.network_mode = j.value("network_mode", cfg.network_mode);
            cfg.force_http1_for_capture = j.value("force_http1_for_capture", cfg.force_http1_for_capture);
            cfg.target_fps = j.value("target_fps", cfg.target_fps);
            cfg.ultra_graphics_unlock = j.value("ultra_graphics_unlock", cfg.ultra_graphics_unlock);
            cfg.bypass_region_lock = j.value("bypass_region_lock", cfg.bypass_region_lock);
            cfg.spoof_country_iso2 = j.value("spoof_country_iso2", cfg.spoof_country_iso2);
            cfg.spoof_country_iso3 = j.value("spoof_country_iso3", cfg.spoof_country_iso3);
            cfg.spoof_mcc = j.value("spoof_mcc", cfg.spoof_mcc);
            cfg.block_ads = j.value("block_ads", cfg.block_ads);
            cfg.log_all_requests = j.value("log_all_requests", cfg.log_all_requests);
            cfg.max_capture_body_bytes = j.value("max_capture_body_bytes", cfg.max_capture_body_bytes);
            if (j.contains("sandbox_intercept_domains") && j["sandbox_intercept_domains"].is_array()) {
                cfg.sandbox_intercept_domains.clear();
                for (const auto& item : j["sandbox_intercept_domains"]) {
                    if (item.is_string()) cfg.sandbox_intercept_domains.push_back(item.get<std::string>());
                }
            }
            if (j.contains("capture_domains") && j["capture_domains"].is_array()) {
                cfg.capture_domains.clear();
                for (const auto& item : j["capture_domains"]) {
                    if (item.is_string()) cfg.capture_domains.push_back(item.get<std::string>());
                }
            }
            if (j.contains("skip_static_extensions") && j["skip_static_extensions"].is_array()) {
                cfg.skip_static_extensions.clear();
                for (const auto& item : j["skip_static_extensions"]) {
                    if (item.is_string()) cfg.skip_static_extensions.push_back(item.get<std::string>());
                }
            }
        } catch (...) {
        }
        return cfg;
    }

    bool SaveToFile(const std::string& path) const {
        try {
            std::error_code ec;
            const auto parent = std::filesystem::path(path).parent_path();
            if (!parent.empty()) std::filesystem::create_directories(parent, ec);

            nlohmann::json j;
            j["schema_version"] = schema_version;
            j["app_bundle_id"] = "com.ea.ios.fifamobile";
            j["app_version"] = "28.0.01";
            j["network_mode"] = network_mode;
            j["force_http1_for_capture"] = force_http1_for_capture;
            j["target_fps"] = target_fps;
            j["ultra_graphics_unlock"] = ultra_graphics_unlock;
            j["bypass_region_lock"] = bypass_region_lock;
            j["spoof_country_iso2"] = spoof_country_iso2;
            j["spoof_country_iso3"] = spoof_country_iso3;
            j["spoof_mcc"] = spoof_mcc;
            j["block_ads"] = block_ads;
            j["log_all_requests"] = log_all_requests;
            j["max_capture_body_bytes"] = max_capture_body_bytes;
            j["sandbox_intercept_domains"] = sandbox_intercept_domains;
            j["capture_domains"] = capture_domains;
            j["skip_static_extensions"] = skip_static_extensions;
            j["credit"] = "Tran Trong";

            std::ofstream ofs(path, std::ios::out | std::ios::trunc | std::ios::binary);
            if (!ofs.is_open()) return false;
            ofs << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
            return true;
        } catch (...) {
            return false;
        }
    }

    bool ShouldSkipPath(const std::string& uri) const {
        std::string clean_path = uri;
        const auto qpos = clean_path.find('?');
        if (qpos != std::string::npos) clean_path.resize(qpos);
        clean_path = util::ToLowerAscii(clean_path);
        for (const auto& ext : skip_static_extensions) {
            const std::string lext = util::ToLowerAscii(ext);
            if (!lext.empty() && clean_path.size() >= lext.size() &&
                clean_path.compare(clean_path.size() - lext.size(), lext.size(), lext) == 0) {
                return true;
            }
        }
        return false;
    }

    static bool IsBlockedRegionToken(const std::string& code) {
        const std::string up = util::ToLowerAscii(util::TrimAscii(code));
        return (up == "vn" || up == "vnm" || up == "452");
    }

    static std::string RewriteBlockedRegionQuery(const std::string& uri,
                                                 const std::string& replacement_iso2 = "SG") {
        const size_t qpos = uri.find('?');
        if (qpos == std::string::npos) return uri;
        std::string out = uri.substr(0, qpos + 1);
        const std::string qs = uri.substr(qpos + 1);
        size_t pos = 0;
        bool first = true;
        while (pos <= qs.size()) {
            size_t amp = qs.find('&', pos);
            if (amp == std::string::npos) amp = qs.size();
            const std::string pair = qs.substr(pos, amp - pos);
            if (!first) out.push_back('&');
            first = false;

            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string k = pair.substr(0, eq);
                const std::string kl = util::ToLowerAscii(k);
                const std::string v = pair.substr(eq + 1);
                if ((kl == "country" || kl == "countrycode" || kl == "country_code" ||
                     kl == "region" || kl == "clientcountry") &&
                    IsBlockedRegionToken(v)) {
                    out += k + "=" + replacement_iso2;
                } else {
                    out += pair;
                }
            } else {
                out += pair;
            }
            if (amp == qs.size()) break;
            pos = amp + 1;
        }
        return out;
    }
};

struct HttpMessageData {
    bool is_request = true;
    std::string method;       // For requests: GET, POST, PUT...
    std::string target;       // For requests: /g/...
    std::string http_version; // HTTP/1.1
    int status_code = 0;      // For responses: 200, 204...
    std::string reason;
    std::map<std::string, std::string> headers; // lower-cased key -> value
    std::string raw_body;

    std::string HeaderValue(const std::string& lower_key) const {
        auto it = headers.find(lower_key);
        return (it != headers.end()) ? it->second : std::string();
    }
};

struct CapturedHttpExchange {
    std::string channel; // "ProtoSSL" | "SecureTransport" | "NSURLSession"
    std::string host;
    int port = 443;
    HttpMessageData request;
    HttpMessageData response;
};

// Streaming HTTP/1.1 parser supporting Content-Length, Transfer-Encoding: chunked, and Keep-Alive pipelining
namespace http1 {

enum class ParseResult {
    NeedMoreData,
    MessageComplete,
    Http2Detected,
    ProtocolError
};

inline bool ParseChunkedBody(const std::string& buf,
                             size_t body_start,
                             std::string& decoded_body,
                             size_t& total_consumed) {
    decoded_body.clear();
    size_t pos = body_start;
    while (true) {
        const size_t crlf = buf.find("\r\n", pos);
        if (crlf == std::string::npos) return false;
        std::string size_line = buf.substr(pos, crlf - pos);
        const size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line.resize(semi);
        size_line = util::TrimAscii(size_line);
        if (size_line.empty()) return false;

        size_t chunk_size = 0;
        try {
            size_t idx = 0;
            chunk_size = static_cast<size_t>(std::stoull(size_line, &idx, 16));
            if (idx == 0) return false;
        } catch (...) {
            return false;
        }

        pos = crlf + 2;
        if (chunk_size == 0) {
            // Consume optional trailers until empty line (\r\n)
            while (true) {
                const size_t t_crlf = buf.find("\r\n", pos);
                if (t_crlf == std::string::npos) return false;
                if (t_crlf == pos) {
                    total_consumed = t_crlf + 2;
                    return true;
                }
                pos = t_crlf + 2;
            }
        }

        if (pos + chunk_size + 2 > buf.size()) return false;
        decoded_body.append(buf, pos, chunk_size);
        if (buf[pos + chunk_size] != '\r' || buf[pos + chunk_size + 1] != '\n') {
            return false;
        }
        pos += chunk_size + 2;
    }
}

inline ParseResult TryConsumeHttp1Message(std::string& buffer,
                                          bool expect_request,
                                          const std::string& paired_request_method,
                                          HttpMessageData& out_msg,
                                          size_t& consumed_bytes) {
    consumed_bytes = 0;
    out_msg = HttpMessageData{};
    out_msg.is_request = expect_request;

    // Skip leading CRLFs between keep-alive messages (RFC 7230 Section 3.5)
    size_t lead = 0;
    while (lead + 1 < buffer.size() && buffer[lead] == '\r' && buffer[lead + 1] == '\n') {
        lead += 2;
    }
    if (lead > 0) {
        buffer.erase(0, lead);
    }
    if (buffer.empty()) return ParseResult::NeedMoreData;

    // Detect HTTP/2 client connection preface ("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
    static constexpr const char* kH2Preface = "PRI * HTTP/2.0";
    if (buffer.size() >= 14 && std::memcmp(buffer.data(), kH2Preface, 14) == 0) {
        return ParseResult::Http2Detected;
    }

    const size_t hdr_end = buffer.find("\r\n\r\n");
    if (hdr_end == std::string::npos) {
        if (buffer.size() > 65536) return ParseResult::ProtocolError;
        return ParseResult::NeedMoreData;
    }

    const size_t first_crlf = buffer.find("\r\n");
    const std::string start_line = buffer.substr(0, first_crlf);

    if (expect_request) {
        const size_t sp1 = start_line.find(' ');
        const size_t sp2 = (sp1 != std::string::npos) ? start_line.find(' ', sp1 + 1) : std::string::npos;
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            return ParseResult::ProtocolError;
        }
        out_msg.method = start_line.substr(0, sp1);
        out_msg.target = start_line.substr(sp1 + 1, sp2 - sp1 - 1);
        out_msg.http_version = util::TrimAscii(start_line.substr(sp2 + 1));
        if (out_msg.http_version.rfind("HTTP/1.", 0) != 0) {
            return ParseResult::ProtocolError;
        }
    } else {
        if (start_line.rfind("HTTP/1.", 0) != 0) {
            return ParseResult::ProtocolError;
        }
        const size_t sp1 = start_line.find(' ');
        if (sp1 == std::string::npos || sp1 + 4 > start_line.size()) {
            return ParseResult::ProtocolError;
        }
        out_msg.http_version = start_line.substr(0, sp1);
        const size_t sp2 = start_line.find(' ', sp1 + 1);
        const std::string code_str = (sp2 != std::string::npos)
            ? start_line.substr(sp1 + 1, sp2 - sp1 - 1)
            : start_line.substr(sp1 + 1);
        try {
            out_msg.status_code = std::stoi(code_str);
        } catch (...) {
            return ParseResult::ProtocolError;
        }
        out_msg.reason = (sp2 != std::string::npos) ? util::TrimAscii(start_line.substr(sp2 + 1)) : "";
    }

    // Parse headers
    size_t line_pos = first_crlf + 2;
    while (line_pos < hdr_end) {
        size_t next_crlf = buffer.find("\r\n", line_pos);
        if (next_crlf == std::string::npos || next_crlf > hdr_end) next_crlf = hdr_end;
        const std::string hline = buffer.substr(line_pos, next_crlf - line_pos);
        const size_t colon = hline.find(':');
        if (colon != std::string::npos) {
            const std::string hkey = util::ToLowerAscii(util::TrimAscii(hline.substr(0, colon)));
            const std::string hval = util::TrimAscii(hline.substr(colon + 1));
            if (!hkey.empty()) {
                out_msg.headers[hkey] = hval;
            }
        }
        line_pos = next_crlf + 2;
    }

    const size_t body_offset = hdr_end + 4;

    // RFC 7230 body length rules
    if (!expect_request) {
        if ((out_msg.status_code >= 100 && out_msg.status_code < 200) ||
            out_msg.status_code == 204 || out_msg.status_code == 304 ||
            paired_request_method == "HEAD") {
            consumed_bytes = body_offset;
            return ParseResult::MessageComplete;
        }
    }

    const std::string te = util::ToLowerAscii(out_msg.HeaderValue("transfer-encoding"));
    if (te.find("chunked") != std::string::npos) {
        size_t total_end = 0;
        if (!ParseChunkedBody(buffer, body_offset, out_msg.raw_body, total_end)) {
            return ParseResult::NeedMoreData;
        }
        consumed_bytes = total_end;
        return ParseResult::MessageComplete;
    }

    const std::string cl_str = out_msg.HeaderValue("content-length");
    if (!cl_str.empty()) {
        size_t content_len = 0;
        try {
            content_len = static_cast<size_t>(std::stoull(cl_str));
        } catch (...) {
            return ParseResult::ProtocolError;
        }
        if (content_len > 32 * 1024 * 1024) {
            return ParseResult::ProtocolError;
        }
        if (buffer.size() < body_offset + content_len) {
            return ParseResult::NeedMoreData;
        }
        out_msg.raw_body = buffer.substr(body_offset, content_len);
        consumed_bytes = body_offset + content_len;
        return ParseResult::MessageComplete;
    }

    if (expect_request) {
        // HTTP/1.1 request without Content-Length or chunked has empty body
        consumed_bytes = body_offset;
        return ParseResult::MessageComplete;
    }

    // Response without Content-Length and without chunked: wait until connection close flushes EOF!
    return ParseResult::NeedMoreData;
}

} // namespace http1

// Per-connection bidirectional stream state
struct ConnectionCaptureStream {
    std::string channel = "ProtoSSL";
    std::string host;
    int port = 443;
    bool is_http2 = false;
    bool disabled_due_to_non_http = false;
    std::string tx_buf;
    std::string rx_buf;
    std::deque<HttpMessageData> pending_requests;
};

class CaptureStorageEngine {
public:
    static CaptureStorageEngine& Instance() {
        static CaptureStorageEngine s_inst;
        return s_inst;
    }

    void Initialize(const std::string& sandbox_root_dir, const RuntimeConfig& cfg) {
        std::lock_guard<std::mutex> lk(mtx_);
        root_dir_ = sandbox_root_dir;
        captures_dir_ = (std::filesystem::path(sandbox_root_dir) / "captures").string();
        logs_dir_ = (std::filesystem::path(sandbox_root_dir) / "logs").string();
        jsonl_path_ = (std::filesystem::path(logs_dir_) / "traffic_capture.jsonl").string();
        config_path_ = (std::filesystem::path(sandbox_root_dir) / "fcmobile_config.json").string();
        config_ = cfg;

        std::error_code ec;
        std::filesystem::create_directories(captures_dir_, ec);
        std::filesystem::create_directories(logs_dir_, ec);
        std::filesystem::create_directories(std::filesystem::path(sandbox_root_dir) / "GameDataExport", ec);
        std::filesystem::create_directories(std::filesystem::path(sandbox_root_dir) / "Restore", ec);
    }

    RuntimeConfig GetConfig() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return config_;
    }

    void UpdateConfig(const RuntimeConfig& cfg) {
        std::string cfg_path;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            config_ = cfg;
            cfg_path = config_path_;
        }
        if (!cfg_path.empty()) {
            cfg.SaveToFile(cfg_path);
        }
    }

    std::string RootDir() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return root_dir_;
    }

    std::string CapturesDir() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return captures_dir_;
    }

    uint64_t TotalCapturedPairs() const { return total_pairs_.load(); }
    uint64_t ProtoSSLPairs() const { return protossl_pairs_.load(); }
    uint64_t NSURLPairs() const { return nsurl_pairs_.load(); }
    uint64_t SecureTransportPairs() const { return st_pairs_.load(); }
    uint64_t Http2ConnectionsObserved() const { return h2_connections_.load(); }

    std::string LastCapturedEndpoint() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return last_endpoint_;
    }

    void IncrementHttp2Observed(const std::string& host) {
        ++h2_connections_;
        BootTraceLogger::Instance().Log("ProtoSSL", "HTTP/2 stream observed on host=" + host);
    }

    size_t ClearCapturedFiles() {
        std::string cap_dir;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            cap_dir = captures_dir_;
        }
        if (cap_dir.empty()) return 0;
        size_t removed = 0;
        std::error_code ec;
        for (const auto& entry : std::filesystem::directory_iterator(cap_dir, ec)) {
            if (entry.is_regular_file(ec)) {
                if (std::filesystem::remove(entry.path(), ec)) ++removed;
            }
        }
        total_pairs_.store(0);
        protossl_pairs_.store(0);
        nsurl_pairs_.store(0);
        st_pairs_.store(0);
        return removed;
    }

    void RecordExchange(const CapturedHttpExchange& ex) {
        RuntimeConfig cfg_snapshot;
        std::string cap_dir;
        std::string jsonl_file;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            cfg_snapshot = config_;
            cap_dir = captures_dir_;
            jsonl_file = jsonl_path_;
        }

        std::string host = ex.host;
        if (host.empty()) {
            host = ex.request.HeaderValue("host");
        }
        const std::string uri = ex.request.target.empty() ? "/" : ex.request.target;
        if (cfg_snapshot.ShouldSkipPath(uri)) {
            return;
        }

        // Decompress request & response bodies if compressed
        std::string req_decoded;
        const bool req_was_compressed = util::TryDecompressBody(
            ex.request.raw_body, ex.request.HeaderValue("content-encoding"), req_decoded);

        std::string resp_decoded;
        const bool resp_was_compressed = util::TryDecompressBody(
            ex.response.raw_body, ex.response.HeaderValue("content-encoding"), resp_decoded);

        const uint64_t seq = ++total_pairs_;
        if (ex.channel == "ProtoSSL") ++protossl_pairs_;
        else if (ex.channel == "NSURLSession") ++nsurl_pairs_;
        else if (ex.channel == "SecureTransport") ++st_pairs_;

        const std::string endpoint_label = ex.request.method + " " + host + uri;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            last_endpoint_ = util::SanitizeUtf8(endpoint_label);
        }

        // Prepare sanitized base filename: <0001>_<POST>_<host_path>
        std::string path_no_query = uri;
        const size_t qpos = path_no_query.find('?');
        if (qpos != std::string::npos) path_no_query.resize(qpos);

        char seq_buf[16]{};
        std::snprintf(seq_buf, sizeof(seq_buf), "%04llu", static_cast<unsigned long long>(seq));
        const std::string stem = std::string(seq_buf) + "_" +
            util::SanitizeFilenameToken(ex.request.method, 12) + "_" +
            util::SanitizeFilenameToken(host + "_" + path_no_query, 88);

        const bool req_is_text = util::IsValidPrintableUtf8(req_decoded);
        const bool resp_is_text = util::IsValidPrintableUtf8(resp_decoded);

        nlohmann::json req_proto_info = !req_is_text && !req_decoded.empty()
            ? proto_inspect::InspectProtobufPayload(req_decoded)
            : nlohmann::json::object();
        nlohmann::json resp_proto_info = !resp_is_text && !resp_decoded.empty()
            ? proto_inspect::InspectProtobufPayload(resp_decoded)
            : nlohmann::json::object();

        // Save binary/decoded .req.bin, .resp.bin, and .meta.json when within size limit
        std::string saved_req_file;
        std::string saved_resp_file;
        if (!cap_dir.empty()) {
            try {
                if (!req_decoded.empty() && req_decoded.size() <= cfg_snapshot.max_capture_body_bytes) {
                    saved_req_file = stem + ".req.bin";
                    std::ofstream ofs(std::filesystem::path(cap_dir) / saved_req_file,
                                      std::ios::out | std::ios::trunc | std::ios::binary);
                    if (ofs.is_open()) ofs.write(req_decoded.data(), static_cast<std::streamsize>(req_decoded.size()));
                }
                if (!resp_decoded.empty() && resp_decoded.size() <= cfg_snapshot.max_capture_body_bytes) {
                    saved_resp_file = stem + ".resp.bin";
                    std::ofstream ofs(std::filesystem::path(cap_dir) / saved_resp_file,
                                      std::ios::out | std::ios::trunc | std::ios::binary);
                    if (ofs.is_open()) ofs.write(resp_decoded.data(), static_cast<std::streamsize>(resp_decoded.size()));
                }
            } catch (...) {
            }
        }

        try {
            nlohmann::json record;
            record["seq"] = seq;
            record["timestamp"] = util::UtcTimestampIso8601();
            record["channel"] = util::SanitizeUtf8(ex.channel);
            record["host"] = util::SanitizeUtf8(host);
            record["port"] = ex.port;
            record["method"] = util::SanitizeUtf8(ex.request.method);
            record["uri"] = util::SanitizeUtf8(uri);
            record["status_code"] = ex.response.status_code;

            nlohmann::json req_hdrs = nlohmann::json::object();
            for (const auto& kv : ex.request.headers) {
                req_hdrs[util::SanitizeUtf8(kv.first)] = util::SanitizeUtf8(kv.second);
            }
            nlohmann::json resp_hdrs = nlohmann::json::object();
            for (const auto& kv : ex.response.headers) {
                resp_hdrs[util::SanitizeUtf8(kv.first)] = util::SanitizeUtf8(kv.second);
            }
            record["request_headers"] = std::move(req_hdrs);
            record["response_headers"] = std::move(resp_hdrs);

            record["request_wire_bytes"] = ex.request.raw_body.size();
            record["request_decoded_bytes"] = req_decoded.size();
            record["request_was_compressed"] = req_was_compressed;
            record["request_file"] = saved_req_file;
            if (req_is_text) {
                record["request_text"] = req_decoded.substr(0, 16384);
            } else if (!req_decoded.empty()) {
                record["request_hex_preview"] = util::HexPreview(req_decoded, 128);
                if (req_decoded.size() <= 32768) {
                    record["request_base64"] = util::Base64Encode(
                        reinterpret_cast<const uint8_t*>(req_decoded.data()), req_decoded.size());
                }
                record["request_protobuf"] = std::move(req_proto_info);
            }

            record["response_wire_bytes"] = ex.response.raw_body.size();
            record["response_decoded_bytes"] = resp_decoded.size();
            record["response_was_compressed"] = resp_was_compressed;
            record["response_file"] = saved_resp_file;
            if (resp_is_text) {
                record["response_text"] = resp_decoded.substr(0, 32768);
            } else if (!resp_decoded.empty()) {
                record["response_hex_preview"] = util::HexPreview(resp_decoded, 128);
                if (resp_decoded.size() <= 65536) {
                    record["response_base64"] = util::Base64Encode(
                        reinterpret_cast<const uint8_t*>(resp_decoded.data()), resp_decoded.size());
                }
                record["response_protobuf"] = std::move(resp_proto_info);
            }

            const std::string dumped =
                record.dump(-1, ' ', false, nlohmann::json::error_handler_t::replace);

            if (!cap_dir.empty() && (!saved_req_file.empty() || !saved_resp_file.empty())) {
                std::ofstream mofs(std::filesystem::path(cap_dir) / (stem + ".meta.json"),
                                   std::ios::out | std::ios::trunc | std::ios::binary);
                if (mofs.is_open()) {
                    mofs << record.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
                }
            }

            if (cfg_snapshot.log_all_requests && !jsonl_file.empty()) {
                std::lock_guard<std::mutex> lk(jsonl_mtx_);
                std::ofstream jofs(jsonl_file, std::ios::out | std::ios::app | std::ios::binary);
                if (jofs.is_open()) {
                    jofs << dumped << "\n";
                }
            }
        } catch (...) {
        }
    }

private:
    CaptureStorageEngine() = default;
    mutable std::mutex mtx_;
    std::mutex jsonl_mtx_;
    std::string root_dir_;
    std::string captures_dir_;
    std::string logs_dir_;
    std::string jsonl_path_;
    std::string config_path_;
    RuntimeConfig config_;
    std::string last_endpoint_{"waiting..."};

    std::atomic<uint64_t> total_pairs_{0};
    std::atomic<uint64_t> protossl_pairs_{0};
    std::atomic<uint64_t> nsurl_pairs_{0};
    std::atomic<uint64_t> st_pairs_{0};
    std::atomic<uint64_t> h2_connections_{0};
};

// Thread-safe multiplexer managing multiple concurrent TLS streams (ProtoSSL or SecureTransport)
class Http1StreamCaptureAssembler {
public:
    explicit Http1StreamCaptureAssembler(std::string channel_name)
        : channel_name_(std::move(channel_name)) {}

    void OnConnect(const void* conn_key, const std::string& host, int port) {
        if (conn_key == nullptr) return;
        std::vector<CapturedHttpExchange> flushed;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = streams_.find(conn_key);
            if (it != streams_.end()) {
                FlushEofResponseLocked(it->second, flushed);
                streams_.erase(it);
            }
            ConnectionCaptureStream st;
            st.channel = channel_name_;
            st.host = host;
            st.port = port > 0 ? port : 443;
            streams_[conn_key] = std::move(st);
        }
        for (const auto& ex : flushed) {
            CaptureStorageEngine::Instance().RecordExchange(ex);
        }
    }

    void SetPeerDomain(const void* conn_key, const std::string& host) {
        if (conn_key == nullptr || host.empty()) return;
        std::lock_guard<std::mutex> lk(mtx_);
        auto& st = GetOrCreateLocked(conn_key);
        st.host = host;
    }

    void FeedClientBytes(const void* conn_key, const char* data, size_t len) {
        if (conn_key == nullptr || data == nullptr || len == 0) return;
        bool saw_h2 = false;
        std::string host_copy;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto& st = GetOrCreateLocked(conn_key);
            if (st.disabled_due_to_non_http || st.is_http2) return;
            if (st.tx_buf.size() + len > kMaxStreamBufferBytes) {
                st.tx_buf.clear();
                st.disabled_due_to_non_http = true;
                return;
            }
            st.tx_buf.append(data, len);

            while (!st.tx_buf.empty()) {
                HttpMessageData req;
                size_t consumed = 0;
                const auto res = http1::TryConsumeHttp1Message(st.tx_buf, true, "", req, consumed);
                if (res == http1::ParseResult::MessageComplete) {
                    st.tx_buf.erase(0, consumed);
                    if (st.host.empty()) {
                        st.host = req.HeaderValue("host");
                    }
                    st.pending_requests.push_back(std::move(req));
                } else if (res == http1::ParseResult::NeedMoreData) {
                    break;
                } else if (res == http1::ParseResult::Http2Detected) {
                    st.is_http2 = true;
                    st.tx_buf.clear();
                    st.rx_buf.clear();
                    host_copy = st.host;
                    saw_h2 = true;
                    break;
                } else {
                    st.disabled_due_to_non_http = true;
                    st.tx_buf.clear();
                    break;
                }
            }
        }
        if (saw_h2) {
            CaptureStorageEngine::Instance().IncrementHttp2Observed(host_copy);
        }
    }

    void FeedServerBytes(const void* conn_key, const char* data, size_t len) {
        if (conn_key == nullptr || data == nullptr || len == 0) return;
        std::vector<CapturedHttpExchange> completed;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto& st = GetOrCreateLocked(conn_key);
            if (st.disabled_due_to_non_http || st.is_http2) return;
            if (st.rx_buf.size() + len > kMaxStreamBufferBytes) {
                st.rx_buf.clear();
                st.disabled_due_to_non_http = true;
                return;
            }
            st.rx_buf.append(data, len);

            while (!st.rx_buf.empty()) {
                const std::string paired_method =
                    st.pending_requests.empty() ? "GET" : st.pending_requests.front().method;
                HttpMessageData resp;
                size_t consumed = 0;
                const auto res = http1::TryConsumeHttp1Message(st.rx_buf, false, paired_method, resp, consumed);
                if (res == http1::ParseResult::MessageComplete) {
                    st.rx_buf.erase(0, consumed);
                    if (resp.status_code >= 100 && resp.status_code < 200) {
                        continue; // Ignore 100 Continue interim headers
                    }
                    CapturedHttpExchange ex;
                    ex.channel = st.channel;
                    ex.host = st.host;
                    ex.port = st.port;
                    if (!st.pending_requests.empty()) {
                        ex.request = std::move(st.pending_requests.front());
                        st.pending_requests.pop_front();
                    } else {
                        ex.request.is_request = true;
                        ex.request.method = "UNKNOWN";
                        ex.request.target = "/";
                        ex.request.http_version = "HTTP/1.1";
                    }
                    ex.response = std::move(resp);
                    completed.push_back(std::move(ex));
                } else if (res == http1::ParseResult::NeedMoreData) {
                    break;
                } else {
                    st.disabled_due_to_non_http = true;
                    st.rx_buf.clear();
                    break;
                }
            }
        }
        for (const auto& ex : completed) {
            CaptureStorageEngine::Instance().RecordExchange(ex);
        }
    }

    void OnClose(const void* conn_key) {
        if (conn_key == nullptr) return;
        std::vector<CapturedHttpExchange> flushed;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = streams_.find(conn_key);
            if (it != streams_.end()) {
                FlushEofResponseLocked(it->second, flushed);
                streams_.erase(it);
            }
        }
        for (const auto& ex : flushed) {
            CaptureStorageEngine::Instance().RecordExchange(ex);
        }
    }

private:
    static constexpr size_t kMaxStreamBufferBytes = 12 * 1024 * 1024;

    ConnectionCaptureStream& GetOrCreateLocked(const void* key) {
        auto it = streams_.find(key);
        if (it == streams_.end()) {
            ConnectionCaptureStream st;
            st.channel = channel_name_;
            it = streams_.emplace(key, std::move(st)).first;
        }
        return it->second;
    }

    void FlushEofResponseLocked(ConnectionCaptureStream& st,
                                std::vector<CapturedHttpExchange>& out_flushed) {
        if (st.disabled_due_to_non_http || st.is_http2 || st.rx_buf.empty()) return;
        const size_t hdr_end = st.rx_buf.find("\r\n\r\n");
        if (hdr_end == std::string::npos) return;

        // Synthesize explicit Content-Length for Connection: close response body
        const size_t body_len = st.rx_buf.size() - (hdr_end + 4);
        std::string synthetic = st.rx_buf.substr(0, hdr_end) +
            "\r\nContent-Length: " + std::to_string(body_len) + "\r\n\r\n" +
            st.rx_buf.substr(hdr_end + 4);
        HttpMessageData resp;
        size_t consumed = 0;
        const std::string paired_method =
            st.pending_requests.empty() ? "GET" : st.pending_requests.front().method;
        if (http1::TryConsumeHttp1Message(synthetic, false, paired_method, resp, consumed) ==
            http1::ParseResult::MessageComplete) {
            CapturedHttpExchange ex;
            ex.channel = st.channel;
            ex.host = st.host;
            ex.port = st.port;
            if (!st.pending_requests.empty()) {
                ex.request = std::move(st.pending_requests.front());
                st.pending_requests.pop_front();
            } else {
                ex.request.method = "GET";
                ex.request.target = "/";
            }
            ex.response = std::move(resp);
            out_flushed.push_back(std::move(ex));
        }
        st.rx_buf.clear();
    }

    std::string channel_name_;
    std::mutex mtx_;
    std::unordered_map<const void*, ConnectionCaptureStream> streams_;
};

} // namespace fcmobile
