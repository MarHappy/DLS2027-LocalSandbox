#pragma once
// DLS27PrDEngine.hpp
// Native DLS 2027 (com.firsttouch.dls7 v27.040 arm64) Wire & Profile Authority Engine:
//   - Exact `zob` (Base64 + 4-byte w0 nibble-indexed XOR + zlib) request decoder/encoder
//   - Exact `b&z` + `el` (zlib compress2 + Base64 + exact uncompressed byte length) response codec
//   - Native `DOCS:RemoteProfile.dat` XXTEA ({0x396778ac, 0xbe84767e, 0x09486c3d, 0x438cea75}) reader
//     for zero-friction upgrade takeover of existing clubs on disk
//   - Structure-accurate `PMd` / `PrD` incremental merger (empty `{}` array slots preserve existing state)
//   - Full local gameplay state machine: Career fixtures/standings/seasons, Transfer Market with 200
//     authentic players.dat stars, Agents/Scouts, Technical/Fitness/GK/Classic Coaches, Physios,
//     Form Boosts, Stadium & 6-Facility upgrades, and Store IAP grants.

#include "DLS27PlayerCatalog.hpp"
#include <nlohmann/json.hpp>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <map>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace sandbox {
namespace dls27 {

using json = nlohmann::json;

class DLS27PrDEngine {
public:
    static constexpr int64_t kFullCoinsFloor             = 50000000LL;
    static constexpr int64_t kFullCoinsTarget            = 88888888LL;
    static constexpr int64_t kFullGemsFloor              = 500000LL;
    static constexpr int64_t kFullGemsTarget             = 888888LL;
    static constexpr int32_t kFullStaffCount             = 999;
    static constexpr int32_t kUnlockedCareerMatchesFloor = 100;
    // Verified across 294 `mov w8, #0x927c` instructions in DLS v27.040 ARM64 (`PrPl.En` uint16 @ +0x34):
    //   100% full player stamina/energy is 37500 (0x927c), NOT 1000 (2.67%).
    static constexpr int32_t kFullPlayerEnergy           = 37500;

    // ==================== Non-Throwing Polymorphic JSON Accessors ====================
    // Prevents `nlohmann::json::type_error.302` whenever client sends polymorphic fields
    // (e.g. `"PID": [id0, id1]` array on Coach `"Re-train"` @ 0x10067e010 vs `"PID": id` int on Classic Coach).

    static int32_t ElemInt32(const json& v, int32_t def = 0) noexcept {
        try {
            if (v.is_number_unsigned()) {
                uint64_t u = v.get<uint64_t>();
                return (u > 2147483647ULL) ? 2147483647 : static_cast<int32_t>(u);
            }
            if (v.is_number_integer()) {
                int64_t n = v.get<int64_t>();
                if (n < -2147483648LL) return -2147483648;
                if (n > 2147483647LL) return 2147483647;
                return static_cast<int32_t>(n);
            }
            if (v.is_number_float()) {
                return static_cast<int32_t>(v.get<double>());
            }
            if (v.is_boolean()) {
                return v.get<bool>() ? 1 : 0;
            }
            if (v.is_string()) {
                const std::string& s = v.get_ref<const std::string&>();
                if (!s.empty()) {
                    char* endp = nullptr;
                    long parsed = std::strtol(s.c_str(), &endp, 10);
                    if (endp != s.c_str()) return static_cast<int32_t>(parsed);
                }
            }
        } catch (...) {
        }
        return def;
    }

    static int64_t ElemInt64(const json& v, int64_t def = 0) noexcept {
        try {
            if (v.is_number_integer()) return v.get<int64_t>();
            if (v.is_number_unsigned()) return static_cast<int64_t>(v.get<uint64_t>());
            if (v.is_number_float()) return static_cast<int64_t>(v.get<double>());
            if (v.is_boolean()) return v.get<bool>() ? 1LL : 0LL;
            if (v.is_string()) {
                const std::string& s = v.get_ref<const std::string&>();
                if (!s.empty()) {
                    char* endp = nullptr;
                    long long parsed = std::strtoll(s.c_str(), &endp, 10);
                    if (endp != s.c_str()) return static_cast<int64_t>(parsed);
                }
            }
        } catch (...) {
        }
        return def;
    }

    static int32_t JsonInt32(const json& obj, const char* key, int32_t def = 0) noexcept {
        if (!obj.is_object() || key == nullptr || !obj.contains(key)) return def;
        return ElemInt32(obj[key], def);
    }

    static int64_t JsonInt64(const json& obj, const char* key, int64_t def = 0) noexcept {
        if (!obj.is_object() || key == nullptr || !obj.contains(key)) return def;
        return ElemInt64(obj[key], def);
    }

    static bool JsonBool(const json& obj, const char* key, bool def = false) noexcept {
        if (!obj.is_object() || key == nullptr || !obj.contains(key)) return def;
        const auto& v = obj[key];
        if (v.is_boolean()) return v.get<bool>();
        if (v.is_number_integer()) return v.get<int64_t>() != 0;
        if (v.is_number_float()) return v.get<double>() != 0.0;
        return def;
    }

    static std::string JsonStr(const json& obj, const char* key, const std::string& def = "") noexcept {
        if (!obj.is_object() || key == nullptr || !obj.contains(key)) return def;
        const auto& v = obj[key];
        if (v.is_string()) return v.get<std::string>();
        return def;
    }

    enum class BootstrapInterceptAction {
        kForwardOriginalSuccess,
        kDeliverMutatedSuccess,
        kFallbackToLocalAuthority
    };

    static DLS27PrDEngine& Instance() {
        static DLS27PrDEngine s_engine;
        return s_engine;
    }

    // ==================== Base64 & Zlib Primitives ====================

    static std::string Base64EncodeBytes(const uint8_t* data, size_t len) {
        static constexpr char kTbl[] =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        out.reserve(((len + 2) / 3) * 4);
        uint32_t val = 0;
        int valb = -6;
        for (size_t i = 0; i < len; ++i) {
            val = (val << 8) + data[i];
            valb += 8;
            while (valb >= 0) {
                out.push_back(kTbl[(val >> valb) & 0x3F]);
                valb -= 6;
            }
        }
        if (valb > -6) {
            out.push_back(kTbl[((val << 8) >> (valb + 8)) & 0x3F]);
        }
        while (out.size() % 4 != 0) {
            out.push_back('=');
        }
        return out;
    }

    static bool Base64DecodeToBytes(const std::string& b64, std::vector<uint8_t>& out) {
        static const std::array<int8_t, 256> kDec = []() {
            std::array<int8_t, 256> t{};
            t.fill(-1);
            const char* chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            for (int i = 0; i < 64; ++i) {
                t[static_cast<uint8_t>(chars[i])] = static_cast<int8_t>(i);
            }
            // Also tolerate URL-safe base64 variants
            t[static_cast<uint8_t>('-')] = 62;
            t[static_cast<uint8_t>('_')] = 63;
            return t;
        }();

        out.clear();
        out.reserve((b64.size() * 3) / 4);
        uint32_t val = 0;
        int valb = -8;
        for (unsigned char c : b64) {
            if (c == '=' || c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
            int8_t d = kDec[c];
            if (d < 0) return false;
            val = (val << 6) + static_cast<uint32_t>(d);
            valb += 6;
            if (valb >= 0) {
                out.push_back(static_cast<uint8_t>((val >> valb) & 0xFFu));
                valb -= 8;
            }
        }
        return !out.empty();
    }

    static bool ZlibInflateBuffer(const uint8_t* src, size_t src_len, std::string& out_plain) {
        if (src == nullptr || src_len < 2) return false;
        z_stream zs{};
        if (inflateInit(&zs) != Z_OK) return false;

        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(src));
        zs.avail_in = static_cast<uInt>(src_len);

        static constexpr size_t kMaxPlain = 8 * 1024 * 1024;
        char chunk[16384];
        out_plain.clear();
        int ret = Z_OK;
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
            if (out_plain.size() + have > kMaxPlain) {
                inflateEnd(&zs);
                out_plain.clear();
                return false;
            }
            out_plain.append(chunk, have);
        } while (ret != Z_STREAM_END);

        inflateEnd(&zs);
        return true;
    }

    static bool ZlibCompressToBase64(const std::string& plain, std::string& out_b64) {
        uLongf bound = compressBound(static_cast<uLong>(plain.size()));
        std::vector<uint8_t> comp(bound > 0 ? bound : 64);
        uLongf dest_len = static_cast<uLongf>(comp.size());
        int rc = compress2(reinterpret_cast<Bytef*>(comp.data()),
                           &dest_len,
                           reinterpret_cast<const Bytef*>(plain.data()),
                           static_cast<uLong>(plain.size()),
                           6);
        if (rc != Z_OK) return false;
        out_b64 = Base64EncodeBytes(comp.data(), static_cast<size_t>(dest_len));
        return true;
    }

    // ==================== Exact `zob` & `b&z` Wire Codecs ====================

    // Verified from DLS v27.040 ARM64 0x10071518c..0x100715250:
    //   raw[0..3] = unencrypted uint32_t w0 (LE)
    //   for i in 0..N-5: shift = (i * 4) & 0x1C; idx = (w0 >> shift) & 3; comp[i] ^= raw[idx];
    //   zlib inflate(comp) -> UTF-8 JSON request {"type": "...", "values": {...}}
    static bool TryDecodeZobRequest(const std::string& raw_http_body,
                                    json& out_plain_req,
                                    std::string& out_tx_type) {
        out_tx_type.clear();
        if (raw_http_body.empty()) return false;

        json outer = json::parse(raw_http_body, nullptr, false);
        if (outer.is_discarded() || !outer.is_object()) return false;

        std::string outer_type = JsonStr(outer, "type", "");
        if (outer_type != "zob") {
            out_plain_req = std::move(outer);
            out_tx_type   = outer_type;
            return !out_tx_type.empty();
        }

        if (!outer.contains("values") || !outer["values"].is_object()) return false;
        std::string zob_b64 = JsonStr(outer["values"], "zob", "");
        if (zob_b64.empty()) return false;

        std::vector<uint8_t> raw;
        if (!Base64DecodeToBytes(zob_b64, raw) || raw.size() < 6) return false;

        const uint32_t w0 = static_cast<uint32_t>(raw[0]) |
                            (static_cast<uint32_t>(raw[1]) << 8) |
                            (static_cast<uint32_t>(raw[2]) << 16) |
                            (static_cast<uint32_t>(raw[3]) << 24);

        const size_t comp_len = raw.size() - 4;
        std::vector<uint8_t> comp(comp_len);
        for (size_t i = 0; i < comp_len; ++i) {
            const uint32_t shift = (static_cast<uint32_t>(i) * 4u) & 0x1Cu;
            const uint32_t idx   = (w0 >> shift) & 3u;
            comp[i] = static_cast<uint8_t>(raw[4 + i] ^ raw[idx]);
        }

        std::string plain_str;
        if (!ZlibInflateBuffer(comp.data(), comp.size(), plain_str)) return false;

        json inner = json::parse(plain_str, nullptr, false);
        if (inner.is_discarded() || !inner.is_object()) return false;

        out_tx_type   = JsonStr(inner, "type", "");
        out_plain_req = std::move(inner);
        return true;
    }

    // Verified from DLS v27.040 ARM64 0x100715aec..0x100715eb0:
    //   Client allocates `el + 1` bytes and runs `uncompress(dest, &el, ...)`.
    //   `el` MUST equal exact byte length of serialized `inner_json`.
    static bool TryDecodeBzPayload(const json& container, json& out_inner) {
        if (!container.is_object() || !container.contains("b&z") || !container["b&z"].is_string()) {
            return false;
        }
        std::vector<uint8_t> comp;
        if (!Base64DecodeToBytes(container["b&z"].get<std::string>(), comp)) return false;

        std::string plain;
        if (!ZlibInflateBuffer(comp.data(), comp.size(), plain)) return false;

        json parsed = json::parse(plain, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object()) return false;
        out_inner = std::move(parsed);
        return true;
    }

    static json EncodeBzResponse(const json& inner_obj, const json* optional_config_block = nullptr) {
        std::string inner_serialized = inner_obj.dump(-1, ' ', false, json::error_handler_t::replace);
        std::string bz_b64;
        ZlibCompressToBase64(inner_serialized, bz_b64);

        json outer = json::object();
        if (optional_config_block != nullptr && optional_config_block->is_object() &&
            optional_config_block->contains("b&z") && optional_config_block->contains("el")) {
            outer["Config"] = *optional_config_block;
        }
        outer["TR"]  = "SUCCESS";
        outer["b&z"] = std::move(bz_b64);
        outer["el"]  = static_cast<int32_t>(inner_serialized.size());
        return outer;
    }

    static bool EncodeBzContainer(const json& inner_obj, json& out_block) {
        if (!inner_obj.is_object()) return false;
        std::string serialized = inner_obj.dump(-1, ' ', false, json::error_handler_t::replace);
        std::string b64;
        if (!ZlibCompressToBase64(serialized, b64)) return false;
        out_block = {
            {"b&z", std::move(b64)},
            {"el", static_cast<int32_t>(serialized.size())}
        };
        return true;
    }

    // ==================== Native `SUPPORT:dlsconfig.dat` Codec & IAP->Coins/Gems + No-Ads Transformer ====================
    // Verified byte-for-byte from DLS v27.040 ARM64 `0x100715e34..0x100715f74` & `0x1009464a8..0x100946588`:
    //   - `dlsconfig.dat` has NO header: it is `compress2(json_utf8, strlen(json_utf8), level=9)`
    //     with the first `byte_len / 4` little-endian `uint32_t` words XORed by `0x4582dbe1u`
    //     (trailing `byte_len % 4` bytes are left un-XORed!).

    static constexpr uint32_t kDlsConfigXorKey = 0x4582dbe1u;

    static bool TryDecodeHostDlsConfigDatBytes(const std::vector<uint8_t>& raw_bytes, json& out_cfg_inner) {
        if (raw_bytes.size() < 16 || raw_bytes.size() > 8 * 1024 * 1024) return false;
        std::vector<uint8_t> buf = raw_bytes;
        const size_t num_words = buf.size() / 4;
        for (size_t i = 0; i < num_words; ++i) {
            uint32_t w = 0;
            std::memcpy(&w, buf.data() + i * 4, 4);
            w ^= kDlsConfigXorKey;
            std::memcpy(buf.data() + i * 4, &w, 4);
        }
        std::string plain;
        if (!ZlibInflateBuffer(buf.data(), buf.size(), plain)) return false;
        while (!plain.empty() && plain.back() == '\0') {
            plain.pop_back();
        }
        json parsed = json::parse(plain, nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object() ||
            !parsed.contains("Common") || !parsed["Common"].is_object() ||
            !parsed.contains("iOS") || !parsed["iOS"].is_object()) {
            return false;
        }
        out_cfg_inner = std::move(parsed);
        return true;
    }

    static bool TryDecodeHostDlsConfigDatFile(const std::string& file_path, json& out_cfg_inner) {
        if (file_path.empty()) return false;
        std::ifstream ifs(file_path, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return false;
        std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                                  std::istreambuf_iterator<char>());
        return TryDecodeHostDlsConfigDatBytes(buf, out_cfg_inner);
    }

    static bool EncodeHostDlsConfigDatBytes(const json& cfg_inner, std::vector<uint8_t>& out_bytes) {
        if (!cfg_inner.is_object() || !cfg_inner.contains("Common") || !cfg_inner.contains("iOS")) {
            return false;
        }
        std::string plain = cfg_inner.dump(-1, ' ', false, json::error_handler_t::replace);
        uLongf dest_len = compressBound(static_cast<uLong>(plain.size()));
        out_bytes.assign(dest_len > 0 ? static_cast<size_t>(dest_len) : 64u, 0);
        int rc = compress2(reinterpret_cast<Bytef*>(out_bytes.data()),
                           &dest_len,
                           reinterpret_cast<const Bytef*>(plain.data()),
                           static_cast<uLong>(plain.size()),
                           9);
        if (rc != Z_OK) {
            out_bytes.clear();
            return false;
        }
        out_bytes.resize(static_cast<size_t>(dest_len));
        const size_t num_words = out_bytes.size() / 4;
        for (size_t i = 0; i < num_words; ++i) {
            uint32_t w = 0;
            std::memcpy(&w, out_bytes.data() + i * 4, 4);
            w ^= kDlsConfigXorKey;
            std::memcpy(out_bytes.data() + i * 4, &w, 4);
        }
        return true;
    }

    static bool AtomicWriteHostDlsConfigDatFile(const std::string& file_path, const json& cfg_inner) {
        if (file_path.empty()) return false;
        std::vector<uint8_t> encoded;
        if (!EncodeHostDlsConfigDatBytes(cfg_inner, encoded)) return false;

        // Self-verify lossless round-trip before touching disk
        json verify_parsed;
        if (!TryDecodeHostDlsConfigDatBytes(encoded, verify_parsed)) return false;

        const std::string tmp_path = file_path + ".tmp";
        FILE* fp = std::fopen(tmp_path.c_str(), "wb");
        if (fp == nullptr) return false;
        const size_t written = std::fwrite(encoded.data(), 1, encoded.size(), fp);
        std::fflush(fp);
        std::fclose(fp);
        if (written != encoded.size()) {
            std::remove(tmp_path.c_str());
            return false;
        }
        if (std::rename(tmp_path.c_str(), file_path.c_str()) != 0) {
            std::remove(tmp_path.c_str());
            return false;
        }
        return true;
    }

    // Verified against DLS v27.040 ARM64 reflections & purchase dispatchers:
    //   1) `Common.kmi4p3fo.n4bum3oi[*].espdzpv7[*]` (Curated Drop Special Players @ 0x100032318 & 0x10063fb28..0x10063fbc4):
    //      `"jrz4lihe": ""` + `"77xyq2au": 250` (+250 Gems: UI @ 0x100032324 reads positive int32 directly with Gems icon w22=2,
    //      and purchase dispatcher @ 0x10063fbc4 executes `neg w8, w8` -> -250 internal Gems cost -> `TX 13: BUYPLAYER`)!
    //   2) `Common.yjx7i5sv.n4bum3oi[*]` (Spotlight/Event Special Players @ 0x1008c7334 & 0x10063fa60):
    //      `"m2fnr6sn": 0`, `"fgb4j4ij": "01/01/2025"`, `"shf2e4t5": "31/12/2030"`, `"5zrq4boh": 0`, `"qobkhgb3": 0`,
    //      `"2cgfph6q": false` + `"ibpss2mq": ""` + `"kv5gh6iz": 2500` (+2,500 Coins -> `TX 13: BUYPLAYER`)!
    //   3) `Common.t6yzznzf.ymu6w2oo[*]` (Unique Stadiums @ 0x1009eec50 & 0x1006684e0):
    //      `"ibpss2mq": ""` + `"kv5gh6iz": 2500` (if 0 -> +2,500 Coins -> `TX 18: STADIUMEDIT` with `USui`)!
    //   4) `Common.ztwfnjja.mc24jcrr.nnslq5kv[*]` (Dream Points Packs @ 0x1009f2e24):
    //      `"sk3pxpuf": 1` + `"gy6s3xhz": ""` + `"kv5gh6iz": 7500..25000` (Coins -> `TX 111: BUYDREAMPOINTS`)!
    //   5) `Common.yy7zqy45.stg3uhxx[*].5pzc5cvs[*]` (Prize Ladder Steps):
    //      `"ujdkh3my": ""` + `"cauwmwmb": 0` (direct in-game claim -> `TX 108: PRIZELADDER_COLLECTPRIZE`)!
    //   6) `iOS.t7e63n6w[*]` (Top-level Promo Packs @ 0x100a10c9c & 0x10046538c):
    //      `"ibpss2mq": ""` + `"fc65vl2o": 150` (150 Gems -> `TX 132: BUY_PROMO_GEMS` with `PromoID`)!
    //   7) `iOS.wbmq2ktl[*]` (Annuity Offers @ 0x100a105a8):
    //      `"yfa7k7al": true` + `"ibpss2mq": ""` + `"2llkt6ga": 1` + `"cauwmwmb": 0`!
    //   8) `iOS.dxxrfpaw` (In-Game / Half-Time Interstitial & Banner Ad Config @ 0x100a11fbc):
    //      `"pzbthfe3": false`, `"notevlwm": false`, `"rwq55umv": false`, `"nqduaorb.x74yntyn": false`!
    //   CRITICAL: Leaves `iOS.AssetDelivery` and `Common.CCV` 100% untouched!
    static bool TransformConfigForCoinsGemsAndNoAds(json& cfg_inner) {
        if (!cfg_inner.is_object()) return false;
        bool mutated = false;

        if (cfg_inner.contains("Common") && cfg_inner["Common"].is_object()) {
            auto& common = cfg_inner["Common"];

            // 1. Curated Drop Special Players (`kmi4p3fo`)
            if (common.contains("kmi4p3fo") && common["kmi4p3fo"].is_object() &&
                common["kmi4p3fo"].contains("n4bum3oi") && common["kmi4p3fo"]["n4bum3oi"].is_array() &&
                !common["kmi4p3fo"]["n4bum3oi"].empty()) {
                auto& drops = common["kmi4p3fo"]["n4bum3oi"];
                for (size_t di = 0; di < drops.size(); ++di) {
                    auto& drop = drops[di];
                    if (!drop.is_object()) continue;
                    drop["m2fnr6sn"] = 0;
                    drop["ptooebh3"] = true;
                    drop["hddt3t7i"] = true;
                    if (di + 1 < drops.size()) {
                        // Keep earlier drops expired so active drop selector @ 0x1008c8854
                        // unambiguously selects `drops.back()` (up to 5 cards @ 0x1009f86b4).
                        drop["fgb4j4ij"] = "01/01/2024";
                        drop["shf2e4t5"] = "02/01/2024";
                    } else {
                        drop["fgb4j4ij"] = "01/01/2025";
                        drop["shf2e4t5"] = "31/12/2030";
                    }
                    if (drop.contains("espdzpv7") && drop["espdzpv7"].is_array()) {
                        for (auto& entry : drop["espdzpv7"]) {
                            if (!entry.is_object()) continue;
                            entry["jrz4lihe"] = "";
                            entry["77xyq2au"] = 250; // Positive +250 Gems (UI @ 0x100032324, negated @ 0x10063fbc4)
                            entry["cauwmwmb"] = 0;
                            mutated = true;
                        }
                    }
                    mutated = true;
                }
                // Top up `drops.back()["espdzpv7"]` up to the native 5-card maximum (`cmp x22, #4` @ 0x1009f86b4)
                if (drops.size() > 1 && drops.back().is_object()) {
                    auto& active_drop = drops.back();
                    if (!active_drop.contains("espdzpv7") || !active_drop["espdzpv7"].is_array()) {
                        active_drop["espdzpv7"] = json::array();
                    }
                    auto& active_cards = active_drop["espdzpv7"];
                    std::set<int32_t> active_pids;
                    for (const auto& c : active_cards) {
                        int32_t cpid = JsonInt32(c, "5onxnaf2", 0);
                        if (cpid > 0) active_pids.insert(cpid);
                    }
                    for (size_t di = 0; di + 1 < drops.size() && active_cards.size() < 5; ++di) {
                        if (!drops[di].is_object() || !drops[di].contains("espdzpv7") ||
                            !drops[di]["espdzpv7"].is_array()) {
                            continue;
                        }
                        for (const auto& cand : drops[di]["espdzpv7"]) {
                            if (active_cards.size() >= 5) break;
                            int32_t cpid = JsonInt32(cand, "5onxnaf2", 0);
                            if (cpid > 0 && active_pids.insert(cpid).second) {
                                json cloned = cand;
                                cloned["jrz4lihe"] = "";
                                cloned["77xyq2au"] = 250;
                                cloned["cauwmwmb"] = 0;
                                active_cards.push_back(std::move(cloned));
                            }
                        }
                    }
                }
            }

            // 2. Spotlight / Event Special Players (`yjx7i5sv` — all 32 items active 2025..2030, unlimited stock, +2,500 Coins)
            if (common.contains("yjx7i5sv") && common["yjx7i5sv"].is_object()) {
                common["yjx7i5sv"]["m2fnr6sn"] = 0;
                if (common["yjx7i5sv"].contains("n4bum3oi") && common["yjx7i5sv"]["n4bum3oi"].is_array()) {
                    for (auto& item : common["yjx7i5sv"]["n4bum3oi"]) {
                        if (!item.is_object()) continue;
                        item["m2fnr6sn"] = 0;
                        item["h2ncx2ob"] = "01/01/2025";
                        item["fgb4j4ij"] = "01/01/2025";
                        item["shf2e4t5"] = "31/12/2030";
                        item["5zrq4boh"] = 0;
                        item["qobkhgb3"] = 0;
                        item["2cgfph6q"] = false;
                        item["ibpss2mq"] = "";
                        item["cauwmwmb"] = 0;
                        item["kv5gh6iz"] = 2500; // +2,500 Coins (@ 0x10063fa80)
                        mutated = true;
                    }
                }
            }

            // 3. Unique Stadiums (`t6yzznzf.ymu6w2oo`)
            if (common.contains("t6yzznzf") && common["t6yzznzf"].is_object() &&
                common["t6yzznzf"].contains("ymu6w2oo") && common["t6yzznzf"]["ymu6w2oo"].is_array()) {
                for (auto& st : common["t6yzznzf"]["ymu6w2oo"]) {
                    if (!st.is_object()) continue;
                    st["ibpss2mq"] = "";
                    st["cauwmwmb"] = 0;
                    if (JsonInt32(st, "kv5gh6iz", 0) == 0) {
                        st["kv5gh6iz"] = 2500; // +2,500 Coins
                    }
                    mutated = true;
                }
            }

            // 4. Dream Points Packs (`ztwfnjja.mc24jcrr.nnslq5kv`)
            if (common.contains("ztwfnjja") && common["ztwfnjja"].is_object() &&
                common["ztwfnjja"].contains("mc24jcrr") && common["ztwfnjja"]["mc24jcrr"].is_object()) {
                auto& mc = common["ztwfnjja"]["mc24jcrr"];
                if (mc.contains("nnslq5kv") && mc["nnslq5kv"].is_array()) {
                    for (auto& dp : mc["nnslq5kv"]) {
                        if (!dp.is_object()) continue;
                        if (!JsonStr(dp, "gy6s3xhz", "").empty() || JsonInt32(dp, "kv5gh6iz", 0) == 0) {
                            int32_t pts = std::max<int32_t>(1000, JsonInt32(dp, "nnslq5kv", 5000));
                            dp["sk3pxpuf"] = 1;
                            dp["gy6s3xhz"] = "";
                            dp["cauwmwmb"] = 0;
                            if (JsonInt32(dp, "kv5gh6iz", 0) == 0) {
                                dp["kv5gh6iz"] = std::clamp<int32_t>((pts * 3) / 2, 1500, 25000);
                            }
                            mutated = true;
                        }
                    }
                }
            }

            // 5. Prize Ladder (`yy7zqy45.stg3uhxx[*].5pzc5cvs[*]`)
            if (common.contains("yy7zqy45") && common["yy7zqy45"].is_object() &&
                common["yy7zqy45"].contains("stg3uhxx") && common["yy7zqy45"]["stg3uhxx"].is_array()) {
                for (auto& ladder : common["yy7zqy45"]["stg3uhxx"]) {
                    if (!ladder.is_object() || !ladder.contains("5pzc5cvs") || !ladder["5pzc5cvs"].is_array()) {
                        continue;
                    }
                    for (auto& step : ladder["5pzc5cvs"]) {
                        if (!step.is_object()) continue;
                        step["ujdkh3my"] = "";
                        step["cauwmwmb"] = 0;
                        mutated = true;
                    }
                }
            }
        }

        if (cfg_inner.contains("iOS") && cfg_inner["iOS"].is_object()) {
            auto& ios = cfg_inner["iOS"];
            // NOTE: `ios["AssetDelivery"]` is NEVER touched here!

            // 6. Promo Packs (`iOS.t7e63n6w[*]`, skipping multi-subpack containers `p75llmrk`)
            if (ios.contains("t7e63n6w") && ios["t7e63n6w"].is_array()) {
                for (auto& promo : ios["t7e63n6w"]) {
                    if (!promo.is_object()) continue;
                    const bool has_subpacks =
                        promo.contains("p75llmrk") && promo["p75llmrk"].is_array() && !promo["p75llmrk"].empty();
                    if (has_subpacks) continue;
                    promo["ibpss2mq"] = "";
                    promo["cauwmwmb"] = 0;
                    if (JsonInt32(promo, "fc65vl2o", 0) <= 0) {
                        promo["fc65vl2o"] = 150; // 150 Gems -> `TX 132: BUY_PROMO_GEMS` @ 0x10046538c
                    }
                    mutated = true;
                }
            }

            // 7. Annuity Offers (`iOS.wbmq2ktl[*]`)
            if (ios.contains("wbmq2ktl") && ios["wbmq2ktl"].is_array()) {
                for (auto& ann : ios["wbmq2ktl"]) {
                    if (!ann.is_object()) continue;
                    ann["yfa7k7al"] = true;
                    ann["ibpss2mq"] = "";
                    ann["2llkt6ga"] = 1;
                    ann["cauwmwmb"] = 0;
                    mutated = true;
                }
            }

            // 8. In-Game / Half-Time Interstitial & Banner Ad Disabler (`iOS.dxxrfpaw`)
            if (!ios.contains("dxxrfpaw") || !ios["dxxrfpaw"].is_object()) {
                ios["dxxrfpaw"] = json::object();
            }
            auto& ad = ios["dxxrfpaw"];
            ad["pzbthfe3"] = false;
            ad["notevlwm"] = false;
            ad["rwq55umv"] = false;
            ad["7fgkxcg4"] = false;
            ad["nqduaorb"] = {
                {"x74yntyn", false},
                {"a34yilot", false},
                {"psh4mmnh", 0}
            };
            ad["65bfsnnv"] = {
                {"ucfrtowm", 999999}
            };
            mutated = true;
        }

        return mutated;
    }

    // ==================== Lifecycle & Native `RemoteProfile.dat` Takeover ====================

    void Initialize(const std::string& sandbox_dir,
                    const std::string& host_docs_dir,
                    const std::string& host_app_support_dir) noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        sandbox_dir_          = sandbox_dir;
        host_docs_dir_        = host_docs_dir;
        host_app_support_dir_ = host_app_support_dir;
        prd_state_path_       = sandbox_dir + "/prd_state.json";
        config_cache_path_    = sandbox_dir + "/captures/config_cache.json";
        device_uid_path_      = sandbox_dir + "/device_uid.txt";
        device_unique_uid_    = 0;
        device_unique_tks_.clear();
        has_prd_state_        = false;
        prd_state_            = json::object();
        pushed_v51_config_this_session_ = false;
        special_player_boosts_.clear();
        spotlight_event_catalog_.clear();
        EnsurePerDeviceUniqueUidReadyLocked();

        LoadCachedConfigLocked();
        UpgradeExistingHostDlsConfigOnDiskLocked();
        first_client_sync_pending_ = true;
        if (!LoadPrdStateFromDiskLocked()) {
            // Attempt zero-friction takeover from host's existing DOCS:RemoteProfile.dat
            if (TryImportHostRemoteProfileDatLocked()) {
                EnsureUniqueDeviceUidOnProfileLocked();
                if (IsCareerInitializedLocked()) {
                    EnforceFullResourcesLocked(prd_state_);
                    EnsureSeasonPassActivatedLocked(prd_state_);
                    EnsureAllFeaturesUnlockedLocked(prd_state_);
                    SanitizeSquadAndMarketStateLocked(false);
                    EnsureStarMarketPopulatedLocked(false);
                    EnsureSpotlightSpecialPlayersOfferedLocked(false);
                }
                SavePrdStateToDiskLocked();
            }
        } else {
            EnsureUniqueDeviceUidOnProfileLocked();
            if (IsCareerInitializedLocked()) {
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
                SanitizeSquadAndMarketStateLocked(false);
                EnsureStarMarketPopulatedLocked(false);
                EnsureSpotlightSpecialPlayersOfferedLocked(false);
                SavePrdStateToDiskLocked();
            }
        }
    }

    // Decides in `smart_auto` mode whether a `/DLS_Frontline_*` request should be forwarded once
    // to the official server to obtain initial `Config` + `NEWUSER`/`CAREERINIT` template.
    bool ShouldBootstrapViaServer(const std::string& raw_req_body, std::string& out_tx_type) {
        json plain_req;
        if (!TryDecodeZobRequest(raw_req_body, plain_req, out_tx_type)) {
            out_tx_type = "UNKNOWN";
            return false;
        }

        std::lock_guard<std::mutex> lk(mtx_);
        const json values = (plain_req.is_object() && plain_req.contains("values") && plain_req["values"].is_object())
                                ? plain_req["values"]
                                : json::object();
        const int64_t client_cdbv = JsonInt64(values, "CDBv", 0LL);
        const bool client_needs_config = (client_cdbv == 0) && !HostDlsConfigExistsLocked();

        // If client needs Config and we don't have config_cache.json yet, bootstrap once from server
        if (client_needs_config && !has_cached_config_) {
            return true;
        }

        // If starting a brand-new profile (`NEWUSER`) or initial `CAREERINIT` before career is initialized
        if (out_tx_type == "NEWUSER") {
            return !IsCareerInitializedLocked();
        }
        if (out_tx_type == "CAREERINIT" && !IsCareerInitializedLocked()) {
            return true;
        }
            if (!has_prd_state_ || !IsCareerInitializedLocked()) {
            // Lazy re-check host RemoteProfile.dat in case host wrote it during session
            if (TryImportHostRemoteProfileDatLocked() && IsCareerInitializedLocked()) {
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
                SanitizeSquadAndMarketStateLocked(false);
                EnsureStarMarketPopulatedLocked(false);
                EnsureSpotlightSpecialPlayersOfferedLocked(false);
                SavePrdStateToDiskLocked();
                return false;
            }
            return true;
        }
        return false;
    }

    // Intercepts official server response during `smart_auto` bootstrap:
    //   - `kForwardOriginalSuccess`: untouched official `NEWUSER` / pre-captain `SIGNIN` (`TR == "SUCCESS"`)
    //   - `kDeliverMutatedSuccess`: official `TR == "SUCCESS"` post-captain response enriched with full resources & unlocks
    //   - `kFallbackToLocalAuthority`: server returned `TR != "SUCCESS"` (e.g. `SYNC_FAIL` on `HSU=24` / checksum drift,
    //     throttle, maintenance) or malformed payload -> caller immediately dispatches via local authoritative engine!
    BootstrapInterceptAction OnBootstrapServerResponse(const std::string& raw_req_body,
                                                       const std::string& raw_resp_body,
                                                       std::string& out_mutated_resp_body,
                                                       std::string& out_server_tr) noexcept {
        out_mutated_resp_body.clear();
        out_server_tr = "PARSE_ERROR";
        try {
            json outer_resp = json::parse(raw_resp_body, nullptr, false);
            if (outer_resp.is_discarded() || !outer_resp.is_object()) {
                return BootstrapInterceptAction::kFallbackToLocalAuthority;
            }
            out_server_tr = JsonStr(outer_resp, "TR", "MISSING_TR");

            json plain_req;
            std::string tx_type;
            TryDecodeZobRequest(raw_req_body, plain_req, tx_type);

            std::lock_guard<std::mutex> lk(mtx_);

            // 1. Cache server `Config` (`b&z` + `el`) whenever present, transforming IAP tables to
            //    Coins/Gems and disabling in-game/half-time ads while leaving `iOS.AssetDelivery` 100% untouched.
            if (outer_resp.contains("Config") && outer_resp["Config"].is_object() &&
                outer_resp["Config"].contains("b&z") && outer_resp["Config"].contains("el")) {
                json cfg_inner;
                if (TryDecodeBzPayload(outer_resp["Config"], cfg_inner) && IsDecodedConfigClean(cfg_inner)) {
                    ExtractSpecialPlayerBoostsFromConfigLocked(cfg_inner);
                    TransformConfigForCoinsGemsAndNoAds(cfg_inner);
                    json transformed_block;
                    if (EncodeBzContainer(cfg_inner, transformed_block)) {
                        cached_config_block_ = std::move(transformed_block);
                        has_cached_config_   = true;
                        SaveCachedConfigLocked();
                    }
                } else {
                    cached_config_block_ = outer_resp["Config"];
                    has_cached_config_   = true;
                    SaveCachedConfigLocked();
                }
            }

            json inner_resp;
            const bool has_valid_bz = TryDecodeBzPayload(outer_resp, inner_resp);

            // If official server rejected the request (e.g. `TR == "SYNC_FAIL"` on `CAREERINIT` with `HSU=24`
            // or session `PCs` drift), NEVER forward `SYNC_FAIL` to the client (`0x100715ab4` triggers the
            // `"Oops! Your device is having trouble communicating with the server right now."` dialog).
            // Seed base profile if missing, then seamlessly hand over to local authoritative `HandleFrontlineRawRequest`!
            if (out_server_tr != "SUCCESS" || !has_valid_bz) {
                if (has_valid_bz && (!has_prd_state_ || !prd_state_.is_object() || !prd_state_.contains("Prf")) &&
                    inner_resp.contains("PrD") && inner_resp["PrD"].is_object()) {
                    prd_state_     = inner_resp["PrD"];
                    has_prd_state_ = true;
                    SavePrdStateToDiskLocked();
                }
                return BootstrapInterceptAction::kFallbackToLocalAuthority;
            }

            // 2. On brand-new `NEWUSER`, reset any stale half-bootstrapped state cleanly;
            //    then merge client's `PMd` (team name, kit, badge, manager appearance) and server's `PrD`.
            if (tx_type == "NEWUSER" || !prd_state_.is_object()) {
                prd_state_ = json::object();
            }
            if (plain_req.contains("values") && plain_req["values"].is_object() &&
                plain_req["values"].contains("PMd") && plain_req["values"]["PMd"].is_object()) {
                MergePrDIncremental(prd_state_, plain_req["values"]["PMd"]);
            }
            if (inner_resp.contains("PrD") && inner_resp["PrD"].is_object()) {
                MergePrDIncremental(prd_state_, inner_resp["PrD"]);
            }
            has_prd_state_ = true;
            last_tx_type_  = tx_type.empty() ? "BOOTSTRAP" : tx_type;

            // 3. Do NOT mutate raw NEWUSER / pre-captain response before club creation (`CAREERINIT`)!
            //    Only inject full resources & unlocks once Career is initialized (`CAREERINIT` or existing club).
            if (tx_type == "CAREERINIT") {
                prd_state_["Prf"]["Car"]["Mai"]["Ini"] = true;
            }
            const bool career_ready = (tx_type != "NEWUSER") &&
                                      (IsCareerInitializedLocked() || (tx_type == "CAREERINIT"));
            if (!career_ready) {
                SavePrdStateToDiskLocked();
                // Deliver transformed `Config` (Special Players Coins/Gems + No-Ads) even on cold-boot `NEWUSER`
                // while keeping `outer_resp["b&z"]` & `outer_resp["el"]` (`PrD` + `Extra`) 100% untouched!
                if (has_cached_config_ && outer_resp.contains("Config") && outer_resp["Config"].is_object()) {
                    outer_resp["Config"] = cached_config_block_;
                    out_mutated_resp_body = outer_resp.dump(-1, ' ', false, json::error_handler_t::replace);
                    return BootstrapInterceptAction::kDeliverMutatedSuccess;
                }
                return BootstrapInterceptAction::kForwardOriginalSuccess;
            }

            EnforceFullResourcesLocked(prd_state_);
            EnsureSeasonPassActivatedLocked(prd_state_);
            EnsureAllFeaturesUnlockedLocked(prd_state_);
            SanitizeSquadAndMarketStateLocked(true);
            EnsureStarMarketPopulatedLocked(false);
            EnsureSpotlightSpecialPlayersOfferedLocked(false);
            if (!inner_resp.contains("PrD") || !inner_resp["PrD"].is_object()) {
                inner_resp["PrD"] = json::object();
            }
            if (!inner_resp["PrD"].contains("Prf") || !inner_resp["PrD"]["Prf"].is_object()) {
                inner_resp["PrD"]["Prf"] = json::object();
            }
            auto& resp_prf = inner_resp["PrD"]["Prf"];
            if (!resp_prf.contains("DrT") || !resp_prf["DrT"].is_object()) {
                resp_prf["DrT"] = json::object();
            }
            resp_prf["Cur"] = prd_state_["Prf"]["Cur"];
            resp_prf["Stf"] = prd_state_["Prf"]["Stf"];
            resp_prf["Onb"] = prd_state_["Prf"]["Onb"];
            resp_prf["PT"]  = prd_state_["Prf"]["PT"];
            resp_prf["PSt"] = prd_state_["Prf"]["PSt"];
            resp_prf["PrL"] = prd_state_["Prf"]["PrL"];
            resp_prf["PUB"] = true;
            // Official `CAREERINIT` response unveils the captain before landing on Main Hub;
            // keep `SPa` deferred on `CAREERINIT` while delivering all feature-unlock blocks live.
            if (tx_type != "CAREERINIT") {
                resp_prf["SPa"]   = prd_state_["Prf"]["SPa"];
                resp_prf["SpP"]   = prd_state_["Prf"]["SpP"];
                resp_prf["PrPs"]  = prd_state_["Prf"]["PrPs"];
                resp_prf["DSPls"] = prd_state_["Prf"]["DSPls"];
                resp_prf["TrMP"]  = prd_state_["Prf"]["TrMP"];
                resp_prf["PrEM"]  = prd_state_["Prf"]["PrEM"];
                resp_prf["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
                first_client_sync_pending_ = false;
            }
            resp_prf["DrT"]["CKU"] = true;
            resp_prf["DrT"]["CLU"] = true;
            resp_prf["DrT"]["KTU"] = prd_state_["Prf"]["DrT"]["KTU"];
            resp_prf["DrT"]["LTU"] = prd_state_["Prf"]["DrT"]["LTU"];
            resp_prf["DrT"]["OfU"] = prd_state_["Prf"]["DrT"]["OfU"];
            if (prd_state_["Prf"].contains("DrS")) {
                resp_prf["DrS"] = prd_state_["Prf"]["DrS"];
            }
            SavePrdStateToDiskLocked();

            const json* cfg_ptr = nullptr;
            if (has_cached_config_ && (outer_resp.contains("Config") || !pushed_v51_config_this_session_)) {
                cfg_ptr = &cached_config_block_;
                pushed_v51_config_this_session_ = true;
            } else if (outer_resp.contains("Config") && outer_resp["Config"].is_object()) {
                cfg_ptr = &outer_resp["Config"];
            }
            json rebuilt = EncodeBzResponse(inner_resp, cfg_ptr);
            out_mutated_resp_body = rebuilt.dump(-1, ' ', false, json::error_handler_t::replace);
            return BootstrapInterceptAction::kDeliverMutatedSuccess;
        } catch (...) {
            out_mutated_resp_body.clear();
            return BootstrapInterceptAction::kFallbackToLocalAuthority;
        }
    }

    // ==================== Authoritative Local Frontline RPC Handler ====================

    std::string HandleFrontlineRawRequest(const std::string& raw_req_body,
                                          std::string& out_decoded_tx_type) noexcept {
        std::string tx_type;
        json values = json::object();
        try {
            json plain_req;
            if (!TryDecodeZobRequest(raw_req_body, plain_req, tx_type)) {
                out_decoded_tx_type = "RAW_FALLBACK";
                std::lock_guard<std::mutex> lk(mtx_);
                EnsureStateReadyLocked();
                json inner = {
                    {"MdA", 1},
                    {"PrD", {{"Prf", {{"Cur", prd_state_["Prf"]["Cur"]}, {"Stf", prd_state_["Prf"]["Stf"]}}}}},
                    {"Extra", json::object()}
                };
                return EncodeBzResponse(inner).dump(-1, ' ', false, json::error_handler_t::replace);
            }

            out_decoded_tx_type = tx_type;
            if (plain_req.is_object() && plain_req.contains("values") && plain_req["values"].is_object()) {
                values = plain_req["values"];
            }

            std::lock_guard<std::mutex> lk(mtx_);
            EnsureStateReadyLocked();
            last_tx_type_ = tx_type;
            tx_counter_++;

            // 1. Always merge client's incremental `PMd` diff so lineup swaps, tactics, kits,
            //    badges, offline exhibition rewards, healing, and onboarding flags persist 1:1.
            if (values.contains("PMd") && values["PMd"].is_object()) {
                MergePrDIncremental(prd_state_, values["PMd"]);
            }

            // 1b. Process client `SMd` (`SyncedMod`) offline recovery actions verified @ 0x100891d28 & 0x10089de5c:
            //     Pre-match / Half-time coin "Team Recovery" queues `"SyncedMod": "TEAMRECOVERY"`, and single-player
            //     coin heal queues `"SyncedMod": "HEALPLAYER"` (`_DRAFT` / `_EVENT`) with `"PID"`.
            bool smd_healed = false;
            if (values.contains("SMd") && values["SMd"].is_array()) {
                for (const auto& sm : values["SMd"]) {
                    if (!sm.is_object()) continue;
                    std::string mod_name = JsonStr(sm, "SyncedMod", "");
                    if (mod_name == "TEAMRECOVERY") {
                        HealFullSquadLocked();
                        smd_healed = true;
                    } else if (mod_name == "HEALPLAYER" || mod_name == "HEALPLAYER_DRAFT" || mod_name == "HEALPLAYER_EVENT") {
                        int32_t hpid = JsonInt32(sm, "PID", -1);
                        if (hpid > 0) {
                            auto& prpl = EnsurePrPlArrayLocked();
                            for (auto& slot : prpl) {
                                if (slot.is_object() && JsonInt32(slot, "PID", -1) == hpid) {
                                    slot["En"]  = kFullPlayerEnergy;
                                    slot["InI"] = 0;
                                    slot["InT"] = 0;
                                }
                            }
                            smd_healed = true;
                        }
                    }
                }
            }

            bool state_repaired = false;
            if (IsCareerInitializedLocked() && tx_type != "NEWUSER" && tx_type != "CAREERINIT") {
                state_repaired = SanitizeSquadAndMarketStateLocked(true) || smd_healed;
            }

            // Apply any pending 1-tap QA Overlay mutations AFTER merging stale client PMd
            // and push full authoritative PrD in this response so in-memory client state updates live.
            bool force_qa_full_sync = pending_full_prd_sync_;
            if (pending_qa_max_squad_) {
                ApplyMaxStatsToCurrentSquadLocked();
                pending_qa_max_squad_ = false;
                force_qa_full_sync    = true;
            }
            if (pending_qa_star_market_) {
                HealFullSquadLocked();
                EnsureStarMarketPopulatedLocked(true);
                EnsureSpotlightSpecialPlayersOfferedLocked(true);
                pending_qa_star_market_ = false;
                force_qa_full_sync      = true;
            }
            if (pending_qa_max_season_pass_) {
                EnsureSeasonPassActivatedLocked(prd_state_);
                prd_state_["Prf"]["SPa"]["CuT"] = 21;
                prd_state_["Prf"]["SPa"]["SXP"] = std::max<int32_t>(JsonInt32(prd_state_["Prf"]["SPa"], "SXP", 0), 8800);
                prd_state_["Prf"]["SPa"]["PoT"] = 0;
                prd_state_["Prf"]["SPa"]["PTW"] = true;
                pending_qa_max_season_pass_ = false;
                force_qa_full_sync          = true;
            }
            if (pending_qa_max_facilities_) {
                ApplyMaxClubFacilitiesAndFormationsLocked();
                pending_qa_max_facilities_ = false;
                force_qa_full_sync         = true;
            }
            pending_full_prd_sync_ = false;

            // Refresh server timestamps in Sys
            const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
            prd_state_["Sys"]["ClMT"] = now_sec;
            prd_state_["Sys"]["SMT"]  = now_sec;
            if (!prd_state_["Sys"].contains("ERT")) {
                prd_state_["Sys"]["ERT"] = now_sec + 86400;
            }

            json prd_delta = json::object();
            json extra     = json::object();
            bool attach_full_prd = force_qa_full_sync;

            // 2. Dispatch exact DLS27 v27.040 transaction semantics
            if (tx_type == "NEWUSER" || tx_type == "SIGNIN") {
                if (IsCareerInitializedLocked()) {
                    EnforceFullResourcesLocked(prd_state_);
                    EnsureAllFeaturesUnlockedLocked(prd_state_);
                    SanitizeSquadAndMarketStateLocked(true);
                    EnsureStarMarketPopulatedLocked(false);
                    EnsureSpotlightSpecialPlayersOfferedLocked(false);
                    first_client_sync_pending_ = false;
                }
                attach_full_prd = true;
                std::time_t t_now = std::time(nullptr);
                struct tm utc_tm{};
                gmtime_r(&t_now, &utc_tm);
                int32_t ymd = (utc_tm.tm_year + 1900) * 10000 + (utc_tm.tm_mon + 1) * 100 + utc_tm.tm_mday;
                int32_t hm  = utc_tm.tm_hour * 100 + utc_tm.tm_min;
                extra = {
                    {"Date", ymd},
                    {"Time", hm},
                    {"FrL", json::array()},
                    {"ASt", false}
                };
            } else if (tx_type == "CAREERINIT") {
                HandleCareerInitLocked(values);
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
                EnsureStarMarketPopulatedLocked(true);
                SanitizeSquadAndMarketStateLocked(true);
                EnsureSpotlightSpecialPlayersOfferedLocked(false);

                // Match authentic official `CAREERINIT` (`TC3 Row #1`) incremental `MdA = 1` schema
                // whenever client already holds a valid `NEWUSER` profile (`UId > 0`); send full `PrD`
                // only on pure offline first boot where client had no prior `NEWUSER`.
                const bool client_has_uid = JsonInt64(prd_state_, "UId", 0LL) > 0 && JsonInt64(values, "UId", 0LL) > 0;
                if (!client_has_uid) {
                    attach_full_prd = true;
                } else {
                    prd_delta["Prf"]["Onb"]   = prd_state_["Prf"]["Onb"];
                    prd_delta["Prf"]["DrT"]   = prd_state_["Prf"]["DrT"];
                    prd_delta["Prf"]["Car"]   = prd_state_["Prf"]["Car"];
                    prd_delta["Prf"]["DrS"]   = prd_state_["Prf"]["DrS"];
                    prd_delta["Prf"]["PrPs"]  = prd_state_["Prf"]["PrPs"];
                    prd_delta["Prf"]["DSPls"] = prd_state_["Prf"]["DSPls"];
                    prd_delta["Prf"]["TrMP"]  = prd_state_["Prf"]["TrMP"];
                }
                const int32_t cap_pid = JsonInt32(values, "PID", 18169);
                extra = {
                    {"PlayerID", cap_pid},
                    {"TeamID", ResolveSafeTeamIdForPlayer(cap_pid)},
                    {"SecretPlayer", false},
                    {"PercentDiscount", 0},
                    {"PlayerCostCoins", 0},
                    {"PlayerCostGems", 0},
                    {"ScoutedPlayer", false}
                };
            } else if (tx_type == "BUYPLAYER" || tx_type == "BUYDEVELOPEDPLAYER" || tx_type == "CHOOSEOFFEREDPLAYER") {
                HandleBuyPlayerLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "SELLPLAYER") {
                HandleSellPlayerLocked(values, prd_delta, extra);
            } else if (tx_type == "PERMANENTBOOST" || tx_type == "USE_CLASSIC_COACH") {
                HandlePermanentBoostLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "FORMBOOST" || tx_type == "VIDEOWATCHED_FORMBOOST") {
                HandleFormBoostLocked(values, prd_delta, extra);
            } else if (tx_type == "USEAGENTSCOUT" || tx_type == "USE_DREAM_STAR_AGENT" || tx_type == "USE_DYNAMIC_AGENT") {
                HandleAgentOrScoutLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "DISCARDSCOUT") {
                if (!prd_state_["Prf"].contains("PrEM") || !prd_state_["Prf"]["PrEM"].is_object()) {
                    prd_state_["Prf"]["PrEM"] = json::object();
                }
                prd_state_["Prf"]["PrEM"]["ScPl"] = json::array();
                prd_state_["Prf"].erase("ScPl");
                prd_delta["Prf"]["PrEM"] = prd_state_["Prf"]["PrEM"];
            } else if (tx_type == "TRANSFERMARKETFREFRESH" || tx_type == "SPECIALPLAYERS_REFRESH" || tx_type == "DEVELOPEDPLAYERSREFRESH") {
                EnsureStarMarketPopulatedLocked(true);
                EnsureSpotlightSpecialPlayersOfferedLocked(tx_type == "SPECIALPLAYERS_REFRESH");
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
                prd_delta["Prf"]["TrMP"] = prd_state_["Prf"]["TrMP"];
                prd_delta["Prf"]["SpP"]  = prd_state_["Prf"]["SpP"];
            } else if (tx_type == "LOCKTRANSFERMARKETPLAYER") {
                HandleLockMarketPlayerLocked(values, prd_delta);
            } else if (tx_type == "USEPHYSIO" || tx_type == "VIDEOWATCHED_ENERGY" || tx_type == "TEAMRECOVERY") {
                HealFullSquadLocked();
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
            } else if (tx_type == "HEALPLAYER" || tx_type == "HEALPLAYER_DRAFT" || tx_type == "HEALPLAYER_EVENT") {
                int32_t hpid = JsonInt32(values, "PID", -1);
                if (hpid > 0) {
                    auto& prpl = EnsurePrPlArrayLocked();
                    for (auto& slot : prpl) {
                        if (slot.is_object() && JsonInt32(slot, "PID", -1) == hpid) {
                            slot["En"]  = kFullPlayerEnergy;
                            slot["InI"] = 0;
                            slot["InT"] = 0;
                        }
                    }
                } else {
                    HealFullSquadLocked();
                }
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
            } else if (tx_type == "STADIUMEDIT") {
                HandleStadiumEditLocked(values, prd_delta, extra);
            } else if (tx_type == "CAREERENDMATCH") {
                HandleCareerEndMatchLocked(values, prd_delta, extra);
            } else if (tx_type == "CAREERNEXTSEASON") {
                HandleCareerNextSeasonLocked(prd_delta, extra);
            } else if (tx_type == "SEASONPASS_PAYTHROUGHTIER" || tx_type == "SEASONPASS_COLLECTPRIZE" ||
                       tx_type == "SEASONPASS_COLLECTBANK" || tx_type == "SEASONPASS_STARTSEASON" ||
                       tx_type == "SEASONPASS_ENDSEASON") {
                HandleSeasonPassActionLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "DAILYOBJECTIVESCOLLECTREWARDS" ||
                       tx_type == "DLLCHALLENGECOLLECTREWARDS" ||
                       tx_type == "COLLECTIONCOLLECTREWARDS") {
                HandleDailyObjectivesCollectLocked(values, prd_delta, extra);
            } else if (tx_type == "DREAMPOINTSBOOST_BUY") {
                extra["PBL"] = JsonInt32(values, "Lev", 2);
            } else if (tx_type == "BUYDREAMPOINTS") {
                HandleBuyDreamPointsLocked(values, prd_delta, extra);
            } else if (tx_type == "PRIZELADDER_COLLECTPRIZE" ||
                       tx_type == "PRIZELADDER_STARTLADDER" ||
                       tx_type == "PRIZELADDER_ENDLADDER" ||
                       tx_type == "PRIZELADDER_BUYPROGRESS") {
                HandlePrizeLadderActionLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "CLAIMANNUITYREWARD" || tx_type == "STARTFREEANNUITY") {
                extra["AnID"] = std::max<int32_t>(1, JsonInt32(values, "ID", 1));
            } else if (tx_type == "EXCHANGE_AGENTS") {
                extra["SpecialPlayerReplacementCommonCoaches"] = 1;
            } else if (tx_type == "IAP_UPDATESTOREDIAP" || tx_type == "IAP_VERIFY" ||
                       tx_type == "BUY_PROMO_GEMS" || tx_type == "CURRENCY_CONVERT") {
                HandleStoreIapLocked(tx_type, values, extra);
            } else if (tx_type == "DAILYOBJECTIVESSET") {
                extra["SetDailyCha"]  = true;
                extra["SetWeeklyCha"] = true;
            } else if (tx_type == "DEVICES_ON_PROFILE" || tx_type == "REMOVE_DEVICE_FROM_PROFILE") {
                extra["Dv"] = json::array({{{"Nm", "iPhone"}, {"Cur", true}}});
            } else if (tx_type == "MP_FLUSH" || tx_type == "FLUSHMODS" || tx_type == "MPMATCHSETUP" ||
                       tx_type == "RIVALLISTUPDATE" || tx_type == "SERVER_ADD_FRIEND") {
                // Pre-Match & Friend Match Frontline transactions (`TX 2, 3, 9, 128, 130`):
                //   Verified at `0x10071e70c` (`MP_FLUSH` -> `0x10070ccd0(1, 0, 0)` -> starts CFTTNet Friend Match)
                //   and `0x1007263dc`: clean `Extra: {}` + healed squad energy so both Solo teams start at 100% stamina!
                HealFullSquadLocked();
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
            } else if (tx_type == "CHALLENGERIVAL") {
                // Verified at `0x10071d6d0`: checks `Extra.OID` (int32)
                extra["OID"] = std::max<int32_t>(1, JsonInt32(values, "OID", 10001));
            } else if (tx_type == "MP_ENDMATCH") {
                // Post-Match Multiplayer settlement (`TX 20` @ `0x10071f03c..0x10071f0b8`):
                //   Checks `Extra.Result` string (`"Aba"` if abandoned, `"OK"` for normal full-time finish),
                //   heals squad back to 100% (`37500`), and advances Season Pass XP.
                HealFullSquadLocked();
                EnsureSeasonPassActivatedLocked(prd_state_);
                {
                    auto& spa = prd_state_["Prf"]["SPa"];
                    int32_t old_cut = std::clamp(JsonInt32(spa, "CuT", 1), 1, 21);
                    int32_t new_cut = std::min<int32_t>(21, old_cut + 1);
                    spa["CuT"] = new_cut;
                    spa["SXP"] = std::max<int32_t>(JsonInt32(spa, "SXP", 0) + 400, new_cut * 400);
                    spa["PoT"] = 0;
                }
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
                prd_delta["Prf"]["SPa"]  = prd_state_["Prf"]["SPa"];
                extra["Result"] = "OK";
            }

            // 3. Enforce topped-up resources, Season Pass Premium/Boost & 100% feature unlocks
            //    once Career club onboarding (`CAREERINIT`) has completed.
            const bool career_initialized = IsCareerInitializedLocked();
            if (career_initialized) {
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
            }
            SavePrdStateToDiskLocked();

            json inner_resp = json::object();
            inner_resp["MdA"] = 1;
            if (attach_full_prd) {
                inner_resp["PrD"] = prd_state_;
                if (career_initialized) {
                    first_client_sync_pending_ = false;
                }
            } else {
                if (!prd_delta.is_object()) prd_delta = json::object();
                if (!prd_delta.contains("Prf") || !prd_delta["Prf"].is_object()) {
                    prd_delta["Prf"] = json::object();
                }
                prd_delta["Sys"] = prd_state_["Sys"];
                if (career_initialized) {
                    prd_delta["Prf"]["Cur"] = prd_state_["Prf"]["Cur"];
                    prd_delta["Prf"]["Stf"] = prd_state_["Prf"]["Stf"];
                    // Keep `SPa` deferred during `CAREERINIT` captain unveil animation; sync on next TX
                    if (tx_type != "CAREERINIT") {
                        prd_delta["Prf"]["SPa"] = prd_state_["Prf"]["SPa"];
                        if (state_repaired || first_client_sync_pending_) {
                            prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
                            prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];
                            prd_delta["Prf"]["TrMP"]       = prd_state_["Prf"]["TrMP"];
                            prd_delta["Prf"]["PrEM"]       = prd_state_["Prf"]["PrEM"];
                            prd_delta["Prf"]["SpP"]        = prd_state_["Prf"]["SpP"];
                            prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
                            first_client_sync_pending_     = false;
                        }
                    }
                    prd_delta["Prf"]["Onb"] = prd_state_["Prf"]["Onb"];
                    prd_delta["Prf"]["PT"]  = prd_state_["Prf"]["PT"];
                    prd_delta["Prf"]["PSt"] = prd_state_["Prf"]["PSt"];
                    prd_delta["Prf"]["PrL"] = prd_state_["Prf"]["PrL"];
                    prd_delta["Prf"]["PUB"] = true;
                    prd_delta["Prf"]["DrT"]["CKU"] = true;
                    prd_delta["Prf"]["DrT"]["CLU"] = true;
                    prd_delta["Prf"]["DrT"]["KTU"] = prd_state_["Prf"]["DrT"]["KTU"];
                    prd_delta["Prf"]["DrT"]["LTU"] = prd_state_["Prf"]["DrT"]["LTU"];
                    prd_delta["Prf"]["DrT"]["OfU"] = prd_state_["Prf"]["DrT"]["OfU"];
                    if (prd_state_["Prf"].contains("DrS")) {
                        prd_delta["Prf"]["DrS"] = prd_state_["Prf"]["DrS"];
                    }
                }
                inner_resp["PrD"] = std::move(prd_delta);
            }
            inner_resp["Extra"] = std::move(extra);

            // Attach transformed `Config` on cold config request (`CDBv == 0`) OR once per session
            // for existing initialized clubs so Coins/Gems Special Players & No-Ads activate live.
            const json* cfg_ptr = nullptr;
            if (has_cached_config_) {
                if (JsonInt64(values, "CDBv", 270100LL) == 0 || tx_type == "NEWUSER") {
                    cfg_ptr = &cached_config_block_;
                    if (career_initialized && tx_type != "NEWUSER") {
                        pushed_v51_config_this_session_ = true;
                    }
                } else if (career_initialized && !pushed_v51_config_this_session_) {
                    cfg_ptr = &cached_config_block_;
                    pushed_v51_config_this_session_ = true;
                }
            }

            json outer_resp = EncodeBzResponse(inner_resp, cfg_ptr);
            return outer_resp.dump(-1, ' ', false, json::error_handler_t::replace);
        } catch (...) {
            out_decoded_tx_type = tx_type.empty() ? "EXCEPTION_RECOVERED" : (tx_type + "_RECOVERED");
            json safe_inner = {
                {"MdA", 1},
                {"Extra", BuildSafeFallbackExtraForTx(tx_type, values)}
            };
            return EncodeBzResponse(safe_inner).dump(-1, ' ', false, json::error_handler_t::replace);
        }
    }

    // Handler for `/IAPValidationStage/lambdastart_*`
    json HandleExternalIapValidation(const json& req_json) noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
            JsonInt64(prd_state_["Prf"]["Cur"], "Cr", kFullCoinsTarget) + 500000LL, kFullCoinsTarget);
        prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
            JsonInt64(prd_state_["Prf"]["Cur"], "Gm", kFullGemsTarget) + 10000LL, kFullGemsTarget);
        EnforceFullResourcesLocked(prd_state_);
        SavePrdStateToDiskLocked();

        std::string pid = JsonStr(req_json, "productID", "dls7_3_credits_iap");
        return {
            {"status", 0},
            {"TR", "SUCCESS"},
            {"valid", true},
            {"verified", true},
            {"RtR", true},
            {"productID", pid},
            {"Coins", prd_state_["Prf"]["Cur"]["Cr"]},
            {"Gems", prd_state_["Prf"]["Cur"]["Gm"]}
        };
    }

    // ==================== QA Overlay Live Metrics & 1-Tap Actions ====================

    struct OverlayStatusSnapshot {
        bool initialized{false};
        std::string club_name{"DLS27 FC"};
        int64_t coins{kFullCoinsTarget};
        int64_t gems{kFullGemsTarget};
        size_t squad_size{16};
        bool season_pass_premium{true};
        int32_t season_pass_tier{1};
        uint64_t tx_count{0};
        std::string last_tx{"NONE"};
    };

    OverlayStatusSnapshot GetOverlaySnapshot() const noexcept {
        OverlayStatusSnapshot snap;
        try {
            std::lock_guard<std::mutex> lk(mtx_);
            snap.initialized = has_prd_state_ && IsCareerInitializedLocked();
            snap.tx_count    = tx_counter_;
            snap.last_tx     = last_tx_type_;
            if (prd_state_.is_object() && prd_state_.contains("Prf") && prd_state_["Prf"].is_object()) {
                const auto& prf = prd_state_["Prf"];
                if (prf.contains("DrT") && prf["DrT"].is_object()) {
                    snap.club_name = JsonStr(prf["DrT"], "TNL", "DLS27 FC");
                    if (prf["DrT"].contains("Man") && prf["DrT"]["Man"].contains("LU") &&
                        prf["DrT"]["Man"]["LU"].is_array()) {
                        snap.squad_size = prf["DrT"]["Man"]["LU"].size();
                    }
                }
                if (prf.contains("Cur") && prf["Cur"].is_object()) {
                    snap.coins = JsonInt64(prf["Cur"], "Cr", kFullCoinsTarget);
                    snap.gems  = JsonInt64(prf["Cur"], "Gm", kFullGemsTarget);
                }
                if (prf.contains("SPa") && prf["SPa"].is_object()) {
                    snap.season_pass_premium = JsonBool(prf["SPa"], "PrU", true);
                    snap.season_pass_tier    = std::clamp(JsonInt32(prf["SPa"], "CuT", 1), 1, 21);
                }
            }
        } catch (...) {
        }
        return snap;
    }

    void QARefillAllResources() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        if (IsCareerInitializedLocked()) {
            prd_state_["Prf"]["Cur"]["Cr"] = kFullCoinsTarget;
            prd_state_["Prf"]["Cur"]["Gm"] = kFullGemsTarget;
            EnforceFullResourcesLocked(prd_state_);
            EnsureSeasonPassActivatedLocked(prd_state_);
            EnsureAllFeaturesUnlockedLocked(prd_state_);
            pending_full_prd_sync_ = true;
            SavePrdStateToDiskLocked();
        }
    }

    int32_t QAUnlockFullSeasonPassTiers() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        EnforceFullResourcesLocked(prd_state_);
        EnsureSeasonPassActivatedLocked(prd_state_);
        prd_state_["Prf"]["SPa"]["CuT"] = 21;
        prd_state_["Prf"]["SPa"]["SXP"] = std::max<int32_t>(JsonInt32(prd_state_["Prf"]["SPa"], "SXP", 0), 8800);
        prd_state_["Prf"]["SPa"]["PoT"] = 0;
        prd_state_["Prf"]["SPa"]["PTW"] = true;
        pending_qa_max_season_pass_ = true;
        pending_full_prd_sync_      = true;
        SavePrdStateToDiskLocked();
        return 21;
    }

    size_t QAMaxOutCurrentSquadStats() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        size_t maxed = ApplyMaxStatsToCurrentSquadLocked();
        pending_qa_max_squad_  = true;
        pending_full_prd_sync_ = true;
        SavePrdStateToDiskLocked();
        return maxed;
    }

    size_t QARefreshStarTransferMarketAndHeal() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        HealFullSquadLocked();
        EnsureStarMarketPopulatedLocked(true);
        EnsureSpotlightSpecialPlayersOfferedLocked(true);
        pending_qa_star_market_ = true;
        pending_full_prd_sync_  = true;
        SavePrdStateToDiskLocked();
        return prd_state_["Prf"]["TrMP"]["TrMPI"].size();
    }

    void QAMaxOutClubFacilitiesAndFormations() noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        ApplyMaxClubFacilitiesAndFormationsLocked();
        pending_qa_max_facilities_ = true;
        pending_full_prd_sync_     = true;
        SavePrdStateToDiskLocked();
    }

    // Structure-aware recursive incremental merger matching DLS27 0x1008b52a0:
    //   - Objects merge key-by-key recursively.
    //   - Arrays of objects (`PrPl`, `DSPl`, `Sta`, `PSt`) merge index-by-index where `{}`
    //     leaves the existing slot untouched; `TrMPI` and `ScPl` replace cleanly.
    //   - Scalar arrays (`LU`, `PSt[10]`, `Fac[6]`, `Stf.*`) replace cleanly.
    static void MergePrDIncremental(json& dst, const json& patch, const std::string& key_hint = "") {
        if (!patch.is_object()) {
            dst = patch;
            return;
        }
        if (!dst.is_object()) {
            dst = json::object();
        }
        for (auto it = patch.begin(); it != patch.end(); ++it) {
            const std::string& k = it.key();
            const json& v        = it.value();

            if (v.is_object()) {
                if (!dst.contains(k) || !dst[k].is_object()) {
                    dst[k] = v;
                } else {
                    MergePrDIncremental(dst[k], v, k);
                }
            } else if (v.is_array()) {
                // `TrMPI`, `ScPl`, and fixed-8 `SpP` represent active market/scout/spotlight lists and replace directly
                if (k == "TrMPI" || k == "ScPl" || k == "SpP" || !dst.contains(k) || !dst[k].is_array()) {
                    dst[k] = v;
                    continue;
                }
                bool has_obj_elem = false;
                for (const auto& elem : v) {
                    if (elem.is_object()) {
                        has_obj_elem = true;
                        break;
                    }
                }
                if (!has_obj_elem) {
                    // Scalar array (`LU`, `PSt`, `Stf.*`, `Fac`, `Fix`, `Tea`): full replacement
                    dst[k] = v;
                } else {
                    // Slot-based struct array (`PrPl`, `DSPl`, `Sta`, `Obj`): `{}` preserves existing slot!
                    auto& dst_arr = dst[k];
                    const bool pid_keyed_array = (k == "PrPl" || k == "DSPl");
                    if (!pid_keyed_array && dst_arr.size() < v.size()) {
                        while (dst_arr.size() < v.size()) {
                            dst_arr.push_back(json::object());
                        }
                    }
                    for (size_t i = 0; i < v.size(); ++i) {
                        if (!v[i].is_object() || v[i].empty()) {
                            continue;
                        }
                        if (pid_keyed_array && v[i].contains("PID")) {
                            const int32_t vpid = JsonInt32(v[i], "PID", -1);
                            if (vpid > 0) {
                                bool matched_by_pid = false;
                                for (size_t j = 0; j < dst_arr.size(); ++j) {
                                    if (dst_arr[j].is_object() && JsonInt32(dst_arr[j], "PID", -2) == vpid) {
                                        MergePrDIncremental(dst_arr[j], v[i], k);
                                        matched_by_pid = true;
                                        break;
                                    }
                                }
                                if (!matched_by_pid) {
                                    dst_arr.push_back(v[i]);
                                }
                                continue;
                            }
                        }
                        if (dst_arr.size() <= i) {
                            while (dst_arr.size() <= i) {
                                dst_arr.push_back(json::object());
                            }
                        }
                        if (!dst_arr[i].is_object() || dst_arr[i].empty()) {
                            dst_arr[i] = v[i];
                        } else if (v[i].contains("PID") && dst_arr[i].contains("PID") &&
                                   v[i]["PID"] != dst_arr[i]["PID"]) {
                            dst_arr[i] = v[i];
                        } else {
                            MergePrDIncremental(dst_arr[i], v[i], k);
                        }
                    }
                }
            } else {
                dst[k] = v;
            }
        }
        (void)key_hint;
    }

private:
    DLS27PrDEngine() : rng_(static_cast<uint32_t>(std::time(nullptr)) ^ 0x27040D15u) {}

    // ==================== XXTEA Decryption for Native `DOCS:RemoteProfile.dat` ====================

    // Verified from DLS v27.040 ARM64 0x1008ae6e0..0x1008ae8d0 & key @ 0x101a19f88
    static void XxteaDecryptInPlace(uint32_t* v, size_t n, const uint32_t key[4]) {
        if (v == nullptr || n < 2) return;
        const uint32_t delta = 0x9e3779b9u;
        uint32_t rounds = 6u + static_cast<uint32_t>(52u / n);
        uint32_t sum = rounds * delta;
        uint32_t y = v[0];
        while (rounds-- > 0) {
            uint32_t e = (sum >> 2) & 3u;
            for (size_t p = n - 1; p > 0; --p) {
                uint32_t z = v[p - 1];
                uint32_t mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^
                              ((sum ^ y) + (key[(p & 3u) ^ e] ^ z));
                y = v[p] -= mx;
            }
            uint32_t z = v[n - 1];
            uint32_t mx = (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^
                          ((sum ^ y) + (key[e] ^ z));
            y = v[0] -= mx;
            sum -= delta;
        }
    }

    static bool TryDecodeRemoteProfileDatFile(const std::string& file_path, json& out_prd) {
        std::ifstream ifs(file_path, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return false;
        std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                                  std::istreambuf_iterator<char>());
        if (buf.size() < 28 || (buf.size() % 4) != 0) return false;

        uint32_t magic = 0;
        int32_t total_size = 0;
        int32_t uncomp_len = 0;
        std::memcpy(&magic, buf.data(), 4);
        std::memcpy(&total_size, buf.data() + 8, 4);
        std::memcpy(&uncomp_len, buf.data() + 12, 4);

        if (magic != 1u || static_cast<size_t>(total_size) != buf.size()) return false;
        if (uncomp_len <= 2 || uncomp_len > 8 * 1024 * 1024) return false;

        const size_t payload_bytes = buf.size() - 24;
        const size_t num_words = payload_bytes / 4;
        std::vector<uint32_t> words(num_words);
        std::memcpy(words.data(), buf.data() + 24, payload_bytes);

        static constexpr uint32_t kXxteaKey[4] = {
            0x396778acu, 0xbe84767eu, 0x09486c3du, 0x438cea75u
        };
        if (payload_bytes >= 8) {
            XxteaDecryptInPlace(words.data(), num_words, kXxteaKey);
        }

        std::vector<uint8_t> plain(static_cast<size_t>(uncomp_len) + 1, 0);
        uLongf dest_len = static_cast<uLongf>(uncomp_len);
        int rc = uncompress(reinterpret_cast<Bytef*>(plain.data()),
                            &dest_len,
                            reinterpret_cast<const Bytef*>(words.data()),
                            static_cast<uLong>(payload_bytes));
        if (rc != Z_OK) return false;

        // First null-terminated string in `plain` is the serialized RemoteProfile JSON
        const char* cstr = reinterpret_cast<const char*>(plain.data());
        size_t slen = std::strlen(cstr);
        if (slen < 2) return false;

        json parsed = json::parse(std::string(cstr, slen), nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object()) return false;

        if (parsed.contains("PrD") && parsed["PrD"].is_object()) {
            out_prd = parsed["PrD"];
            return true;
        }
        if (parsed.contains("Prf") && parsed["Prf"].is_object()) {
            out_prd = std::move(parsed);
            return true;
        }
        return false;
    }

    bool TryImportHostRemoteProfileDatLocked() {
        if (host_docs_dir_.empty()) return false;
        const std::array<std::string, 2> candidates = {
            host_docs_dir_ + "/RemoteProfile.dat",
            host_docs_dir_ + "/RemoteProfile_bk.dat"
        };
        for (const auto& p : candidates) {
            json imported;
            if (TryDecodeRemoteProfileDatFile(p, imported)) {
                prd_state_     = std::move(imported);
                has_prd_state_ = true;
                return true;
            }
        }
        return false;
    }

    bool HostDlsConfigExistsLocked() const {
        if (host_app_support_dir_.empty()) return false;
        std::ifstream ifs(host_app_support_dir_ + "/dlsconfig.dat", std::ios::in | std::ios::binary);
        if (!ifs.good()) return false;
        ifs.seekg(0, std::ios::end);
        return ifs.tellg() > 64;
    }

    // Strictly checks whether Career club creation (`CAREERINIT`) has completed.
    // NOTE: Raw `NEWUSER` has `Car.Mai.Ini = false` and `Car.Mai.NFx = {HID:0, AID:0, TID:0}`,
    // so `NFx.TID == 0` MUST NOT be treated as initialized!
    bool IsCareerInitializedLocked() const {
        if (!prd_state_.is_object() || !prd_state_.contains("Prf") || !prd_state_["Prf"].is_object()) {
            return false;
        }
        const auto& prf = prd_state_["Prf"];
        if (prf.contains("Car") && prf["Car"].is_object() &&
            prf["Car"].contains("Mai") && prf["Car"]["Mai"].is_object() &&
            JsonBool(prf["Car"]["Mai"], "Ini", false)) {
            return true;
        }
        if (prf.contains("Onb") && prf["Onb"].is_object() &&
            JsonBool(prf["Onb"], "PkC", false) && JsonBool(prf["Onb"], "PkM", false)) {
            return true;
        }
        return false;
    }

    size_t ApplyMaxStatsToCurrentSquadLocked() {
        std::set<int32_t> squad_pids = GetSquadPidSetLocked();
        size_t maxed = 0;
        auto& prpl = EnsurePrPlArrayLocked();
        for (auto& slot : prpl) {
            if (!slot.is_object() || !slot.contains("PID")) continue;
            int32_t pid = JsonInt32(slot, "PID", -1);
            if (squad_pids.count(pid) == 0) continue;
            int32_t pfp = JsonInt32(slot, "PfP", 11);
            if (pfp == 0) {
                slot["PSt"] = json::array({880, 880, 880, 880, 880, 920, 650, 850, 1000, 1000});
            } else {
                slot["PSt"] = json::array({1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 250, 250});
            }
            slot["En"]  = kFullPlayerEnergy;
            slot["InI"] = 0;
            slot["InT"] = 0;
            slot["SuT"] = 0;
            ++maxed;
        }
        return maxed;
    }

    // ==================== Full Resource Enforcement ====================

    // Verified from Prf reflection 0x1008a865c..0x1008a9ad0:
    //   - `Prf.Cur.Cr` (int64) & `Prf.Cur.Gm` (int64)
    //   - `Prf.Stf.{NGC, NTC, NFC, NCC, NFB, NSc, NAg, NPh}`: EVERY field is fixed `int32[3]`!
    //   - `Prf.DrT.CKU` (bool) & `Prf.DrT.CLU` (bool): Custom Kit & Custom Logo permanently unlocked!
    static void EnforceFullResourcesLocked(json& prd) {
        if (!prd.is_object()) prd = json::object();
        if (!prd.contains("Sys") || !prd["Sys"].is_object()) {
            prd["Sys"] = {{"VDa", 27122026}, {"ClMT", 1798393645}, {"SMT", 1798393645}, {"ERT", 1798480045}};
        }
        if (!prd.contains("Prf") || !prd["Prf"].is_object()) {
            prd["Prf"] = json::object();
        }
        auto& prf = prd["Prf"];

        if (!prf.contains("Cur") || !prf["Cur"].is_object()) {
            prf["Cur"] = json::object();
        }
        int64_t cr = JsonInt64(prf["Cur"], "Cr", 0LL);
        int64_t gm = JsonInt64(prf["Cur"], "Gm", 0LL);
        if (cr < kFullCoinsFloor) cr = kFullCoinsTarget;
        if (gm < kFullGemsFloor)  gm = kFullGemsTarget;
        prf["Cur"]["Cr"] = cr;
        prf["Cur"]["Gm"] = gm;

        if (!prf.contains("Stf") || !prf["Stf"].is_object()) {
            prf["Stf"] = json::object();
        }
        static constexpr const char* kStaffArrays[8] = {
            "NGC", "NTC", "NFC", "NCC", "NFB", "NSc", "NAg", "NPh"
        };
        const json full_tier_arr = json::array({kFullStaffCount, kFullStaffCount, kFullStaffCount});
        for (const char* sk : kStaffArrays) {
            prf["Stf"][sk] = full_tier_arr;
        }

        if (!prf.contains("DrT") || !prf["DrT"].is_object()) {
            prf["DrT"] = json::object();
        }
        prf["DrT"]["CKU"] = true;
        prf["DrT"]["CLU"] = true;
    }

    static json BuildDefaultGmsSlotJson() {
        return {
            {"Pla", 0},
            {"Win", 0},
            {"Los", 0},
            {"GoF", 0},
            {"GoA", 0},
            {"Cle", 0},
            {"Red", 0},
            {"Yel", 0},
            {"LRe", {{"UsH", false}, {"Tea", json::array({0, 0})}, {"Sco", json::array({0, 0})}, {"Pen", json::array({0, 0})}}},
            {"BWi", {{"Tea", json::array({0, 0})}, {"Sco", json::array({0, 0})}}},
            {"BLo", {{"Tea", json::array({0, 0})}, {"Sco", json::array({0, 0})}}},
            {"For", json::array({0, 0, 0, 0, 0})}
        };
    }

    // Verified across DLS v27.040 ARM64 feature-gate table (0x100a21dc0..0x100a26ff0),
    // Prf reflections (0x1008a8150..0x1008a9130), and all 126 `[RemoteProfile + 0x11c]`
    // (`Prf.PSt.GMS[0].Pla`) / `[RemoteProfile + 0x120]` (`Prf.PSt.GMS[0].Win`) checks:
    //   - Unlocks all 11 `Prf.Onb` feature flags (`UAg..ClU`) while preserving `OnbS/OnbHT/OnbTD/PkC/PkM`
    //   - Unlocks Stadium & all 6 Club Facilities (`Prf.PT.StU` + `Prf.PT.FaU[6]`)
    //   - Unlocks Custom Kit/Logo (`CKU`, `CLU`), all 38 Kit Templates (`KTU[38]`),
    //     all 30 Logo Templates (`LTU[30]`), and all 11 Manager Outfits (`OfU[11]`)
    //   - Unlocks Profile Progression (`Prf.PrL.Unl`) & Promo Offers (`Prf.PUB`)
    //   - Raises `Prf.PSt.GMS[0].Pla` & `Win` once to `>= 100` so Multiplayer / Dream League Live,
    //     Friend Match, Clans (50-match gate), Dream Draft (12-match gate), Live Events (6-match gate),
    //     Scenarios, Daily/Weekly Challenges, and Special Store Tabs unlock immediately at Career Round 0
    //     while keeping `GMS[0].Pla` constant across mid-match suspend/resume (`0x1006ce42c`).
    static void EnsureAllFeaturesUnlockedLocked(json& prd) {
        if (!prd.is_object()) prd = json::object();
        if (!prd.contains("Prf") || !prd["Prf"].is_object()) {
            prd["Prf"] = json::object();
        }
        auto& prf = prd["Prf"];

        // 1. Prf.Onb: 11 explicit feature-unlock booleans (preserve OnbS/OnbHT/OnbTD/PkC/PkM)
        if (!prf.contains("Onb") || !prf["Onb"].is_object()) {
            prf["Onb"] = {
                {"OnbS", 0}, {"OnbHT", 0}, {"OnbTD", 0},
                {"PkC", true}, {"PkM", true}
            };
        }
        static constexpr const char* kOnbUnlockFlags[11] = {
            "UAg", "USc", "UCo", "UFb", "UPh",
            "DUn", "EUn", "SUn", "DrUn", "DTUn", "ClU"
        };
        for (const char* flag : kOnbUnlockFlags) {
            prf["Onb"][flag] = true;
        }

        // 2. Prf.PT: Stadium (`StU`) & all 6 Club Facilities (`FaU[6]`) unlocked
        if (!prf.contains("PT") || !prf["PT"].is_object()) {
            prf["PT"] = {
                {"NCS", 0}, {"NFB", 0}, {"NSc", 0},
                {"StU", true}, {"CSB", false}
            };
        }
        prf["PT"]["StU"] = true;
        prf["PT"]["FaU"] = json::array({true, true, true, true, true, true});

        // 3. Prf.DrT: Custom Kit/Logo, 38 Kit Templates, 30 Logo Templates, 11 Manager Outfits
        if (!prf.contains("DrT") || !prf["DrT"].is_object()) {
            prf["DrT"] = json::object();
        }
        auto& drt = prf["DrT"];
        auto make_true_array = [](size_t count) {
            json arr = json::array();
            for (size_t i = 0; i < count; ++i) {
                arr.push_back(true);
            }
            return arr;
        };
        drt["CKU"] = true;
        drt["CLU"] = true;
        drt["KTU"] = make_true_array(38);
        drt["LTU"] = make_true_array(30);
        drt["OfU"] = make_true_array(11);

        // 4. Prf.PrL & Prf.PUB: Profile Level Progression & Store/Promo tabs unlocked
        if (!prf.contains("PrL") || !prf["PrL"].is_object()) {
            prf["PrL"] = {{"Unl", true}, {"LID", 9}, {"CuT", 0}, {"PoT", 0}, {"PrC", 0}};
        } else {
            prf["PrL"]["Unl"] = true;
        }
        prf["PUB"] = true;

        // 5. Prf.PSt.GMS[0]: Satisfy all direct `GMS[0].Pla` & `GMS[0].Win` match-count gates
        //    without altering Career League `Car.TIn.Tou[0].Rou` or league table standings.
        if (!prf.contains("PSt") || !prf["PSt"].is_object()) {
            prf["PSt"] = {
                {"Dif", 0}, {"DfM", 1}, {"NSU", 0}, {"NPB", 0},
                {"TSS", 0}, {"LEM", 0}, {"OWS", 0},
                {"GMS", json::array()}
            };
        }
        auto& pst = prf["PSt"];
        if (!pst.contains("GMS") || !pst["GMS"].is_array()) {
            pst["GMS"] = json::array();
        }
        auto& gms = pst["GMS"];
        while (gms.size() < 7) {
            gms.push_back(BuildDefaultGmsSlotJson());
        }
        for (size_t i = 0; i < 7; ++i) {
            if (!gms[i].is_object() || gms[i].empty()) {
                gms[i] = BuildDefaultGmsSlotJson();
            }
        }
        auto& gms0 = gms[0];
        int32_t cur_pla = JsonInt32(gms0, "Pla", 0);
        int32_t cur_win = JsonInt32(gms0, "Win", 0);
        int32_t cur_los = std::max<int32_t>(0, JsonInt32(gms0, "Los", 0));
        if (cur_win < kUnlockedCareerMatchesFloor) {
            cur_win = kUnlockedCareerMatchesFloor;
            gms0["Win"] = cur_win;
        }
        const int32_t min_pla = std::max<int32_t>(kUnlockedCareerMatchesFloor, cur_win + cur_los);
        if (cur_pla < min_pla) {
            gms0["Pla"] = min_pla;
        }

        // 6. Prf.DrS: Convert any IAP-only Dream Points slots to Coins/Gems (`"IAP": ""`, `"DPC": 7500` if 0)
        if (prf.contains("DrS")) {
            if (prf["DrS"].is_array()) {
                for (auto& d : prf["DrS"]) {
                    if (!d.is_object()) continue;
                    d["IAP"] = "";
                    if (JsonInt32(d, "DPC", 0) == 0) {
                        d["DPC"] = 7500;
                    }
                }
            } else if (prf["DrS"].is_object()) {
                prf["DrS"]["IAP"] = "";
                if (JsonInt32(prf["DrS"], "DPC", 0) == 0) {
                    prf["DrS"]["DPC"] = 7500;
                }
            }
        }
    }

    int32_t ResolveLatestConfigSeasonIdLocked(int32_t fallback_sid = 225) const {
        if (cached_sp_latest_sid_ > 0) {
            return cached_sp_latest_sid_;
        }
        return (fallback_sid > 0) ? fallback_sid : 225;
    }

    void ExtractSpecialPlayerBoostsFromConfigLocked(const json& cfg_inner) {
        if (!cfg_inner.is_object() || !cfg_inner.contains("Common") || !cfg_inner["Common"].is_object()) {
            return;
        }
        const auto& common = cfg_inner["Common"];
        auto ingest_entry = [this](const json& item) {
            if (!item.is_object()) return;
            const int32_t pid = JsonInt32(item, "5onxnaf2", 0);
            if (pid <= 0 || !item.contains("oz7yct7s") || !item["oz7yct7s"].is_array() ||
                item["oz7yct7s"].size() < 10) {
                return;
            }
            std::array<int32_t, 10> boost{};
            bool has_positive = false;
            for (size_t k = 0; k < 10; ++k) {
                boost[k] = std::clamp<int32_t>(ElemInt32(item["oz7yct7s"][k], 0), 0, 300);
                if (boost[k] > 0) has_positive = true;
            }
            if (!has_positive) return;
            auto it = special_player_boosts_.find(pid);
            if (it == special_player_boosts_.end()) {
                special_player_boosts_[pid] = boost;
            } else {
                for (size_t k = 0; k < 10; ++k) {
                    it->second[k] = std::max(it->second[k], boost[k]);
                }
            }
        };

        if (common.contains("yjx7i5sv") && common["yjx7i5sv"].is_object() &&
            common["yjx7i5sv"].contains("n4bum3oi") && common["yjx7i5sv"]["n4bum3oi"].is_array()) {
            const auto& yjx_arr = common["yjx7i5sv"]["n4bum3oi"];
            std::vector<std::pair<int32_t, int32_t>> extracted_events;
            extracted_events.reserve(yjx_arr.size());
            for (size_t idx = yjx_arr.size(); idx > 0; --idx) {
                const auto& item = yjx_arr[idx - 1];
                ingest_entry(item);
                if (item.is_object()) {
                    const int32_t ev_id = JsonInt32(item, "cd4la7ax", 0);
                    const int32_t sp_pid = JsonInt32(item, "5onxnaf2", 0);
                    if (ev_id > 0 && sp_pid > 0) {
                        extracted_events.emplace_back(ev_id, sp_pid);
                    }
                }
            }
            if (!extracted_events.empty()) {
                spotlight_event_catalog_ = std::move(extracted_events);
            }
        }
        if (common.contains("kmi4p3fo") && common["kmi4p3fo"].is_object() &&
            common["kmi4p3fo"].contains("n4bum3oi") && common["kmi4p3fo"]["n4bum3oi"].is_array()) {
            for (const auto& drop : common["kmi4p3fo"]["n4bum3oi"]) {
                if (drop.is_object() && drop.contains("espdzpv7") && drop["espdzpv7"].is_array()) {
                    for (const auto& entry : drop["espdzpv7"]) {
                        ingest_entry(entry);
                    }
                }
            }
        }
    }

    // Populates and rotates `Prf.SpP[0..7]` (`CRemoteProfile + 0xbaf0` @ `0x1008ad650` & `0x1008c7334`):
    //   Fixed 8-slot array `[{"SMB": true, "ID": <cd4la7ax>, "RTi": <end_ts>}, ...]` matching active
    //   `Common.yjx7i5sv.n4bum3oi[*]` Spotlight Special Players so up to 8 unowned Special Players are
    //   always purchasable with Coins in the Transfer Market & Shop, automatically rotating when bought!
    bool EnsureSpotlightSpecialPlayersOfferedLocked(bool force_rotate) {
        if (!prd_state_.is_object() || !prd_state_.contains("Prf") || !prd_state_["Prf"].is_object()) {
            return false;
        }
        // Complete 32-entry authentic `dbv=270100` `Common.yjx7i5sv.n4bum3oi` `(cd4la7ax, 5onxnaf2)` fallback table
        static constexpr std::pair<int32_t, int32_t> kDefaultSpotlightEvents[32] = {
            {130, 26836}, {129, 25099}, {128, 27202}, {127, 26842}, {126, 26843}, {125, 27204},
            {124, 27095}, {123, 26837}, {122, 27136}, {121, 26839}, {120, 27137}, {119, 27199},
            {118, 27094}, {117, 26840}, {116, 27201}, {115, 24598}, {114, 25089}, {113, 25092},
            {112, 25094}, {111, 25842}, {110, 24597}, {109, 25095}, {108, 25841}, {107, 24596},
            {106, 25099}, {105, 25097}, {104, 25098}, {103, 24595}, {102, 25096}, {101, 25100},
            {100, 25090}, {1,   25096}
        };

        std::vector<std::pair<int32_t, int32_t>> catalog = spotlight_event_catalog_;
        if (catalog.empty()) {
            catalog.assign(std::begin(kDefaultSpotlightEvents), std::end(kDefaultSpotlightEvents));
        }

        std::map<int32_t, int32_t> id_to_pid;
        for (const auto& kv : catalog) {
            if (kv.first > 0 && kv.second > 0) {
                id_to_pid[kv.first] = kv.second;
            }
        }

        auto& prf = prd_state_["Prf"];
        std::set<int32_t> excluded_pids = GetSquadPidSetLocked();
        if (prf.contains("RcPls") && prf["RcPls"].is_object() &&
            prf["RcPls"].contains("RcPl") && prf["RcPls"]["RcPl"].is_array()) {
            for (const auto& r : prf["RcPls"]["RcPl"]) {
                int32_t rpid = JsonInt32(r, "PID", 0);
                if (rpid > 0) excluded_pids.insert(rpid);
            }
        }

        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        const int64_t target_rti = now_sec + 31536000LL;
        json next_spp = json::array();
        std::set<int32_t> chosen_pids;

        if (!force_rotate && prf.contains("SpP") && prf["SpP"].is_array()) {
            for (const auto& elem : prf["SpP"]) {
                if (next_spp.size() >= 8 || !elem.is_object()) continue;
                const int32_t ev_id = JsonInt32(elem, "ID", 0);
                auto it = id_to_pid.find(ev_id);
                if (ev_id <= 0 || it == id_to_pid.end()) continue;
                const int32_t sp_pid = it->second;
                if (excluded_pids.count(sp_pid) > 0 || !chosen_pids.insert(sp_pid).second) continue;
                const int64_t cur_rti = JsonInt64(elem, "RTi", 0LL);
                next_spp.push_back({
                    {"SMB", true},
                    {"ID", ev_id},
                    {"RTi", (cur_rti > now_sec + 86400LL) ? cur_rti : target_rti}
                });
            }
        }

        if (force_rotate && catalog.size() > 1) {
            std::shuffle(catalog.begin(), catalog.end(), rng_);
        }
        for (const auto& kv : catalog) {
            if (next_spp.size() >= 8) break;
            if (kv.first <= 0 || kv.second <= 0) continue;
            if (excluded_pids.count(kv.second) > 0 || !chosen_pids.insert(kv.second).second) continue;
            next_spp.push_back({
                {"SMB", true},
                {"ID", kv.first},
                {"RTi", target_rti}
            });
        }

        while (next_spp.size() < 8) {
            next_spp.push_back({
                {"SMB", false},
                {"ID", 0},
                {"RTi", 0}
            });
        }

        const bool changed = (!prf.contains("SpP") || !prf["SpP"].is_array() || prf["SpP"] != next_spp);
        if (changed) {
            prf["SpP"] = std::move(next_spp);
        }
        return changed;
    }

    // Applies `oz7yct7s[10]` Special Player stat boosts idempotently relative to `players.dat` base stats,
    // matching the client's `0x10063f84c..0x10063f998` Special Player preview calculation (`cap = 1000`).
    void ApplySpecialPlayerStatBoostIfAnyLocked(int32_t pid) {
        if (pid <= 0) return;
        auto it = special_player_boosts_.find(pid);
        if (it == special_player_boosts_.end()) return;
        const AuthenticPlayerEntry* star = FindCatalogStar(pid);
        if (star == nullptr) return;

        auto& prpl = EnsurePrPlArrayLocked();
        for (auto& slot : prpl) {
            if (!slot.is_object() || JsonInt32(slot, "PID", -1) != pid) continue;
            if (!slot.contains("PSt") || !slot["PSt"].is_array() || slot["PSt"].size() < 10) break;
            int32_t boost_sum = 0;
            int32_t boost_cnt = 0;
            const bool is_gk = (star->pfp == 0);
            for (size_t k = 0; k < 10; ++k) {
                const int32_t target_val = std::clamp<int32_t>(star->pst[k] + it->second[k], 10, 1000);
                const int32_t cur_val    = ElemInt32(slot["PSt"][k], star->pst[k]);
                slot["PSt"][k]           = std::max(cur_val, target_val);
                if ((is_gk && k >= 8) || (!is_gk && k < 8)) {
                    boost_sum += (target_val - star->pst[k]);
                    ++boost_cnt;
                }
            }
            if (boost_cnt > 0 && boost_sum > 0) {
                const int32_t boosted_ira = std::min<int32_t>(9900, star->ira + (boost_sum / boost_cnt));
                slot["IRa"] = std::max(JsonInt32(slot, "IRa", star->ira), boosted_ira);
            }
            break;
        }
    }

    // Parses cached `Config` (`b&z`) once to cache active Season Pass `SID` (`t4fwd3de`),
    // tier special-player PID (`l3mvbdjt`) rewards, and `oz7yct7s[10]` Special Player stat boosts.
    void ParseSeasonPassMetadataFromCachedConfigLocked() {
        if (!has_cached_config_) return;
        json cfg_inner;
        if (!TryDecodeBzPayload(cached_config_block_, cfg_inner)) return;
        ExtractSpecialPlayerBoostsFromConfigLocked(cfg_inner);
        if (!cfg_inner.contains("Common") || !cfg_inner["Common"].is_object()) return;
        const auto& common = cfg_inner["Common"];
        if (!common.contains("nlsvbotd") || !common["nlsvbotd"].is_object()) return;
        const auto& sp_root = common["nlsvbotd"];
        if (!sp_root.contains("itavvqlx") || !sp_root["itavvqlx"].is_array() ||
            sp_root["itavvqlx"].empty()) {
            return;
        }
        const auto& seasons = sp_root["itavvqlx"];
        const auto& last_s  = seasons.back();
        if (last_s.is_object() && JsonInt32(last_s, "t4fwd3de", 0) > 0) {
            cached_sp_latest_sid_ = JsonInt32(last_s, "t4fwd3de", 225);
        }
        cached_sp_seasons_ = seasons;
    }

    int32_t ResolveSeasonPassTierPlayerRewardLocked(int32_t sid,
                                                    bool is_premium,
                                                    int32_t tier_zero_idx,
                                                    bool second_choice_sprp) const {
        if (tier_zero_idx < 0 || tier_zero_idx >= 21) return 0;
        if (cached_sp_seasons_.is_array()) {
            for (const auto& s : cached_sp_seasons_) {
                if (!s.is_object() || JsonInt32(s, "t4fwd3de", -1) != sid) continue;
                if (!s.contains("hw2ddkhh") || !s["hw2ddkhh"].is_object()) break;
                const char* track_key = is_premium ? "4hzh7c3b" : "hy7ckbpk";
                if (!s["hw2ddkhh"].contains(track_key) || !s["hw2ddkhh"][track_key].is_array()) break;
                const auto& tiers = s["hw2ddkhh"][track_key];
                if (static_cast<size_t>(tier_zero_idx) >= tiers.size()) break;
                const auto& tier_obj = tiers[static_cast<size_t>(tier_zero_idx)];
                if (!tier_obj.is_object()) break;
                const char* choice_key = (is_premium && second_choice_sprp && tier_obj.contains("kbppwfcd"))
                                             ? "kbppwfcd"
                                             : "t6mguxbo";
                if (tier_obj.contains(choice_key) && tier_obj[choice_key].is_object() &&
                    tier_obj[choice_key].contains("l3mvbdjt") &&
                    tier_obj[choice_key]["l3mvbdjt"].is_number_integer()) {
                    return tier_obj[choice_key]["l3mvbdjt"].get<int32_t>();
                }
                break;
            }
        }
        // Fallback for Season 224/225 Tier 15 (0-based index 14) Premium Kick-Off Stars POTW choice
        if (is_premium && tier_zero_idx == 14) {
            return second_choice_sprp ? 29402 : 29403;
        }
        return 0;
    }

    // Verified from Prf.SPa reflection 0x1008abee0..0x1008ac1d8 & 0x10089327c..0x100893568:
    //   - `Unl` (bool): Season Pass unlocked
    //   - `SID` (int32): Active season ID matching dlsconfig.dat (e.g. 225)
    //   - `PrU` (bool): Premium Season Pass activated!
    //   - `BoU` (bool): Boost / Plus Season Pass activated (XP multiplier + Season Pass Bank)!
    //   - `CuT` (int32): Current unlocked tier (1..21)
    //   - `StP` (int32): Sequential Standard prizes claimed count (0..21)
    //   - `PrP` (int32): Sequential Premium prizes claimed count (0..21)
    //   - `SPC` (bool[21]): Per-tier Premium choice flag (`SPrP`)
    void EnsureSeasonPassActivatedLocked(json& prd) {
        if (!prd.is_object()) prd = json::object();
        if (!prd.contains("Prf") || !prd["Prf"].is_object()) {
            prd["Prf"] = json::object();
        }
        auto& prf = prd["Prf"];
        if (!prf.contains("SPa") || !prf["SPa"].is_object()) {
            prf["SPa"] = json::object();
        }
        auto& spa = prf["SPa"];

        int32_t cur_sid = JsonInt32(spa, "SID", 0);
        if (cur_sid <= 0) {
            cur_sid = ResolveLatestConfigSeasonIdLocked(225);
        }
        spa["SID"] = cur_sid;
        spa["Unl"] = true;
        spa["PrU"] = true;
        spa["BoU"] = true;

        int32_t cut = std::clamp(JsonInt32(spa, "CuT", 1), 1, 21);
        spa["CuT"] = cut;
        spa["SXP"] = std::max<int32_t>(JsonInt32(spa, "SXP", 0), (cut - 1) * 400);
        if (!spa.contains("PTW") || !spa["PTW"].is_boolean()) spa["PTW"] = false;
        if (!spa.contains("PoT") || !spa["PoT"].is_number_integer()) spa["PoT"] = 0;
        spa["StP"] = std::clamp(JsonInt32(spa, "StP", 0), 0, 21);
        spa["PrP"] = std::clamp(JsonInt32(spa, "PrP", 0), 0, 21);

        if (!spa.contains("SPC") || !spa["SPC"].is_array() || spa["SPC"].size() != 21) {
            json spc = json::array();
            for (size_t i = 0; i < 21; ++i) {
                bool prev = (spa.contains("SPC") && spa["SPC"].is_array() &&
                             i < spa["SPC"].size() && spa["SPC"][i].is_boolean())
                                ? spa["SPC"][i].get<bool>()
                                : false;
                spc.push_back(prev);
            }
            spa["SPC"] = std::move(spc);
        }

        if (!spa.contains("PBC") || !spa["PBC"].is_boolean()) spa["PBC"] = false;
        if (!spa.contains("BDU") || !spa["BDU"].is_number_integer()) spa["BDU"] = 0;
        if (!spa.contains("TSO") || !spa["TSO"].is_number_integer()) spa["TSO"] = 0;
        if (!spa.contains("PES") || !spa["PES"].is_number_integer()) spa["PES"] = 0;
        if (!spa.contains("PER") || !spa["PER"].is_number_integer()) spa["PER"] = 0;
        if (!spa.contains("OAS") || !spa["OAS"].is_number_integer()) spa["OAS"] = 0;
        if (!spa.contains("PrL") || !spa["PrL"].is_object()) {
            spa["PrL"] = {{"CuT", 0}, {"PoT", 0}, {"PrC", 0}};
        }
    }

    // ==================== Core Gameplay Transaction Implementations ====================

    static const AuthenticPlayerEntry* FindCatalogStar(int32_t pid) {
        for (size_t i = 0; i < kAuthenticStarCatalogCount; ++i) {
            if (kAuthenticStarCatalog[i].pid == pid) {
                return &kAuthenticStarCatalog[i];
            }
        }
        for (size_t i = 0; i < kSeasonPassSpecialCatalogCount; ++i) {
            if (kSeasonPassSpecialCatalog[i].pid == pid) {
                return &kSeasonPassSpecialCatalog[i];
            }
        }
        return nullptr;
    }

    static bool IsSpecialCatalogPlayer(int32_t pid) noexcept {
        for (size_t i = 0; i < kSeasonPassSpecialCatalogCount; ++i) {
            if (kSeasonPassSpecialCatalog[i].pid == pid) {
                return true;
            }
        }
        return false;
    }

    // Verified @ 0x100a3c7d8 (`GetTeamById`) & 0x100a3d69c (`GetClubTeamIdForPlayerId`):
    //   - Valid club-linked players resolve to their exact `teamplayerlinks.dat` `club_tid >= 0`.
    //   - Classic/Special Players resolve to `-3` (authentic Classic/Special `CTeam` @ 0x100a3c7f8, NEVER `-2`!).
    //   - Fallback returns `0` (`teams.dat[0]` = Arsenal), guaranteed non-NULL in `GetTeamById`.
    static int32_t ResolveSafeTeamIdForPlayer(int32_t pid) noexcept {
        const int32_t club_tid = ResolveValidClubTeamId(pid);
        if (club_tid >= 0) {
            return club_tid;
        }
        if (IsSpecialCatalogPlayer(pid)) {
            return -3;
        }
        return 0;
    }

    static json BuildPrPlEntryFromCatalog(const AuthenticPlayerEntry& star, bool signed_to_club) {
        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        json pst = json::array();
        for (int k = 0; k < 10; ++k) pst.push_back(star.pst[k]);

        // Always emit explicit `Sig`, `PPt`, `En` (37500 = 0x927c), and `InI/InT/SuT` so client
        // `std::vector<PrPl>::resize` @ 0x1008b558c never retains stale in-place C++ fields.
        json entry = {
            {"PID", star.pid},
            {"IRa", star.ira},
            {"IRAd", star.irad},
            {"PSt", std::move(pst)},
            {"PfP", star.pfp},
            {"ShN", star.shn},
            {"Bts", star.bts},
            {"En", kFullPlayerEnergy},
            {"InI", 0},
            {"InT", 0},
            {"SuT", 0},
            {"RSe", static_cast<int32_t>((star.pid * 2654435761u) & 0x7fffffffu)},
            {"Sig", signed_to_club},
            {"PPt", signed_to_club ? json::array({1}) : json::array({0})}
        };
        if (signed_to_club) {
            entry["AqT"]  = now_sec;
            entry["AqDB"] = 270100;
        }
        return entry;
    }

    // Verified from 0x1008a493c (`GetPlayersInPool(PrPs, 1)`):
    //   Client determines club squad/bench membership strictly by `PrPl[i].PPt.back() == 1`!
    static bool IsPrPlSlotSigned(const json& slot) noexcept {
        if (!slot.is_object()) return false;
        if (slot.contains("PPt") && slot["PPt"].is_array() && !slot["PPt"].empty()) {
            return ElemInt32(slot["PPt"].back(), -1) == 1;
        }
        return JsonBool(slot, "Sig", false);
    }

    // Verified from 0x1008add84..0x1008ade54 (`TrMPI` 24-byte struct):
    //   Always emit all 6 reflected fields so `std::vector<TrMPI>::resize` never leaves stale bytes.
    static json MakeFullTrMpiEntry(int32_t pid,
                                   int64_t rti,
                                   bool lkd = false,
                                   bool scp = false,
                                   int32_t pdi = 0,
                                   bool cho = false) {
        return {
            {"PID", pid},
            {"ScP", scp},
            {"PDi", std::clamp(pdi, 0, 99)},
            {"Lkd", lkd},
            {"RTi", rti},
            {"Cho", cho}
        };
    }

    json& EnsurePrPlArrayLocked() {
        if (!prd_state_["Prf"].contains("PrPs") || !prd_state_["Prf"]["PrPs"].is_object()) {
            prd_state_["Prf"]["PrPs"] = {{"PrPl", json::array()}};
        }
        if (!prd_state_["Prf"]["PrPs"].contains("PrPl") || !prd_state_["Prf"]["PrPs"]["PrPl"].is_array()) {
            prd_state_["Prf"]["PrPs"]["PrPl"] = json::array();
        }
        return prd_state_["Prf"]["PrPs"]["PrPl"];
    }

    std::set<int32_t> GetSquadPidSetLocked() const {
        std::set<int32_t> s;
        if (!prd_state_.is_object() || !prd_state_.contains("Prf") || !prd_state_["Prf"].is_object()) {
            return s;
        }
        const auto& prf = prd_state_["Prf"];
        if (prf.contains("DrT") && prf["DrT"].is_object() &&
            prf["DrT"].contains("Man") && prf["DrT"]["Man"].is_object() &&
            prf["DrT"]["Man"].contains("LU") && prf["DrT"]["Man"]["LU"].is_array()) {
            for (const auto& v : prf["DrT"]["Man"]["LU"]) {
                int32_t pid = ElemInt32(v, -1);
                if (pid > 0) s.insert(pid);
            }
        }
        if (prf.contains("PrPs") && prf["PrPs"].is_object() &&
            prf["PrPs"].contains("PrPl") && prf["PrPs"]["PrPl"].is_array()) {
            for (const auto& slot : prf["PrPs"]["PrPl"]) {
                if (!slot.is_object()) continue;
                int32_t pid = JsonInt32(slot, "PID", -1);
                if (pid > 0 && IsPrPlSlotSigned(slot)) {
                    s.insert(pid);
                }
            }
        }
        return s;
    }

    static void NormalizePrPlSlotFields(json& slot, int32_t pid, bool signed_to_club, bool force_full_stamina) {
        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        const AuthenticPlayerEntry* star = FindCatalogStar(pid);
        const AuthenticPlayerEntry& fb = (star != nullptr)
                                             ? *star
                                             : kAuthenticStarCatalog[static_cast<size_t>(std::abs(pid)) % kAuthenticStarCatalogCount];

        slot["PID"] = pid;
        if (!slot.contains("IRa") || !slot["IRa"].is_number_integer() || JsonInt32(slot, "IRa", 0) <= 0) {
            slot["IRa"] = fb.ira;
        }
        if (!slot.contains("IRAd") || !slot["IRAd"].is_number_integer()) {
            slot["IRAd"] = fb.irad;
        }
        if (!slot.contains("PSt") || !slot["PSt"].is_array() || slot["PSt"].size() < 10) {
            json pst = json::array();
            for (int k = 0; k < 10; ++k) pst.push_back(fb.pst[k]);
            slot["PSt"] = std::move(pst);
        } else {
            for (size_t k = 0; k < 10; ++k) {
                slot["PSt"][k] = std::clamp(ElemInt32(slot["PSt"][k], fb.pst[k]), 10, 1000);
            }
        }
        if (!slot.contains("PfP") || !slot["PfP"].is_number_integer()) slot["PfP"] = fb.pfp;
        if (!slot.contains("ShN") || !slot["ShN"].is_number_integer()) slot["ShN"] = fb.shn;
        if (!slot.contains("Bts") || !slot["Bts"].is_number_integer()) slot["Bts"] = fb.bts;
        if (!slot.contains("RSe") || !slot["RSe"].is_number_integer()) {
            slot["RSe"] = static_cast<int32_t>((static_cast<uint32_t>(pid) * 2654435761u) & 0x7fffffffu);
        }
        if (!slot.contains("InI") || !slot["InI"].is_number_integer()) slot["InI"] = 0;
        if (!slot.contains("InT") || !slot["InT"].is_number_integer()) slot["InT"] = 0;
        if (!slot.contains("SuT") || !slot["SuT"].is_number_integer()) slot["SuT"] = 0;

        int32_t cur_en = JsonInt32(slot, "En", -1);
        if (force_full_stamina || cur_en <= 0 || cur_en == 1000) {
            slot["En"] = kFullPlayerEnergy;
        } else {
            slot["En"] = std::clamp(cur_en, 1, kFullPlayerEnergy);
        }

        if (signed_to_club) {
            slot["Sig"] = true;
            if (!slot.contains("PPt") || !slot["PPt"].is_array() || slot["PPt"].empty() ||
                ElemInt32(slot["PPt"].back(), -1) != 1) {
                slot["PPt"] = json::array({1});
            }
            if (!slot.contains("AqT") || !slot["AqT"].is_number_integer()) slot["AqT"] = now_sec;
            if (!slot.contains("AqDB") || !slot["AqDB"].is_number_integer()) slot["AqDB"] = 270100;
        } else {
            slot["Sig"] = false;
            if (!slot.contains("PPt") || !slot["PPt"].is_array() || slot["PPt"].empty() ||
                ElemInt32(slot["PPt"].back(), -1) == 1) {
                slot["PPt"] = json::array({0});
            }
        }
    }

    int FindOrUpsertPrPlSlotLocked(int32_t pid, bool mark_signed) {
        if (pid <= 0) return -1;
        auto& prpl = EnsurePrPlArrayLocked();
        int primary_idx = -1;

        // Scan ALL slots so any pre-existing duplicate `PID` slots are merged and erased
        for (size_t i = 0; i < prpl.size();) {
            if (!prpl[i].is_object() || prpl[i].empty()) {
                prpl.erase(prpl.begin() + static_cast<std::ptrdiff_t>(i));
                continue;
            }
            int32_t slot_pid = JsonInt32(prpl[i], "PID", -1);
            if (slot_pid != pid) {
                ++i;
                continue;
            }
            if (primary_idx < 0) {
                bool effective_signed = mark_signed || IsPrPlSlotSigned(prpl[i]);
                NormalizePrPlSlotFields(prpl[i], pid, effective_signed, mark_signed);
                primary_idx = static_cast<int>(i);
                ++i;
            } else {
                // Merge higher stats / signed flag from duplicate slot into primary slot, then erase duplicate
                auto& dst_slot = prpl[static_cast<size_t>(primary_idx)];
                bool dup_signed = IsPrPlSlotSigned(prpl[i]);
                if (prpl[i].contains("PSt") && prpl[i]["PSt"].is_array() && prpl[i]["PSt"].size() >= 10) {
                    for (size_t k = 0; k < 10; ++k) {
                        int32_t a = ElemInt32(dst_slot["PSt"][k], 500);
                        int32_t b = ElemInt32(prpl[i]["PSt"][k], 500);
                        dst_slot["PSt"][k] = std::clamp(std::max(a, b), 10, 1000);
                    }
                }
                int32_t dup_en = JsonInt32(prpl[i], "En", 0);
                if (dup_en > JsonInt32(dst_slot, "En", 0) && dup_en <= kFullPlayerEnergy) {
                    dst_slot["En"] = dup_en;
                }
                if (mark_signed || dup_signed) {
                    NormalizePrPlSlotFields(dst_slot, pid, true, mark_signed);
                }
                prpl.erase(prpl.begin() + static_cast<std::ptrdiff_t>(i));
            }
        }

        if (primary_idx >= 0) {
            return primary_idx;
        }

        const AuthenticPlayerEntry* star = FindCatalogStar(pid);
        json entry;
        if (star != nullptr) {
            entry = BuildPrPlEntryFromCatalog(*star, mark_signed);
        } else {
            const AuthenticPlayerEntry& fb = kAuthenticStarCatalog[static_cast<size_t>(std::abs(pid)) % kAuthenticStarCatalogCount];
            entry = BuildPrPlEntryFromCatalog(fb, mark_signed);
            entry["PID"] = pid;
        }
        prpl.push_back(std::move(entry));
        return static_cast<int>(prpl.size() - 1);
    }

    std::vector<const AuthenticPlayerEntry*> PickUnownedCatalogStarsLocked(
        size_t count,
        int32_t min_ira,
        const std::set<int32_t>* extra_excluded = nullptr) {
        std::set<int32_t> excluded = GetSquadPidSetLocked();
        if (extra_excluded != nullptr) {
            excluded.insert(extra_excluded->begin(), extra_excluded->end());
        }

        std::vector<const AuthenticPlayerEntry*> pool;
        std::set<int32_t> pool_pids;
        pool.reserve(kAuthenticStarCatalogCount);
        for (size_t i = 0; i < kAuthenticStarCatalogCount; ++i) {
            const auto& st = kAuthenticStarCatalog[i];
            if (st.ira >= min_ira && excluded.count(st.pid) == 0 && pool_pids.insert(st.pid).second) {
                pool.push_back(&st);
            }
        }
        if (pool.size() < count) {
            for (size_t i = 0; i < kAuthenticStarCatalogCount; ++i) {
                const auto& st = kAuthenticStarCatalog[i];
                if (excluded.count(st.pid) == 0 && pool_pids.insert(st.pid).second) {
                    pool.push_back(&st);
                }
            }
        }
        std::shuffle(pool.begin(), pool.end(), rng_);
        if (pool.size() > count) pool.resize(count);
        return pool;
    }

    // Comprehensive Squad, Stamina & Transfer Market sanitizer:
    //   1) Migrates legacy `En <= 1000` (2.67%) bug values to `37500` (`0x927c` = 100% stamina).
    //   2) Strictly deduplicates `DrT.Man.LU`, `PrPs.PrPl` (merging duplicate `PID` slots), and `DSPls.DSPl`,
    //      eliminating bench duplicates while preserving Starting 11 lineup order and trained stats.
    //   3) Ensures explicit `Sig` + `PPt` (`[1]` for squad, `[0]` for market/scout) on every `PrPl` slot.
    //   4) Migrates legacy `Prf.ScPl` -> `Prf.PrEM.ScPl` and scrubs all owned squad `PID`s out of
    //      `TrMP.TrMPI` (normalized to 9 complete 6-field structs), `PrEM.ScPl`, `RcPls.RcPl`, `DvPl.DPl`, and `TrMP.OPl`.
    bool SanitizeSquadAndMarketStateLocked(bool mark_stamina_migrated) {
        if (!prd_state_.is_object() || !prd_state_.contains("Prf") || !prd_state_["Prf"].is_object()) {
            return false;
        }
        if (!prd_state_.contains("Sys") || !prd_state_["Sys"].is_object()) {
            prd_state_["Sys"] = json::object();
        }
        auto& prf = prd_state_["Prf"];
        const bool stamina_migrated = JsonBool(prd_state_["Sys"], "StaminaMigratedV47", false);
        bool repaired = false;

        // 1. Deduplicate `DrT.Man.LU` preserving exact first-occurrence order
        if (!prf.contains("DrT") || !prf["DrT"].is_object()) prf["DrT"] = json::object();
        if (!prf["DrT"].contains("Man") || !prf["DrT"]["Man"].is_object()) {
            prf["DrT"]["Man"] = {{"LU", json::array()}, {"Ro", json::array()}};
        }
        auto& lu = prf["DrT"]["Man"]["LU"];
        if (!lu.is_array()) {
            lu = json::array();
            repaired = true;
        }
        std::vector<int32_t> dedup_lu;
        std::set<int32_t> seen_lu;
        dedup_lu.reserve(lu.size());
        for (const auto& v : lu) {
            int32_t pid = ElemInt32(v, -1);
            if (pid > 0 && seen_lu.count(pid) == 0 && dedup_lu.size() < 64) {
                seen_lu.insert(pid);
                dedup_lu.push_back(pid);
            } else {
                repaired = true;
            }
        }

        // 2. Deduplicate `PrPs.PrPl` by `PID` & heal legacy `En <= 1000`
        auto& prpl = EnsurePrPlArrayLocked();
        json clean_prpl = json::array();
        std::map<int32_t, size_t> pid_to_idx;

        for (size_t i = 0; i < prpl.size(); ++i) {
            if (!prpl[i].is_object() || prpl[i].empty()) {
                repaired = true;
                continue;
            }
            int32_t pid = JsonInt32(prpl[i], "PID", -1);
            if (pid <= 0) {
                repaired = true;
                continue;
            }

            json slot = prpl[i];
            const bool in_lu = (seen_lu.count(pid) > 0);
            const bool was_signed = in_lu || IsPrPlSlotSigned(slot);
            const int32_t old_en = JsonInt32(slot, "En", -1);
            const bool needs_stamina_heal =
                (!stamina_migrated && old_en <= 1500) || (old_en <= 0) || (old_en == 1000);
            if (needs_stamina_heal && old_en != kFullPlayerEnergy) {
                repaired = true;
            }

            const bool had_valid_ppt =
                slot.contains("PPt") && slot["PPt"].is_array() && !slot["PPt"].empty() &&
                ((was_signed && ElemInt32(slot["PPt"].back(), -1) == 1) ||
                 (!was_signed && ElemInt32(slot["PPt"].back(), -1) != 1));
            if (!had_valid_ppt || JsonBool(slot, "Sig", !was_signed) != was_signed) {
                repaired = true;
            }

            NormalizePrPlSlotFields(slot, pid, was_signed, needs_stamina_heal);

            if (was_signed && !in_lu && dedup_lu.size() < 64) {
                seen_lu.insert(pid);
                dedup_lu.push_back(pid);
                repaired = true;
            }

            auto it = pid_to_idx.find(pid);
            if (it == pid_to_idx.end()) {
                pid_to_idx[pid] = clean_prpl.size();
                clean_prpl.push_back(std::move(slot));
            } else {
                // Duplicate `PrPl` slot found -> merge stats & signed state into primary slot
                repaired = true;
                auto& primary = clean_prpl[it->second];
                const bool merged_signed = IsPrPlSlotSigned(primary) || was_signed;
                for (size_t k = 0; k < 10; ++k) {
                    int32_t a = ElemInt32(primary["PSt"][k], 500);
                    int32_t b = ElemInt32(slot["PSt"][k], 500);
                    primary["PSt"][k] = std::clamp(std::max(a, b), 10, 1000);
                }
                primary["En"] = std::max(JsonInt32(primary, "En", kFullPlayerEnergy),
                                         JsonInt32(slot, "En", kFullPlayerEnergy));
                NormalizePrPlSlotFields(primary, pid, merged_signed, false);
            }
        }

        // Ensure every `LU` player has a signed `PrPl` slot
        for (int32_t lpid : dedup_lu) {
            if (pid_to_idx.find(lpid) == pid_to_idx.end()) {
                const AuthenticPlayerEntry* star = FindCatalogStar(lpid);
                json entry;
                if (star != nullptr) {
                    entry = BuildPrPlEntryFromCatalog(*star, true);
                } else {
                    const AuthenticPlayerEntry& fb =
                        kAuthenticStarCatalog[static_cast<size_t>(std::abs(lpid)) % kAuthenticStarCatalogCount];
                    entry = BuildPrPlEntryFromCatalog(fb, true);
                    entry["PID"] = lpid;
                }
                pid_to_idx[lpid] = clean_prpl.size();
                clean_prpl.push_back(std::move(entry));
                repaired = true;
            }
        }

        // Guarantee squad never drops below minimum 16 distinct players after deduplicating
        if (dedup_lu.size() < 16) {
            for (size_t i = kAuthenticStarCatalogCount; i > 0 && dedup_lu.size() < 16; --i) {
                const auto& st = kAuthenticStarCatalog[i - 1];
                if (seen_lu.count(st.pid) > 0) continue;
                seen_lu.insert(st.pid);
                dedup_lu.push_back(st.pid);
                auto it = pid_to_idx.find(st.pid);
                if (it != pid_to_idx.end()) {
                    NormalizePrPlSlotFields(clean_prpl[it->second], st.pid, true, true);
                } else {
                    pid_to_idx[st.pid] = clean_prpl.size();
                    clean_prpl.push_back(BuildPrPlEntryFromCatalog(st, true));
                }
                repaired = true;
            }
        }

        prpl = std::move(clean_prpl);

        json next_lu = json::array();
        for (int32_t lpid : dedup_lu) next_lu.push_back(lpid);
        lu = std::move(next_lu);

        if (!dedup_lu.empty()) {
            auto& ro = prf["DrT"]["Man"]["Ro"];
            if (!ro.is_array() || ro.size() < 5) {
                ro = json::array({dedup_lu[0], dedup_lu[0], dedup_lu[0], dedup_lu[0], dedup_lu[0]});
            } else {
                for (size_t k = 0; k < 5; ++k) {
                    int32_t rpid = ElemInt32(ro[k], -1);
                    if (seen_lu.count(rpid) == 0) {
                        ro[k] = dedup_lu[0];
                        repaired = true;
                    }
                }
            }
        }

        // 3. Deduplicate `DSPls.DSPl` and ensure all squad `PID`s are tracked once
        if (!prf.contains("DSPls") || !prf["DSPls"].is_object() ||
            !prf["DSPls"].contains("DSPl") || !prf["DSPls"]["DSPl"].is_array()) {
            prf["DSPls"] = {{"DSPl", json::array()}};
        }
        {
            auto& dspl = prf["DSPls"]["DSPl"];
            json clean_dspl = json::array();
            std::set<int32_t> seen_dspl;
            for (const auto& x : dspl) {
                if (!x.is_object()) continue;
                int32_t dpid = JsonInt32(x, "PID", -1);
                if (dpid > 0 && seen_dspl.insert(dpid).second) {
                    clean_dspl.push_back(x);
                } else {
                    repaired = true;
                }
            }
            for (int32_t lpid : dedup_lu) {
                if (seen_dspl.insert(lpid).second) {
                    clean_dspl.push_back({{"PID", lpid}});
                }
            }
            dspl = std::move(clean_dspl);
        }

        // 4. Migrate legacy `Prf.ScPl` -> `Prf.PrEM.ScPl` & scrub owned players from Scout list
        if (!prf.contains("PrEM") || !prf["PrEM"].is_object()) {
            prf["PrEM"] = json::object();
        }
        if (!prf["PrEM"].contains("ScPl") || !prf["PrEM"]["ScPl"].is_array()) {
            prf["PrEM"]["ScPl"] = json::array();
        }
        if (prf.contains("ScPl")) {
            if (prf["ScPl"].is_array()) {
                for (const auto& item : prf["ScPl"]) {
                    prf["PrEM"]["ScPl"].push_back(item);
                }
            }
            prf.erase("ScPl");
            repaired = true;
        }
        std::set<int32_t> active_scout_pids;
        {
            auto& scpl = prf["PrEM"]["ScPl"];
            json clean_sc = json::array();
            for (const auto& s : scpl) {
                if (!s.is_object()) {
                    repaired = true;
                    continue;
                }
                int32_t spid = JsonInt32(s, "PID", -1);
                // Reject any player without a valid club link in `teamplayerlinks.dat` (`GetClubTeamIdForPlayerId >= 0`)
                // so `GetTeamById` @ `0x1001b4fb4` / `0x1001b4b78` NEVER dereferences `NULL + 0x2cc8`!
                const int32_t true_club_tid = ResolveValidClubTeamId(spid);
                if (spid <= 0 || true_club_tid < 0 || seen_lu.count(spid) > 0 || !active_scout_pids.insert(spid).second) {
                    repaired = true;
                    continue;
                }
                if (JsonInt32(s, "TID", -999) != true_club_tid) {
                    repaired = true;
                }
                clean_sc.push_back({
                    {"PID", spid},
                    {"TID", true_club_tid},
                    {"NGa", std::max(1, JsonInt32(s, "NGa", 5))},
                    {"PDi", std::clamp(JsonInt32(s, "PDi", 10), 0, 99)}
                });
                FindOrUpsertPrPlSlotLocked(spid, false);
            }
            scpl = std::move(clean_sc);
        }

        // 5. Scrub owned & invalid players from `RcPls.RcPl`, `DvPl.DPl`, and `TrMP.OPl`
        if (prf.contains("RcPls") && prf["RcPls"].is_object() &&
            prf["RcPls"].contains("RcPl") && prf["RcPls"]["RcPl"].is_array()) {
            auto& rcpl = prf["RcPls"]["RcPl"];
            json clean_rc = json::array();
            for (const auto& r : rcpl) {
                int32_t rpid = r.is_object() ? JsonInt32(r, "PID", -1) : -1;
                if (rpid > 0 && seen_lu.count(rpid) == 0 && !IsSpecialCatalogPlayer(rpid)) {
                    clean_rc.push_back(r);
                } else {
                    repaired = true;
                }
            }
            rcpl = std::move(clean_rc);
        }
        if (prf.contains("DvPl") && prf["DvPl"].is_object() &&
            prf["DvPl"].contains("DPl") && prf["DvPl"]["DPl"].is_array()) {
            for (auto& d : prf["DvPl"]["DPl"]) {
                if (!d.is_object()) continue;
                int32_t dpid = JsonInt32(d, "PID", 0);
                if (dpid > 0 && (seen_lu.count(dpid) > 0 || !IsValidClubMarketPlayer(dpid))) {
                    d["PID"] = 0;
                    repaired = true;
                }
            }
        }

        // 6. Scrub owned, duplicate & unlinked/national-only PIDs (e.g. PID=2862 Lewandowski -> TID=-2 crash!)
        //    from `TrMP.TrMPI` and normalize to 9 complete 6-field items
        if (!prf.contains("TrMP") || !prf["TrMP"].is_object()) {
            prf["TrMP"] = {{"TrMPI", json::array()}};
        }
        if (prf["TrMP"].contains("OPl") && prf["TrMP"]["OPl"].is_object()) {
            int32_t opid = JsonInt32(prf["TrMP"]["OPl"], "PID", 0);
            if (opid > 0 && (seen_lu.count(opid) > 0 || !IsValidClubMarketPlayer(opid))) {
                prf["TrMP"]["OPl"]["PID"] = 0;
                prf["TrMP"]["OPl"]["ID"]  = 0;
                repaired = true;
            }
        }
        if (!prf["TrMP"].contains("TrMPI") || !prf["TrMP"]["TrMPI"].is_array()) {
            prf["TrMP"]["TrMPI"] = json::array();
            repaired = true;
        }
        {
            const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
            auto& trmpi = prf["TrMP"]["TrMPI"];
            json clean_mkt = json::array();
            std::set<int32_t> mkt_excluded = seen_lu;
            mkt_excluded.insert(active_scout_pids.begin(), active_scout_pids.end());

            for (const auto& item : trmpi) {
                if (!item.is_object()) {
                    repaired = true;
                    continue;
                }
                int32_t mpid = JsonInt32(item, "PID", -1);
                bool cho = JsonBool(item, "Cho", false);
                if (mpid <= 0 || !IsValidClubMarketPlayer(mpid) || cho ||
                    mkt_excluded.count(mpid) > 0 || clean_mkt.size() >= 9) {
                    repaired = true;
                    continue;
                }
                if (!item.contains("Cho") || !item.contains("Lkd") || !item.contains("ScP") || !item.contains("PDi")) {
                    repaired = true;
                }
                mkt_excluded.insert(mpid);
                FindOrUpsertPrPlSlotLocked(mpid, false);
                clean_mkt.push_back(MakeFullTrMpiEntry(
                    mpid,
                    JsonInt64(item, "RTi", now_sec),
                    JsonBool(item, "Lkd", false),
                    JsonBool(item, "ScP", false),
                    JsonInt32(item, "PDi", 0),
                    false));
            }
            if (clean_mkt.size() < 9) {
                repaired = true;
                auto backfill = PickUnownedCatalogStarsLocked(12, 8150, &mkt_excluded);
                for (const auto* st : backfill) {
                    if (clean_mkt.size() >= 9) break;
                    if (!IsValidClubMarketPlayer(st->pid) || !mkt_excluded.insert(st->pid).second) continue;
                    FindOrUpsertPrPlSlotLocked(st->pid, false);
                    clean_mkt.push_back(MakeFullTrMpiEntry(st->pid, now_sec));
                }
            }
            trmpi = std::move(clean_mkt);
            if (!prf["TrMP"].contains("RTi") || !prf["TrMP"]["RTi"].is_number_integer()) {
                prf["TrMP"]["RTi"] = now_sec;
            }
        }

        // 7. Keep 8 active Spotlight Special Player offers (`Prf.SpP[0..7]`) populated & rotated
        if (EnsureSpotlightSpecialPlayersOfferedLocked(false)) {
            repaired = true;
        }

        if (mark_stamina_migrated && !stamina_migrated) {
            prd_state_["Sys"]["StaminaMigratedV47"] = true;
            repaired = true;
        }
        return repaired;
    }

    void EnsureStarMarketPopulatedLocked(bool force_refresh) {
        auto& prf = prd_state_["Prf"];
        if (!prf.contains("TrMP") || !prf["TrMP"].is_object()) {
            prf["TrMP"] = {{"TrMPI", json::array()}};
        }
        if (!prf["TrMP"].contains("TrMPI") || !prf["TrMP"]["TrMPI"].is_array()) {
            prf["TrMP"]["TrMPI"] = json::array();
        }
        auto& trmpi = prf["TrMP"]["TrMPI"];
        std::set<int32_t> used_pids = GetSquadPidSetLocked();
        if (prf.contains("PrEM") && prf["PrEM"].is_object() &&
            prf["PrEM"].contains("ScPl") && prf["PrEM"]["ScPl"].is_array()) {
            for (const auto& s : prf["PrEM"]["ScPl"]) {
                int32_t spid = JsonInt32(s, "PID", -1);
                if (spid > 0) used_pids.insert(spid);
            }
        }

        if (!force_refresh && trmpi.size() == 9) {
            bool all_clean = true;
            std::set<int32_t> seen_mkt;
            for (const auto& item : trmpi) {
                int32_t mpid = JsonInt32(item, "PID", -1);
                if (!item.is_object() || mpid <= 0 || !IsValidClubMarketPlayer(mpid) || used_pids.count(mpid) > 0 ||
                    JsonBool(item, "Cho", false) || !item.contains("Cho") || !seen_mkt.insert(mpid).second) {
                    all_clean = false;
                    break;
                }
            }
            if (all_clean) return;
        }

        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        json next_market = json::array();

        // Keep locked market players (`"Lkd": true`) or valid existing unowned club-linked players when `!force_refresh`
        for (const auto& item : trmpi) {
            if (!item.is_object()) continue;
            const bool keep_item = JsonBool(item, "Lkd", false) || !force_refresh;
            if (!keep_item || JsonBool(item, "Cho", false)) continue;
            int32_t lpid = JsonInt32(item, "PID", -1);
            if (lpid > 0 && IsValidClubMarketPlayer(lpid) && used_pids.count(lpid) == 0 && next_market.size() < 9) {
                used_pids.insert(lpid);
                FindOrUpsertPrPlSlotLocked(lpid, false);
                next_market.push_back(MakeFullTrMpiEntry(
                    lpid,
                    JsonInt64(item, "RTi", now_sec),
                    JsonBool(item, "Lkd", false),
                    JsonBool(item, "ScP", false),
                    JsonInt32(item, "PDi", 0),
                    false));
            }
        }

        auto picks = PickUnownedCatalogStarsLocked(16, 8150, &used_pids);
        for (const auto* st : picks) {
            if (next_market.size() >= 9) break;
            if (!IsValidClubMarketPlayer(st->pid) || used_pids.count(st->pid) > 0) continue;
            used_pids.insert(st->pid);
            FindOrUpsertPrPlSlotLocked(st->pid, false);
            next_market.push_back(MakeFullTrMpiEntry(st->pid, now_sec));
        }
        trmpi = std::move(next_market);
        prf["TrMP"]["RTi"] = now_sec;
    }

    void RegisterPlayerInSquadTrackingLocked(int32_t pid) {
        if (pid <= 0) return;
        auto& prf = prd_state_["Prf"];
        if (!prf["DrT"].contains("Man") || !prf["DrT"]["Man"].is_object()) {
            prf["DrT"]["Man"] = {{"LU", json::array()}, {"Ro", json::array({pid, pid, pid, pid, pid})}};
        }
        auto& lu = prf["DrT"]["Man"]["LU"];
        if (!lu.is_array()) lu = json::array();

        // Deduplicate `LU` while checking presence
        json clean_lu = json::array();
        std::set<int32_t> seen_lu;
        for (const auto& v : lu) {
            int32_t vpid = ElemInt32(v, -1);
            if (vpid > 0 && seen_lu.insert(vpid).second && clean_lu.size() < 64) {
                clean_lu.push_back(vpid);
            }
        }
        if (seen_lu.count(pid) == 0 && clean_lu.size() < 64) {
            seen_lu.insert(pid);
            clean_lu.push_back(pid);
        }
        lu = std::move(clean_lu);

        // Register in DSPls.DSPl and Career all-time/tournament PSt arrays if not present
        if (!prf.contains("DSPls") || !prf["DSPls"].is_object() || !prf["DSPls"].contains("DSPl") ||
            !prf["DSPls"]["DSPl"].is_array()) {
            prf["DSPls"] = {{"DSPl", json::array()}};
        }
        auto& dspl = prf["DSPls"]["DSPl"];
        bool in_dspl = false;
        for (const auto& x : dspl) {
            if (x.is_object() && JsonInt32(x, "PID", -1) == pid) { in_dspl = true; break; }
        }
        if (!in_dspl) dspl.push_back({{"PID", pid}});

        if (prf.contains("Car") && prf["Car"].is_object()) {
            auto& car = prf["Car"];
            if (car.contains("ATS") && car["ATS"].is_object() &&
                car["ATS"].contains("OvS") && car["ATS"]["OvS"].contains("PSt") &&
                car["ATS"]["OvS"]["PSt"].is_array()) {
                auto& ovs = car["ATS"]["OvS"]["PSt"];
                bool found = false;
                for (const auto& x : ovs) {
                    if (x.is_object() && JsonInt32(x, "PID", -1) == pid) { found = true; break; }
                }
                if (!found) ovs.push_back({{"PID", pid}});
            }
            if (car.contains("TIn") && car["TIn"].contains("Tou") && car["TIn"]["Tou"].is_array()) {
                for (auto& tou : car["TIn"]["Tou"]) {
                    if (tou.is_object() && tou.contains("Sta") && tou["Sta"].contains("PSt") &&
                        tou["Sta"]["PSt"].is_array()) {
                        auto& tpst = tou["Sta"]["PSt"];
                        bool found = false;
                        for (const auto& x : tpst) {
                            if (x.is_object() && JsonInt32(x, "PID", -1) == pid) { found = true; break; }
                        }
                        if (!found) tpst.push_back({{"PID", pid}});
                    }
                }
            }
        }
    }

    // Builds 100% authentic DLS27 v27.040 Career structure (`Mai`, `TIn.Tou[0..3]`, `OIn`, `Sum`, `ATS`)
    // matching official `CAREERINIT` (`TC3 Row #1`) byte-for-byte whenever local authority handles `CAREERINIT`
    // (including seamless takeover when official server returns `TR: "SYNC_FAIL"` on `HSU=24`).
    void EnsureCareerInitializedStructureLocked() {
        auto& prf = prd_state_["Prf"];
        if (!prf.contains("Car") || !prf["Car"].is_object()) {
            prf["Car"] = json::object();
        }
        auto& car = prf["Car"];

        const bool has_valid_tournaments =
            car.contains("TIn") && car["TIn"].is_object() &&
            car["TIn"].contains("Tou") && car["TIn"]["Tou"].is_array() &&
            !car["TIn"]["Tou"].empty() && car["TIn"]["Tou"][0].is_object() &&
            car["TIn"]["Tou"][0].contains("Tab") &&
            JsonInt32(car["TIn"]["Tou"][0]["Tab"], "NT", 0) >= 2;

        // Build current 16-player squad `PSt` tracking array for `Tou[*].Sta.PSt` and `ATS.OvS.PSt`
        json squad_pst = json::array();
        if (prf.contains("DrT") && prf["DrT"].is_object() &&
            prf["DrT"].contains("Man") && prf["DrT"]["Man"].is_object() &&
            prf["DrT"]["Man"].contains("LU") && prf["DrT"]["Man"]["LU"].is_array()) {
            for (const auto& v : prf["DrT"]["Man"]["LU"]) {
                int32_t lpid = ElemInt32(v, -1);
                if (lpid > 0) {
                    squad_pst.push_back({{"PID", lpid}});
                }
            }
        }

        if (has_valid_tournaments) {
            car["Mai"]["Ini"] = true;
            if (JsonInt32(car["Mai"], "Msk", 0) == 0 && JsonInt32(car["Mai"], "Sea", 0) == 0) {
                car["Mai"]["Msk"] = 21;
                car["Mai"]["MsC"] = 21;
            }
            return;
        }

        // Authentic 128-team DLS27 league pyramid `LTr` (indices 112..127 = Academy Division `Msk=21`)
        static constexpr int32_t kOfficialLTr128[128] = {
            104, 11, 113, 58, 105, 0, 10, 72, 6, 80, 77, 12, 73, 76, 16, 103,
            15, 120, 333, 615, 1, 190, 189, 486, 329, 493, 74, 7, 342, 327, 31, 32,
            196, 52, 430, 25, 270, 197, 260, 59, 53, 50, 49, 334, 111, 8, 54, 66,
            83, 57, 121, 70, 28, 116, 307, 119, 432, 108, 106, 141, 17, 64, 343, 107,
            9, 539, 612, 112, 71, 442, 19, 67, 519, 198, 62, 263, 272, 79, 149, 24,
            265, 326, 5, 481, 308, 315, 616, 30, 44, 522, 619, 449, 41, 2, 110, 51,
            316, 22, 14, 598, 261, 311, 39, 43, 36, 42, 526, 433, 310, 599, 26, 48,
            694, 602, 688, 4, 426, 3, 352, 695, 610, 13, 601, 454, 258, 613, 35, 531
        };
        json ltr_arr = json::array();
        for (int i = 0; i < 128; ++i) ltr_arr.push_back(kOfficialLTr128[i]);

        // 1. Tou[0]: Academy Division (`TID = 7`, `Lea = true`, `NRo = 15`, 16 teams, user team `258` at seed 15)
        static constexpr int32_t kAcadTeams16[16] = {
            694, 602, 688, 4, 426, 3, 352, 695, 610, 13, 601, 454, 613, 35, 531, 258
        };
        json lea_sta = json::array();
        json lea_tea = json::array();
        for (int i = 0; i < 16; ++i) {
            lea_sta.push_back({{"TID", kAcadTeams16[i]}});
            lea_tea.push_back(kAcadTeams16[i]);
        }
        while (lea_sta.size() < 128) lea_sta.push_back(json::object());
        while (lea_tea.size() < 128) lea_tea.push_back(0);

        json lea_fix = json::array();
        for (int r = 0; r < 15; ++r) {
            int p0 = r % 15;
            int p1 = 15; // seed 15 == user team 258
            if (r % 2 == 0) {
                lea_fix.push_back(p1);
                lea_fix.push_back(p0);
            } else {
                lea_fix.push_back(p0);
                lea_fix.push_back(p1);
            }
            for (int m = 1; m < 8; ++m) {
                int h = (r + m) % 15;
                int a = (r + 15 - m) % 15;
                lea_fix.push_back(h);
                lea_fix.push_back(a);
            }
        }
        while (lea_fix.size() < 512) lea_fix.push_back(0);

        // Round 0 pairing has `lea_fix[0] = 15 (258)` vs `lea_fix[1] = 0 (694)`
        json tou0 = {
            {"TID", 7},
            {"Lea", true},
            {"NRo", 15},
            {"Rou", 0},
            {"Tab", {{"NT", 16}, {"NG", 1}, {"Sta", lea_sta}}},
            {"Fix", lea_fix},
            {"CRo", {{"NT", 16}, {"NG", 1}, {"Tea", lea_tea}}},
            {"PRo", {{"NT", 16}, {"NG", 1}}},
            {"Sta", {{"PSt", squad_pst}}},
            {"SIn", {{"NT", 16}, {"Tea", lea_tea}}}
        };

        // 2. Tou[1]: Global Challenge Cup (`TID = 9`, `Lea = true`, `NRo = 3`, 128 teams in 32 groups of 4)
        //    Note: slot 5 in `kOfficialLTr128` is `0`, replace with `316`/`540` non-duplicate so all 128 IDs > 0
        json cup_sta = json::array();
        json cup_tea = json::array();
        for (int g = 0; g < 32; ++g) {
            for (int s = 0; s < 4; ++s) {
                int idx = s * 32 + g;
                int32_t tid = kOfficialLTr128[idx];
                if (tid <= 0) tid = 540;
                cup_sta.push_back({{"TID", tid}});
                cup_tea.push_back(tid);
            }
        }
        json cup_fix = json::array();
        // Round 0 (0..127): [b+3, b+0, b+1, b+2]
        for (int g = 0; g < 32; ++g) {
            int b = g * 4;
            cup_fix.push_back(b + 3); cup_fix.push_back(b + 0);
            cup_fix.push_back(b + 1); cup_fix.push_back(b + 2);
        }
        // Round 1 (128..255): [b+1, b+3, b+0, b+2]
        for (int g = 0; g < 32; ++g) {
            int b = g * 4;
            cup_fix.push_back(b + 1); cup_fix.push_back(b + 3);
            cup_fix.push_back(b + 0); cup_fix.push_back(b + 2);
        }
        // Round 2 (256..383): [b+2, b+3, b+0, b+1]
        for (int g = 0; g < 32; ++g) {
            int b = g * 4;
            cup_fix.push_back(b + 2); cup_fix.push_back(b + 3);
            cup_fix.push_back(b + 0); cup_fix.push_back(b + 1);
        }
        while (cup_fix.size() < 512) cup_fix.push_back(0);

        json tou1 = {
            {"TID", 9},
            {"Lea", true},
            {"NRo", 3},
            {"Rou", 0},
            {"Tab", {{"NT", 128}, {"NG", 32}, {"Sta", cup_sta}}},
            {"Fix", cup_fix},
            {"CRo", {{"NT", 128}, {"NG", 32}, {"Tea", cup_tea}}},
            {"PRo", {{"NT", 128}, {"NG", 32}}},
            {"Sta", {{"PSt", squad_pst}}},
            {"SIn", {{"NT", 128}, {"Tea", cup_tea}}}
        };

        // 3. Tou[2] & Tou[3]: Knockout & Supercup slots matching official `TC3 Row #1`
        json empty_sta_128 = json::array();
        json zero_tea_128  = json::array();
        while (empty_sta_128.size() < 128) empty_sta_128.push_back(json::object());
        while (zero_tea_128.size() < 128)  zero_tea_128.push_back(0);

        json tou2 = {
            {"TID", 14},
            {"NRo", 5},
            {"Tab", {{"NT", 32}, {"NG", 1}, {"Sta", empty_sta_128}}},
            {"CRo", {{"NT", 32}, {"NG", 1}, {"Tea", zero_tea_128}}},
            {"PRo", {{"NT", 32}, {"NG", 1}}},
            {"Sta", {{"PSt", squad_pst}}},
            {"SIn", {{"NT", 32}, {"Tea", zero_tea_128}}}
        };
        json tou3 = {
            {"TID", -1},
            {"NRo", 1},
            {"Tab", {{"NT", 2}, {"NG", 1}, {"Sta", empty_sta_128}}},
            {"CRo", {{"NT", 2}, {"NG", 1}}},
            {"PRo", {{"NT", 2}, {"NG", 1}}},
            {"Sta", {{"PSt", squad_pst}}},
            {"SIn", {{"NT", 2}, {"Tea", zero_tea_128}}}
        };

        car["Mai"]["Ini"] = true;
        car["Mai"]["Sea"] = 0;
        car["Mai"]["Mat"] = 0;
        car["Mai"]["Tur"] = 0;
        car["Mai"]["Msk"] = 21;
        car["Mai"]["MsC"] = 21;
        car["Mai"]["Rou"] = 0;
        car["Mai"]["LTr"] = std::move(ltr_arr);
        car["Mai"]["NFx"] = {{"HID", 258}, {"AID", 694}, {"TID", 7}};
        car["TIn"] = {{"Tou", json::array({std::move(tou0), std::move(tou1), std::move(tou2), std::move(tou3)})}};
        car["OIn"] = {
            {"Obj", json::array({{{"Ind", 1}, {"Dat", 7}}, {{"Ind", 6}}, {{"Ind", 9}, {"Dat", 4}}, {{"Ind", 13}, {"Dat", 15}}})},
            {"HOb", json::array({{{"Ind", 18}, {"Dat", 3}}, {{"Ind", 21}}, {{"Ind", 24}}, {{"Ind", 26}, {"Dat", 3}}})}
        };
        car["Sum"] = {
            {"MLP", 255}, {"AMF", 255}, {"PoF", 255}, {"GCF", 255}, {"DCF", 255},
            {"ICF", 255}, {"ACF", 255}, {"FCF", 255}, {"UCF", 255}
        };
        car["ATS"] = {
            {"OvS", {{"PSt", squad_pst}}},
            {"FGo", {{"Sta", 120}}},
            {"FHT", {{"Sta", 120}}}
        };

        if (!prf.contains("DrS") || !prf["DrS"].is_array() || prf["DrS"].empty()) {
            prf["DrS"] = json::array({
                {{"ID", 4}, {"DP", 5000}, {"DPC", -500}, {"DPu", false}, {"IAP", ""}},
                {{"ID", 3}, {"DP", 5000}, {"DPC", 7500}, {"DPu", false}, {"IAP", ""}}
            });
        }
    }

    void HandleCareerInitLocked(const json& values) {
        const int32_t cap_pid = JsonInt32(values, "PID", 18169);
        const int32_t mgs     = JsonInt32(values, "MgS", 1);
        const int32_t hsu     = JsonInt32(values, "HSU", -1);
        const int32_t mfh     = JsonInt32(values, "MFH", -1);

        auto& prf = prd_state_["Prf"];
        if (!prf.contains("DrT") || !prf["DrT"].is_object()) {
            prf["DrT"] = json::object();
        }
        auto& drt = prf["DrT"];
        drt["ICp"] = cap_pid;
        if (!drt.contains("DrM") || !drt["DrM"].is_object()) {
            drt["DrM"] = json::object();
        }
        drt["DrM"]["MgS"] = mgs;
        if (hsu >= 0 && hsu < 31) {
            drt["HSUB"] = json::array({static_cast<int32_t>(1u << static_cast<uint32_t>(hsu))});
        }
        if (mfh >= 0 && mfh < 31) {
            drt["FHUB"] = json::array({static_cast<int32_t>(1u << static_cast<uint32_t>(mfh))});
        }

        prf["Onb"]["PkC"] = true;
        prf["Onb"]["PkM"] = true;

        // 1. Sign selected captain into `PrPs.PrPl` (preserving authentic `NEWUSER` candidate stats if present)
        const int cap_slot = FindOrUpsertPrPlSlotLocked(cap_pid, true);
        auto& prpl = EnsurePrPlArrayLocked();
        int32_t cap_pfp = 11;
        if (cap_slot >= 0 && static_cast<size_t>(cap_slot) < prpl.size() && prpl[static_cast<size_t>(cap_slot)].is_object()) {
            cap_pfp = JsonInt32(prpl[static_cast<size_t>(cap_slot)], "PfP", 11);
        }

        // 2. Place captain into `DrT.Man.LU` while keeping initial squad at 16 distinct players (matching official `TC3 R0->R1`)
        if (!drt.contains("Man") || !drt["Man"].is_object()) {
            drt["Man"] = {{"LU", json::array()}, {"Ro", json::array()}};
        }
        auto& lu = drt["Man"]["LU"];
        if (!lu.is_array()) lu = json::array();

        std::set<int32_t> active_lu_set;
        json dedup_init_lu = json::array();
        for (const auto& v : lu) {
            int32_t lpid = ElemInt32(v, -1);
            if (lpid > 0 && active_lu_set.insert(lpid).second) {
                dedup_init_lu.push_back(lpid);
            }
        }
        lu = std::move(dedup_init_lu);

        if (active_lu_set.count(cap_pid) == 0) {
            if (lu.size() >= 16) {
                // Replace second GK slot if captain is GK (`PfP == 0`), otherwise replace outfield slot `9`
                size_t replace_idx = 9;
                if (cap_pfp == 0) {
                    for (size_t i = lu.size(); i > 0; --i) {
                        int32_t cand_pid = ElemInt32(lu[i - 1], -1);
                        bool is_gk = false;
                        for (const auto& sl : prpl) {
                            if (sl.is_object() && JsonInt32(sl, "PID", -1) == cand_pid && JsonInt32(sl, "PfP", 11) == 0) {
                                is_gk = true;
                                break;
                            }
                        }
                        if (is_gk) {
                            replace_idx = i - 1;
                            break;
                        }
                    }
                } else if (replace_idx >= lu.size()) {
                    replace_idx = lu.size() - 1;
                }
                active_lu_set.erase(ElemInt32(lu[replace_idx], -1));
                lu[replace_idx] = cap_pid;
                active_lu_set.insert(cap_pid);
            } else {
                lu.push_back(cap_pid);
                active_lu_set.insert(cap_pid);
            }
        }
        drt["Man"]["Ro"] = json::array({cap_pid, cap_pid, cap_pid, cap_pid, cap_pid});

        // 3. Clear `"Sig": true` AND `"PPt": [1]` on unselected `NEWUSER` captain candidates
        for (auto& sl : prpl) {
            if (!sl.is_object() || !sl.contains("PID")) continue;
            int32_t pid = JsonInt32(sl, "PID", -1);
            if (pid <= 0) continue;
            const bool in_active_16 = (active_lu_set.count(pid) > 0);
            NormalizePrPlSlotFields(sl, pid, in_active_16, true);
        }
        json dspl = json::array();
        for (const auto& v : lu) {
            int32_t lpid = ElemInt32(v, -1);
            if (lpid > 0) {
                dspl.push_back({{"PID", lpid}});
            }
        }
        prf["DSPls"] = {{"DSPl", std::move(dspl)}};

        // 4. Populate full authentic Career division/cup structure (`Tou[0..3]`, `LTr`, `NFx`, `OIn`, `Sum`, `ATS`)
        EnsureCareerInitializedStructureLocked();
    }

    void HandleBuyPlayerLocked(const std::string& tx_type,
                               const json& values,
                               json& prd_delta,
                               json& extra) {
        int32_t pid     = JsonInt32(values, "PID", 0);
        int32_t cost_cr = JsonInt32(values, "Cr", JsonInt32(values, "Cos", 0));
        int32_t cost_gm = JsonInt32(values, "Gm", 0);
        int32_t pl_lo   = JsonInt32(values, "PlLo", 0);
        bool sp_p       = JsonBool(values, "SpP", false);
        int32_t dps_idx = JsonInt32(values, "DPS", -1);

        auto& prf = prd_state_["Prf"];
        if (tx_type == "BUYDEVELOPEDPLAYER" && pid <= 0) {
            if (prf.contains("DvPl") && prf["DvPl"].is_object() &&
                prf["DvPl"].contains("DPl") && prf["DvPl"]["DPl"].is_array()) {
                const auto& dpl = prf["DvPl"]["DPl"];
                int32_t idx = (dps_idx >= 0) ? dps_idx : 0;
                if (idx >= 0 && static_cast<size_t>(idx) < dpl.size() && dpl[static_cast<size_t>(idx)].is_object()) {
                    pid = JsonInt32(dpl[static_cast<size_t>(idx)], "PID", 0);
                }
            }
        }
        if (tx_type == "CHOOSEOFFEREDPLAYER" && pid <= 0) {
            if (prf.contains("TrMP") && prf["TrMP"].is_object() &&
                prf["TrMP"].contains("OPl") && prf["TrMP"]["OPl"].is_object()) {
                pid = JsonInt32(prf["TrMP"]["OPl"], "PID", 0);
            }
        }
        if (pid <= 0) {
            auto picks = PickUnownedCatalogStarsLocked(1, 8400);
            pid = picks.empty() ? 14756 : picks[0]->pid;
        }

        // Sign into single deduplicated `PrPl` slot (`En = 37500`, `Sig = true`, `PPt = [1]`),
        // apply any `oz7yct7s[10]` Special Player stat boost, and register once in `DrT.Man.LU` & `DSPls.DSPl`.
        FindOrUpsertPrPlSlotLocked(pid, true);
        ApplySpecialPlayerStatBoostIfAnyLocked(pid);
        RegisterPlayerInSquadTrackingLocked(pid);

        // 1. Remove bought player from `Prf.PrEM.ScPl` (authentic Scout path @ CRemoteProfile+0xbc70)
        bool was_in_scout = (pl_lo == 6 || pl_lo == 2);
        if (!prf.contains("PrEM") || !prf["PrEM"].is_object()) {
            prf["PrEM"] = {{"ScPl", json::array()}};
        }
        if (prf["PrEM"].contains("ScPl") && prf["PrEM"]["ScPl"].is_array()) {
            auto& scpl = prf["PrEM"]["ScPl"];
            json next_sc = json::array();
            for (const auto& s : scpl) {
                if (!s.is_object()) continue;
                if (JsonInt32(s, "PID", -1) == pid) {
                    was_in_scout = true;
                    continue;
                }
                next_sc.push_back(s);
            }
            scpl = std::move(next_sc);
        }
        prf.erase("ScPl");

        // 2. Remove bought player from `Prf.RcPls.RcPl`, `Prf.DvPl.DPl`, and `Prf.TrMP.OPl`
        if (prf.contains("RcPls") && prf["RcPls"].is_object() &&
            prf["RcPls"].contains("RcPl") && prf["RcPls"]["RcPl"].is_array()) {
            auto& rcpl = prf["RcPls"]["RcPl"];
            json next_rc = json::array();
            for (const auto& r : rcpl) {
                if (r.is_object() && JsonInt32(r, "PID", -1) != pid) next_rc.push_back(r);
            }
            rcpl = std::move(next_rc);
            prd_delta["Prf"]["RcPls"] = prf["RcPls"];
        }
        if (prf.contains("DvPl") && prf["DvPl"].is_object() &&
            prf["DvPl"].contains("DPl") && prf["DvPl"]["DPl"].is_array()) {
            auto& dpl = prf["DvPl"]["DPl"];
            bool touched_dpl = false;
            for (size_t i = 0; i < dpl.size(); ++i) {
                if (!dpl[i].is_object()) continue;
                if (JsonInt32(dpl[i], "PID", -1) == pid ||
                    (tx_type == "BUYDEVELOPEDPLAYER" && static_cast<int32_t>(i) == dps_idx)) {
                    auto rep = PickUnownedCatalogStarsLocked(1, 8300);
                    dpl[i]["PID"] = rep.empty() ? 0 : rep[0]->pid;
                    if (!rep.empty()) FindOrUpsertPrPlSlotLocked(rep[0]->pid, false);
                    touched_dpl = true;
                }
            }
            if (touched_dpl) {
                prd_delta["Prf"]["DvPl"] = prf["DvPl"];
            }
        }

        // 3. Remove bought player (and any owned squad player) from `TrMP.TrMPI` and backfill to 9 complete 6-field cards
        if (!prf.contains("TrMP") || !prf["TrMP"].is_object()) {
            prf["TrMP"] = {{"TrMPI", json::array()}};
        }
        if (tx_type == "CHOOSEOFFEREDPLAYER" ||
            (prf["TrMP"].contains("OPl") && prf["TrMP"]["OPl"].is_object() &&
             JsonInt32(prf["TrMP"]["OPl"], "PID", -1) == pid)) {
            prf["TrMP"]["OPl"] = {{"ID", 0}, {"PID", 0}, {"WMa", 0}, {"CDM", 0}, {"SWM", false}, {"BTM", 0}};
        }
        {
            const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
            std::set<int32_t> excluded = GetSquadPidSetLocked();
            excluded.insert(pid);
            if (prf["PrEM"].contains("ScPl") && prf["PrEM"]["ScPl"].is_array()) {
                for (const auto& s : prf["PrEM"]["ScPl"]) {
                    int32_t spid = JsonInt32(s, "PID", -1);
                    if (spid > 0) excluded.insert(spid);
                }
            }

            if (!prf["TrMP"].contains("TrMPI") || !prf["TrMP"]["TrMPI"].is_array()) {
                prf["TrMP"]["TrMPI"] = json::array();
            }
            auto& trmpi = prf["TrMP"]["TrMPI"];
            json filtered = json::array();
            for (const auto& item : trmpi) {
                if (!item.is_object()) continue;
                int32_t mpid = JsonInt32(item, "PID", -1);
                if (mpid <= 0 || !IsValidClubMarketPlayer(mpid) || excluded.count(mpid) > 0 || JsonBool(item, "Cho", false)) continue;
                if (filtered.size() >= 9) break;
                excluded.insert(mpid);
                FindOrUpsertPrPlSlotLocked(mpid, false);
                filtered.push_back(MakeFullTrMpiEntry(
                    mpid,
                    JsonInt64(item, "RTi", now_sec),
                    JsonBool(item, "Lkd", false),
                    JsonBool(item, "ScP", false),
                    JsonInt32(item, "PDi", 0),
                    false));
            }
            if (filtered.size() < 9) {
                auto replacement = PickUnownedCatalogStarsLocked(12, 8250, &excluded);
                for (const auto* st : replacement) {
                    if (filtered.size() >= 9) break;
                    if (!IsValidClubMarketPlayer(st->pid) || !excluded.insert(st->pid).second) continue;
                    FindOrUpsertPrPlSlotLocked(st->pid, false);
                    filtered.push_back(MakeFullTrMpiEntry(st->pid, now_sec));
                }
            }
            trmpi = std::move(filtered);
            prf["TrMP"]["RTi"] = now_sec;
        }

        // Run final squad/PrPl/LU/SpP dedup & rotation pass so no duplicate slot can ever reach client
        SanitizeSquadAndMarketStateLocked(true);

        prd_delta["Prf"]["DrT"]["Man"] = prf["DrT"]["Man"];
        prd_delta["Prf"]["PrPs"]       = prf["PrPs"];
        prd_delta["Prf"]["DSPls"]      = prf["DSPls"];
        prd_delta["Prf"]["TrMP"]       = prf["TrMP"];
        prd_delta["Prf"]["PrEM"]       = prf["PrEM"];
        prd_delta["Prf"]["SpP"]        = prf["SpP"];
        if (values.is_object() && values.contains("PMd") && values["PMd"].is_object() &&
            values["PMd"].contains("Prf") && values["PMd"]["Prf"].is_object()) {
            const auto& pmd_prf = values["PMd"]["Prf"];
            for (const char* sp_key : {"CuD", "EvP"}) {
                if (pmd_prf.contains(sp_key) && prf.contains(sp_key)) {
                    prd_delta["Prf"][sp_key] = prf[sp_key];
                }
            }
        }

        const int32_t resolved_tid = ResolveSafeTeamIdForPlayer(pid);
        // Satisfies BOTH `0x100719e60` (`TX == 13 BUYPLAYER` / `TX == 177 CHOOSEOFFEREDPLAYER` single keys)
        // AND `0x10071b878` (`TX == 45 BUYDEVELOPEDPLAYER` unchecked `NumPlayers`/`PlayerIDs`/`TeamIDs`)!
        extra = {
            {"CNw", 1},
            {"PlayerID", pid},
            {"TeamID", resolved_tid},
            {"NumPlayers", 1},
            {"PlayerIDs", json::array({pid})},
            {"TeamIDs", json::array({resolved_tid})},
            {"SecretPlayer", false},
            {"PercentDiscount", 0},
            {"PlayerCostCoins", cost_cr},
            {"PlayerCostGems", cost_gm},
            {"ScoutedPlayer", was_in_scout},
            {"SpP", sp_p ? 1 : 0},
            {"BiggestSigning", cost_cr}
        };
    }

    void HandleSellPlayerLocked(const json& values, json& prd_delta, json& extra) {
        int32_t pid  = JsonInt32(values, "PID", -1);
        int32_t swi  = JsonInt32(values, "SwI", -1);
        int32_t co_t = JsonInt32(values, "CoT", 1);
        int32_t co_l = JsonInt32(values, "CoL", 2);
        int32_t cnt  = std::max(1, JsonInt32(values, "Cnt", 1));

        if (swi > 0 && swi != pid) {
            FindOrUpsertPrPlSlotLocked(swi, true);
        }

        bool still_in_lu = false;
        if (pid > 0 && prd_state_["Prf"]["DrT"].contains("Man") &&
            prd_state_["Prf"]["DrT"]["Man"].contains("LU") &&
            prd_state_["Prf"]["DrT"]["Man"]["LU"].is_array()) {
            auto& lu = prd_state_["Prf"]["DrT"]["Man"]["LU"];
            std::vector<int32_t> cur_lu;
            cur_lu.reserve(lu.size());
            int idx_pid = -1;
            int idx_swi = -1;
            for (const auto& v : lu) {
                int32_t vpid = ElemInt32(v, -1);
                if (vpid <= 0) continue;
                if (vpid == pid && idx_pid < 0) idx_pid = static_cast<int>(cur_lu.size());
                if (swi > 0 && vpid == swi && idx_swi < 0) idx_swi = static_cast<int>(cur_lu.size());
                cur_lu.push_back(vpid);
            }

            if (idx_pid >= 0) {
                if (swi > 0 && swi != pid && idx_swi >= 0 && idx_swi != idx_pid && cur_lu.size() > 16) {
                    // Swap bench replacement `SwI` directly into the sold starter's exact tactical slot!
                    cur_lu[static_cast<size_t>(idx_pid)] = swi;
                    cur_lu.erase(cur_lu.begin() + static_cast<std::ptrdiff_t>(idx_swi));
                } else if (swi > 0 && swi != pid && idx_swi < 0 && cur_lu.size() >= 16) {
                    cur_lu[static_cast<size_t>(idx_pid)] = swi;
                } else if (cur_lu.size() > 16) {
                    cur_lu.erase(cur_lu.begin() + static_cast<std::ptrdiff_t>(idx_pid));
                }
            }

            json next_lu = json::array();
            for (int32_t vpid : cur_lu) {
                if (vpid == pid) still_in_lu = true;
                next_lu.push_back(vpid);
            }
            lu = std::move(next_lu);
        }

        // Unconditionally clear `Sig` & `PPt` whenever `pid` is released from `LU` so
        // `SanitizeSquadAndMarketStateLocked` NEVER resurrects a sold player back into the squad!
        if (pid > 0 && !still_in_lu) {
            auto& prpl = EnsurePrPlArrayLocked();
            for (auto& slot : prpl) {
                if (slot.is_object() && JsonInt32(slot, "PID", -1) == pid) {
                    slot["Sig"] = false;
                    slot["PPt"] = json::array({0});
                }
            }
            if (prd_state_["Prf"].contains("DSPls") && prd_state_["Prf"]["DSPls"].is_object() &&
                prd_state_["Prf"]["DSPls"].contains("DSPl") && prd_state_["Prf"]["DSPls"]["DSPl"].is_array()) {
                auto& dspl = prd_state_["Prf"]["DSPls"]["DSPl"];
                json next_dspl = json::array();
                for (const auto& x : dspl) {
                    if (x.is_object() && JsonInt32(x, "PID", -1) != pid) {
                        next_dspl.push_back(x);
                    }
                }
                dspl = std::move(next_dspl);
            }
            SanitizeSquadAndMarketStateLocked(true);
        }

        prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
        prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
        prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];

        extra = {
            {"ReleasePlayerID", pid},
            {"Reward", cnt},
            {"RewardType", co_t},
            {"RewardLevel", co_l}
        };
    }

    // Verified from 0x1004766e0 (initial Coach), 0x10067dc00..0x10067e07c (`"Re-train"` popup button),
    // 0x1005b4d40..0x1005b4fa4 (Classic Coach `"Cla": true` + `"Stats": [idx, inc, ...]`), and 0x100719bb0:
    //   - Initial `PERMANENTBOOST` omits `"PID"`.
    //   - `"Re-train"` sends `"ReI": 0, 1, ...` AND `"PID": [prev_pid0, ...]` as a JSON ARRAY!
    //   - Classic Coach sends `"PID": <int32>`, `"Cla": true`, and `"Stats": [stat_idx0, delta0, ...]`.
    //   - `Extra.{NumPlayers, PlayerIDs, Breakthrough}` are dereferenced WITHOUT null checks at `0x100719bf0`!
    void HandlePermanentBoostLocked(const std::string& tx_type,
                                    const json& values,
                                    json& prd_delta,
                                    json& extra) {
        const int32_t np         = std::clamp(JsonInt32(values, "NP", 1), 1, 4);
        const bool is_classic    = (tx_type == "USE_CLASSIC_COACH") || JsonBool(values, "Cla", false);
        const int32_t co_t       = JsonInt32(values, "CoT", is_classic ? 3 : 1);
        const int32_t lev        = std::clamp(JsonInt32(values, "Lev", JsonInt32(values, "CoL", 2)), 0, 2);
        const int32_t base_inc   = (lev == 0) ? 15 : ((lev == 1) ? 25 : 40);

        // Polymorphic `"PID"` extraction: handles absent, single integer, or JSON array (`"Re-train"`)
        int32_t single_target_pid = -1;
        std::vector<int32_t> retrain_hint_pids;
        if (values.is_object() && values.contains("PID")) {
            const auto& pid_val = values["PID"];
            if (pid_val.is_array()) {
                for (const auto& elem : pid_val) {
                    int32_t p = ElemInt32(elem, -1);
                    if (p > 0) retrain_hint_pids.push_back(p);
                }
            } else {
                int32_t p = ElemInt32(pid_val, -1);
                if (p > 0) single_target_pid = p;
            }
        }

        std::vector<int> stat_indices;
        if (co_t == 0) {
            stat_indices = {8, 9};
        } else if (co_t == 2) {
            stat_indices = {0, 1, 2, 3};
        } else if (co_t == 1) {
            stat_indices = {4, 5, 6, 7};
        } else {
            stat_indices = {0, 1, 2, 3, 4, 5, 6, 7};
        }

        std::set<int32_t> squad_set = GetSquadPidSetLocked();
        auto& prpl = EnsurePrPlArrayLocked();
        std::vector<size_t> candidate_slots;

        for (size_t i = 0; i < prpl.size(); ++i) {
            if (!prpl[i].is_object() || !prpl[i].contains("PID") || !prpl[i].contains("PSt") ||
                !prpl[i]["PSt"].is_array() || prpl[i]["PSt"].size() < 10) {
                continue;
            }
            int32_t pid = JsonInt32(prpl[i], "PID", -1);
            if (pid <= 0) continue;

            if (single_target_pid > 0) {
                if (pid == single_target_pid) {
                    candidate_slots.push_back(i);
                    break;
                }
                continue;
            }
            if (squad_set.count(pid) == 0) continue;
            int32_t pfp = JsonInt32(prpl[i], "PfP", 11);
            if (co_t == 0 && pfp != 0) continue;
            if ((co_t == 1 || co_t == 2) && pfp == 0) continue;

            bool has_room = false;
            for (int idx : stat_indices) {
                if (ElemInt32(prpl[i]["PSt"][static_cast<size_t>(idx)], 1000) < 1000) {
                    has_room = true;
                    break;
                }
            }
            if (has_room) candidate_slots.push_back(i);
        }

        // Fallback 1: If all eligible players are already 1000, prefer `"Re-train"` hint PIDs or role-matching squad slots
        if (candidate_slots.empty() && !retrain_hint_pids.empty()) {
            std::set<int32_t> hint_set(retrain_hint_pids.begin(), retrain_hint_pids.end());
            for (size_t i = 0; i < prpl.size(); ++i) {
                if (!prpl[i].is_object()) continue;
                int32_t pid = JsonInt32(prpl[i], "PID", -1);
                if (pid > 0 && hint_set.count(pid) > 0 && prpl[i].contains("PSt") &&
                    prpl[i]["PSt"].is_array() && prpl[i]["PSt"].size() >= 10) {
                    candidate_slots.push_back(i);
                }
            }
        }
        // Fallback 2: Any squad player matching GK/Outfield role
        if (candidate_slots.empty()) {
            for (size_t i = 0; i < prpl.size(); ++i) {
                if (!prpl[i].is_object()) continue;
                int32_t pid = JsonInt32(prpl[i], "PID", -1);
                if (squad_set.count(pid) == 0) continue;
                int32_t pfp = JsonInt32(prpl[i], "PfP", 11);
                if (co_t == 0 && pfp != 0) continue;
                if ((co_t == 1 || co_t == 2) && pfp == 0) continue;
                if (prpl[i].contains("PSt") && prpl[i]["PSt"].is_array() && prpl[i]["PSt"].size() >= 10) {
                    candidate_slots.push_back(i);
                }
            }
        }
        // Fallback 3: Any squad player at all (guarantees `boosted_pids` is NEVER empty!)
        if (candidate_slots.empty()) {
            for (size_t i = 0; i < prpl.size(); ++i) {
                if (prpl[i].is_object() && squad_set.count(JsonInt32(prpl[i], "PID", -1)) > 0 &&
                    prpl[i].contains("PSt") && prpl[i]["PSt"].is_array() && prpl[i]["PSt"].size() >= 10) {
                    candidate_slots.push_back(i);
                }
            }
        }

        if (single_target_pid <= 0) {
            std::shuffle(candidate_slots.begin(), candidate_slots.end(), rng_);
            if (candidate_slots.size() > static_cast<size_t>(np)) {
                candidate_slots.resize(static_cast<size_t>(np));
            }
        }

        // Parse Classic Coach explicit `"Stats": [stat_idx0, delta0, stat_idx1, delta1, ...]` pairs if provided
        std::vector<std::pair<int, int32_t>> explicit_stat_pairs;
        if (values.is_object() && values.contains("Stats") && values["Stats"].is_array()) {
            const auto& st_arr = values["Stats"];
            for (size_t k = 0; k + 1 < st_arr.size(); k += 2) {
                int sidx = ElemInt32(st_arr[k], -1);
                int32_t sdelta = ElemInt32(st_arr[k + 1], 0);
                if (sidx >= 0 && sidx < 10 && sdelta > 0) {
                    explicit_stat_pairs.emplace_back(sidx, std::min<int32_t>(sdelta, 200));
                }
            }
        }

        json boosted_pids = json::array();
        for (size_t slot_idx : candidate_slots) {
            auto& pst = prpl[slot_idx]["PSt"];
            if (!explicit_stat_pairs.empty()) {
                for (const auto& kv : explicit_stat_pairs) {
                    int32_t cur = ElemInt32(pst[static_cast<size_t>(kv.first)], 500);
                    int32_t inc = (kv.second <= 10) ? (kv.second * 10) : kv.second;
                    pst[static_cast<size_t>(kv.first)] = std::min<int32_t>(1000, cur + inc);
                }
            } else {
                int stats_to_hit = (lev == 2) ? 3 : 2;
                std::vector<int> pool = stat_indices;
                std::shuffle(pool.begin(), pool.end(), rng_);
                int hit = 0;
                for (int sidx : pool) {
                    int32_t cur = ElemInt32(pst[static_cast<size_t>(sidx)], 500);
                    if (cur < 1000) {
                        pst[static_cast<size_t>(sidx)] = std::min<int32_t>(1000, cur + base_inc);
                        if (++hit >= stats_to_hit) break;
                    }
                }
            }
            boosted_pids.push_back(JsonInt32(prpl[slot_idx], "PID", 18169));
        }

        if (boosted_pids.empty()) {
            int32_t fallback_pid = squad_set.empty() ? 18169 : *squad_set.begin();
            boosted_pids.push_back(fallback_pid);
        }

        prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
        extra = {
            {"NumPlayers", static_cast<int32_t>(boosted_pids.size())},
            {"PlayerIDs", boosted_pids},
            {"Breakthrough", (!is_classic && lev >= 1)},
            {"CoachLevel", lev}
        };
    }

    // Verified from 0x100719a3c..0x100719bf8 (`sub w8, w8, #7; cmp w8, #1`):
    //   `8: FORMBOOST` shares the `0x100719bac` block with `7: PERMANENTBOOST` and dereferences
    //   `Extra.NumPlayers` (int32), `Extra.PlayerIDs` (int32[]), and `Extra.Breakthrough` (bool)
    //   WITHOUT null checks! All three MUST be present alongside `PlayerID`, `BoostCost`, `BoostLevel`, `BoostMatches`.
    void HandleFormBoostLocked(const json& values, json& prd_delta, json& extra) {
        int32_t pid = JsonInt32(values, "PID", -1);
        int32_t lev = std::clamp(JsonInt32(values, "Lev", 2), 0, 2);
        int32_t nga = std::max(1, JsonInt32(values, "NGa", 3));

        if (pid <= 0) {
            auto squad = GetSquadPidSetLocked();
            pid = squad.empty() ? 17101 : *squad.begin();
        }

        int slot_idx = FindOrUpsertPrPlSlotLocked(pid, true);
        auto& prpl   = EnsurePrPlArrayLocked();
        if (slot_idx >= 0 && static_cast<size_t>(slot_idx) < prpl.size() &&
            prpl[static_cast<size_t>(slot_idx)].is_object()) {
            auto& slot   = prpl[static_cast<size_t>(slot_idx)];
            slot["FoBL"] = lev + 1;
            slot["FBG"]  = nga;
            slot["En"]   = kFullPlayerEnergy;
        }
        prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
        extra = {
            {"NumPlayers", 1},
            {"PlayerIDs", json::array({pid})},
            {"Breakthrough", false},
            {"PlayerID", pid},
            {"BoostCost", 0},
            {"BoostLevel", lev},
            {"BoostMatches", nga}
        };
    }

    // Verified from 0x1018ebb14 (TX 47), 0x100a51518 (TX 48), 0x1006105a0 (TX 50), 0x100564468 (TX 60),
    // 0x100893488..0x100893568, and 0x10071dc34..0x10071e428.
    void HandleSeasonPassActionLocked(const std::string& tx_type,
                                      const json& values,
                                      json& prd_delta,
                                      json& extra) {
        EnsureSeasonPassActivatedLocked(prd_state_);
        auto& spa = prd_state_["Prf"]["SPa"];

        if (tx_type == "SEASONPASS_PAYTHROUGHTIER") {
            int32_t cur_tier  = std::clamp(JsonInt32(spa, "CuT", 1), 1, 21);
            int32_t next_tier = std::min<int32_t>(21, cur_tier + 1);
            spa["CuT"] = next_tier;
            spa["PoT"] = 0;
            spa["PTW"] = (next_tier >= 21);
            spa["SXP"] = std::max<int32_t>(JsonInt32(spa, "SXP", 0), next_tier * 400);
        } else if (tx_type == "SEASONPASS_COLLECTPRIZE") {
            const bool is_prem = JsonBool(values, "Pr", false);
            const bool sprp    = JsonBool(values, "SPrP", false);
            const int32_t sid  = JsonInt32(spa, "SID", 225);
            int32_t reward_pid = 0;

            if (is_prem) {
                int32_t idx = std::clamp(JsonInt32(spa, "PrP", 0), 0, 20);
                if (spa["SPC"].is_array() && static_cast<size_t>(idx) < spa["SPC"].size()) {
                    spa["SPC"][static_cast<size_t>(idx)] = sprp;
                }
                reward_pid = ResolveSeasonPassTierPlayerRewardLocked(sid, true, idx, sprp);
                spa["PrP"] = std::min<int32_t>(21, idx + 1);
            } else {
                int32_t idx = std::clamp(JsonInt32(spa, "StP", 0), 0, 20);
                reward_pid = ResolveSeasonPassTierPlayerRewardLocked(sid, false, idx, false);
                spa["StP"] = std::min<int32_t>(21, idx + 1);
            }

            if (reward_pid > 0) {
                FindOrUpsertPrPlSlotLocked(reward_pid, true);
                RegisterPlayerInSquadTrackingLocked(reward_pid);
                SanitizeSquadAndMarketStateLocked(true);
                prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
                prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
                prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];
                prd_delta["Prf"]["TrMP"]       = prd_state_["Prf"]["TrMP"];
                prd_delta["Prf"]["SpP"]        = prd_state_["Prf"]["SpP"];
                extra["SecretPlayerInfo"]      = json::array({{{"PID", reward_pid}, {"TID", ResolveSafeTeamIdForPlayer(reward_pid)}}});
                extra["CNw"]                   = 1;
            }
        } else if (tx_type == "SEASONPASS_COLLECTBANK") {
            spa["PBC"] = true;
            prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
                JsonInt64(prd_state_["Prf"]["Cur"], "Cr", kFullCoinsTarget) + 100000LL, kFullCoinsTarget);
            prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
                JsonInt64(prd_state_["Prf"]["Cur"], "Gm", kFullGemsTarget) + 500LL, kFullGemsTarget);
        } else if (tx_type == "SEASONPASS_STARTSEASON") {
            spa["SID"] = ResolveLatestConfigSeasonIdLocked(JsonInt32(spa, "SID", 225));
            spa["Unl"] = true;
            spa["PrU"] = true;
            spa["BoU"] = true;
            spa["CuT"] = 1;
            spa["SXP"] = 0;
            spa["PoT"] = 0;
            spa["PTW"] = false;
            spa["StP"] = 0;
            spa["PrP"] = 0;
            spa["PBC"] = false;
            spa["SPC"] = json::array({
                false, false, false, false, false, false, false,
                false, false, false, false, false, false, false,
                false, false, false, false, false, false, false
            });
        } else if (tx_type == "SEASONPASS_ENDSEASON") {
            int32_t sid = JsonInt32(spa, "SID", 225);
            int32_t sxp = JsonInt32(spa, "SXP", 8400);
            extra = {
                {"CollectBank", true},
                {"XP", sxp},
                {"Gems", 250},
                {"Coins", 50000},
                {"SeasonID", sid}
            };
            if (JsonBool(values, "St", false)) {
                spa["SID"] = ResolveLatestConfigSeasonIdLocked(sid);
                spa["CuT"] = 1;
                spa["SXP"] = 0;
                spa["PoT"] = 0;
                spa["PTW"] = false;
                spa["StP"] = 0;
                spa["PrP"] = 0;
                spa["PBC"] = false;
            }
        }

        prd_delta["Prf"]["SPa"] = spa;
    }

    // Verified from CASE 63 `DAILYOBJECTIVESCOLLECTREWARDS` & CASE 64 `DLLCHALLENGECOLLECTREWARDS` @ 0x10071e904..0x10071eae8:
    //   Client dereferences `Extra.{Reward, RewardType, RewardLevel, Reward2, RewardType2, RewardLevel2}`
    //   without null checks!
    void HandleDailyObjectivesCollectLocked(const json& values, json& prd_delta, json& extra) {
        EnsureSeasonPassActivatedLocked(prd_state_);
        auto& spa = prd_state_["Prf"]["SPa"];
        int32_t cur_tier = std::clamp(JsonInt32(spa, "CuT", 1), 1, 21);
        int32_t next_sxp = JsonInt32(spa, "SXP", 0) + 200;
        spa["SXP"] = next_sxp;
        if (cur_tier < 21 && next_sxp >= cur_tier * 400) {
            spa["CuT"] = std::min<int32_t>(21, cur_tier + 1);
            spa["PoT"] = 0;
        }
        prd_delta["Prf"]["SPa"] = spa;

        extra = {
            {"Reward", JsonInt32(values, "Rew", 50)},
            {"RewardType", JsonInt32(values, "RTy", 0)},
            {"RewardLevel", JsonInt32(values, "RLe", 0)},
            {"Reward2", JsonInt32(values, "Re2", 0)},
            {"RewardType2", JsonInt32(values, "RT2", 0)},
            {"RewardLevel2", JsonInt32(values, "RL2", 0)}
        };
    }

    // Verified from 0x10071a5b4..0x10071a698 (`TX == 0x83 USE_DREAM_STAR_AGENT` & `TX == 0xa3 USE_DYNAMIC_AGENT`
    // unchecked `Extra.PlayerID`), 0x10071a890 (`TX == 15 USEAGENTSCOUT`), and 0x1008ae08c (`Prf.PrEM.ScPl` @ +0xbc70).
    void HandleAgentOrScoutLocked(const std::string& tx_type,
                                  const json& values,
                                  json& prd_delta,
                                  json& extra) {
        bool is_agent = JsonBool(values, "Age", false) ||
                        JsonBool(values, "SAg", false) ||
                        (tx_type == "USE_DREAM_STAR_AGENT") ||
                        (tx_type == "USE_DYNAMIC_AGENT");
        int32_t lev = std::clamp(JsonInt32(values, "Lev", 2), 0, 2);
        int32_t min_ira = (lev >= 2) ? 8350 : ((lev == 1) ? 7900 : 7500);

        if (is_agent) {
            auto picks = PickUnownedCatalogStarsLocked(1, min_ira);
            int32_t picked_pid = picks.empty() ? 14756 : picks[0]->pid;
            FindOrUpsertPrPlSlotLocked(picked_pid, true);
            RegisterPlayerInSquadTrackingLocked(picked_pid);
            SanitizeSquadAndMarketStateLocked(true);

            prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
            prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
            prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];
            prd_delta["Prf"]["TrMP"]       = prd_state_["Prf"]["TrMP"];
            prd_delta["Prf"]["PrEM"]       = prd_state_["Prf"]["PrEM"];

            const int32_t agent_tid = ResolveSafeTeamIdForPlayer(picked_pid);
            extra = {
                {"Agent", true},
                {"PlayerID", picked_pid},
                {"TeamID", agent_tid},
                {"NumPlayers", 1},
                {"PlayerIDs", json::array({picked_pid})},
                {"TeamIDs", json::array({agent_tid})},
                {"CNw", 1},
                {"PityApplied", false}
            };
        } else {
            int32_t num_scout = std::clamp(JsonInt32(values, "NP", 2), 1, 3);
            int32_t num_games = std::max(3, JsonInt32(values, "NGa", 5));

            std::set<int32_t> mkt_pids;
            if (prd_state_["Prf"].contains("TrMP") && prd_state_["Prf"]["TrMP"].is_object() &&
                prd_state_["Prf"]["TrMP"].contains("TrMPI") && prd_state_["Prf"]["TrMP"]["TrMPI"].is_array()) {
                for (const auto& m : prd_state_["Prf"]["TrMP"]["TrMPI"]) {
                    int32_t mpid = JsonInt32(m, "PID", -1);
                    if (mpid > 0) mkt_pids.insert(mpid);
                }
            }
            auto picks = PickUnownedCatalogStarsLocked(static_cast<size_t>(num_scout), min_ira, &mkt_pids);

            json sc_arr   = json::array();
            json pids_arr = json::array();
            json tids_arr = json::array();
            for (const auto* st : picks) {
                const int32_t club_tid = (st->club_tid >= 0) ? st->club_tid : ResolveValidClubTeamId(st->pid);
                if (club_tid < 0) continue;
                FindOrUpsertPrPlSlotLocked(st->pid, false);
                sc_arr.push_back({
                    {"PID", st->pid},
                    {"TID", club_tid},
                    {"NGa", num_games},
                    {"PDi", (lev == 2) ? 20 : 10}
                });
                pids_arr.push_back(st->pid);
                tids_arr.push_back(club_tid);
            }
            if (!prd_state_["Prf"].contains("PrEM") || !prd_state_["Prf"]["PrEM"].is_object()) {
                prd_state_["Prf"]["PrEM"] = json::object();
            }
            prd_state_["Prf"]["PrEM"]["ScPl"] = sc_arr;
            prd_state_["Prf"].erase("ScPl");
            prd_delta["Prf"]["PrEM"] = prd_state_["Prf"]["PrEM"];
            prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];

            extra = {
                {"Agent", false},
                {"NumPlayers", static_cast<int32_t>(pids_arr.size())},
                {"PlayerIDs", std::move(pids_arr)},
                {"TeamIDs", std::move(tids_arr)},
                {"NumGames", num_games},
                {"PityApplied", false}
            };
        }
    }

    void HandleLockMarketPlayerLocked(const json& values, json& prd_delta) {
        int32_t pid = JsonInt32(values, "PID", -1);
        int32_t ind = JsonInt32(values, "Ind", -1);
        if (prd_state_["Prf"].contains("TrMP") && prd_state_["Prf"]["TrMP"].contains("TrMPI") &&
            prd_state_["Prf"]["TrMP"]["TrMPI"].is_array()) {
            const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
            auto& trmpi = prd_state_["Prf"]["TrMP"]["TrMPI"];
            for (size_t i = 0; i < trmpi.size(); ++i) {
                if (trmpi[i].is_object() &&
                    (JsonInt32(trmpi[i], "PID", -2) == pid || static_cast<int32_t>(i) == ind)) {
                    bool next_lkd = !JsonBool(trmpi[i], "Lkd", false);
                    trmpi[i]["Lkd"] = next_lkd;
                    if (next_lkd) {
                        trmpi[i]["RTi"] = now_sec + 86400;
                    }
                    break;
                }
            }
            prd_delta["Prf"]["TrMP"] = prd_state_["Prf"]["TrMP"];
        }
    }

    void HealFullSquadLocked() {
        auto& prpl = EnsurePrPlArrayLocked();
        for (auto& slot : prpl) {
            if (!slot.is_object() || !slot.contains("PID")) continue;
            slot["En"]  = kFullPlayerEnergy;
            slot["InI"] = 0;
            slot["InT"] = 0;
            slot["SuT"] = 0;
        }
    }

    // Exact Formation Group bitmask helper verified from DLS v27.040 ARM64 `0x1006b1c34..0x1006b2000`
    // and `0x1005f47ec..0x1005f4824` (`Prf.Sta.Frm` uint32 bitmask, default `134217729` = `(1u<<0)|(1u<<27)`):
    //   Group 0: {6, 8, 10, 12, 13}
    //   Group 1: {1, 2, 5, 14, 15}
    //   Group 2: {3, 4, 7, 16, 17}
    //   Group 3: {9, 11, 18, 19, 21}
    //   Group 4: {22, 23, 24, 25, 26}
    static uint32_t FormationGroupBitmask(int32_t group_idx) {
        static constexpr uint32_t kDefaultFrmMask = (1u << 0) | (1u << 20) | (1u << 27);
        static constexpr uint32_t kGroupMasks[5] = {
            (1u << 6)  | (1u << 8)  | (1u << 10) | (1u << 12) | (1u << 13),
            (1u << 1)  | (1u << 2)  | (1u << 5)  | (1u << 14) | (1u << 15),
            (1u << 3)  | (1u << 4)  | (1u << 7)  | (1u << 16) | (1u << 17),
            (1u << 9)  | (1u << 11) | (1u << 18) | (1u << 19) | (1u << 21),
            (1u << 22) | (1u << 23) | (1u << 24) | (1u << 25) | (1u << 26)
        };
        if (group_idx >= 0 && group_idx < 5) {
            return kGroupMasks[group_idx];
        }
        return kDefaultFrmMask | kGroupMasks[0] | kGroupMasks[1] | kGroupMasks[2] | kGroupMasks[3] | kGroupMasks[4];
    }

    static void SetDynamicBitmaskArrayBit(json& arr, int32_t bit_index) {
        if (bit_index < 0 || bit_index >= 512) return;
        if (!arr.is_array()) arr = json::array();
        const size_t word_idx = static_cast<size_t>(bit_index / 32);
        const uint32_t bit_mask = (1u << static_cast<uint32_t>(bit_index % 32));
        while (arr.size() <= word_idx) {
            arr.push_back(0u);
        }
        uint32_t cur_word = arr[word_idx].is_number_integer()
                                ? static_cast<uint32_t>(arr[word_idx].get<int64_t>() & 0xFFFFFFFFLL)
                                : 0u;
        cur_word |= bit_mask;
        arr[word_idx] = cur_word;
    }

    void ApplyMaxClubFacilitiesAndFormationsLocked() {
        auto& prf = prd_state_["Prf"];
        if (!prf.contains("Sta") || !prf["Sta"].is_object()) {
            prf["Sta"] = json::object();
        }
        auto& sta = prf["Sta"];
        // Verified @ 0x1001600b4 & 0x100353f58:
        //   Fac[2] (Accommodation Centre) max level is 10 (5.0 stars = Max Squad Size 64);
        //   Fac[0,1,3,4,5] (Training, Medical, Commercial, Recruitment, FanZone) max level is 5.
        sta["Fac"] = json::array({5, 5, 10, 5, 5, 5});
        uint32_t cur_frm = sta.contains("Frm") && sta["Frm"].is_number_integer()
                               ? static_cast<uint32_t>(sta["Frm"].get<int64_t>() & 0xFFFFFFFFLL)
                               : 134217729u;
        sta["Frm"] = cur_frm | FormationGroupBitmask(-1);
    }

    // Verified from DLS v27.040 ARM64:
    //   - `0x1001600b4..0x1001600e0` & `0x100353f58..0x100353f84`:
    //       `FCIndex == 2` (Accommodation Centre, `Prf.Sta.Fac[2]` @ `0x45b2`) max level is `10` (`0xa`, 0.5 star/lvl -> 64 max squad)!
    //       `FCIndex != 2` (`0:Training, 1:Medical, 3:Commercial, 4:Recruitment, 5:FanZone`) max level is `5` (`cmp w8, #4; b.hi`)!
    //   - `0x100358b2c..0x100358b44`: `FCFormationGroup` (`0..4`) unlocks formation bits in `Prf.Sta.Frm`.
    //   - `0x1003594d0..0x100359728`: `SC0`..`SC9` -> `Prf.Sta.ScM[10]` (slots 8..9 default `-1`) & `PTIndex` -> `Prf.Sta.PtP`.
    //   - `0x10034e7ac..0x10034e7f0` & `0x10072aaa4..0x10072ac74`: `USui` -> `Extra.USu`, `Prf.Sta.USt`, `Prf.Sta.USuB`.
    void HandleStadiumEditLocked(const json& values, json& prd_delta, json& extra) {
        auto& prf = prd_state_["Prf"];
        if (!prf.contains("Sta") || !prf["Sta"].is_object()) {
            prf["Sta"] = json::object();
        }
        auto& sta = prf["Sta"];

        if (!sta.contains("Fac") || !sta["Fac"].is_array() || sta["Fac"].size() < 6) {
            json fac = json::array({0, 0, 0, 0, 0, 0});
            if (sta.contains("Fac") && sta["Fac"].is_array()) {
                for (size_t i = 0; i < std::min<size_t>(6, sta["Fac"].size()); ++i) {
                    fac[i] = sta["Fac"][i];
                }
            }
            sta["Fac"] = std::move(fac);
        }

        if (values.contains("FCIndex")) {
            const int32_t fc_idx = JsonInt32(values, "FCIndex", -1);
            if (fc_idx >= 0 && fc_idx < 6) {
                const int32_t max_fac_lvl = (fc_idx == 2) ? 10 : 5;
                const int32_t cur_lvl = ElemInt32(sta["Fac"][static_cast<size_t>(fc_idx)], 0);
                const int32_t req_lvl = JsonInt32(values, "FCLevel", cur_lvl);
                const int32_t next_lvl = std::clamp(std::max(cur_lvl, req_lvl) + 1, 1, max_fac_lvl);
                sta["Fac"][static_cast<size_t>(fc_idx)] = next_lvl;

                if (fc_idx == 0) {
                    uint32_t cur_frm = static_cast<uint32_t>(JsonInt64(sta, "Frm", 134217729LL) & 0xFFFFFFFFLL);
                    if (values.contains("FCFormationGroup")) {
                        int32_t fg = JsonInt32(values, "FCFormationGroup", -1);
                        if (fg >= 0 && fg < 5) {
                            cur_frm |= FormationGroupBitmask(fg);
                        }
                    }
                    if (next_lvl >= 5) {
                        cur_frm |= FormationGroupBitmask(-1);
                    }
                    sta["Frm"] = cur_frm;
                }
            }
        } else if (values.contains("FCFormationGroup")) {
            int32_t fg = JsonInt32(values, "FCFormationGroup", -1);
            if (fg >= 0 && fg < 5) {
                uint32_t cur_frm = static_cast<uint32_t>(JsonInt64(sta, "Frm", 134217729LL) & 0xFFFFFFFFLL);
                sta["Frm"] = cur_frm | FormationGroupBitmask(fg);
            }
        }

        if (values.contains("PTIndex")) {
            const int32_t pt_idx = JsonInt32(values, "PTIndex", -1);
            if (pt_idx >= 0) {
                sta["PtP"] = pt_idx;
            }
        }

        for (int i = 0; i < 10; ++i) {
            std::string sc_key = "SC" + std::to_string(i);
            if (values.contains(sc_key)) {
                if (!sta.contains("ScM") || !sta["ScM"].is_array() || sta["ScM"].size() < 10) {
                    json scm = json::array({78, 8, 106, 10, 104, 8, 106, 10, -1, -1});
                    if (sta.contains("ScM") && sta["ScM"].is_array()) {
                        for (size_t k = 0; k < std::min<size_t>(10, sta["ScM"].size()); ++k) {
                            scm[k] = sta["ScM"][k];
                        }
                    }
                    sta["ScM"] = std::move(scm);
                }
                const int32_t sc_val = JsonInt32(values, sc_key.c_str(), -1);
                sta["ScM"][static_cast<size_t>(i)] = sc_val;
                if (i < 8 && sc_val >= 0) {
                    SetDynamicBitmaskArrayBit(sta["UScB"], sc_val);
                }
            }
        }

        if (values.contains("USui")) {
            const int32_t usui = JsonInt32(values, "USui", -1);
            if (usui >= 0) {
                extra["USu"] = usui;
                sta["USt"] = usui;
                SetDynamicBitmaskArrayBit(sta["USuB"], usui);
            }
        }
        prd_delta["Prf"]["Sta"] = sta;
    }

    // Career Match Settlement (`11: CAREERENDMATCH`)
    // Updates `Tou[0].Tab.Sta` 16-team standings, simulates AI fixtures for the round,
    // advances `Car.Mai.NFx` to the next round's fixture from `Fix`, and refreshes Transfer Market.
    void HandleCareerEndMatchLocked(const json& values, json& prd_delta, json& extra) {
        int32_t hid = JsonInt32(values, "HID", 35);
        int32_t aid = JsonInt32(values, "AID", 258);
        int32_t hsc = std::max(0, JsonInt32(values, "HSc", 2));
        int32_t asc = std::max(0, JsonInt32(values, "ASc", 0));

        auto& car = prd_state_["Prf"]["Car"];
        int32_t active_tid = 7;
        if (car.contains("Mai") && car["Mai"].contains("NFx") && car["Mai"]["NFx"].is_object()) {
            active_tid = JsonInt32(car["Mai"]["NFx"], "TID", 7);
            hid = JsonInt32(car["Mai"]["NFx"], "HID", hid);
            aid = JsonInt32(car["Mai"]["NFx"], "AID", aid);
        }

        int32_t mat_done = JsonInt32(car["Mai"], "Mat", 0) + 1;
        car["Mai"]["Mat"] = mat_done;

        bool season_finished = false;
        int32_t settled_league_tid = active_tid;
        int32_t settled_next_round = 1;
        int32_t settled_nt = 16;
        json prev_round_tids   = json::array();
        json prev_round_scores = json::array();
        json prev_round_pens   = json::array();
        json cur_round_tids    = json::array();
        json tbl_tids = json::array(), tbl_pla = json::array(), tbl_win = json::array();
        json tbl_los  = json::array(), tbl_gof = json::array(), tbl_goa = json::array();

        if (car.contains("TIn") && car["TIn"].contains("Tou") && car["TIn"]["Tou"].is_array() &&
            !car["TIn"]["Tou"].empty()) {
            // Locate active league tournament (`Lea == true` or index 0)
            size_t league_idx = 0;
            for (size_t i = 0; i < car["TIn"]["Tou"].size(); ++i) {
                if (car["TIn"]["Tou"][i].is_object() && JsonBool(car["TIn"]["Tou"][i], "Lea", false)) {
                    league_idx = i;
                    break;
                }
            }
            auto& league = car["TIn"]["Tou"][league_idx];
            const int32_t league_tid = JsonInt32(league, "TID", active_tid);
            const int32_t nro        = std::max(1, JsonInt32(league, "NRo", 15));
            auto& sta_arr            = league["Tab"]["Sta"];
            const int32_t nt         = std::clamp(JsonInt32(league["Tab"], "NT", 16), 2, 16);
            settled_league_tid       = league_tid;
            settled_nt               = nt;

            // `Fix` indices reference `SIn.Tea[0..nt-1]` (Seed Info team table), NOT `Tab.Sta`!
            auto resolve_seed_tid = [&](int32_t seed_idx) -> int32_t {
                if (seed_idx < 0 || seed_idx >= nt) return -1;
                if (league.contains("SIn") && league["SIn"].is_object() &&
                    league["SIn"].contains("Tea") && league["SIn"]["Tea"].is_array() &&
                    static_cast<size_t>(seed_idx) < league["SIn"]["Tea"].size()) {
                    int32_t t = ElemInt32(league["SIn"]["Tea"][static_cast<size_t>(seed_idx)], -1);
                    if (t > 0) return t;
                }
                if (static_cast<size_t>(seed_idx) < sta_arr.size() &&
                    sta_arr[static_cast<size_t>(seed_idx)].is_object()) {
                    return JsonInt32(sta_arr[static_cast<size_t>(seed_idx)], "TID", -1);
                }
                return -1;
            };

            auto update_team_row = [&](int32_t team_id, int32_t gf, int32_t ga) {
                for (int32_t i = 0; i < nt && static_cast<size_t>(i) < sta_arr.size(); ++i) {
                    auto& row = sta_arr[static_cast<size_t>(i)];
                    if (row.is_object() && JsonInt32(row, "TID", -999) == team_id) {
                        row["Pla"] = JsonInt32(row, "Pla", 0) + 1;
                        if (gf > ga) row["Win"] = JsonInt32(row, "Win", 0) + 1;
                        else if (gf < ga) row["Los"] = JsonInt32(row, "Los", 0) + 1;
                        row["GoF"] = JsonInt32(row, "GoF", 0) + gf;
                        row["GoA"] = JsonInt32(row, "GoA", 0) + ga;
                        break;
                    }
                }
            };

            // Determine current round from `league["Rou"]` or user's team (`258`) played count
            const int32_t user_team_id = 258;
            int32_t cur_round = JsonInt32(league, "Rou", -1);
            if (cur_round < 0) {
                cur_round = 0;
                for (int32_t i = 0; i < nt && static_cast<size_t>(i) < sta_arr.size(); ++i) {
                    if (JsonInt32(sta_arr[static_cast<size_t>(i)], "TID", -1) == user_team_id) {
                        cur_round = JsonInt32(sta_arr[static_cast<size_t>(i)], "Pla", 0);
                        break;
                    }
                }
            }

            // Settle user's match + simulate remaining 7 AI pairings in this round from `Fix` -> `SIn.Tea`
            update_team_row(hid, hsc, asc);
            update_team_row(aid, asc, hsc);

            if (league.contains("Fix") && league["Fix"].is_array()) {
                const auto& fix = league["Fix"];
                const size_t round_base = static_cast<size_t>(cur_round % nro) * static_cast<size_t>(nt);
                json pro_tea = json::array();
                json pro_sco = json::array();

                for (size_t m = 0; m + 1 < static_cast<size_t>(nt) && (round_base + m + 1) < fix.size(); m += 2) {
                    int32_t idx_h = ElemInt32(fix[round_base + m], -1);
                    int32_t idx_a = ElemInt32(fix[round_base + m + 1], -1);
                    int32_t th = resolve_seed_tid(idx_h);
                    int32_t ta = resolve_seed_tid(idx_a);
                    if (th <= 0 || ta <= 0) continue;

                    if ((th == hid && ta == aid) || th == user_team_id || ta == user_team_id) {
                        int32_t rec_h = (th == hid) ? hsc : asc;
                        int32_t rec_a = (th == hid) ? asc : hsc;
                        pro_tea.push_back(th);
                        pro_tea.push_back(ta);
                        pro_sco.push_back(rec_h);
                        pro_sco.push_back(rec_a);
                        continue;
                    }

                    int32_t ai_h = static_cast<int32_t>(rng_() % 4);
                    int32_t ai_a = static_cast<int32_t>(rng_() % 3);
                    if (league.contains("CRo") && league["CRo"].is_object() &&
                        league["CRo"].contains("Sco") && league["CRo"]["Sco"].is_array() &&
                        (m + 1) < league["CRo"]["Sco"].size()) {
                        ai_h = ElemInt32(league["CRo"]["Sco"][m], ai_h);
                        ai_a = ElemInt32(league["CRo"]["Sco"][m + 1], ai_a);
                    }
                    update_team_row(th, ai_h, ai_a);
                    update_team_row(ta, ai_a, ai_h);
                    pro_tea.push_back(th);
                    pro_tea.push_back(ta);
                    pro_sco.push_back(ai_h);
                    pro_sco.push_back(ai_a);
                }

                // Sort active `Tab.Sta[0..nt-1]` by Points desc, Goal Diff desc, Goals For desc
                std::vector<json> active_rows;
                active_rows.reserve(static_cast<size_t>(nt));
                for (int32_t i = 0; i < nt && static_cast<size_t>(i) < sta_arr.size(); ++i) {
                    active_rows.push_back(sta_arr[static_cast<size_t>(i)]);
                }
                std::stable_sort(active_rows.begin(), active_rows.end(), [](const json& a, const json& b) {
                    auto pts_of = [](const json& r) -> int32_t {
                        int32_t pla = JsonInt32(r, "Pla", 0);
                        int32_t win = JsonInt32(r, "Win", 0);
                        int32_t los = JsonInt32(r, "Los", 0);
                        int32_t drw = std::max(0, pla - win - los);
                        return win * 3 + drw;
                    };
                    int32_t pa = pts_of(a), pb = pts_of(b);
                    if (pa != pb) return pa > pb;
                    int32_t gda = JsonInt32(a, "GoF", 0) - JsonInt32(a, "GoA", 0);
                    int32_t gdb = JsonInt32(b, "GoF", 0) - JsonInt32(b, "GoA", 0);
                    if (gda != gdb) return gda > gdb;
                    return JsonInt32(a, "GoF", 0) > JsonInt32(b, "GoF", 0);
                });
                for (size_t i = 0; i < active_rows.size(); ++i) {
                    tbl_tids.push_back(JsonInt32(active_rows[i], "TID", 0));
                    tbl_pla.push_back(JsonInt32(active_rows[i], "Pla", 0));
                    tbl_win.push_back(JsonInt32(active_rows[i], "Win", 0));
                    tbl_los.push_back(JsonInt32(active_rows[i], "Los", 0));
                    tbl_gof.push_back(JsonInt32(active_rows[i], "GoF", 0));
                    tbl_goa.push_back(JsonInt32(active_rows[i], "GoA", 0));
                    sta_arr[i] = std::move(active_rows[i]);
                }

                prev_round_tids   = pro_tea;
                prev_round_scores = pro_sco;

                // Store settled round into `PRo` (padded to 128 ints like official schema)
                while (pro_tea.size() < 128) pro_tea.push_back(0);
                while (pro_sco.size() < 128) pro_sco.push_back(0);
                league["PRo"] = {{"NT", nt}, {"NG", 1}, {"Tea", std::move(pro_tea)}, {"Sco", std::move(pro_sco)}};

                const int32_t next_round = cur_round + 1;
                settled_next_round = next_round;
                season_finished    = (next_round >= nro);
                league["Rou"] = next_round;
                car["Mai"]["Rou"] = next_round;

                if (next_round < nro) {
                    const size_t next_base = static_cast<size_t>(next_round) * static_cast<size_t>(nt);
                    bool found_next = false;
                    json cro_sco = json::array();
                    for (size_t m = 0; m + 1 < static_cast<size_t>(nt) && (next_base + m + 1) < fix.size(); m += 2) {
                        int32_t idx_h = ElemInt32(fix[next_base + m], -1);
                        int32_t idx_a = ElemInt32(fix[next_base + m + 1], -1);
                        int32_t th = resolve_seed_tid(idx_h);
                        int32_t ta = resolve_seed_tid(idx_a);
                        cur_round_tids.push_back(th > 0 ? th : 146);
                        cur_round_tids.push_back(ta > 0 ? ta : 258);
                        cro_sco.push_back(static_cast<int32_t>(rng_() % 4));
                        cro_sco.push_back(static_cast<int32_t>(rng_() % 3));
                        if (!found_next && (th == user_team_id || ta == user_team_id)) {
                            car["Mai"]["NFx"] = {{"HID", th}, {"AID", ta}, {"TID", league_tid}};
                            found_next = true;
                        }
                    }
                    while (cro_sco.size() < 128) cro_sco.push_back(0);
                    if (league.contains("CRo") && league["CRo"].is_object()) {
                        league["CRo"]["Sco"] = std::move(cro_sco);
                    }
                    if (!found_next) {
                        int32_t opp_tid = resolve_seed_tid(next_round % (nt - 1));
                        if (opp_tid <= 0 || opp_tid == user_team_id) opp_tid = 146;
                        car["Mai"]["NFx"] = {
                            {"HID", (next_round % 2 == 0) ? user_team_id : opp_tid},
                            {"AID", (next_round % 2 == 0) ? opp_tid : user_team_id},
                            {"TID", league_tid}
                        };
                    }
                } else {
                    // Season complete -> signal end of season (`HID = -1, AID = -1, TID = -1`)
                    car["Mai"]["NFx"] = {{"HID", -1}, {"AID", -1}, {"TID", -1}};
                }
            }
        }

        // Pad/ensure exact array lengths so unchecked client loops in 0x10071bf20..0x10071c260 never OOB/null-deref
        while (static_cast<int32_t>(prev_round_tids.size()) < settled_nt) prev_round_tids.push_back(0);
        while (static_cast<int32_t>(prev_round_scores.size()) < settled_nt) prev_round_scores.push_back(0);
        for (int32_t i = 0; i < settled_nt; ++i) prev_round_pens.push_back(false);
        if (!season_finished) {
            while (static_cast<int32_t>(cur_round_tids.size()) < settled_nt) cur_round_tids.push_back(0);
        }
        while (static_cast<int32_t>(tbl_tids.size()) < settled_nt) {
            tbl_tids.push_back(0);
            tbl_pla.push_back(0);
            tbl_win.push_back(0);
            tbl_los.push_back(0);
            tbl_gof.push_back(0);
            tbl_goa.push_back(0);
        }

        // Advance Season Pass XP & Tier after every completed Career match
        EnsureSeasonPassActivatedLocked(prd_state_);
        {
            auto& spa = prd_state_["Prf"]["SPa"];
            int32_t old_cut = std::clamp(JsonInt32(spa, "CuT", 1), 1, 21);
            int32_t new_cut = std::min<int32_t>(21, old_cut + 1);
            spa["CuT"] = new_cut;
            spa["SXP"] = std::max<int32_t>(JsonInt32(spa, "SXP", 0) + 400, new_cut * 400);
            spa["PoT"] = 0;
        }

        // Refresh transfer market after every match with fresh top stars
        EnsureStarMarketPopulatedLocked(true);

        prd_delta["Prf"]["Car"]  = car;
        prd_delta["Prf"]["SPa"]  = prd_state_["Prf"]["SPa"];
        prd_delta["Prf"]["TrMP"] = prd_state_["Prf"]["TrMP"];
        prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];

        const int32_t user_league_in_tree =
            (car.contains("Mai") && car["Mai"].is_object()) ? JsonInt32(car["Mai"], "Msk", 21) : 21;

        // Verified from 0x10071bf20..0x10071c260:
        //   `Finish` MUST be int32 (0 or 1), `League` MUST be int32 (1),
        //   and `UserLeagueInTree`, `PrevRoundPens`, `CurRoundNumTeams`, `CurRoundTeamIDs` are all UNCHECKED!
        extra = {
            {"Finish", season_finished ? 1 : 0},
            {"UserLeagueInTree", user_league_in_tree},
            {"TournID", settled_league_tid},
            {"League", 1},
            {"Round", settled_next_round},
            {"PrevRoundNumTeams", settled_nt},
            {"PrevRoundNumGroups", 1},
            {"PrevRoundUserGroup", 0},
            {"PrevRoundTeamIDs", std::move(prev_round_tids)},
            {"PrevRoundScores", std::move(prev_round_scores)},
            {"PrevRoundPens", std::move(prev_round_pens)},
            {"CurRoundNumTeams", season_finished ? 0 : settled_nt},
            {"CurRoundTeamIDs", std::move(cur_round_tids)},
            {"LeagueTableNumTeams", settled_nt},
            {"LeagueTableNumGroups", 1},
            {"LeagueTableTeamIDs", std::move(tbl_tids)},
            {"LeagueTablePlayed", std::move(tbl_pla)},
            {"LeagueTableWin", std::move(tbl_win)},
            {"LeagueTableLoss", std::move(tbl_los)},
            {"LeagueTableGoalsFor", std::move(tbl_gof)},
            {"LeagueTableGoalsAgainst", std::move(tbl_goa)},
            {"PMCredits", {{"Mat", 150}, {"Win", 100}, {"Gol", (hsc + asc) * 20}, {"Sta", 250}}},
            {"ObjectivesComplete", json::array()},
            {"ObjectivesFailed", json::array()},
            {"ObjectiveGems", 0},
            {"ObjectiveCoins", 0},
            {"NewInjuryPlayerIDs", json::array()},
            {"NewInjuryIDs", json::array()},
            {"NewInjuryNumGames", json::array()},
            {"FinishedInjuryPlayerIDs", json::array()},
            {"NewSuspensionPlayerIDs", json::array()},
            {"FinishedSuspensionPlayerIDs", json::array()},
            {"MilestoneStatTypes", json::array()},
            {"MilestonePlayerIDs", json::array()},
            {"MilestoneStats", json::array()}
        };
    }

    void HandleCareerNextSeasonLocked(json& prd_delta, json& extra) {
        auto& car = prd_state_["Prf"]["Car"];
        int32_t sea = JsonInt32(car["Mai"], "Sea", 0) + 1;
        int32_t msk = JsonInt32(car["Mai"], "Msk", 21);
        if (msk > 0) --msk; // Promote up the division pyramid!
        car["Mai"]["Sea"] = sea;
        car["Mai"]["Msk"] = msk;
        car["Mai"]["MsC"] = msk;
        car["Mai"]["Rou"] = 0;

        if (car.contains("TIn") && car["TIn"].contains("Tou") && car["TIn"]["Tou"].is_array() &&
            !car["TIn"]["Tou"].empty()) {
            size_t league_idx = 0;
            for (size_t i = 0; i < car["TIn"]["Tou"].size(); ++i) {
                if (car["TIn"]["Tou"][i].is_object() && JsonBool(car["TIn"]["Tou"][i], "Lea", false)) {
                    league_idx = i;
                    break;
                }
            }
            auto& league = car["TIn"]["Tou"][league_idx];
            int32_t ltid = JsonInt32(league, "TID", 7);
            int32_t nt   = std::clamp(JsonInt32(league["Tab"], "NT", 16), 2, 16);
            league["Rou"] = 0;
            league["PRo"] = {{"NT", nt}, {"NG", 1}};

            auto& sta_arr = league["Tab"]["Sta"];
            int32_t fallback_opp = 35;
            for (auto& row : sta_arr) {
                if (row.is_object() && row.contains("TID")) {
                    int32_t t = JsonInt32(row, "TID", -1);
                    if (t != 258 && t > 0) fallback_opp = t;
                    row = {{"TID", t}};
                }
            }

            // Pick Round 0 fixture for user team 258 from `Fix[0..nt-1]` + `SIn.Tea`
            bool found_r0 = false;
            if (league.contains("Fix") && league["Fix"].is_array()) {
                const auto& fix = league["Fix"];
                for (size_t m = 0; m + 1 < static_cast<size_t>(nt) && (m + 1) < fix.size(); m += 2) {
                    int32_t ih = ElemInt32(fix[m], -1);
                    int32_t ia = ElemInt32(fix[m + 1], -1);
                    int32_t th = -1, ta = -1;
                    if (league.contains("SIn") && league["SIn"].contains("Tea") && league["SIn"]["Tea"].is_array()) {
                        if (ih >= 0 && static_cast<size_t>(ih) < league["SIn"]["Tea"].size())
                            th = ElemInt32(league["SIn"]["Tea"][static_cast<size_t>(ih)], -1);
                        if (ia >= 0 && static_cast<size_t>(ia) < league["SIn"]["Tea"].size())
                            ta = ElemInt32(league["SIn"]["Tea"][static_cast<size_t>(ia)], -1);
                    } else {
                        if (ih >= 0 && static_cast<size_t>(ih) < sta_arr.size() && sta_arr[static_cast<size_t>(ih)].is_object())
                            th = JsonInt32(sta_arr[static_cast<size_t>(ih)], "TID", -1);
                        if (ia >= 0 && static_cast<size_t>(ia) < sta_arr.size() && sta_arr[static_cast<size_t>(ia)].is_object())
                            ta = JsonInt32(sta_arr[static_cast<size_t>(ia)], "TID", -1);
                    }
                    if (th == 258 || ta == 258) {
                        car["Mai"]["NFx"] = {{"HID", th}, {"AID", ta}, {"TID", ltid}};
                        found_r0 = true;
                        break;
                    }
                }
            }
            if (!found_r0) {
                car["Mai"]["NFx"] = {{"HID", fallback_opp}, {"AID", 258}, {"TID", ltid}};
            }
        }

        prd_delta["Prf"]["Car"] = car;
        extra = {
            {"Promoted", true},
            {"Relegated", false}
        };
    }

    void HandleBuyDreamPointsLocked(const json& values, json& prd_delta, json& extra) {
        auto& prf = prd_state_["Prf"];
        const int32_t req_id = JsonInt32(values, "ID", JsonInt32(values, "DrSID", 0));
        if (prf.contains("DrS")) {
            if (prf["DrS"].is_array()) {
                for (auto& d : prf["DrS"]) {
                    if (!d.is_object()) continue;
                    d["IAP"] = "";
                    if (JsonInt32(d, "DPC", 0) == 0) d["DPC"] = 7500;
                    if (req_id > 0 && JsonInt32(d, "ID", -1) == req_id) {
                        d["DPu"] = true;
                    }
                }
            } else if (prf["DrS"].is_object()) {
                prf["DrS"]["IAP"] = "";
                if (JsonInt32(prf["DrS"], "DPC", 0) == 0) prf["DrS"]["DPC"] = 7500;
                prf["DrS"]["DPu"] = true;
                prf["DrS"]["DP"]  = JsonInt32(prf["DrS"], "DP", 0) + std::max<int32_t>(1000, JsonInt32(values, "DP", 5000));
            }
            prd_delta["Prf"]["DrS"] = prf["DrS"];
        }
        if (prf.contains("SpP") && prf["SpP"].is_array()) {
            prd_delta["Prf"]["SpP"] = prf["SpP"];
        }
        extra = json::object();
    }

    void HandlePrizeLadderActionLocked(const std::string& tx_type,
                                       const json& values,
                                       json& prd_delta,
                                       json& extra) {
        auto& prf = prd_state_["Prf"];
        if (tx_type == "PRIZELADDER_COLLECTPRIZE") {
            const int32_t reward_pid = JsonInt32(values, "PID", 0);
            if (reward_pid > 0) {
                FindOrUpsertPrPlSlotLocked(reward_pid, true);
                ApplySpecialPlayerStatBoostIfAnyLocked(reward_pid);
                RegisterPlayerInSquadTrackingLocked(reward_pid);
                SanitizeSquadAndMarketStateLocked(true);
                prd_delta["Prf"]["DrT"]["Man"] = prf["DrT"]["Man"];
                prd_delta["Prf"]["PrPs"]       = prf["PrPs"];
                prd_delta["Prf"]["DSPls"]      = prf["DSPls"];
                prd_delta["Prf"]["TrMP"]       = prf["TrMP"];
                prd_delta["Prf"]["SpP"]        = prf["SpP"];
                extra["SecretPlayerInfo"]      = json::array({{{"PID", reward_pid}, {"TID", ResolveSafeTeamIdForPlayer(reward_pid)}}});
                extra["CNw"]                   = 1;
            }
        }
        if (prf.contains("PzL")) {
            prd_delta["Prf"]["PzL"] = prf["PzL"];
        }
    }

    void HandleStoreIapLocked(const std::string& tx_type, const json& values, json& extra) {
        if (tx_type == "IAP_VERIFY" || tx_type == "BUY_PROMO_GEMS" || tx_type == "CURRENCY_CONVERT") {
            prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
                JsonInt64(prd_state_["Prf"]["Cur"], "Cr", kFullCoinsTarget) + 250000LL, kFullCoinsTarget);
            prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
                JsonInt64(prd_state_["Prf"]["Cur"], "Gm", kFullGemsTarget) + 5000LL, kFullGemsTarget);
            if (tx_type == "BUY_PROMO_GEMS") {
                const int32_t promo_id = JsonInt32(values, "PromoID", 0);
                if (promo_id > 0) {
                    extra["TiU"] = promo_id;
                }
            }
        }
    }

    // Emergency non-null `Extra` builder so even if an exception ever escaped into `catch (...)`,
    // every TX with unchecked ARM64 `Extra.*` pointer dereferences receives valid typed values.
    static json BuildSafeFallbackExtraForTx(const std::string& tx_type, const json& values) noexcept {
        try {
            if (tx_type == "PERMANENTBOOST" || tx_type == "USE_CLASSIC_COACH" ||
                tx_type == "FORMBOOST" || tx_type == "VIDEOWATCHED_FORMBOOST") {
                int32_t pid = 18169;
                if (values.is_object() && values.contains("PID")) {
                    if (values["PID"].is_array() && !values["PID"].empty()) {
                        pid = ElemInt32(values["PID"][0], 18169);
                    } else {
                        pid = ElemInt32(values["PID"], 18169);
                    }
                }
                if (pid <= 0) pid = 18169;
                return {
                    {"NumPlayers", 1},
                    {"PlayerIDs", json::array({pid})},
                    {"Breakthrough", false},
                    {"CoachLevel", 2},
                    {"PlayerID", pid},
                    {"BoostCost", 0},
                    {"BoostLevel", 2},
                    {"BoostMatches", 3}
                };
            }
            if (tx_type == "BUYPLAYER" || tx_type == "BUYDEVELOPEDPLAYER" ||
                tx_type == "CHOOSEOFFEREDPLAYER" || tx_type == "CAREERINIT") {
                int32_t pid = std::max(1, JsonInt32(values, "PID", 14756));
                int32_t tid = ResolveSafeTeamIdForPlayer(pid);
                return {
                    {"CNw", 1},
                    {"PlayerID", pid},
                    {"TeamID", tid},
                    {"NumPlayers", 1},
                    {"PlayerIDs", json::array({pid})},
                    {"TeamIDs", json::array({tid})},
                    {"SecretPlayer", false},
                    {"PercentDiscount", 0},
                    {"PlayerCostCoins", 0},
                    {"PlayerCostGems", 0},
                    {"ScoutedPlayer", false}
                };
            }
            if (tx_type == "USEAGENTSCOUT" || tx_type == "USE_DREAM_STAR_AGENT" || tx_type == "USE_DYNAMIC_AGENT") {
                int32_t fbtid = ResolveSafeTeamIdForPlayer(14756);
                return {
                    {"Agent", true},
                    {"PlayerID", 14756},
                    {"TeamID", fbtid},
                    {"NumPlayers", 1},
                    {"PlayerIDs", json::array({14756})},
                    {"TeamIDs", json::array({fbtid})},
                    {"CNw", 1},
                    {"PityApplied", false}
                };
            }
            if (tx_type == "SELLPLAYER") {
                return {
                    {"ReleasePlayerID", JsonInt32(values, "PID", 0)},
                    {"Reward", std::max(1, JsonInt32(values, "Cnt", 1))},
                    {"RewardType", JsonInt32(values, "CoT", 1)},
                    {"RewardLevel", JsonInt32(values, "CoL", 2)}
                };
            }
            if (tx_type == "DAILYOBJECTIVESCOLLECTREWARDS" ||
                tx_type == "DLLCHALLENGECOLLECTREWARDS" ||
                tx_type == "COLLECTIONCOLLECTREWARDS") {
                return {
                    {"Reward", 50}, {"RewardType", 0}, {"RewardLevel", 0},
                    {"Reward2", 0}, {"RewardType2", 0}, {"RewardLevel2", 0}
                };
            }
            if (tx_type == "CLAIMANNUITYREWARD" || tx_type == "STARTFREEANNUITY") {
                return {{"AnID", std::max<int32_t>(1, JsonInt32(values, "ID", 1))}};
            }
            if (tx_type == "DREAMPOINTSBOOST_BUY") {
                return {{"PBL", JsonInt32(values, "Lev", 2)}};
            }
            if (tx_type == "BUY_PROMO_GEMS") {
                int32_t promo_id = JsonInt32(values, "PromoID", 0);
                return (promo_id > 0) ? json{{"TiU", promo_id}} : json::object();
            }
            if (tx_type == "MP_ENDMATCH") {
                return {{"Result", "OK"}};
            }
            if (tx_type == "CHALLENGERIVAL") {
                return {{"OID", std::max<int32_t>(1, JsonInt32(values, "OID", 10001))}};
            }
        } catch (...) {
        }
        return json::object();
    }

    // ==================== Disk Persistence & Fallback Seed ====================

    void EnsureStateReadyLocked() {
        if (has_prd_state_ && prd_state_.is_object() && prd_state_.contains("Prf")) {
            return;
        }
        EnsurePerDeviceUniqueUidReadyLocked();
        if (LoadPrdStateFromDiskLocked()) {
            EnsureUniqueDeviceUidOnProfileLocked();
            if (IsCareerInitializedLocked()) {
                SanitizeSquadAndMarketStateLocked(false);
                EnsureStarMarketPopulatedLocked(false);
                EnsureSpotlightSpecialPlayersOfferedLocked(false);
            }
            return;
        }
        if (TryImportHostRemoteProfileDatLocked()) {
            EnsureUniqueDeviceUidOnProfileLocked();
            if (IsCareerInitializedLocked()) {
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
                SanitizeSquadAndMarketStateLocked(false);
                EnsureStarMarketPopulatedLocked(false);
                EnsureSpotlightSpecialPlayersOfferedLocked(false);
            }
            SavePrdStateToDiskLocked();
            return;
        }
        prd_state_     = BuildFallbackBasePrD();
        has_prd_state_ = true;
        EnforceFullResourcesLocked(prd_state_);
        EnsureAllFeaturesUnlockedLocked(prd_state_);
        EnsureStarMarketPopulatedLocked(true);
        SanitizeSquadAndMarketStateLocked(true);
        EnsureSpotlightSpecialPlayersOfferedLocked(false);
    }

    bool LoadPrdStateFromDiskLocked() {
        if (prd_state_path_.empty()) return false;
        std::ifstream ifs(prd_state_path_, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return false;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json parsed = json::parse(oss.str(), nullptr, false);
        if (parsed.is_discarded() || !parsed.is_object() || !parsed.contains("Prf")) {
            return false;
        }
        prd_state_     = std::move(parsed);
        has_prd_state_ = true;
        return true;
    }

    void SavePrdStateToDiskLocked() const {
        if (prd_state_path_.empty() || !prd_state_.is_object()) return;
        std::string tmp_path = prd_state_path_ + ".tmp";
        std::string data = prd_state_.dump(-1, ' ', false, json::error_handler_t::replace);
        FILE* fp = std::fopen(tmp_path.c_str(), "wb");
        if (fp != nullptr) {
            std::fwrite(data.data(), 1, data.size(), fp);
            std::fflush(fp);
            std::fclose(fp);
            std::rename(tmp_path.c_str(), prd_state_path_.c_str());
        }
    }

    // Validates whether a decoded `Config` JSON retains official iOS `AssetDelivery` onboarding keys
    // (discarding any legacy v4.3 cache that stripped `JITWaitUnveil` / `PreCaptainPopup`).
    static bool IsDecodedConfigClean(const json& cfg_inner) {
        if (!cfg_inner.is_object()) return false;
        if (cfg_inner.contains("iOS") && cfg_inner["iOS"].is_object() &&
            cfg_inner["iOS"].contains("AssetDelivery") && cfg_inner["iOS"]["AssetDelivery"].is_object()) {
            const auto& ad = cfg_inner["iOS"]["AssetDelivery"];
            if (!ad.contains("JITWaitUnveil") && !ad.contains("PreCaptainPopup")) {
                return false;
            }
        }
        return true;
    }

    static bool IsCachedConfigBlockClean(const json& cfg_block) {
        if (!cfg_block.is_object() || !cfg_block.contains("b&z") || !cfg_block.contains("el")) {
            return false;
        }
        json cfg_inner;
        if (!TryDecodeBzPayload(cfg_block, cfg_inner)) {
            return false;
        }
        return IsDecodedConfigClean(cfg_inner);
    }

    void LoadCachedConfigLocked() {
        if (config_cache_path_.empty()) return;
        std::ifstream ifs(config_cache_path_, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json parsed = json::parse(oss.str(), nullptr, false);
        if (!parsed.is_discarded() && parsed.is_object() && parsed.contains("b&z") && parsed.contains("el")) {
            json cfg_inner;
            if (TryDecodeBzPayload(parsed, cfg_inner) && IsDecodedConfigClean(cfg_inner)) {
                ExtractSpecialPlayerBoostsFromConfigLocked(cfg_inner);
                TransformConfigForCoinsGemsAndNoAds(cfg_inner);
                json upgraded_block;
                if (EncodeBzContainer(cfg_inner, upgraded_block)) {
                    cached_config_block_ = std::move(upgraded_block);
                    has_cached_config_   = true;
                    ParseSeasonPassMetadataFromCachedConfigLocked();
                }
            }
        }
    }

    // Upgrades an already-existing `Library/Application Support/dlsconfig.dat` in-place before `main()`
    // so existing clubs upgrading from v4.7 immediately boot with Coins/Gems Special Players & No Ads,
    // while never pre-creating `dlsconfig.dat` on a fresh cold install.
    void UpgradeExistingHostDlsConfigOnDiskLocked() {
        if (host_app_support_dir_.empty()) return;
        const std::string host_cfg_path = host_app_support_dir_ + "/dlsconfig.dat";
        json host_cfg;
        if (!TryDecodeHostDlsConfigDatFile(host_cfg_path, host_cfg) || !IsDecodedConfigClean(host_cfg)) {
            return;
        }
        ExtractSpecialPlayerBoostsFromConfigLocked(host_cfg);
        TransformConfigForCoinsGemsAndNoAds(host_cfg);
        AtomicWriteHostDlsConfigDatFile(host_cfg_path, host_cfg);
        if (!has_cached_config_) {
            json block;
            if (EncodeBzContainer(host_cfg, block)) {
                cached_config_block_ = std::move(block);
                has_cached_config_   = true;
                SaveCachedConfigLocked();
            }
        }
    }

    void SaveCachedConfigLocked() {
        ParseSeasonPassMetadataFromCachedConfigLocked();
        if (config_cache_path_.empty() || !has_cached_config_) return;
        std::string data = cached_config_block_.dump(2) + "\n";
        FILE* fp = std::fopen(config_cache_path_.c_str(), "wb");
        if (fp != nullptr) {
            std::fwrite(data.data(), 1, data.size(), fp);
            std::fflush(fp);
            std::fclose(fp);
        }
    }

    // Pure offline emergency fallback PrD (used only if device has zero internet on very first boot
    // and no RemoteProfile.dat on disk yet)
    json BuildFallbackBasePrD() {
        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        json lu   = json::array();
        json prpl = json::array();
        json dspl = json::array();

        // Build an authentic 16-man squad (2 GKs + 14 outfield players from catalog)
        int gks_added = 0;
        for (size_t i = kAuthenticStarCatalogCount; i > 0 && lu.size() < 16; --i) {
            const auto& st = kAuthenticStarCatalog[i - 1];
            if (st.pfp == 0 && gks_added >= 2) continue;
            if (st.pfp != 0 && lu.size() >= 14 && gks_added == 0) continue;
            if (st.pfp == 0) ++gks_added;
            lu.push_back(st.pid);
            prpl.push_back(BuildPrPlEntryFromCatalog(st, true));
            dspl.push_back({{"PID", st.pid}});
        }
        int32_t cap = lu.empty() ? 18169 : lu[0].get<int32_t>();

        json sta_rows = json::array();
        json sin_tea  = json::array();
        const int32_t kDivTeams[16] = {146, 35, 602, 426, 484, 454, 695, 13, 4, 613, 531, 352, 688, 610, 694, 258};
        for (int i = 0; i < 16; ++i) {
            sta_rows.push_back({{"TID", kDivTeams[i]}});
            sin_tea.push_back(kDivTeams[i]);
        }
        while (sta_rows.size() < 128) sta_rows.push_back(json::object());
        while (sin_tea.size() < 128)  sin_tea.push_back(0);

        // Circle-method 15-round round-robin over indices 0..15 (`15` = user team 258)
        json fix = json::array();
        for (int r = 0; r < 15; ++r) {
            int p0 = r % 15;
            int p1 = 15;
            if (r % 2 == 0) {
                fix.push_back(p0);
                fix.push_back(p1);
            } else {
                fix.push_back(p1);
                fix.push_back(p0);
            }
            for (int m = 1; m < 8; ++m) {
                int h = (r + m) % 15;
                int a = (r + 15 - m) % 15;
                fix.push_back(h);
                fix.push_back(a);
            }
        }
        while (fix.size() < 512) fix.push_back(0);

        EnsurePerDeviceUniqueUidReadyLocked();
        json base = {
            {"UId", device_unique_uid_},
            {"PrDBv", 270100},
            {"Tok", {{"TkS", device_unique_tks_}}},
            {"Sys", {{"VDa", 27122026}, {"ERT", now_sec + 86400}, {"ClMT", now_sec}, {"SMT", now_sec}}},
            {"Prf", {
                {"Onb", {{"PkC", true}, {"PkM", true}}},
                {"DrT", {
                    {"TNL", "DLS27 SANDBOX FC"},
                    {"TNS", "DLS"},
                    {"CKU", true},
                    {"CLU", true},
                    {"ICp", cap},
                    {"DrM", {{"MgN", "MANAGER"}, {"MgS", 1}}},
                    {"Man", {{"LU", lu}, {"Ro", json::array({cap, cap, cap, cap, cap})}}}
                }},
                {"Cur", {{"Cr", kFullCoinsTarget}, {"Gm", kFullGemsTarget}}},
                {"Sta", {
                    {"Fac", json::array({0, 0, 0, 0, 0, 0})},
                    {"Frm", 134217729},
                    {"PtP", 0},
                    {"Nm", "DREAM FC STADIUM"},
                    {"SHC", 12694},
                    {"ScM", json::array({78, 8, 106, 10, 104, 8, 106, 10, -1, -1})},
                    {"USuB", json::array()},
                    {"UScB", json::array()},
                    {"USt", -1}
                }},
                {"Car", {
                    {"Mai", {{"Ini", true}, {"Msk", 21}, {"MsC", 21}, {"Rou", 0}, {"NFx", {{"HID", 146}, {"AID", 258}, {"TID", 7}}}}},
                    {"TIn", {{"Tou", json::array({
                        {
                            {"TID", 7},
                            {"Lea", true},
                            {"NRo", 15},
                            {"Rou", 0},
                            {"Tab", {{"NT", 16}, {"NG", 1}, {"Sta", sta_rows}}},
                            {"Fix", fix},
                            {"SIn", {{"NT", 16}, {"Tea", sin_tea}}},
                            {"PRo", {{"NT", 16}, {"NG", 1}}}
                        }
                    })}}}
                }},
                {"PrPs", {{"PrPl", prpl}}},
                {"DSPls", {{"DSPl", dspl}}},
                {"TrMP", {{"TrMPI", json::array()}}}
            }}
        };
        EnforceFullResourcesLocked(base);
        EnsureSeasonPassActivatedLocked(base);
        EnsureAllFeaturesUnlockedLocked(base);
        return base;
    }

    // Generates & persists a unique per-device `UId` + `Tok.TkS` in `LocalSandbox/device_uid.txt`
    // so two friends installing the exact same `.ipa` never share fallback `UId == 1432490595` during Solo!
    void EnsurePerDeviceUniqueUidReadyLocked() {
        if (device_unique_uid_ > 0 && device_unique_uid_ != 1432490595 && !device_unique_tks_.empty()) {
            return;
        }
        if (!device_uid_path_.empty()) {
            std::ifstream ifs(device_uid_path_, std::ios::in);
            if (ifs.is_open()) {
                int64_t saved_uid = 0;
                std::string saved_tks;
                if ((ifs >> saved_uid >> saved_tks) &&
                    saved_uid >= 100000000LL && saved_uid <= 2100000000LL &&
                    saved_uid != 1432490595LL && !saved_tks.empty()) {
                    device_unique_uid_ = static_cast<int32_t>(saved_uid);
                    device_unique_tks_ = saved_tks;
                    return;
                }
            }
        }

        std::random_device rd;
        uint64_t entropy = (static_cast<uint64_t>(rd()) << 32) ^
                           static_cast<uint64_t>(rd()) ^
                           static_cast<uint64_t>(std::hash<std::string>{}(sandbox_dir_)) ^
                           static_cast<uint64_t>(std::time(nullptr));
        std::mt19937_64 gen(entropy);
        std::uniform_int_distribution<int32_t> uid_dist(110000000, 2090000000);
        int32_t gen_uid = uid_dist(gen);
        if (gen_uid == 1432490595) gen_uid += 73;

        char uuid_buf[64];
        uint32_t p1 = static_cast<uint32_t>(gen());
        uint16_t p2 = static_cast<uint16_t>(gen());
        uint16_t p3 = static_cast<uint16_t>((gen() & 0x0FFFu) | 0x4000u);
        uint16_t p4 = static_cast<uint16_t>((gen() & 0x3FFFu) | 0x8000u);
        uint64_t p5 = gen() & 0xFFFFFFFFFFFFULL;
        std::snprintf(uuid_buf, sizeof(uuid_buf),
                      "%08x-%04x-%04x-%04x-%012llx",
                      p1, p2, p3, p4, static_cast<unsigned long long>(p5));

        device_unique_uid_ = gen_uid;
        device_unique_tks_ = uuid_buf;

        if (!device_uid_path_.empty()) {
            FILE* fp = std::fopen(device_uid_path_.c_str(), "wb");
            if (fp != nullptr) {
                std::string line = std::to_string(device_unique_uid_) + " " + device_unique_tks_ + "\n";
                std::fwrite(line.data(), 1, line.size(), fp);
                std::fflush(fp);
                std::fclose(fp);
            }
        }
    }

    void EnsureUniqueDeviceUidOnProfileLocked() {
        if (!prd_state_.is_object()) return;
        EnsurePerDeviceUniqueUidReadyLocked();
        const int64_t cur_uid = JsonInt64(prd_state_, "UId", 0LL);
        if (cur_uid <= 0 || cur_uid == 1432490595LL) {
            prd_state_["UId"] = device_unique_uid_;
            if (!prd_state_.contains("Tok") || !prd_state_["Tok"].is_object() ||
                JsonStr(prd_state_["Tok"], "TkS", "") == "100669dc-b209-a2e6-b49e-33cc03d9920d" ||
                JsonStr(prd_state_["Tok"], "TkS", "").empty()) {
                prd_state_["Tok"] = {{"TkS", device_unique_tks_}};
            }
        }
    }

    mutable std::mutex mtx_;
    std::mt19937 rng_;
    std::string sandbox_dir_;
    std::string host_docs_dir_;
    std::string host_app_support_dir_;
    std::string prd_state_path_;
    std::string config_cache_path_;
    std::string device_uid_path_;
    int32_t     device_unique_uid_{0};
    std::string device_unique_tks_;

    bool has_prd_state_{false};
    json prd_state_;

    bool has_cached_config_{false};
    json cached_config_block_;
    int32_t cached_sp_latest_sid_{225};
    json cached_sp_seasons_;
    std::map<int32_t, std::array<int32_t, 10>> special_player_boosts_;
    std::vector<std::pair<int32_t, int32_t>> spotlight_event_catalog_;
    bool pushed_v51_config_this_session_{false};

    bool pending_full_prd_sync_{false};
    bool pending_qa_max_squad_{false};
    bool pending_qa_star_market_{false};
    bool pending_qa_max_season_pass_{false};
    bool pending_qa_max_facilities_{false};
    bool first_client_sync_pending_{true};

    uint64_t tx_counter_{0};
    std::string last_tx_type_{"NONE"};
};

} // namespace dls27
} // namespace sandbox
