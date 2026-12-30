#pragma once
// FCMobileSandboxServer.hpp
// Pure C++17 Local & Hybrid Rich Sandbox Server for EA SPORTS FC Mobile v28.0.01 (v2.0).
// Features:
//   1. Zero-VPN Vietnam Region-Lock Elimination (serves fcm23.prod.eacn.ea.com locally on 127.0.0.1
//      with HTTP/1.1 keep-alive via cpp-httplib while live Akamai CDNs load 100% HD card art & assets).
//   2. Exact Playfish Obfuscator (*103/*175 request, *87/*115 & *245/*93 response) + Protobuf Group (WT 3/4) DOM.
//   3. Full Whale Economy: 999,999,999 Coins / Gems / FC Points (< INT32_MAX) + Account Level 60.
//   4. 100% Real-Money (3PP_SILVER / MTX / Star Pass / Box) Store Offers converted to 100-Coin in-game purchases
//      with native DisplayPackItems (Notification f2=256, f64) superstar pack-opening animations.
//   5. Full Premium Star Pass (StarPass10005: Level 100, premiumPassTicketPurchased = 1, all tiers claimable).
//   6. Full Feature Unlocks (165+ clean W_TUT_* / UNLOCK_* keys + FTUE complete at boot, zero level grinding).
//   7. Instant Transfer Market Fulfillment (ordering any player at any rank 0..5 immediately completes with
//      State=3 COMPLETED and delivers the playable PlayerCard permanently into the user's Roster on claim).

#include "FCMobileCoreEngine.hpp"

#ifndef CPPHTTPLIB_ZLIB_SUPPORT
#define CPPHTTPLIB_ZLIB_SUPPORT 1
#endif
#ifndef _WIN32
#ifndef CPPHTTPLIB_USE_POLL
#define CPPHTTPLIB_USE_POLL 1
#endif
#endif
#ifndef CPPHTTPLIB_THREAD_POOL_COUNT
#define CPPHTTPLIB_THREAD_POOL_COUNT 32
#endif
#ifndef CPPHTTPLIB_LISTEN_BACKLOG
#define CPPHTTPLIB_LISTEN_BACKLOG 128
#endif
#include <httplib.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace fcmobile::sandbox {

// Safe max currency cap strictly below INT32_MAX (2,147,483,647) to prevent signed 32-bit overflow in Haxe VM
constexpr int64_t kRichCurrencyCap     = 999999999LL;
constexpr int64_t kRichTokenCap        = 9999999LL;
constexpr int64_t kMaxAccountLevel     = 60LL;
constexpr int64_t kDefaultUserId       = 1190227809393352704LL;

// Verified FC Mobile GenericCurrency IDs (Java String.hashCode of currency name)
constexpr int64_t kCurrencyCoin        = 2074257LL;      // COIN (Xu)
constexpr int64_t kCurrencyCashGems    = 2061107LL;      // CASH (Gems / Đá Quý)
constexpr int64_t kCurrencyFifaVoucher = -1689191408LL;  // FIFAVOUCHER (FC Points)
constexpr int64_t kCurrencyRankToken   = -2125520411LL;  // Rank-Up / Event Token
constexpr int64_t kCurrencyTransferTok = 39574129LL;     // Training Transfer Token
constexpr int64_t kCurrencyGachaToken  = -1754040991LL;  // Box / Star Token
constexpr int64_t kCurrencyXp          = 2808LL;         // XP ("XP".hashCode == 2808)
constexpr int64_t kCurrencyStamina     = -1179361713LL;  // STAMINA ("STAMINA".hashCode == -1179361713)

// Capture baseline epoch (Dec 29, 2026) used to keep active WW27/WS27 event tiles alive without resurrecting expired 2024-2026 tiles
constexpr int64_t kCaptureBaselineEpochSec = 1798530000LL;

// ============================================================================
// 1. Lossless Google Protobuf Wire-Format DOM (Supports Groups WT=3 / WT=4)
// ============================================================================
struct ProtoField {
    uint32_t field_num = 0;
    uint8_t  wire_type = 0; // 0=varint, 1=fixed64, 2=bytes/str, 3=group, 5=fixed32
    uint64_t varint_val = 0;
    uint64_t fixed64_val = 0;
    uint32_t fixed32_val = 0;
    std::string bytes_val;
    std::vector<ProtoField> group_fields;

    static ProtoField MakeVarint(uint32_t fn, int64_t v) {
        ProtoField f;
        f.field_num = fn;
        f.wire_type = 0;
        f.varint_val = static_cast<uint64_t>(v);
        return f;
    }

    static ProtoField MakeString(uint32_t fn, std::string s) {
        ProtoField f;
        f.field_num = fn;
        f.wire_type = 2;
        f.bytes_val = std::move(s);
        return f;
    }

    static ProtoField MakeGroup(uint32_t fn, std::vector<ProtoField> children) {
        ProtoField f;
        f.field_num = fn;
        f.wire_type = 3;
        f.group_fields = std::move(children);
        return f;
    }

    int64_t SignedVarint() const {
        return static_cast<int64_t>(varint_val);
    }
};

namespace pb {

inline void WriteVarint(std::string& out, uint64_t v) {
    while (v >= 0x80ULL) {
        out.push_back(static_cast<char>((v & 0x7FULL) | 0x80ULL));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v & 0x7FULL));
}

inline void WriteTag(std::string& out, uint32_t field_num, uint8_t wire_type) {
    WriteVarint(out, (static_cast<uint64_t>(field_num) << 3) | static_cast<uint64_t>(wire_type & 0x7U));
}

inline bool ReadVarint(const uint8_t* buf, size_t len, size_t& pos, uint64_t& out_val) {
    out_val = 0;
    int shift = 0;
    while (pos < len && shift < 64) {
        const uint8_t b = buf[pos++];
        out_val |= static_cast<uint64_t>(b & 0x7FU) << shift;
        if ((b & 0x80U) == 0) return true;
        shift += 7;
    }
    return false;
}

inline bool ParseFieldsInternal(const uint8_t* buf,
                                size_t len,
                                size_t& pos,
                                uint32_t expected_end_group,
                                std::vector<ProtoField>& out_fields,
                                int depth) {
    if (depth > 24) return false;
    while (pos < len) {
        const size_t tag_start = pos;
        uint64_t tag = 0;
        if (!ReadVarint(buf, len, pos, tag) || tag == 0) {
            pos = tag_start;
            return expected_end_group == 0;
        }
        const uint32_t fn = static_cast<uint32_t>(tag >> 3);
        const uint8_t wt = static_cast<uint8_t>(tag & 0x7ULL);
        if (fn == 0 || fn > 536870911U) {
            pos = tag_start;
            return false;
        }

        if (wt == 4) { // END_GROUP
            if (expected_end_group != 0 && fn == expected_end_group) {
                return true;
            }
            pos = tag_start;
            return false;
        }

        ProtoField fld;
        fld.field_num = fn;
        fld.wire_type = wt;

        if (wt == 0) {
            if (!ReadVarint(buf, len, pos, fld.varint_val)) return false;
        } else if (wt == 1) {
            if (pos + 8 > len) return false;
            std::memcpy(&fld.fixed64_val, buf + pos, 8);
            pos += 8;
        } else if (wt == 5) {
            if (pos + 4 > len) return false;
            std::memcpy(&fld.fixed32_val, buf + pos, 4);
            pos += 4;
        } else if (wt == 2) {
            uint64_t slen = 0;
            if (!ReadVarint(buf, len, pos, slen) || pos + slen > len) return false;
            fld.bytes_val.assign(reinterpret_cast<const char*>(buf + pos), static_cast<size_t>(slen));
            pos += static_cast<size_t>(slen);
        } else if (wt == 3) {
            if (!ParseFieldsInternal(buf, len, pos, fn, fld.group_fields, depth + 1)) {
                return false;
            }
        } else {
            return false;
        }
        out_fields.push_back(std::move(fld));
    }
    return expected_end_group == 0;
}

inline bool ParseMessage(const std::string& raw, std::vector<ProtoField>& out_fields) {
    out_fields.clear();
    if (raw.empty()) return true;
    size_t pos = 0;
    return ParseFieldsInternal(
        reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), pos, 0, out_fields, 0) &&
        pos == raw.size();
}

// Parses request message after stripping the 11-byte Playfish client signature footer (if present)
inline std::vector<ProtoField> ParseRequestPayload(const std::string& plain_req) {
    std::vector<ProtoField> out;
    if (plain_req.size() > 11) {
        const std::string trimmed = plain_req.substr(0, plain_req.size() - 11);
        if (ParseMessage(trimmed, out)) return out;
    }
    if (ParseMessage(plain_req, out)) return out;

    // Best-effort prefix parse up to signature footer
    out.clear();
    const auto* buf = reinterpret_cast<const uint8_t*>(plain_req.data());
    const size_t len = plain_req.size();
    size_t pos = 0;
    while (pos < len) {
        size_t save = pos;
        uint64_t tag = 0;
        if (!ReadVarint(buf, len, pos, tag) || tag == 0) break;
        const uint32_t fn = static_cast<uint32_t>(tag >> 3);
        const uint8_t wt = static_cast<uint8_t>(tag & 0x7ULL);
        if (fn == 0 || fn > 4096) break;
        ProtoField fld;
        fld.field_num = fn;
        fld.wire_type = wt;
        if (wt == 0) {
            if (!ReadVarint(buf, len, pos, fld.varint_val)) break;
        } else if (wt == 1) {
            if (pos + 8 > len) break;
            std::memcpy(&fld.fixed64_val, buf + pos, 8);
            pos += 8;
        } else if (wt == 5) {
            if (pos + 4 > len) break;
            std::memcpy(&fld.fixed32_val, buf + pos, 4);
            pos += 4;
        } else if (wt == 2) {
            uint64_t slen = 0;
            if (!ReadVarint(buf, len, pos, slen) || pos + slen > len) break;
            fld.bytes_val.assign(reinterpret_cast<const char*>(buf + pos), static_cast<size_t>(slen));
            pos += static_cast<size_t>(slen);
        } else if (wt == 3) {
            if (!ParseFieldsInternal(buf, len, pos, fn, fld.group_fields, 1)) {
                pos = save;
                break;
            }
        } else {
            break;
        }
        out.push_back(std::move(fld));
    }
    return out;
}

inline void SerializeFieldsTo(const std::vector<ProtoField>& fields, std::string& out) {
    for (const auto& f : fields) {
        if (f.wire_type == 0) {
            WriteTag(out, f.field_num, 0);
            WriteVarint(out, f.varint_val);
        } else if (f.wire_type == 1) {
            WriteTag(out, f.field_num, 1);
            char b[8];
            std::memcpy(b, &f.fixed64_val, 8);
            out.append(b, 8);
        } else if (f.wire_type == 5) {
            WriteTag(out, f.field_num, 5);
            char b[4];
            std::memcpy(b, &f.fixed32_val, 4);
            out.append(b, 4);
        } else if (f.wire_type == 2) {
            WriteTag(out, f.field_num, 2);
            WriteVarint(out, f.bytes_val.size());
            out.append(f.bytes_val);
        } else if (f.wire_type == 3) {
            WriteTag(out, f.field_num, 3);
            SerializeFieldsTo(f.group_fields, out);
            WriteTag(out, f.field_num, 4);
        }
    }
}

inline std::string SerializeMessage(const std::vector<ProtoField>& fields) {
    std::string out;
    SerializeFieldsTo(fields, out);
    return out;
}

inline void UpsertVarint(std::vector<ProtoField>& fields, uint32_t fn, int64_t val) {
    for (auto& f : fields) {
        if (f.field_num == fn && f.wire_type == 0) {
            f.varint_val = static_cast<uint64_t>(val);
            return;
        }
    }
    fields.push_back(ProtoField::MakeVarint(fn, val));
}

inline void UpsertString(std::vector<ProtoField>& fields, uint32_t fn, const std::string& val) {
    for (auto& f : fields) {
        if (f.field_num == fn && f.wire_type == 2) {
            f.bytes_val = val;
            return;
        }
    }
    fields.push_back(ProtoField::MakeString(fn, val));
}

inline void RemoveField(std::vector<ProtoField>& fields, uint32_t fn) {
    fields.erase(
        std::remove_if(fields.begin(), fields.end(),
                       [fn](const ProtoField& f) { return f.field_num == fn; }),
        fields.end());
}

// Protobuf sint64 ZigZag encoding/decoding (CRITICAL for Variant.longValue f7 in game/system/getServerTime!)
inline uint64_t EncodeZigZag64(int64_t v) {
    return (static_cast<uint64_t>(v) << 1) ^ static_cast<uint64_t>(v >> 63);
}

inline int64_t DecodeZigZag64(uint64_t u) {
    return static_cast<int64_t>((u >> 1) ^ (~(u & 1ULL) + 1ULL));
}

} // namespace pb

// ============================================================================
// 2. Playfish Multiplicative Ring Obfuscator (com.playfish.security.Obfuscator)
// ============================================================================
namespace obfuscator {

// Request URI: plain ASCII pre-session, or UTF-8 encoded Latin-1 codepoints of (byte * 87) & 0xFF.
// Inverse of 87 mod 256 is 103 ((87 * 103) % 256 == 1).
inline bool DecodeBatchUri(const std::string& wire_uri, std::string& out_plain_uri, bool& out_is_plain) {
    bool all_printable_ascii = !wire_uri.empty();
    for (unsigned char c : wire_uri) {
        if (c < 0x20U || c >= 0x7FU) {
            all_printable_ascii = false;
            break;
        }
    }
    if (all_printable_ascii) {
        out_plain_uri = wire_uri;
        out_is_plain = true;
        return true;
    }

    // Decode UTF-8 sequence of U+0000..U+00FF codepoints back to raw Latin-1 bytes
    std::string latin1;
    latin1.reserve(wire_uri.size());
    const auto* b = reinterpret_cast<const uint8_t*>(wire_uri.data());
    const size_t n = wire_uri.size();
    size_t i = 0;
    while (i < n) {
        if (b[i] < 0x80U) {
            latin1.push_back(static_cast<char>(b[i]));
            ++i;
        } else if ((b[i] == 0xC2U || b[i] == 0xC3U) && i + 1 < n && (b[i + 1] & 0xC0U) == 0x80U) {
            const uint8_t cp = static_cast<uint8_t>(((b[i] & 0x03U) << 6) | (b[i + 1] & 0x3FU));
            latin1.push_back(static_cast<char>(cp));
            i += 2;
        } else {
            // Fallback raw byte if non-UTF8
            latin1.push_back(static_cast<char>(b[i]));
            ++i;
        }
    }

    out_plain_uri.resize(latin1.size());
    for (size_t k = 0; k < latin1.size(); ++k) {
        const uint8_t v = static_cast<uint8_t>((static_cast<uint32_t>(static_cast<uint8_t>(latin1[k])) * 103U) & 0xFFU);
        out_plain_uri[k] = static_cast<char>(v);
    }
    out_is_plain = false;
    return true;
}

// Helper for unit tests: encode URI with * 87 + UTF-8 Latin-1
inline std::string EncodeSessionUriForTest(const std::string& plain_uri) {
    std::string out;
    out.reserve(plain_uri.size() * 2);
    for (unsigned char c : plain_uri) {
        const uint8_t obf = static_cast<uint8_t>((static_cast<uint32_t>(c) * 87U) & 0xFFU);
        if (obf < 0x80U) {
            out.push_back(static_cast<char>(obf));
        } else {
            out.push_back(static_cast<char>(0xC0U | (obf >> 6)));
            out.push_back(static_cast<char>(0x80U | (obf & 0x3FU)));
        }
    }
    return out;
}

inline std::string MultiplyBytesMod256(const std::string& in, uint8_t factor) {
    std::string out(in.size(), '\0');
    for (size_t i = 0; i < in.size(); ++i) {
        out[i] = static_cast<char>((static_cast<uint32_t>(static_cast<uint8_t>(in[i])) * factor) & 0xFFU);
    }
    return out;
}

// Request body: client encodes with * 87, so server decodes with * 103 ((87*103)%256 == 1)
inline std::string DecodeRequestBytes(const std::string& raw, bool is_plain_uri) {
    return is_plain_uri ? raw : MultiplyBytesMod256(raw, 103U);
}

// Response body:
//   - Pre-session (is_plain_uri == true): client decodes with * 245, so server encodes with * 93 ((93*245)%256 == 1)
//   - In-session (is_plain_uri == false): client decodes with * 87, so server encodes with * 103 ((103*87)%256 == 1)
inline std::string EncodeResponseBytes(const std::string& plain_resp, bool is_plain_uri) {
    if (plain_resp.empty()) return {};
    return MultiplyBytesMod256(plain_resp, is_plain_uri ? 93U : 103U);
}

inline std::string DecodeResponseBytesForTest(const std::string& wire_resp, bool is_plain_uri) {
    if (wire_resp.empty()) return {};
    return MultiplyBytesMod256(wire_resp, is_plain_uri ? 245U : 87U);
}

} // namespace obfuscator

// ============================================================================
// 3. Persistent Player Card, TradeMarket Order & Rich Sandbox State
// ============================================================================
struct OwnedPlayerCard {
    int64_t instance_id = 0;
    int64_t card_def_id = 0;
    int32_t rank        = 0;
    int32_t level       = 0;
    int64_t obtained_ms = 0;
};

struct MarketOrderRecord {
    int64_t order_id    = 0;
    int64_t card_def_id = 0;
    int32_t type        = 1; // 1 = BUY, 2 = SELL
    int32_t state       = 3; // 3 = COMPLETED (ready to claim!), 4 = CANCELED, 5 = DONE
    int64_t price       = 1000000;
    int32_t rank        = 0;
    int64_t created_ms  = 0;
    int64_t card_inst_id = 0;
};

// Program & Position Group bitmasks shared 1:1 with tools/build_fcmobile_baseline.py
constexpr uint16_t kProgBase    = 1U << 0;
constexpr uint16_t kProgWw27    = 1U << 1;
constexpr uint16_t kProgWs27    = 1U << 2;
constexpr uint16_t kProgRtac    = 1U << 3;
constexpr uint16_t kProgStellar = 1U << 4;
constexpr uint16_t kProgToty    = 1U << 5;
constexpr uint16_t kProgIcon    = 1U << 6;
constexpr uint16_t kProgEvent   = 1U << 7;

constexpr uint16_t kPosGrpAny   = 0U;
constexpr uint16_t kPosGrpGk    = 1U << 0;
constexpr uint16_t kPosGrpDef   = 1U << 1;
constexpr uint16_t kPosGrpMid   = 1U << 2;
constexpr uint16_t kPosGrpAtt   = 1U << 3;

// Verified animated cover pack IDs in AHGN0uPXGr.sqlite (f4 != "" && f6 == 0 && f12 == 0 && f13 == 0)
constexpr int64_t kCoverPackWw27    = 1426284143LL;  // storepack_WW27_BASE_PACK
constexpr int64_t kCoverPackRtac    = 484426658LL;   // storepack_RTAC_IDN_PACK
constexpr int64_t kCoverPackStellar = 1742807185LL;  // storepack_STELLAR26_BASE_PACK
constexpr int64_t kCoverPackIcon    = -404024279LL;  // storepack_TOTY26_HIGH_PACK
constexpr int64_t kCoverPackToty    = -1772634470LL; // storepack_TOTY26_BASE_PACK
constexpr int64_t kCoverPackWelcome = -996893320LL;  // storepack_PACK_WELCOME

struct LiveSqlitePlayerCardRow {
    int32_t card_def_id   = 0;
    uint8_t ovr           = 80;
    uint8_t position      = 14;
    int32_t player_bio_id = 0;
    std::string tags;
};

struct CatalogPlayerEntry {
    int32_t card_def_id   = 0;
    uint8_t ovr           = 80;
    uint8_t position      = 14;
    uint16_t program_mask = kProgEvent;
    int32_t player_bio_id = 0;
    int64_t base_price    = 15000000LL;
};

struct RewardPlayerSlotSpec {
    uint8_t draw_count    = 1;
    uint8_t min_ovr       = 112;
    uint8_t max_ovr       = 125;
    uint8_t rank          = 0;
    uint16_t program_mask = 0;
    uint16_t pos_grp_mask = kPosGrpAny;
    std::vector<int32_t> explicit_card_ids;
};

struct ExactPackRewardSpec {
    int64_t visual_pack_id = 0;
    uint8_t flags          = 0; // bit 0 = unlocks Premium StarPass
    std::vector<std::pair<int64_t, int64_t>> currencies;
    std::vector<RewardPlayerSlotSpec> player_slots;
};

struct PendingUnopenedPack {
    int64_t source_pack_id = 0;
    int64_t visual_pack_id = 0;
    std::vector<OwnedPlayerCard> cards;
    std::vector<std::pair<int64_t, int64_t>> currencies;
};

class FCMobileRichSandboxEngine {
public:
    static FCMobileRichSandboxEngine& Instance() {
        static FCMobileRichSandboxEngine s_inst;
        return s_inst;
    }

    static uint64_t NowEpochMs() {
        using namespace std::chrono;
        return static_cast<uint64_t>(
            duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count());
    }

    // Anchors ServerTimeService into the verified Dec 2026 APAC active window whenever wall-clock
    // falls outside [2026-12-27, 2026-12-30] so WW27 (Noel), WS27, RTAC (AU/TH/JP), BoxGacha &
    // PlayerItemPool static DB windows NEVER expire while still advancing smoothly in real time!
    static uint64_t EffectiveSandboxEpochMs(uint64_t raw_now_ms = NowEpochMs()) {
        if (raw_now_ms >= 1798340000000ULL && raw_now_ms <= 1798660000000ULL) {
            return raw_now_ms;
        }
        return 1798538400000ULL + (raw_now_ms % 43200000ULL);
    }

    bool LoadBaselineFromMemory(const std::string& raw_or_gzip) {
        std::string raw;
        if (!util::TryDecompressBody(raw_or_gzip, "gzip", raw, 32 * 1024 * 1024)) {
            raw = raw_or_gzip;
        }
        if (raw.size() < 12 || std::memcmp(raw.data(), "FCMBL002", 8) != 0) {
            return false;
        }

        uint32_t entry_count = 0;
        std::memcpy(&entry_count, raw.data() + 8, 4);
        size_t pos = 12;

        std::lock_guard<std::mutex> lk(mtx_);
        rpc_templates_.clear();
        http_templates_.clear();
        card_prices_.clear();
        top_superstar_pool_.clear();
        player_catalog_.clear();
        catalog_card_ids_.clear();
        reward_specs_.clear();
        animated_cover_pack_ids_.clear();
        live_cardpack_names_.clear();
        currency_name_to_id_.clear();
        custom_currency_balances_.clear();
        pending_unopened_packs_.clear();
        recent_drawn_card_defs_.clear();
        template_cards_.clear();
        template_roster_ids_.clear();
        template_starter_ids_.clear();
        template_starter_slots_.clear();
        template_bench_ids_.clear();
        bench_overrides_.clear();
        offer_reward_packs_.clear();
        starpass_offer_ids_.clear();
        box_gacha_states_.clear();
        pool_draw_counts_.clear();
        pending_selectable_packs_.clear();
        pending_notifications_.clear();
        claimed_cumulative_objectives_.clear();
        unlocked_keys_.clear();
        baseline_unlock_keys_.clear();

        for (uint32_t i = 0; i < entry_count; ++i) {
            if (pos + 9 > raw.size()) return false;
            const uint8_t kind = static_cast<uint8_t>(raw[pos]);
            uint32_t klen = 0;
            uint32_t vlen = 0;
            std::memcpy(&klen, raw.data() + pos + 1, 4);
            std::memcpy(&vlen, raw.data() + pos + 5, 4);
            pos += 9;
            if (pos + klen + vlen > raw.size()) return false;

            std::string key(raw.data() + pos, klen);
            pos += klen;
            std::string val(raw.data() + pos, vlen);
            pos += vlen;

            if (kind == 1) {
                rpc_templates_[key] = std::move(val);
            } else if (kind == 2) {
                http_templates_[key] = std::move(val);
            } else if (kind == 3) {
                try {
                    const int64_t cid = std::stoll(key);
                    const int64_t pr  = std::stoll(val);
                    card_prices_[cid] = pr;
                    if (pr >= 180000000LL && top_superstar_pool_.size() < 32) {
                        top_superstar_pool_.push_back(cid);
                    }
                } catch (...) {
                }
            } else if (kind == 4) {
                if (!key.empty() && !IsForbiddenReverseLockKey(key)) {
                    unlocked_keys_.insert(key);
                    baseline_unlock_keys_.insert(key);
                }
            } else if (kind == 5) {
                ParseKind5PlayerCatalogLocked(val);
            } else if (kind == 6) {
                ParseKind6RewardSpecsLocked(val);
            } else if (kind == 7) {
                ParseKind7AnimatedPacksLocked(val);
            } else if (kind == 8) {
                ParseKind8CurrencyTableLocked(val);
            }
        }

        if (top_superstar_pool_.empty()) {
            top_superstar_pool_ = {
                24055214LL, 30904952LL, 30924096LL, 30904984LL, 30904956LL,
                24051706LL, 30904961LL, 24051705LL, 24051704LL, 30904983LL
            };
        }
        if (player_catalog_.empty()) {
            SeedMinimalFallbackCatalogLocked();
        }
        animated_cover_pack_ids_.insert(kCoverPackWw27);
        animated_cover_pack_ids_.insert(kCoverPackRtac);
        animated_cover_pack_ids_.insert(kCoverPackStellar);
        animated_cover_pack_ids_.insert(kCoverPackIcon);
        animated_cover_pack_ids_.insert(kCoverPackToty);
        animated_cover_pack_ids_.insert(kCoverPackWelcome);

        EnsureMandatoryUnlockKeysLocked();
        IndexStoreOfferRewardsLocked();
        SeedRosterCounterFromTemplateLocked();
        baseline_loaded_ = true;
        return true;
    }

    bool LoadBaselineFromFile(const std::string& file_path) {
        std::ifstream ifs(file_path, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return false;
        std::string bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        return LoadBaselineFromMemory(bytes);
    }

    void InitializePersistence(const std::string& state_json_path) {
        std::lock_guard<std::mutex> lk(mtx_);
        state_path_ = state_json_path;
        EnsureMandatoryUnlockKeysLocked();
        LoadStateFromDiskLocked();
        SaveStateToDiskLocked();
    }

    bool IsBaselineLoaded() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return baseline_loaded_;
    }

    uint64_t HandledBatchRpcCount() const { return handled_rpcs_.load(); }
    size_t OwnedExtraCardCount() const {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t active_cnt = 0;
        for (const auto& c : extra_cards_) {
            if (sold_card_instance_ids_.count(c.instance_id) == 0) ++active_cnt;
        }
        return active_cnt;
    }
    size_t PendingUnopenedPackCount() const {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t total = 0;
        for (const auto& kv : pending_unopened_packs_) {
            total += kv.second.size();
        }
        return total;
    }
    size_t CatalogCardCount() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return player_catalog_.size();
    }
    int32_t LookupCardCatalogOvr(int64_t card_def_id) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = player_catalog_.find(card_def_id);
        return (it != player_catalog_.end()) ? static_cast<int32_t>(it->second.ovr) : 0;
    }
    int32_t LookupCardCatalogPosition(int64_t card_def_id) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = player_catalog_.find(card_def_id);
        return (it != player_catalog_.end()) ? static_cast<int32_t>(it->second.position) : -1;
    }
    int32_t LookupCardCatalogBioId(int64_t card_def_id) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = player_catalog_.find(card_def_id);
        return (it != player_catalog_.end()) ? it->second.player_bio_id : 0;
    }
    bool IsVerifiedAnimatedCoverPack(int64_t pack_id) const {
        std::lock_guard<std::mutex> lk(mtx_);
        return animated_cover_pack_ids_.count(pack_id) > 0;
    }
    int64_t LookupCustomCurrencyAdded(int64_t currency_id) const {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = custom_currency_balances_.find(currency_id);
        return (it != custom_currency_balances_.end()) ? it->second : 0LL;
    }

    // Live SQLite Catalog & RewardsPreview ingestion hooks (called on iOS when client opens decrypted DBs)
    size_t IngestLivePlayerCards(const std::vector<LiveSqlitePlayerCardRow>& rows) {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t count_121_plus = 0;
        for (const auto& r : rows) {
            if (r.card_def_id < 10000000 || r.card_def_id >= 89000000 || r.ovr < 65) continue;
            if (r.tags.find("ZEROWEIGHTEDPLAYER") != std::string::npos) continue;
            const int64_t cid = static_cast<int64_t>(r.card_def_id);
            CatalogPlayerEntry e;
            e.card_def_id = r.card_def_id;
            e.ovr = r.ovr;
            e.position = r.position;
            e.program_mask = InferProgramMaskFromText(r.tags, cid);
            e.player_bio_id = (r.player_bio_id > 0)
                ? r.player_bio_id
                : static_cast<int32_t>(1000000 + (r.card_def_id % 89000000));
            auto pit = card_prices_.find(cid);
            e.base_price = (pit != card_prices_.end() && pit->second > 0)
                ? pit->second
                : EstimateMarketPriceForOvr(r.ovr);
            player_catalog_[cid] = e;
            if (pit == card_prices_.end()) {
                card_prices_[cid] = e.base_price;
            }
            if (r.ovr >= 121) ++count_121_plus;
        }
        RebuildCatalogIdVectorLocked();
        return count_121_plus;
    }

    size_t IngestLiveCardPacksText(const std::vector<std::pair<int64_t, std::string>>& rows) {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t anim_added = 0;
        for (const auto& [rid, blob] : rows) {
            std::vector<ProtoField> pf;
            if (!pb::ParseMessage(blob, pf)) continue;
            std::string pname;
            std::string img;
            int64_t pid = static_cast<int32_t>(rid);
            int64_t f6 = 0, f12 = 0, f13 = 0;
            for (const auto& f : pf) {
                if (f.field_num == 1 && f.wire_type == 2) pname = f.bytes_val;
                else if (f.field_num == 2 && f.wire_type == 0) pid = static_cast<int32_t>(f.SignedVarint());
                else if (f.field_num == 4 && f.wire_type == 2) img = f.bytes_val;
                else if (f.field_num == 6 && f.wire_type == 0) f6 = f.SignedVarint();
                else if (f.field_num == 12 && f.wire_type == 0) f12 = f.SignedVarint();
                else if (f.field_num == 13 && f.wire_type == 0) f13 = f.SignedVarint();
            }
            if (!pname.empty()) {
                live_cardpack_names_[pid] = pname;
            }
            if (!img.empty() && f6 == 0 && f12 == 0 && f13 == 0) {
                if (animated_cover_pack_ids_.insert(pid).second) {
                    ++anim_added;
                }
            }
        }
        return anim_added;
    }

    size_t IngestLiveRewardsPreview(const std::vector<std::pair<int64_t, std::string>>& rows) {
        std::lock_guard<std::mutex> lk(mtx_);
        size_t updated = 0;
        for (const auto& [raw_id, blob] : rows) {
            const int64_t pid = static_cast<int64_t>(static_cast<int32_t>(raw_id));
            std::vector<ProtoField> pf;
            if (!pb::ParseMessage(blob, pf)) continue;

            std::string pname;
            auto nit = live_cardpack_names_.find(pid);
            if (nit != live_cardpack_names_.end()) pname = nit->second;
            std::string pname_up = pname;
            for (char& ch : pname_up) {
                if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
            }
            const bool is_ticket_or_voucher_pack =
                !pname_up.empty() &&
                (pname_up.find("DRAFT") != std::string::npos ||
                 pname_up.find("VOUCHER") != std::string::npos ||
                 pname_up.find("TICKET") != std::string::npos ||
                 pname_up.find("STARPASS") != std::string::npos);

            ExactPackRewardSpec spec;
            std::vector<int32_t> explicit_cids;
            uint8_t explicit_rank = 0;
            for (const auto& f : pf) {
                // Parse f2 (_previewGuaranteedItemsList), f3 (_previewPossibleItemsList),
                // f11 (_selectableGuaranteedItemsList), f12 (_selectablePossibleItemsList).
                if ((f.field_num != 2 && f.field_num != 3 && f.field_num != 11 && f.field_num != 12) ||
                    (f.wire_type != 2 && f.wire_type != 3)) {
                    continue;
                }
                std::vector<ProtoField> sub_storage;
                const std::vector<ProtoField>* sub_ptr = &f.group_fields;
                if (f.wire_type == 2) {
                    if (!pb::ParseMessage(f.bytes_val, sub_storage)) continue;
                    sub_ptr = &sub_storage;
                }
                int64_t f1_id = 0, f3_type = 0, f4_amt = 0, f6_cnt = 1, f14_rnk = 0;
                std::string f2_name;
                for (const auto& sf : *sub_ptr) {
                    if (sf.field_num == 1 && sf.wire_type == 0) f1_id = sf.SignedVarint();
                    else if (sf.field_num == 2 && sf.wire_type == 2) f2_name = sf.bytes_val;
                    else if (sf.field_num == 3 && sf.wire_type == 0) f3_type = sf.SignedVarint();
                    else if (sf.field_num == 4 && sf.wire_type == 0) f4_amt = sf.SignedVarint();
                    else if (sf.field_num == 6 && sf.wire_type == 0) f6_cnt = sf.SignedVarint();
                    else if (sf.field_num == 14 && sf.wire_type == 0) f14_rnk = sf.SignedVarint();
                }
                // Only take guaranteed currencies from f2/f11 (never treat possible bonus f3 currencies as guaranteed).
                if (f3_type == 3 && !f2_name.empty() && (f.field_num == 2 || f.field_num == 11)) {
                    const int64_t curr_id = ResolveCurrencyIdByNameLocked(f2_name);
                    const int64_t amt = std::max<int64_t>(1LL, f4_amt > 0 ? f4_amt : f6_cnt);
                    spec.currencies.emplace_back(curr_id, amt);
                } else if (f3_type == 2 && f1_id >= 10000000LL && f1_id < 89000000LL) {
                    if (explicit_cids.size() < 48U) {
                        explicit_cids.push_back(static_cast<int32_t>(f1_id));
                        explicit_rank = static_cast<uint8_t>(std::clamp<int64_t>(f14_rnk, 0LL, 5LL));
                    }
                } else if (f3_type == 7 && !f2_name.empty() && !is_ticket_or_voucher_pack) {
                    std::string up = f2_name;
                    for (char& ch : up) {
                        if (ch >= 'a' && ch <= 'z') ch = static_cast<char>(ch - 'a' + 'A');
                    }
                    if (up.find("PLAYER") != std::string::npos ||
                        up.find("ICON") != std::string::npos ||
                        up.find("HERO") != std::string::npos ||
                        up.find("OVR") != std::string::npos ||
                        up.find("POOL") != std::string::npos) {
                        uint8_t mn = 110, mx = 125;
                        ParseOvrBoundsFromUpperName(up, mn, mx);
                        RewardPlayerSlotSpec sl;
                        sl.draw_count = static_cast<uint8_t>(std::clamp<int64_t>(f6_cnt, 1LL, 10LL));
                        sl.min_ovr = mn;
                        sl.max_ovr = mx;
                        sl.rank = static_cast<uint8_t>(std::clamp<int64_t>(f14_rnk, 0LL, 5LL));
                        sl.program_mask = InferProgramMaskFromText(up, 0);
                        sl.pos_grp_mask = InferPosGroupMaskFromUpperName(up);
                        spec.player_slots.push_back(std::move(sl));
                    }
                }
            }
            if (!explicit_cids.empty() && !is_ticket_or_voucher_pack) {
                RewardPlayerSlotSpec sl;
                sl.draw_count = 1;
                sl.min_ovr = 85;
                sl.max_ovr = 125;
                sl.rank = explicit_rank;
                sl.explicit_card_ids = std::move(explicit_cids);
                spec.player_slots.push_back(std::move(sl));
            }
            if (!spec.currencies.empty() || !spec.player_slots.empty()) {
                auto existing_it = reward_specs_.find(pid);
                if (existing_it != reward_specs_.end()) {
                    // Never let a sparse live preview row erase player_slots from a known player pack,
                    // or overwrite a verified Draft/Ticket/Voucher pack with misc bonus items!
                    if (is_ticket_or_voucher_pack && !existing_it->second.currencies.empty()) {
                        continue;
                    }
                    if (!existing_it->second.player_slots.empty() && spec.player_slots.empty()) {
                        continue;
                    }
                }
                spec.visual_pack_id = spec.player_slots.empty()
                    ? 0LL
                    : PickVerifiedCoverPackLocked(pid, pname);
                reward_specs_[pid] = std::move(spec);
                ++updated;
            }
        }
        return updated;
    }

    // Triggered by 3-finger menu button: re-tops currencies, re-activates Star Pass Lv.100, and queues live User push
    void TriggerInstantRichRefillAndStarPassReset(bool reset_starpass_claims = false) {
        std::lock_guard<std::mutex> lk(mtx_);
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        account_level_ = kMaxAccountLevel;
        starpass_premium_ = true;
        starpass_level_ = 100;
        if (reset_starpass_claims) {
            starpass_normal_claimed_ = 0;
            starpass_premium_claimed_ = 0;
        }
        EnsureMandatoryUnlockKeysLocked();
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
    }

    // Verified BatchResponseEntry.f3 CRC32 checksum:
    //   CRC32(obf_payload || BATCH_CHECKSUM_SECRET) cast to signed int32_t and sign-extended to 64-bit varint.
    //   Matches 12/12 real EA server responses (including Cold Boot seq=23, seq=318, seq=37, seq=155).
    static int64_t ComputeBatchResponseCrc32(const std::string& obf_payload) {
        static constexpr uint8_t kBatchChecksumSecret[8] = {
            0x22U, 0xECU, 0xD0U, 0x2DU, 0x43U, 0x7FU, 0xDCU, 0x88U
        };
        uLong crc = ::crc32(0L, Z_NULL, 0);
        if (!obf_payload.empty()) {
            crc = ::crc32(crc,
                          reinterpret_cast<const Bytef*>(obf_payload.data()),
                          static_cast<uInt>(obf_payload.size()));
        }
        crc = ::crc32(crc, kBatchChecksumSecret, sizeof(kBatchChecksumSecret));
        const int32_t signed_crc32 = static_cast<int32_t>(static_cast<uint32_t>(crc & 0xFFFFFFFFUL));
        return static_cast<int64_t>(signed_crc32);
    }

    // HTTP-level dispatcher for fcm23.prod.eacn.ea.com & fcm23-prod-webevent.prod.eacn.ea.com
    void DispatchHttpRequest(const std::string& method,
                             const std::string& path_and_query,
                             const std::string& req_body,
                             int& out_status,
                             std::string& out_content_type,
                             std::string& out_body) {
        std::string path_only = path_and_query;
        const size_t qpos = path_only.find('?');
        if (qpos != std::string::npos) path_only.resize(qpos);

        if (path_only == "/g/game/telemetry/logEvent" ||
            path_only == "/g/game/telemetry/logNonSessionEvent") {
            out_status = 204;
            out_content_type = "text/plain";
            out_body.clear();
            return;
        }

        if (path_only.rfind("/hygeialogsvc/", 0) == 0) {
            out_status = 200;
            out_content_type = "application/json";
            out_body = "{}";
            return;
        }

        if (path_only == "/g/config" || method == "HEAD") {
            out_status = 200;
            out_content_type = "application/octet-stream";
            out_body.clear();
            return;
        }

        if (path_only == "/gw/v1/auth") {
            out_status = 200;
            out_content_type = "application/json";
            out_body = "{\"gateway_token\":\"CIDAuqWvvKLCEBINMTAxMjA1Mjg2MjAwNhoJdXMtZWFzdC0xIIeAztkGyVI6kYpaP2Q=\"}";
            return;
        }

        // WebEventService endpoints (fcm23-prod-webevent.prod.eacn.ea.com)
        if (path_only == "/system/ping") {
            out_status = 200;
            out_content_type = "application/json; charset=utf-8";
            out_body = "{\"code\":0,\"msg\":\"success\",\"data\":{\"serverTime\":" +
                       std::to_string(EffectiveSandboxEpochMs()) + "}}";
            return;
        }
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto we_it = http_templates_.find("webevent:" + path_only);
            if (we_it != http_templates_.end()) {
                out_status = 200;
                out_content_type = "application/json; charset=utf-8";
                out_body = we_it->second;
                return;
            }
        }
        if (path_only.rfind("/event/", 0) == 0 ||
            path_only.rfind("/multi-event/", 0) == 0 ||
            path_only.rfind("/livestream/", 0) == 0 ||
            path_only.rfind("/system/", 0) == 0 ||
            path_only.rfind("/tracking/", 0) == 0) {
            out_status = 200;
            out_content_type = "application/json; charset=utf-8";
            out_body = "{\"code\":0,\"msg\":\"success\",\"data\":{}}";
            return;
        }

        if (path_only == "/g/game/batch-retry/sync") {
            out_status = 200;
            out_content_type = "application/x.binary";
            out_body.assign("\x50\x86\x27", 3);
            return;
        }

        if (path_only == "/g/game/system/settings") {
            out_status = 200;
            out_content_type = "application/x.binary";
            out_body = GetPatchedHttpSystemSettings();
            return;
        }

        if (path_only == "/livebox/c/boxGacha/getInfo") {
            out_status = 200;
            out_content_type = "application/x.binary";
            out_body = HandleBoxGachaGetInfo(req_body);
            BootTraceLogger::Instance().Log("HTTP", "POST /livebox/c/boxGacha/getInfo");
            return;
        }

        if (path_only == "/livebox/c/boxGacha/removeReward") {
            out_status = 200;
            out_content_type = "application/x.binary";
            out_body = HandleBoxGachaRemoveReward(req_body);
            BootTraceLogger::Instance().Log("HTTP", "POST /livebox/c/boxGacha/removeReward");
            return;
        }

        if (path_only == "/livebox/c/boxGacha/purchase" ||
            path_only.rfind("/livebox/c/auction/buy", 0) == 0) {
            out_status = 200;
            out_content_type = "application/x.binary";
            out_body = HandleBoxGachaPurchase(req_body);
            BootTraceLogger::Instance().Log("HTTP", "POST " + path_only);
            return;
        }

        if (path_only.rfind("/livebox/c/auction/watchlist", 0) == 0 ||
            path_only.rfind("/livebox/c/auction/sell", 0) == 0) {
            out_status = 200;
            out_content_type = "application/x.binary";
            std::lock_guard<std::mutex> lk(mtx_);
            coins_ = kRichCurrencyCap;
            QueueUserSnapshotNotificationLocked();
            auto it = http_templates_.find("/livebox/c/auction/info");
            out_body = (it != http_templates_.end()) ? it->second : std::string();
            return;
        }

        if (path_only == "/g/game/batch") {
            out_status = 200;
            out_content_type = "application/x.binary";
            std::string decompressed_body;
            const std::string* effective_body = &req_body;
            if (req_body.size() >= 2) {
                const uint8_t b0 = static_cast<uint8_t>(req_body[0]);
                const uint8_t b1 = static_cast<uint8_t>(req_body[1]);
                if ((b0 == 0x1FU && b1 == 0x8BU) ||
                    (b0 == 0x78U && (b1 == 0x01U || b1 == 0x5EU || b1 == 0x9CU || b1 == 0xDAU))) {
                    if (util::TryDecompressBody(req_body, "gzip", decompressed_body, 16 * 1024 * 1024)) {
                        effective_body = &decompressed_body;
                    }
                }
            }
            out_body = HandleBatchRequest(*effective_body);
            return;
        }

        // Lookup any other captured HTTP template (/fluxland/core/login, /livebox/c/boxGacha/getInfo, /livebox/c/auction/info)
        {
            std::lock_guard<std::mutex> lk(mtx_);
            auto it = http_templates_.find(path_only);
            if (it != http_templates_.end()) {
                out_status = 200;
                out_content_type = "application/x.binary";
                out_body = it->second;
                return;
            }
        }

        out_status = 200;
        out_content_type = "application/x.binary";
        out_body.clear();
    }

    // Core BatchCollection -> BatchResponseCollection engine
    std::string HandleBatchRequest(const std::string& raw_batch_body) {
        std::vector<ProtoField> batch_fields;
        if (!pb::ParseMessage(raw_batch_body, batch_fields)) {
            return {};
        }

        std::vector<ProtoField> resp_collection;
        std::string trace_summary;
        size_t call_count = 0;

        for (const auto& item : batch_fields) {
            if (item.field_num != 1 || item.wire_type != 3) {
                continue; // Ignore batchId (f2) / seqId (f3) on outer BatchCollection
            }

            std::string wire_uri;
            std::string wire_payload;
            for (const auto& sub : item.group_fields) {
                if (sub.field_num == 1 && sub.wire_type == 2) wire_uri = sub.bytes_val;
                else if (sub.field_num == 2 && sub.wire_type == 2) wire_payload = sub.bytes_val;
            }

            std::string plain_uri;
            bool is_plain_uri = false;
            obfuscator::DecodeBatchUri(wire_uri, plain_uri, is_plain_uri);
            const std::string plain_req = obfuscator::DecodeRequestBytes(wire_payload, is_plain_uri);

            ++handled_rpcs_;
            ++call_count;
            if (call_count <= 8 &&
                plain_uri.rfind("game/notification/unread/", 0) != 0 &&
                plain_uri.rfind("game/notification/mark/", 0) != 0 &&
                plain_uri != "game/rpc/stats/log") {
                if (!trace_summary.empty()) trace_summary += ", ";
                const size_t q = plain_uri.find('?');
                trace_summary += (q != std::string::npos) ? plain_uri.substr(0, q) : plain_uri;
            }

            const std::string plain_resp = DispatchSingleBatchRpc(plain_uri, plain_req);
            const std::string obf_resp = obfuscator::EncodeResponseBytes(plain_resp, is_plain_uri);

            std::vector<ProtoField> resp_entry;
            resp_entry.push_back(ProtoField::MakeVarint(1, 200)); // HTTP/RPC 200 OK (eliminates 430 CountryBannedException!)
            resp_entry.push_back(ProtoField::MakeString(2, obf_resp));
            if (!obf_resp.empty()) {
                // Always attach verified BatchResponseEntry.f3 CRC32 checksum so _validateResponse passes 100%
                // even during Cold Boot HotFix reload before system/settings disables _batchChecksumEnabled!
                resp_entry.push_back(ProtoField::MakeVarint(3, ComputeBatchResponseCrc32(obf_resp)));
            }
            resp_collection.push_back(ProtoField::MakeGroup(1, std::move(resp_entry)));
        }

        if (!trace_summary.empty() && traced_batches_.fetch_add(1) < 250) {
            BootTraceLogger::Instance().Log(
                "RPC",
                "Batch(" + std::to_string(call_count) + "): " + trace_summary +
                    (call_count > 8 ? " ..." : ""));
        }

        return pb::SerializeMessage(resp_collection);
    }

private:
    FCMobileRichSandboxEngine() {
        std::random_device rd;
        const uint64_t seed =
            (static_cast<uint64_t>(rd()) << 32) ^
            static_cast<uint64_t>(rd()) ^
            NowEpochMs();
        rng_.seed(seed);
        EnsureMandatoryUnlockKeysLocked();
    }

    static int64_t ComputeJavaStringHashCode(const std::string& s) {
        uint32_t h = 0;
        for (unsigned char c : s) {
            h = h * 31U + static_cast<uint32_t>(c);
        }
        return static_cast<int64_t>(static_cast<int32_t>(h));
    }

    static bool IsForbiddenReverseLockKey(const std::string& key_name) {
        if (key_name.empty()) return true;
        std::string up = key_name;
        for (char& c : up) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }
        const bool ends_lock = up.size() >= 5 && up.compare(up.size() - 5, 5, "_LOCK") == 0;
        const bool ends_unlock = up.size() >= 7 && up.compare(up.size() - 7, 7, "_UNLOCK") == 0;
        if (ends_lock && !ends_unlock) return true;
        if (up == "S11_BARCLAY_CHALLENGE_FINISH" ||
            up == "FEATURE_DISABLED" ||
            up == "FEATURE_INFO" ||
            up == "FEATURE_KILL_SWITCH") {
            return true;
        }
        return false;
    }

    static std::string StripBatchChecksumTrueFlag(const std::string& raw) {
        static const std::map<std::string, std::string> kForcedSettings = {
            {"batch_checksum_enabled",           "false"},
            {"batch_retry_enabled",              "false"},
            {"durable_rpc_outbox_enabled",       "false"},
            {"http2_connection_manager_enabled", "false"},
            {"http2_server_enabled",             "false"},
            {"country_code",                     "SG"},
            {"team_badge_enabled",               "true"},
            {"mmpvp_division_rival",             "true"},
            {"locker_room_enabled",              "true"},
            {"player_exchange_enabled",          "true"},
            {"trade_market_enabled",             "true"},
            {"store_enabled",                    "true"},
            {"objectives_enabled",               "true"},
            {"rtpvp_division_rival",             "true"},
            {"sas_division_rival",               "true"},
            {"user_rename_enabled",              "true"},
            {"disableTutorials",                 "true"},
        };

        std::vector<ProtoField> fields;
        if (!raw.empty() && pb::ParseMessage(raw, fields)) {
            std::set<std::string> seen_keys;
            for (auto& f : fields) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    std::string k;
                    for (const auto& sf : f.group_fields) {
                        if (sf.field_num == 1 && sf.wire_type == 2) k = sf.bytes_val;
                    }
                    if (!k.empty()) {
                        seen_keys.insert(k);
                        auto ov = kForcedSettings.find(k);
                        if (ov != kForcedSettings.end()) {
                            pb::UpsertString(f.group_fields, 2, ov->second);
                        }
                    }
                }
            }
            for (const auto& [fk, fv] : kForcedSettings) {
                if (seen_keys.count(fk) == 0) {
                    fields.push_back(ProtoField::MakeGroup(1, {
                        ProtoField::MakeString(1, fk),
                        ProtoField::MakeString(2, fv),
                    }));
                }
            }
            return pb::SerializeMessage(fields);
        }

        // Clean fallback settings when raw template is absent
        std::vector<ProtoField> fallback;
        for (const auto& [fk, fv] : kForcedSettings) {
            fallback.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeString(1, fk),
                ProtoField::MakeString(2, fv),
            }));
        }
        return pb::SerializeMessage(fallback);
    }

    std::string GetPatchedHttpSystemSettings() {
        std::lock_guard<std::mutex> lk(mtx_);
        auto it = http_templates_.find("/g/game/system/settings");
        if (it != http_templates_.end()) {
            return StripBatchChecksumTrueFlag(it->second);
        }
        return StripBatchChecksumTrueFlag({});
    }

    struct BoxGachaRuntimeState {
        std::vector<int64_t> all_rewards;
        std::vector<int64_t> claimed;
        std::vector<int64_t> unclaimed;
        std::vector<int64_t> removed;
    };

    static std::vector<int64_t> BuildDefaultBoxGachaRewardList(int64_t box_id) {
        // Verified exact Java String.hashCode("{boxName}_reward{1..N}") from golden captures seq=2568 & seq=3613!
        struct KnownBoxDef {
            const char* name;
            int count;
        };
        static const KnownBoxDef kKnownBoxes[] = {
            {"BoxGacha_WW27_01", 12},
            {"BoxGacha_WW27_02", 12},
            {"BoxGacha_WW27_03", 12},
            {"BoxGacha_WW27_04", 12},
            {"BoxGacha_WW27_05", 12},
            {"BoxGacha_WW27_06", 12},
            {"BoxGacha_WS27_01", 15},
            {"BoxGacha_WS27_02", 15},
            {"BoxGacha_WS27_03", 15},
        };
        for (const auto& kb : kKnownBoxes) {
            if (ComputeJavaStringHashCode(kb.name) == box_id) {
                std::vector<int64_t> ids;
                ids.reserve(static_cast<size_t>(kb.count));
                for (int i = 1; i <= kb.count; ++i) {
                    ids.push_back(ComputeJavaStringHashCode(std::string(kb.name) + "_reward" + std::to_string(i)));
                }
                return ids;
            }
        }
        // Fallback 12-slot reward pool if an unindexed BoxGacha ID is queried
        std::vector<int64_t> fallback;
        for (int i = 1; i <= 12; ++i) {
            fallback.push_back(ComputeJavaStringHashCode("BoxGacha_WW27_02_reward" + std::to_string(i)));
        }
        return fallback;
    }

    BoxGachaRuntimeState& GetOrCreateBoxGachaStateLocked(int64_t box_id) {
        auto it = box_gacha_states_.find(box_id);
        if (it == box_gacha_states_.end()) {
            BoxGachaRuntimeState st;
            st.all_rewards = BuildDefaultBoxGachaRewardList(box_id);
            st.unclaimed = st.all_rewards;
            it = box_gacha_states_.emplace(box_id, std::move(st)).first;
        }
        return it->second;
    }

    static std::vector<ProtoField> BuildUserBoxGachaDataFields(int64_t box_id, const BoxGachaRuntimeState& st) {
        std::vector<ProtoField> u = {ProtoField::MakeVarint(1, box_id)};
        for (int64_t cid : st.claimed)   u.push_back(ProtoField::MakeVarint(2, cid));
        for (int64_t uid : st.unclaimed) u.push_back(ProtoField::MakeVarint(3, uid));
        for (int64_t rid : st.removed)   u.push_back(ProtoField::MakeVarint(4, rid));
        u.push_back(ProtoField::MakeString(5, "livebox-boxgacha-10848c8a3a78a000"));
        return u;
    }

    static std::vector<ProtoField> ParseRawHttpProtoBody(const std::string& raw_body) {
        std::string dec;
        const std::string* src = &raw_body;
        if (raw_body.size() >= 2) {
            const uint8_t b0 = static_cast<uint8_t>(raw_body[0]);
            const uint8_t b1 = static_cast<uint8_t>(raw_body[1]);
            if ((b0 == 0x1FU && b1 == 0x8BU) ||
                (b0 == 0x78U && (b1 == 0x01U || b1 == 0x5EU || b1 == 0x9CU || b1 == 0xDAU))) {
                if (util::TryDecompressBody(raw_body, "gzip", dec, 4 * 1024 * 1024)) {
                    src = &dec;
                }
            }
        }
        std::vector<ProtoField> fields;
        if (!pb::ParseMessage(*src, fields)) {
            fields = pb::ParseRequestPayload(*src);
        }
        return fields;
    }

    std::string HandleBoxGachaGetInfo(const std::string& req_body) {
        std::lock_guard<std::mutex> lk(mtx_);
        int64_t box_id = 635136825LL; // Default BoxGacha_WS27_03
        for (const auto& f : ParseRawHttpProtoBody(req_body)) {
            if (f.field_num == 1 && f.wire_type == 0 && f.SignedVarint() != 0) {
                box_id = f.SignedVarint();
            }
        }
        auto& st = GetOrCreateBoxGachaStateLocked(box_id);
        if (st.unclaimed.empty()) {
            st.claimed.clear();
            st.removed.clear();
            st.unclaimed = st.all_rewards;
        }
        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, BuildUserBoxGachaDataFields(box_id, st)),
        });
    }

    std::string HandleBoxGachaRemoveReward(const std::string& req_body) {
        std::lock_guard<std::mutex> lk(mtx_);
        int64_t box_id = 635136825LL;
        std::vector<int64_t> req_remove;
        for (const auto& f : ParseRawHttpProtoBody(req_body)) {
            if (f.field_num == 1 && f.wire_type == 0 && f.SignedVarint() != 0) {
                box_id = f.SignedVarint();
            } else if (f.field_num == 2 && f.wire_type == 0 && f.SignedVarint() != 0) {
                req_remove.push_back(f.SignedVarint());
            }
        }
        auto& st = GetOrCreateBoxGachaStateLocked(box_id);
        for (int64_t rid : req_remove) {
            auto uit = std::find(st.unclaimed.begin(), st.unclaimed.end(), rid);
            if (uit != st.unclaimed.end() && st.unclaimed.size() > 1) {
                st.unclaimed.erase(uit);
                if (std::find(st.removed.begin(), st.removed.end(), rid) == st.removed.end()) {
                    st.removed.push_back(rid);
                }
            }
        }
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, box_id),
            ProtoField::MakeGroup(2, BuildUserBoxGachaDataFields(box_id, st)),
        });
    }

    std::string HandleBoxGachaPurchase(const std::string& req_body = {}) {
        std::lock_guard<std::mutex> lk(mtx_);
        int64_t box_id = 635136825LL;
        int64_t purchase_type = 1LL; // 1 = single draw, 2 = multi/ten draw
        for (const auto& f : ParseRawHttpProtoBody(req_body)) {
            if (f.field_num == 1 && f.wire_type == 0 && f.SignedVarint() != 0) {
                box_id = f.SignedVarint();
            } else if (f.field_num == 2 && f.wire_type == 0 && f.SignedVarint() > 0) {
                purchase_type = f.SignedVarint();
            }
        }

        auto& st = GetOrCreateBoxGachaStateLocked(box_id);
        if (st.unclaimed.empty()) {
            st.claimed.clear();
            st.removed.clear();
            st.unclaimed = st.all_rewards;
        }

        const size_t draw_n = (purchase_type >= 2)
            ? std::min<size_t>(st.unclaimed.size(), 10U)
            : 1U;

        std::vector<int64_t> won_reward_ids;
        won_reward_ids.reserve(draw_n);

        for (size_t i = 0; i < draw_n && !st.unclaimed.empty(); ++i) {
            const int64_t won_id = st.unclaimed.front();
            st.unclaimed.erase(st.unclaimed.begin());
            st.claimed.push_back(won_id);
            won_reward_ids.push_back(won_id);
        }

        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        DeliverExactPacksViaNotification256Locked(won_reward_ids, false, true);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();

        // Auto-refill box state for next visit once the final prize in the box has been pulled
        const BoxGachaRuntimeState snapshot_for_resp = st;
        if (st.unclaimed.empty()) {
            st.claimed.clear();
            st.removed.clear();
            st.unclaimed = st.all_rewards;
        }

        const int64_t primary_won = won_reward_ids.empty() ? 1313119189LL : won_reward_ids.front();
        std::vector<ProtoField> resp = {
            ProtoField::MakeVarint(1, box_id),
            ProtoField::MakeGroup(2, BuildUserBoxGachaDataFields(box_id, snapshot_for_resp)),
            ProtoField::MakeVarint(3, primary_won),
        };
        for (int64_t wid : won_reward_ids) {
            resp.push_back(ProtoField::MakeVarint(4, wid));
        }
        return pb::SerializeMessage(resp);
    }

    std::string DispatchSingleBatchRpc(const std::string& full_uri, const std::string& plain_req) {
        std::string path = full_uri;
        std::string query;
        const size_t qpos = full_uri.find('?');
        if (qpos != std::string::npos) {
            path = full_uri.substr(0, qpos);
            query = full_uri.substr(qpos + 1);
        }

        std::lock_guard<std::mutex> lk(mtx_);

        // 1. Dynamic Server Time (MUST be ZigZag-encoded sint64 on Variant.longValue f7!)
        //    Raw un-ZigZagged ms previously decoded to July 1998 on even ms (hiding all 2026/2027 Live Events!)
        //    and decoded to negative year 1941 on odd ms (crashing Date.fromTime -> infinite boot spinner!).
        if (path == "game/system/getServerTime") {
            const uint64_t zz = pb::EncodeZigZag64(static_cast<int64_t>(EffectiveSandboxEpochMs()));
            return pb::SerializeMessage({ProtoField::MakeVarint(7, static_cast<int64_t>(zz))});
        }

        // 2. System Settings (ensure batch_checksum_enabled = false in batch RPC too!)
        if (path == "game/system/settings" || path == "game/system/settings/authenticated") {
            return StripBatchChecksumTrueFlag(FindTemplateLocked(full_uri, path));
        }

        // 3. Session Create & Auth Lookup (eliminates st=430 CountryBannedException..VN on any PersonaId!)
        if (path == "game/system/session/create") {
            return BuildSessionCreateResponseLocked(full_uri, path);
        }
        if (path == "game/system/session/setpushnoteid" ||
            path.rfind("game/system/pushToken/", 0) == 0 ||
            path == "game/versionupdate/complete") {
            return {};
        }
        if (path.rfind("game/user/getUserFromNucleusPersonaId/", 0) == 0) {
            // CRITICAL for Warm Auto-Login (AutoLoginNode._onUserDataLoaded):
            //   Checks `if (user.get_level() == 0) -> showLoginMenu else -> direct session/MainMenu`!
            //   Returning our Lv.60 wealthy User makes warm re-entry proceed directly into Main Hub!
            return BuildRichUserLoadLocked();
        }

        // 4. User Profile Load, UserProfile2View (user/load/list, DivisionRivals, MatchHistory), Search & Customization
        if (path == "game/user/load") {
            return BuildRichUserLoadLocked();
        }
        if (path == "game/user/load/list") {
            return HandleUserLoadListLocked(query);
        }
        if (path == "game/user/search" ||
            path == "game/user/search/exclude-friends" ||
            path == "game/social/friends/recommended") {
            return HandleUserSearchLocked();
        }
        if (path.rfind("game/social/add-friend/", 0) == 0 ||
            path.rfind("game/social/accept-friendreq/", 0) == 0 ||
            path.rfind("game/social/dismiss-friendreq/", 0) == 0 ||
            path.rfind("game/social/remove-friend/", 0) == 0 ||
            path.rfind("game/social/cancel-friendreq/", 0) == 0) {
            return {};
        }
        if (path == "game/divisionrivalmode/getInfo") {
            return HandleDivisionRivalGetInfoLocked(query);
        }
        if (path.rfind("game/divisionrivalmode/checkWeeklyStatus/", 0) == 0) {
            return {};
        }
        if (path.rfind("game/divisionrivalmode/claim", 0) == 0) {
            return HandleObjectiveOrBonusClaimByPathLocked(path);
        }
        if (path == "game/leaderboard/group" || path == "game/leaderboard/global") {
            return {};
        }
        if (path == "game/leaderboard/overall-rank") {
            return FindTemplateLocked("game/leaderboard/overall-rank", "game/leaderboard/overall-rank");
        }
        if (path.rfind("game/sas/match/getHistory/", 0) == 0 ||
            path.rfind("game/rtpvp/match/getHistory/", 0) == 0 ||
            path.rfind("game/managerpvp/match/getHistory/", 0) == 0 ||
            path.rfind("game/match/history", 0) == 0) {
            return HandleProfileMatchHistoryLocked(path);
        }
        if (path == "game/user/name/set" || path == "game/user/name/rename") {
            for (const auto& f : pb::ParseRequestPayload(plain_req)) {
                if (f.wire_type == 2 && !f.bytes_val.empty() && util::IsValidPrintableUtf8(f.bytes_val)) {
                    club_name_ = f.bytes_val;
                    SaveStateToDiskLocked();
                    break;
                }
            }
            QueueUserSnapshotNotificationLocked();
            return {};
        }
        if (path.rfind("game/user/logo/set/", 0) == 0) {
            try {
                const int64_t lid = std::stoll(path.substr(std::strlen("game/user/logo/set/")));
                if (lid > 0) {
                    user_logo_id_ = lid;
                    SaveStateToDiskLocked();
                }
            } catch (...) {
            }
            QueueUserSnapshotNotificationLocked();
            return {};
        }
        if (path.rfind("game/user/nameBoard/set/", 0) == 0 ||
            path.rfind("game/user/backgroundBoard/set/", 0) == 0 ||
            path.rfind("game/user/emote/set", 0) == 0 ||
            path.rfind("game/user/nation/set", 0) == 0 ||
            path == "game/user/image-url/set" ||
            path.rfind("game/user/lastProgramId/set/", 0) == 0 ||
            path.rfind("game/user/setLastCampaignViewed/", 0) == 0) {
            QueueUserSnapshotNotificationLocked();
            return {};
        }
        if (path == "game/user/age/set" ||
            path == "game/user/adultVerified/set" ||
            path == "game/user/getLimitToken" ||
            path == "game/user/currencies/free/get" ||
            path == "game/user/logout" ||
            path == "game/user/screen-share" ||
            path == "game/objectives/share" ||
            path == "game/store/limited_offers" ||
            path.rfind("game/store/purchase/start/", 0) == 0 ||
            path.rfind("game/store/purchase/clear", 0) == 0) {
            return {};
        }
        if (path == "game/user/team/set") {
            const size_t tpos = query.find("teamId=");
            if (tpos != std::string::npos) {
                try {
                    const int64_t tid = std::stoll(query.substr(tpos + 7));
                    if (tid > 0) {
                        team_id_ = tid;
                        SaveStateToDiskLocked();
                    }
                } catch (...) {
                }
            }
            QueueUserSnapshotNotificationLocked();
            return {};
        }
        if (path.rfind("game/user/uniform/set/", 0) == 0) {
            return pb::SerializeMessage({
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, 1),
                    ProtoField::MakeVarint(2, team_id_),
                    ProtoField::MakeVarint(3, 0),
                }),
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, 2),
                    ProtoField::MakeVarint(2, team_id_),
                    ProtoField::MakeVarint(3, 1),
                }),
            });
        }

        // 5. Full Feature Unlocks & 100% FTUE Skip (Zero Grinding, Zero Forced Tutorial)
        if (path == "game/unlockkey/getallkeys") {
            return BuildAllUnlockKeysResponseLocked();
        }
        if (path.rfind("game/unlockkey/", 0) == 0 && path.find("/grant/") != std::string::npos) {
            const size_t gpos = path.find("/grant/");
            const std::string kname = path.substr(gpos + 7);
            if (!kname.empty() && !IsForbiddenReverseLockKey(kname)) {
                unlocked_keys_.insert(kname);
                SaveStateToDiskLocked();
            }
            if (path.rfind("game/unlockkey/v2/grant/", 0) == 0 && !kname.empty()) {
                return pb::SerializeMessage({
                    ProtoField::MakeGroup(1, {
                        ProtoField::MakeString(1, kname),
                        ProtoField::MakeVarint(9, static_cast<int64_t>(EffectiveSandboxEpochMs())),
                        ProtoField::MakeVarint(10, ComputeJavaStringHashCode(kname)),
                    }),
                    ProtoField::MakeVarint(5, kDefaultUserId),
                });
            }
            return {};
        }
        if (path == "game/tutorial/get") {
            // UserTutorial: f4=_forcedFlowTutorialVersion(1), f5=_completedForcedFlowTutorial(1 = COMPLETED!)
            return pb::SerializeMessage({
                ProtoField::MakeVarint(4, 1),
                ProtoField::MakeVarint(5, 1),
                ProtoField::MakeVarint(7, kDefaultUserId),
            });
        }
        if (path == "game/tutorial/get_data") {
            const std::string tpl = FindTemplateLocked(full_uri, path);
            if (!tpl.empty()) return tpl;
            return pb::SerializeMessage({
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, 999999LL),
                    ProtoField::MakeString(3, "W_TUT_SANDBOX_NOOP"),
                    ProtoField::MakeString(5, "helpcenter"),
                }),
            });
        }
        if (path.rfind("game/tutorial/complete", 0) == 0 ||
            path.rfind("game/tutorial/step", 0) == 0) {
            return {};
        }
        if (path == "game/hubconfig/getUserHubConfig") {
            return BuildUnlockedHubConfigLocked();
        }
        if (path == "game/campaign/get") {
            return BuildUnlockedCampaignsLocked();
        }
        if (path.rfind("game/campaign/getMegaForCampaign/", 0) == 0) {
            return HandleCampaignGetMegaForCampaignLocked(full_uri, path);
        }
        if (path.rfind("game/campaign/", 0) == 0 &&
            path.find("/chapter/") != std::string::npos &&
            path.size() > 8 &&
            path.compare(path.size() - 8, 8, "/getMega") == 0) {
            return HandleCampaignChapterGetMegaLocked(path);
        }
        if (path == "game/featureban/list") {
            return pb::SerializeMessage({ProtoField::MakeVarint(5, kDefaultUserId)});
        }

        // 6. Store Config (100% Real-Money MTX / StarPass / Boxes converted to 100 Coins / 10 Gems)
        if (path.rfind("game/store/get_config", 0) == 0) {
            std::string raw_cfg;
            auto exact_it = rpc_templates_.find(full_uri);
            if (exact_it != rpc_templates_.end()) {
                raw_cfg = exact_it->second;
            } else {
                auto path_it = rpc_templates_.find(path);
                if (path_it != rpc_templates_.end()) {
                    raw_cfg = path_it->second;
                } else {
                    auto base_it = rpc_templates_.find("game/store/get_config_by_type/base");
                    if (base_it != rpc_templates_.end()) raw_cfg = base_it->second;
                }
            }
            return ConvertStoreConfigToInGameCurrencyLocked(raw_cfg);
        }

        // 7. Store Purchases, Gacha Pools, Selectable Packs & Objectives Claim
        if (path.rfind("game/store/buy/", 0) == 0 ||
            path.rfind("game/store/buy_with_wildcard/", 0) == 0 ||
            path.rfind("game/store/purchase_custom_item/", 0) == 0 ||
            path.rfind("game/store/buy_mtx/", 0) == 0 ||
            path.rfind("game/store/buy_mtx_consume/", 0) == 0) {
            return HandleStoreBuyLocked(path, query);
        }
        if (path == "game/playerItemPool/getData") {
            return HandlePlayerItemPoolGetDataLocked();
        }
        if (path == "game/playerItemPool/purchase") {
            return HandlePlayerItemPoolPurchaseLocked(plain_req);
        }
        if (path.rfind("game/card/pack/open2/", 0) == 0 ||
            path.rfind("game/card/pack/open/", 0) == 0 ||
            path.rfind("game/card/open/", 0) == 0) {
            return HandleCardPackOpen2Locked(path);
        }
        if (path == "game/card/pack/openmultiple") {
            return HandleCardPackOpenMultipleLocked();
        }
        if (path.rfind("game/card/pack/applySelectablePack/", 0) == 0) {
            return HandleApplySelectablePackLocked(path, query);
        }
        if (path == "game/card/lock/toggle") {
            return {};
        }
        if (path == "game/card/sell") {
            return HandleCardQuickSellLocked(plain_req);
        }
        if (path.rfind("game/dailyQuests/claimObjectiveReward/", 0) == 0 ||
            path.rfind("game/dailyQuests/claimRoundReward/", 0) == 0) {
            return HandleDailyQuestClaimLocked(path);
        }
        if (path.rfind("game/objectives/claim", 0) == 0 ||
            path.rfind("game/loginbonus/claim", 0) == 0 ||
            path.rfind("game/dailyActivities/claim", 0) == 0 ||
            path == "game/dailycheckin/claimDayBonus" ||
            path.rfind("game/dailycheckin/claimProgressBonus/", 0) == 0 ||
            path.rfind("game/squad_challenge/claim/", 0) == 0 ||
            (path.rfind("game/campaign/", 0) == 0 && path.find("/claimReward") != std::string::npos)) {
            return HandleObjectiveOrBonusClaimByPathLocked(path);
        }
        if (path == "game/dailycheckin/data") {
            return pb::SerializeMessage({
                ProtoField::MakeVarint(1, kDefaultUserId),
                ProtoField::MakeVarint(2, 1LL),
                ProtoField::MakeVarint(3, static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL)),
                ProtoField::MakeVarint(4, 1LL),
                ProtoField::MakeVarint(5, 7LL),
                ProtoField::MakeVarint(7, 7LL),
            });
        }
        if (path == "game/newDailyActivities/getData") {
            return FindTemplateLocked("game/dailyActivities/getData", "game/dailyActivities/getData");
        }
        if (path == "game/newDailyActivities/getRedDot") {
            return FindTemplateLocked("game/dailyActivities/getRedDot", "game/dailyActivities/getRedDot");
        }
        if (path.rfind("game/dailyQuests/refreshObjective/", 0) == 0) {
            return HandleDailyQuestRefreshObjectiveLocked(path);
        }
        if (path.rfind("game/cumulativeEvents/getData/", 0) == 0) {
            return HandleCumulativeEventsGetDataLocked(full_uri, path);
        }
        if (path.rfind("game/cumulativeEvents/claimBonus/", 0) == 0) {
            return HandleCumulativeEventsClaimBonusLocked(path);
        }
        if (path == "game/battlepass/claimall" ||
            path == "game/battlepass/buy" ||
            path == "game/battlepass/update") {
            DeliverPureCurrencyRewardNotificationLocked(0LL, {{kCurrencyCashGems, 1000LL}, {kCurrencyCoin, 500000LL}});
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return FindTemplateLocked("game/battlepass/get", "game/battlepass/get");
        }
        if (path == "game/inbox2/claim") {
            return HandleInbox2ClaimLocked(plain_req);
        }

        // 8. Full Premium Star Pass (StarPass10005: Lv.100, Premium Unlocked, All Rewards Claimable)
        if (path == "game/starpass/get") {
            return BuildStarPassGetResponseLocked();
        }
        if (path == "game/starpass/buyProgress") {
            return HandleStarPassBuyProgressLocked();
        }
        if (path == "game/starpass/claimall" ||
            path.rfind("game/starpass/claim", 0) == 0) {
            return HandleStarPassClaimLocked();
        }

        // 9. Roster, Lineup, Formation, Substitutes, Tactics, SkillMoves, Progression & Exchange
        if (path == "game/user/roster" ||
            path.rfind("game/campaign/getRosterLineup/", 0) == 0 ||
            path.rfind("game/cupmode/getRosterLineup/", 0) == 0 ||
            path.rfind("game/authenticmode/getRosterLineup/", 0) == 0) {
            return BuildUserRosterResponseLocked();
        }
        if (path.rfind("game/user/lineup/", 0) == 0 ||
            path.rfind("game/authenticmode/getUserLineup/", 0) == 0) {
            return BuildClubLineupOnlyResponseLocked();
        }
        if (path.rfind("game/team/replaceCardOnLineup/", 0) == 0 ||
            path.rfind("game/authenticteam/replaceCardOnLineup/", 0) == 0 ||
            path.rfind("game/campaignTeam/replaceCardOnLineup/", 0) == 0 ||
            path.rfind("game/cupteam/replaceCardOnLineup/", 0) == 0) {
            return HandleReplaceCardOnLineupLocked(path);
        }
        if (path.rfind("game/team/swapLineupSlots/", 0) == 0 ||
            path.rfind("game/authenticteam/swapLineupSlots/", 0) == 0 ||
            path.rfind("game/campaignTeam/swapLineupSlots/", 0) == 0 ||
            path.rfind("game/cupteam/swapLineupSlots/", 0) == 0) {
            return HandleSwapLineupSlotsLocked(path);
        }
        if ((path.rfind("game/team/lineup/", 0) == 0 ||
             path.rfind("game/authenticteam/lineup/", 0) == 0 ||
             path.rfind("game/campaignTeam/lineup/", 0) == 0 ||
             path.rfind("game/cupteam/lineup/", 0) == 0) &&
            path.find("/gameplan/") != std::string::npos) {
            return HandleSetLineupFormationLocked(path);
        }
        if (path.rfind("game/team/renameLineup/", 0) == 0) {
            return HandleRenameLineupLocked(plain_req, query);
        }
        if (path.rfind("game/team/refreshBestLineups/", 0) == 0 ||
            path.rfind("game/authenticteam/refreshBestLineups/", 0) == 0 ||
            path.rfind("game/campaignTeam/refreshBestLineups/", 0) == 0 ||
            path.rfind("game/cupteam/refreshBestLineups/", 0) == 0) {
            return HandleRefreshBestLineupsLocked();
        }
        if (path.find("/applyBestLineup") != std::string::npos ||
            path.find("/autoFillRecommendOvr") != std::string::npos ||
            path.find("/autoFillTopOvr") != std::string::npos ||
            path.find("/substitute/setBest") != std::string::npos) {
            return HandleAutoBuildBestLineupLocked(path);
        }
        if (path.find("/substitute/") != std::string::npos) {
            return HandleSubstituteMutationLocked(path);
        }
        if (path == "game/team/createLineupV2" ||
            path == "game/team/cloneLineupV2" ||
            path.rfind("game/team/deleteLineupV2/", 0) == 0 ||
            path.rfind("game/team/setActiveLineup/", 0) == 0 ||
            path.find("/updateLineupPlayerRoleSlots/") != std::string::npos ||
            path.find("/lineupTactic/") != std::string::npos ||
            path.find("/substitution/setStrategyOpen/") != std::string::npos) {
            return BuildUserRosterResponseLocked();
        }
        if (path.rfind("game/tactic/get/", 0) == 0) {
            return saved_manager_tactic_;
        }
        if (path.rfind("game/tactic/update/", 0) == 0) {
            if (plain_req.size() > 11) {
                saved_manager_tactic_ = plain_req.substr(0, plain_req.size() - 11);
            }
            return saved_manager_tactic_;
        }
        if (path == "game/teamSkillMove/get" ||
            path.rfind("game/teamSkillMove/set/", 0) == 0 ||
            path.rfind("game/teamSkillMove/setAvailable/", 0) == 0) {
            return HandleTeamSkillMoveLocked(path);
        }
        if (path == "game/player_leveling/train") {
            return HandlePlayerTrainLocked(plain_req);
        }
        if (path == "game/player_leveling/rankup") {
            return HandlePlayerRankUpLocked(plain_req);
        }
        if (path == "game/player_leveling/skill_upgrade" ||
            path.rfind("game/player_leveling/skill_reset/", 0) == 0) {
            return HandlePlayerSkillUpgradeOrResetLocked();
        }
        if (path == "game/player_leveling/training_transfer") {
            return HandlePlayerTrainingTransferLocked(plain_req);
        }
        if (path == "game/playerExchange/exchange") {
            return HandlePlayerExchangeLocked(plain_req);
        }

        // 9B. Item Dismantle, Star Scout, Squad Challenge, Team Badge, Locker Room & All-Unlocked Stadiums
        if (path == "game/itemExchange/getDataList") {
            return BuildItemExchangeDataListLocked();
        }
        if (path.rfind("game/itemExchange/getData/", 0) == 0) {
            return HandleItemExchangeGetDataLocked(path);
        }
        if (path == "game/itemExchange/dismantle") {
            return HandleItemExchangeDismantleLocked(plain_req);
        }
        if (path.rfind("game/starScout/", 0) == 0) {
            return HandleStarScoutLocked(path);
        }
        if (path.rfind("game/teambadge/", 0) == 0) {
            return HandleTeamBadgeLocked(path, plain_req);
        }
        if (path == "game/lockerRoom/init") {
            return BuildLockerRoomInitLocked();
        }
        if (path.rfind("game/lockerRoom/ball/set/", 0) == 0) {
            const size_t sl = path.rfind('/');
            if (sl != std::string::npos) {
                try {
                    locker_ball_id_ = std::stoll(path.substr(sl + 1));
                    SaveStateToDiskLocked();
                } catch (...) {
                }
            }
            return {};
        }
        if (path.rfind("game/lockerRoom/appearance/set/", 0) == 0 ||
            path.rfind("game/lockerRoom/jerseynumber/set/", 0) == 0) {
            return {};
        }
        if (path == "game/user/stadium/getUserStadiumList") {
            return BuildUnlockedUserStadiumListLocked();
        }
        if (path.rfind("game/user/stadium/getStadiumList/", 0) == 0) {
            return BuildUnlockedStadiumListForMatchTypeLocked(path);
        }
        if (path.rfind("game/user/stadium/set/", 0) == 0) {
            return HandleSetHomeStadiumLocked(path);
        }
        if (path.rfind("game/squad_challenge/get_progress/", 0) == 0 ||
            path.rfind("game/squad_challenge/update_progress/", 0) == 0 ||
            path.rfind("game/squad_challenge/get_preview/", 0) == 0) {
            return HandleSquadChallengeProgressLocked(path);
        }

        // 9C. PVE / Skill Game / Campaign / Season / ChallengeMode / CupMode / Gauntlet Match Lifecycle
        if ((path.rfind("game/season/", 0) == 0 &&
             (path.find("/week/") != std::string::npos || path.find("/game/") != std::string::npos)) ||
            path.rfind("game/challengemode/seasonmatch/create", 0) == 0 ||
            path.rfind("game/cupmode/match/create/", 0) == 0 ||
            path.rfind("game/gauntlet/match/create/", 0) == 0 ||
            path == "game/match/create") {
            return HandlePveMatchCreateLocked(path);
        }
        if (path.rfind("game/season/challenge/update/", 0) == 0 ||
            path.rfind("game/challengemode/seasonmatch/update/", 0) == 0 ||
            path.rfind("game/cupmode/match/update/", 0) == 0 ||
            path.rfind("game/gauntlet/match/update/", 0) == 0 ||
            path == "game/match/update" ||
            path == "game/match/quickupdate") {
            return HandlePveMatchUpdateLocked(path);
        }
        if (path.find("/forfeit") != std::string::npos ||
            path.rfind("game/challengemode/start/", 0) == 0 ||
            path.rfind("game/challengemode/quit/", 0) == 0 ||
            path.rfind("game/challengemode/buy/retry/", 0) == 0 ||
            path.rfind("game/authenticmode/start/", 0) == 0 ||
            path.rfind("game/authenticmode/quit/", 0) == 0 ||
            path.rfind("game/authenticmode/buyRetryTime/", 0) == 0 ||
            path.rfind("game/cupmode/start/", 0) == 0 ||
            path.rfind("game/cupmode/quit/", 0) == 0 ||
            path.rfind("game/cupmode/buyRetryTime/", 0) == 0 ||
            path.rfind("game/cupmode/setDifficulty/", 0) == 0 ||
            path.rfind("game/cupmode/clearCompleteProgress/", 0) == 0 ||
            path.rfind("game/cupmode/draw/tournament/", 0) == 0 ||
            path.rfind("game/gauntlet/node/reset/", 0) == 0 ||
            path.rfind("game/gauntlet/lineup/switch/", 0) == 0 ||
            path == "game/gauntlet/cleanupExpiredData" ||
            (path.rfind("game/campaign/", 0) == 0 &&
             (path.find("/complete") != std::string::npos ||
              path.find("/SetDifficulty/") != std::string::npos ||
              path.rfind("game/campaign/stanza/", 0) == 0))) {
            return {};
        }
        if (path.rfind("game/gauntlet/reward/claim/", 0) == 0) {
            int64_t ev_id = 200456508LL;
            try {
                ev_id = std::stoll(path.substr(std::strlen("game/gauntlet/reward/claim/")));
            } catch (...) {
            }
            DeliverPureCurrencyRewardNotificationLocked(0LL, {{-755027055LL, 200LL}, {kCurrencyCashGems, 1000LL}});
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return pb::SerializeMessage({
                ProtoField::MakeVarint(1, ev_id),
                ProtoField::MakeVarint(2, 1LL),
            });
        }
        if (path.rfind("game/gauntlet/lineup/getSnapshot/", 0) == 0) {
            std::vector<ProtoField> club_fields;
            pb::ParseMessage(BuildClubLineupOnlyResponseLocked(), club_fields);
            // GauntletLineupResponse { f1: _eventId, f2: _nodeId, f3 GROUP: GauntletNodeSnapshot { f1 GROUP: _lineup } }
            // (Verified in Cppia: GauntletNodeSnapshot ONLY has f1=_lineup; unknown f2 throws Mapping undefined!)
            return pb::SerializeMessage({
                ProtoField::MakeVarint(1, 200456508LL),
                ProtoField::MakeVarint(2, 1LL),
                ProtoField::MakeGroup(3, {
                    ProtoField::MakeGroup(1, std::move(club_fields)),
                }),
            });
        }

        // 10. Instant Transfer Market, Watchlist & Price History (Buy Any Player -> Immediately COMPLETED!)
        if (path == "game/user/like/info") {
            return BuildLikedCardsResponseLocked();
        }
        if (path.rfind("game/user/like/set/", 0) == 0) {
            return HandleToggleLikeCardLocked(path, query);
        }
        if (path == "game/trademarket/card/price/history") {
            return HandleTradeMarketHistoryPriceLocked(plain_req);
        }
        if (path.rfind("game/trademarket/card/", 0) == 0 &&
            path.find("/fire") != std::string::npos) {
            return HandleTradeMarketFireCardLocked(path);
        }
        if (path == "game/trademarket/closed/check") {
            return pb::SerializeMessage({ProtoField::MakeVarint(1, 0)}); // TMClosed.isClosed = false (0)
        }
        if (path == "game/trademarket/config") {
            return BuildTradeMarketConfigLocked();
        }
        if (path == "game/trademarket/card/price/base") {
            return HandleTradeMarketBasePriceLocked(plain_req);
        }
        if (path == "game/trademarket/card/info") {
            return HandleTradeMarketCardInfoLocked(plain_req);
        }
        if (path == "game/trademarket/card/order/state") {
            return HandleTradeMarketOrderStateLocked(plain_req);
        }
        if (path == "game/trademarket/card/trans/info") {
            return HandleTradeMarketTransInfoLocked(plain_req);
        }
        if (path.rfind("game/trademarket/card/", 0) == 0 &&
            path.find("/priceAndOrderState/allRank") != std::string::npos) {
            return HandleTradeMarketAllRankStateLocked(path);
        }
        if (path == "game/trademarket/buy") {
            return HandleTradeMarketInstantBuyLocked(plain_req);
        }
        if (path == "game/trademarket/sell") {
            return HandleTradeMarketInstantSellLocked(plain_req);
        }
        if (path == "game/trademarket/orders/info") {
            return HandleTradeMarketMyOrdersLocked();
        }
        if (path == "game/trademarket/order/done") {
            return HandleTradeMarketOrderDoneLocked(plain_req);
        }
        if (path.rfind("game/trademarket/order/cancel", 0) == 0) {
            return HandleTradeMarketCancelOrderLocked(plain_req);
        }
        if (path.rfind("game/trademarket/leaderboard/info", 0) == 0) {
            return BuildTradeMarketLeaderboardLocked();
        }

        // 11. Notification Queue (Delivers Pack Opening animations, User currency refreshes & Order alerts)
        if (path.rfind("game/notification/unread/", 0) == 0) {
            int64_t cursor = 0;
            try {
                cursor = std::stoll(path.substr(std::strlen("game/notification/unread/")));
            } catch (...) {
            }
            return DrainPendingNotificationsLocked(cursor);
        }
        if (path.rfind("game/notification/mark/", 0) == 0 || path == "game/notification/limits") {
            return {};
        }

        // 12. Exact / Prefix Fallback to Golden Baseline Templates
        return FindTemplateLocked(full_uri, path);
    }

    std::string BuildSessionCreateResponseLocked(const std::string& full_uri, const std::string& path_only) const {
        const std::string tpl = FindTemplateLocked(full_uri, path_only);
        std::vector<ProtoField> fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, fields)) {
            pb::UpsertVarint(fields, 2, 0LL); // _lowSpecWarningActivated = false
            pb::UpsertVarint(fields, 3, 1LL); // _lowSpecWarningPopupShown = true
            pb::UpsertVarint(fields, 4, 1LL); // _isDeviceAboveMinSpec = true
            bool has_vn = false;
            bool has_sg = false;
            for (const auto& f : fields) {
                if (f.field_num == 110 && f.wire_type == 2) {
                    if (f.bytes_val == "VN") has_vn = true;
                    if (f.bytes_val == "SG") has_sg = true;
                }
            }
            if (!has_sg) {
                fields.push_back(ProtoField::MakeString(110, "SG"));
            }
            if (!has_vn) {
                fields.push_back(ProtoField::MakeString(110, "VN"));
            }
            return pb::SerializeMessage(fields);
        }
        return pb::SerializeMessage({
            ProtoField::MakeString(1, "SANDBOX_SESSION_TOKEN_V2_VN_UNLOCKED"),
            ProtoField::MakeVarint(2, 0LL),
            ProtoField::MakeVarint(3, 1LL),
            ProtoField::MakeVarint(4, 1LL),
            ProtoField::MakeString(6, "AP"),
            ProtoField::MakeString(110, "SG"),
            ProtoField::MakeString(110, "US"),
            ProtoField::MakeString(110, "VN"),
        });
    }

    // ------------------------------------------------------------------------
    // Template & Safe Numeric-ID Parameterized Lookup (Zero Cross-Method Collisions!)
    // ------------------------------------------------------------------------
    static bool IsSignedNumericIdSegment(const std::string& seg) {
        if (seg.empty()) return false;
        size_t i = (seg[0] == '-') ? 1 : 0;
        if (i >= seg.size()) return false;
        for (; i < seg.size(); ++i) {
            if (seg[i] < '0' || seg[i] > '9') return false;
        }
        return true;
    }

    std::string FindTemplateLocked(const std::string& full_uri, const std::string& path_only) const {
        auto it = rpc_templates_.find(full_uri);
        if (it != rpc_templates_.end()) return it->second;

        it = rpc_templates_.find(path_only);
        if (it != rpc_templates_.end()) return it->second;

        // Explicit safe parameterized routes with string or multi-segment IDs
        static const char* const kSafeStringParamPrefixes[] = {
            "game/cumulativeEvents/getData/",
            "game/objectives/get/",
        };
        for (const char* sp : kSafeStringParamPrefixes) {
            if (path_only.rfind(sp, 0) == 0) {
                for (const auto& kv : rpc_templates_) {
                    if (kv.first.rfind(sp, 0) == 0) return kv.second;
                }
            }
        }
        if (path_only.rfind("game/campaign/", 0) == 0 &&
            path_only.find("/chapter/") != std::string::npos &&
            path_only.size() > 8 &&
            path_only.compare(path_only.size() - 8, 8, "/getMega") == 0) {
            auto ch_it = rpc_templates_.find("game/campaign/1482622710/chapter/-630425033/getMega");
            if (ch_it != rpc_templates_.end()) return ch_it->second;
        }

        // Safe parameterized ID match ONLY when the trailing path segment is a numeric ID
        // (e.g. game/cupmode/getInfoPreview/908, game/campaign/getMegaForCampaign/1482622710).
        // Never matches across distinct RPC method names like game/store/limited_offers or game/user/getLimitToken!
        const size_t last_slash = path_only.rfind('/');
        if (last_slash != std::string::npos && last_slash > 5) {
            const std::string trailing_seg = path_only.substr(last_slash + 1);
            if (IsSignedNumericIdSegment(trailing_seg)) {
                const std::string parent_prefix = path_only.substr(0, last_slash + 1);
                const std::string* best_tpl = nullptr;
                std::string best_key;
                for (const auto& kv : rpc_templates_) {
                    if (kv.first.rfind(parent_prefix, 0) != 0) continue;
                    std::string rem = kv.first.substr(parent_prefix.size());
                    const size_t q = rem.find('?');
                    if (q != std::string::npos) rem.resize(q);
                    if (rem.find('/') != std::string::npos) continue;
                    if (!IsSignedNumericIdSegment(rem)) continue;

                    if (best_tpl == nullptr ||
                        kv.second.size() > best_tpl->size() ||
                        (kv.second.size() == best_tpl->size() && kv.first < best_key)) {
                        best_tpl = &kv.second;
                        best_key = kv.first;
                    }
                }
                if (best_tpl != nullptr) return *best_tpl;
            }
        }
        return {};
    }

    std::string BuildUnlockedHubConfigLocked() const {
        const std::string tpl = FindTemplateLocked("game/hubconfig/getUserHubConfig", "game/hubconfig/getUserHubConfig");
        std::vector<ProtoField> top;
        if (tpl.empty() || !pb::ParseMessage(tpl, top)) return tpl;

        for (auto& f : top) {
            if (f.field_num == 1 && f.wire_type == 3) {
                // Extend tile end timestamp (f3) ONLY on tiles that were active at capture time (>= Dec 29, 2026)!
                // Do NOT resurrect the 151 expired 2024-2026 legacy tiles whose CDN logos no longer exist!
                for (auto& tf : f.group_fields) {
                    if (tf.field_num == 3 && tf.wire_type == 0 &&
                        tf.SignedVarint() >= kCaptureBaselineEpochSec &&
                        tf.SignedVarint() < 1924991999LL) {
                        tf.varint_val = static_cast<uint64_t>(1924991999LL);
                    }
                }
                // Keep event & feature filter conditions (CondType 10/52/92) intact so active WW27/WS27 event logos render 100%!
                // Only strip positive CondType 1 (low-spec device RTPVP lock) conditions.
                f.group_fields.erase(
                    std::remove_if(f.group_fields.begin(), f.group_fields.end(),
                                   [](const ProtoField& tf) {
                                       if (tf.field_num != 9 || tf.wire_type != 3) return false;
                                       int64_t ctype = -1;
                                       int64_t neg = 0;
                                       for (const auto& cf : tf.group_fields) {
                                           if (cf.field_num == 1 && cf.wire_type == 0) ctype = cf.SignedVarint();
                                           else if (cf.field_num == 14 && cf.wire_type == 0) neg = cf.SignedVarint();
                                       }
                                       return (ctype == 1LL && neg != 1LL);
                                   }),
                    f.group_fields.end());
            }
        }
        return pb::SerializeMessage(top);
    }

    void UnlockCampaignChapterMegaGroupLocked(std::vector<ProtoField>& chapter_mega_fields) {
        // ChapterMega structure:
        //   f1 GROUP: ChapterDef/State { f1=campId, f2=campName, f3=chapId, f4=chapName, repeated f5 GROUP=Stanza }
        //   f2 GROUP: StanzaProgressList { repeated f1 GROUP=StanzaProgress { f1=stanzaId, f2=completedCount/state } }
        //   repeated f3 GROUP: Embedded Campaign Store Offers!
        std::unordered_set<int64_t> stanza_ids_in_chapter;
        for (auto& cf : chapter_mega_fields) {
            if (cf.field_num == 1 && cf.wire_type == 3) {
                for (auto& sf : cf.group_fields) {
                    if (sf.field_num == 5 && sf.wire_type == 3) {
                        pb::UpsertVarint(sf.group_fields, 10, 1LL); // Stanza._isUnlocked = true
                        pb::RemoveField(sf.group_fields, 14);       // Remove stanza lock reason text
                        for (const auto& stf : sf.group_fields) {
                            if (stf.field_num == 1 && stf.wire_type == 0 && stf.SignedVarint() != 0) {
                                stanza_ids_in_chapter.insert(stf.SignedVarint());
                            }
                        }
                    }
                }
            } else if (cf.field_num == 2 && cf.wire_type == 3) {
                // Mark any one-time completed stanzas as completed in StanzaProgressList
                std::unordered_set<int64_t> seen_prog;
                for (auto& pf : cf.group_fields) {
                    if (pf.field_num == 1 && pf.wire_type == 3) {
                        int64_t sid = 0;
                        for (const auto& spf : pf.group_fields) {
                            if (spf.field_num == 1 && spf.wire_type == 0) sid = spf.SignedVarint();
                        }
                        if (sid != 0) {
                            seen_prog.insert(sid);
                            if (completed_stanzas_.count(sid) > 0) {
                                pb::UpsertVarint(pf.group_fields, 2, 1LL);
                            }
                        }
                    }
                }
                for (int64_t sid : completed_stanzas_) {
                    if (stanza_ids_in_chapter.count(sid) > 0 && seen_prog.count(sid) == 0) {
                        cf.group_fields.push_back(ProtoField::MakeGroup(1, {
                            ProtoField::MakeVarint(1, sid),
                            ProtoField::MakeVarint(2, 1LL),
                        }));
                    }
                }
            }
        }
        TransformStoreOffersRecursiveLocked(chapter_mega_fields);
    }

    std::string HandleCampaignGetMegaForCampaignLocked(const std::string& full_uri, const std::string& path) {
        const std::string tpl = FindTemplateLocked(full_uri, path);
        std::vector<ProtoField> top;
        if (tpl.empty() || !pb::ParseMessage(tpl, top)) return tpl;

        for (auto& f : top) {
            if (f.field_num == 1 && f.wire_type == 3) {
                UnlockCampaignChapterMegaGroupLocked(f.group_fields);
            }
        }
        return pb::SerializeMessage(top);
    }

    std::string HandleCampaignChapterGetMegaLocked(const std::string& path) {
        // Exact match first (e.g. game/campaign/1482622710/chapter/-630425033/getMega)
        auto exact_it = rpc_templates_.find(path);
        if (exact_it != rpc_templates_.end()) {
            std::vector<ProtoField> ch_fields;
            if (pb::ParseMessage(exact_it->second, ch_fields)) {
                UnlockCampaignChapterMegaGroupLocked(ch_fields);
                return pb::SerializeMessage(ch_fields);
            }
            return exact_it->second;
        }

        // Parse game/campaign/<campId>/chapter/<chapId>/getMega and extract exact ChapterMega from getMegaForCampaign/<campId>!
        const std::string pfx = "game/campaign/";
        const size_t ch_pos = path.find("/chapter/");
        const size_t gm_pos = path.rfind("/getMega");
        if (path.rfind(pfx, 0) == 0 && ch_pos != std::string::npos && gm_pos != std::string::npos && ch_pos < gm_pos) {
            const std::string camp_str = path.substr(pfx.size(), ch_pos - pfx.size());
            const std::string chap_str = path.substr(ch_pos + std::strlen("/chapter/"),
                                                     gm_pos - (ch_pos + std::strlen("/chapter/")));
            int64_t target_chap_id = 0;
            bool has_chap_id = false;
            try {
                target_chap_id = std::stoll(chap_str);
                has_chap_id = true;
            } catch (...) {
            }

            const std::string mega_key = "game/campaign/getMegaForCampaign/" + camp_str;
            auto mit = rpc_templates_.find(mega_key);
            if (mit != rpc_templates_.end()) {
                std::vector<ProtoField> mega_top;
                if (pb::ParseMessage(mit->second, mega_top)) {
                    std::vector<ProtoField>* first_chapter = nullptr;
                    for (auto& f : mega_top) {
                        if (f.field_num == 1 && f.wire_type == 3) {
                            if (!first_chapter) first_chapter = &f.group_fields;
                            if (has_chap_id) {
                                for (const auto& cf : f.group_fields) {
                                    if (cf.field_num == 1 && cf.wire_type == 3) {
                                        for (const auto& hdr : cf.group_fields) {
                                            if (hdr.field_num == 3 && hdr.wire_type == 0 &&
                                                hdr.SignedVarint() == target_chap_id) {
                                                auto matched = f.group_fields;
                                                UnlockCampaignChapterMegaGroupLocked(matched);
                                                return pb::SerializeMessage(matched);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    if (first_chapter != nullptr) {
                        auto copy = *first_chapter;
                        UnlockCampaignChapterMegaGroupLocked(copy);
                        return pb::SerializeMessage(copy);
                    }
                }
            }
        }

        // Final safe fallback if an unknown campaign has no multi-chapter template
        auto fb_it = rpc_templates_.find("game/campaign/1482622710/chapter/-630425033/getMega");
        if (fb_it != rpc_templates_.end()) {
            std::vector<ProtoField> fb_fields;
            if (pb::ParseMessage(fb_it->second, fb_fields)) {
                UnlockCampaignChapterMegaGroupLocked(fb_fields);
                return pb::SerializeMessage(fb_fields);
            }
            return fb_it->second;
        }
        return {};
    }

    std::string BuildUnlockedCampaignsLocked() const {
        const std::string tpl = FindTemplateLocked("game/campaign/get", "game/campaign/get");
        std::vector<ProtoField> top;
        if (tpl.empty() || !pb::ParseMessage(tpl, top)) return tpl;

        for (auto& f : top) {
            if (f.field_num == 1 && f.wire_type == 3) {
                pb::UpsertVarint(f.group_fields, 7, 1LL); // _isUnlocked = true (unlocks ChallengeMode, AuthenticMode, etc.)
                pb::RemoveField(f.group_fields, 9);       // Clear locked reason text
                for (auto& cf : f.group_fields) {
                    if (cf.field_num == 10 && cf.wire_type == 3) {
                        for (auto& tf : cf.group_fields) {
                            if (tf.field_num == 3 && tf.wire_type == 0 &&
                                tf.SignedVarint() >= kCaptureBaselineEpochSec &&
                                tf.SignedVarint() < 1924991999LL) {
                                tf.varint_val = static_cast<uint64_t>(1924991999LL);
                            }
                        }
                    }
                }
            }
        }
        return pb::SerializeMessage(top);
    }

    // ------------------------------------------------------------------------
    // Wealthy User Profile, Account Profile (UserProfile2View) & Currencies
    // ------------------------------------------------------------------------
    void PatchUserFieldsLocked(std::vector<ProtoField>& user_fields, int64_t target_uid = kDefaultUserId) const {
        const std::string own_name = club_name_.empty() ? "TranTrong FC" : club_name_;
        const std::string eff_name = (target_uid == kDefaultUserId)
            ? own_name
            : ("FC Rival " + std::to_string(std::abs(target_uid) % 10000LL));

        pb::UpsertVarint(user_fields, 1, target_uid);
        pb::UpsertString(user_fields, 10, eff_name);
        pb::UpsertVarint(user_fields, 20, team_id_);        // _teamId (243 Real Madrid instead of FTUE 113296)
        if (user_logo_id_ > 0) {
            pb::UpsertVarint(user_fields, 21, user_logo_id_);
        }
        pb::UpsertVarint(user_fields, 50, coins_);          // _coins
        pb::UpsertVarint(user_fields, 51, gems_);           // _cash (Gems)
        pb::UpsertVarint(user_fields, 52, 100LL);           // _stamina
        pb::UpsertVarint(user_fields, 53, 100LL);           // _staminaCap
        pb::UpsertVarint(user_fields, 55, 600LL);           // _staminaRefillTime (seconds, exact Cppia User.f55)
        pb::UpsertVarint(user_fields, 56, 1LL);             // _staminaRefillAmount (exact Cppia User.f56)
        pb::UpsertVarint(user_fields, 57, 88888LL);         // _xp
        pb::UpsertVarint(user_fields, 60, account_level_);  // _level = 60 (exact Cppia User.f60!)
        pb::UpsertVarint(user_fields, 88, 10LL);            // _customerVIPLevel = 10
        pb::UpsertVarint(user_fields, 112, 10LL);           // _vipLevel = 10
        pb::UpsertVarint(user_fields, 118, 0LL);            // _doNotShowProfile = false
        pb::UpsertVarint(user_fields, 121, 1LL);            // _allowedInRTPVP = true
        pb::UpsertVarint(user_fields, 126, 1LL);            // _mtxAllowed = true
        pb::UpsertVarint(user_fields, 136, 1LL);            // _adultVerified = true
        pb::UpsertString(user_fields, 280, "SG");           // _countryCode (aligned with APAC golden baseline)
        pb::UpsertVarint(user_fields, 294, 1LL);            // _vipVisible = true
        pb::UpsertString(user_fields, 298, "SG");           // _loginGeoIpCountryCode
        pb::UpsertVarint(user_fields, 299, 5LL);            // _lineupTacticSlotCount = 5
        pb::UpsertVarint(user_fields, 1000, 209LL);         // Completeness bitmask so User.hasAllFields() == true!

        // Ensure User.f7 region is "SG", f25 kits use selected team_id_, and f91 store offer chain locks are cleared
        for (auto& f : user_fields) {
            if (f.field_num == 7 && f.wire_type == 3) {
                pb::UpsertString(f.group_fields, 4, "SG");
            } else if (f.field_num == 25 && f.wire_type == 3) {
                pb::UpsertVarint(f.group_fields, 2, team_id_);
            } else if (f.field_num == 91 && f.wire_type == 3) {
                pb::UpsertVarint(f.group_fields, 2, 0LL); // buyCount = 0 (unlimited purchases)
                pb::UpsertVarint(f.group_fields, 5, 0LL); // isLocked = 0 (all chain packs unlocked!)
                pb::UpsertString(f.group_fields, 6, "");
            }
        }

        // Rebuild User.f59 GenericCurrency groups with 999,999,999 main currencies + 9,999,999 of ALL
        // Live Event tokens (WW27 Noel, RTAC Australia/Thailand/Japan, Center27), BoxGacha tokens & Pool draw tickets!
        const std::vector<std::pair<int64_t, int64_t>> rich_currencies = {
            {kCurrencyFifaVoucher, fc_points_},
            {kCurrencyCashGems,    gems_},
            {kCurrencyCoin,        coins_},
            {kCurrencyRankToken,   kRichTokenCap},
            {2069090524LL,         kRichTokenCap}, // Official RANKUP_TOKEN
            {kCurrencyTransferTok, kRichTokenCap},
            {-1332908605LL,        kRichTokenCap}, // Official TRANSFER_CURRENCY
            {kCurrencyGachaToken,  kRichTokenCap},
            {kCurrencyXp,          88888LL},
            // PlayerItemPool Draw Tickets & BoxGacha Tokens
            {-1579921728LL,        kRichTokenCap}, // KICKOFF_DRAFT_TICKET
            {1822894268LL,         kRichTokenCap}, // WW27 / WS27 / STELLAR Pool Draw Ticket
            {-1082607864LL,        kRichTokenCap}, // STELLAR26 Secondary Pool Draw Ticket
            {-915133588LL,         kRichTokenCap}, // TOTY26_UT_DV (Deluxe Draft Voucher)
            {-1485540700LL,        kRichTokenCap}, // WW27 BoxGacha Token
            {1409733032LL,         kRichTokenCap}, // WS27 BoxGacha Token
            {671078650LL,          kRichTokenCap}, // Event Gacha Token A
            {-216476881LL,         kRichTokenCap}, // Event Gacha Token B
            {-592620570LL,         kRichTokenCap}, // Event Gacha Token C
            {-755027055LL,         kRichTokenCap}, // STAR_SHARD (Auction / Scout / Exchange)
            {-155923511LL,         kRichTokenCap}, // LEAGUE_TOKEN
            // WW27 (Noel / Winter Wonders 27) & Stellar Currencies
            {-1232482753LL,        kRichTokenCap}, // WW27_TOKEN
            {1007779149LL,         kRichTokenCap}, // WW27_GOODS_BELLS
            {1394163410LL,         kRichTokenCap}, // WW27_GOODS_CANDY_CANE
            {-572649560LL,         kRichTokenCap}, // WW27_GOODS_GINGERBREAD_MAN
            {-1387533480LL,        kRichTokenCap}, // WW27_GOODS_TOY_BEAR
            {-1419418891LL,        kRichTokenCap}, // STE27_SIGILS
            // Road to Asian Cup (Australia, Thailand, Japan) & Center27 Currencies
            {746659594LL,          kRichTokenCap}, // RTAC_AUS_TEAM_POINTS
            {-1706012744LL,        kRichTokenCap}, // RTAC_THA_TEAM_POINTS
            {-463796380LL,         kRichTokenCap}, // RTAC_JAP_TEAM_POINTS
            {-770691834LL,         kRichTokenCap}, // CENTER_POINT
            {-847554819LL,         kRichTokenCap}, // FBC27_POINT
        };

        std::map<int64_t, int64_t> merged_currencies;
        for (const auto& kv : rich_currencies) {
            merged_currencies[kv.first] = kv.second;
        }
        for (const auto& [ccid, added_amt] : custom_currency_balances_) {
            if (ccid == 0 || ccid == kCurrencyStamina) continue;
            const int64_t base_v = (merged_currencies.count(ccid) > 0) ? merged_currencies[ccid] : 0LL;
            merged_currencies[ccid] = std::min<int64_t>(kRichCurrencyCap, base_v + std::max<int64_t>(0LL, added_amt));
        }

        std::set<int64_t> overridden_ids;
        for (const auto& kv : merged_currencies) overridden_ids.insert(kv.first);

        std::vector<ProtoField> kept_other_currencies;
        bool has_stamina_currency = false;
        for (const auto& f : user_fields) {
            if (f.field_num == 59 && f.wire_type == 3) {
                int64_t cid = 0;
                for (const auto& sub : f.group_fields) {
                    if (sub.field_num == 1 && sub.wire_type == 0) cid = sub.SignedVarint();
                }
                if (cid != 0 && overridden_ids.count(cid) == 0) {
                    if (cid == kCurrencyStamina) has_stamina_currency = true;
                    kept_other_currencies.push_back(f);
                }
            }
        }

        pb::RemoveField(user_fields, 59);
        for (const auto& [cid, amt] : merged_currencies) {
            user_fields.push_back(ProtoField::MakeGroup(59, {
                ProtoField::MakeVarint(1, cid),
                ProtoField::MakeVarint(2, amt),
            }));
        }
        if (!has_stamina_currency) {
            user_fields.push_back(ProtoField::MakeGroup(59, {
                ProtoField::MakeVarint(1, kCurrencyStamina),
                ProtoField::MakeVarint(2, 100LL),
                ProtoField::MakeGroup(3, {
                    ProtoField::MakeVarint(1, 100LL),
                    ProtoField::MakeVarint(2, 600LL),
                    ProtoField::MakeVarint(3, 1LL),
                    ProtoField::MakeVarint(4, static_cast<int64_t>(NowEpochMs() / 1000ULL)),
                }),
            }));
        }
        for (auto& other : kept_other_currencies) {
            user_fields.push_back(std::move(other));
        }
    }

    std::vector<ProtoField> BuildRichUserFieldsForUidLocked(int64_t target_uid = kDefaultUserId) const {
        std::vector<ProtoField> fields;
        const std::string tpl = FindTemplateLocked("game/user/load", "game/user/load");
        if (!tpl.empty()) {
            pb::ParseMessage(tpl, fields);
        }
        PatchUserFieldsLocked(fields, target_uid);
        return fields;
    }

    std::string BuildRichUserLoadLocked() const {
        return pb::SerializeMessage(BuildRichUserFieldsForUidLocked(kDefaultUserId));
    }

    std::string HandleUserLoadListLocked(const std::string& query) const {
        // LoadUsers.hx -> game/user/load/list?uid=<id1>&uid=<id2> expecting UserList { repeated f1 GROUP: User, f2: _uid }
        std::vector<int64_t> requested_uids;
        std::set<int64_t> seen;
        size_t pos = 0;
        while (pos < query.size()) {
            size_t amp = query.find('&', pos);
            if (amp == std::string::npos) amp = query.size();
            const std::string pair = query.substr(pos, amp - pos);
            const size_t eq = pair.find('=');
            if (eq != std::string::npos) {
                const std::string k = pair.substr(0, eq);
                if (k == "uid" || k == "uids") {
                    const std::string vals = pair.substr(eq + 1);
                    size_t cpos = 0;
                    while (cpos <= vals.size()) {
                        size_t comma = vals.find(',', cpos);
                        if (comma == std::string::npos) comma = vals.size();
                        const std::string tok = vals.substr(cpos, comma - cpos);
                        if (!tok.empty()) {
                            try {
                                const int64_t u = std::stoll(tok);
                                if (u != 0 && seen.insert(u).second) requested_uids.push_back(u);
                            } catch (...) {
                            }
                        }
                        if (comma == vals.size()) break;
                        cpos = comma + 1;
                    }
                }
            }
            if (amp == query.size()) break;
            pos = amp + 1;
        }
        if (requested_uids.empty()) {
            requested_uids.push_back(kDefaultUserId);
        }

        std::vector<ProtoField> user_list_fields;
        user_list_fields.reserve(requested_uids.size() + 1);
        for (int64_t uid : requested_uids) {
            user_list_fields.push_back(ProtoField::MakeGroup(1, BuildRichUserFieldsForUidLocked(uid)));
        }
        user_list_fields.push_back(ProtoField::MakeVarint(2, kDefaultUserId));
        return pb::SerializeMessage(user_list_fields);
    }

    std::string HandleDivisionRivalGetInfoLocked(const std::string& query) const {
        int64_t req_uid = kDefaultUserId;
        const size_t upos = query.find("uid=");
        if (upos != std::string::npos) {
            try {
                const int64_t parsed = std::stoll(query.substr(upos + 4));
                if (parsed != 0) req_uid = parsed;
            } catch (...) {
            }
        }
        const std::string tpl = FindTemplateLocked("game/divisionrivalmode/getInfo", "game/divisionrivalmode/getInfo");
        std::vector<ProtoField> fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, fields)) {
            pb::UpsertVarint(fields, 1, req_uid);
            return pb::SerializeMessage(fields);
        }
        return pb::SerializeMessage({ProtoField::MakeVarint(1, req_uid)});
    }

    std::string HandleProfileMatchHistoryLocked(const std::string& path) const {
        int64_t req_uid = kDefaultUserId;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            const std::string tail = path.substr(sl + 1);
            if (IsSignedNumericIdSegment(tail)) {
                try {
                    req_uid = std::stoll(tail);
                } catch (...) {
                }
            }
        }
        // MatchHistory# (sid=19367): { repeated f1 GROUP: _entriesList, f5: _uid }
        return pb::SerializeMessage({ProtoField::MakeVarint(5, req_uid)});
    }

    // ------------------------------------------------------------------------
    // Full Unlock Keys (165+ W_TUT_* / UNLOCK_* Keys)
    // ------------------------------------------------------------------------
    void EnsureMandatoryUnlockKeysLocked() {
        static const char* const kCoreKeys[] = {
            "W_TUT_ROSTER_UPDATE_COMPLETED_SEASON_5",
            "W_TUT_TEAM_CREST_SELECTED",
            "W_TUT_END_OF_FTUE",
            "W_TUT_S9_FTUE_END",
            "W_TUT_S11_FTUE_END",
            "W_TUT_S11_FTUE_UNLOCK_ONMAINMENU",
            "W_TUT_FTUE_SEASON11_KO_TUTORIALEND_14",
            "W_TUT_SYSTEM_IS_INTRO_FLOW_COMPLETED_KEY",
            "W_TUT_SYSTEM_IS_ALERTS_ENABLED_KEY",
            "SYSTEM_IS_INTRO_FLOW_COMPLETED_KEY",
            "SYSTEM_IS_ALERTS_ENABLED_KEY",
            "SYSTEM_IS_NOTIFICATION_ENABLED_KEY",
            "FEATURE_LIVEEVENT_KEY",
            "FEATURE_OFFERWALL_KEY",
            "FEATURE_LOGINREWARD_KEY",
            "FEATURE_NEWS_ALERT_KEY_GR2",
            "FEATURE_PLAYER_ROLE_SETTING",
            "FEATURE_UNLOCK_TEAMSKILLMOVE",
            "W_TUT_AUCTION_UNLOCK",
            "W_TUT_FEATURE_AUCTION",
            "W_TUT_FEATURE_TRADEMARKET_KEY",
            "W_TUT_OPTIONALGUIDE_SEASON11_AUCTION_COMPLETE",
            "W_TUT_FEATURE_GAMEPLAN",
            "W_TUT_GAMEPLAN_UNLOCK",
            "W_TUT_FEATURE_SUBSTITUTE",
            "W_TUT_FEATURE_CHEMISTRY",
            "W_TUT_FEATURE_STAR_PASS",
            "W_TUT_FEATURE_STARGATE_KEY",
            "W_TUT_FEATURE_ACTIVITY_KEY",
            "W_TUT_ACTIVITY_UNLOCK",
            "W_TUT_FEATURE_LIVEEVENT_KEY",
            "W_TUT_FEATURE_LOGINREWARD_KEY",
            "W_TUT_FEATURE_NEWS_ALERT_KEY_GR2",
            "W_TUT_FEATURE_POPUP",
            "W_TUT_FEATURE_OBJECTIVES",
            "W_TUT_FEATURE_PLAYER_ROLE_SETTING",
            "W_TUT_FEATURE_TEAMBADGE",
            "W_TUT_TEAMBADGE_INTRO_BADGEGROUP",
            "W_TUT_FEATURE_TOURNAMENTS",
            "W_TUT_FEATURE_ITEM_EXCHANGE",
            "W_TUT_PLAYER_EXCHANGE",
            "W_TUT_FEATUREINFO_SEASON11_EXCHANGE_HOME",
            "W_TUT_FEATURE_LOCKERROOM",
            "W_TUT_FEATUREINFO_SEASON11_LOCKERROOM_HOME",
            "W_TUT_OPTIONALGUIDE_SEASON11_LOCKERROOM_COMPLETE",
            "W_TUT_FEATUREINFO_SEASON11_STARSIGNING_HOME",
            "W_TUT_FEATURE_LEAGUE_KEY",
            "W_TUT_FEATURE_RTSAS_KEY",
            "W_TUT_FEATURE_MANAGER_PVP_KEY",
            "W_TUT_FEATURE_SKILL_BOOST",
            "W_TUT_FOOTBALL_CENTRE_KEY",
            "W_TUT_VSA_TUT_COMPLETE_KEY",
            "W_TUT_DR2_VSA_NEWSEASON",
            "W_TUT_DR2_H2H_NEWSEASON",
            "W_TUT_DR2_H2H_ENTRANCE_COMPLETE",
            "W_TUT_DR2_H2H_FORMATIONINTRO",
            "W_TUT_DR2_H2H_PLAY",
            "W_TUT_DR2_MM_NEWSEASON",
            "W_TUT_UNLOCK_FRIENDS",
            "W_TUT_UNLOCK_INBOX",
            "W_TUT_UNLOCK_MYTEAM",
            "W_TUT_UNLOCK_PLAYCENTER",
            "W_TUT_UNLOCK_STORE",
            "W_TUT_UNLOCK_SAS",
            "W_TUT_HOMETEAM_REWARD",
            "W_TUT_S11_HOMETEAM_REWARD_CLAIMED",
            "W_TUT_S11_CREST_SELECT",
            "W_TUT_S11_Crest_select",
            "W_TUT_S11_CREST_SELECT_BACK",
            "W_TUT_S11_CREST_SELECT_BACK_COM",
            "W_TUT_S11_CAMPAIGN_FTUE_CREATE_NAME",
            "W_TUT_S11_Campaign_FTUE_Create_Name",
            "W_TUT_S11_Campaign_FTUE_Claim_Team_Reward",
            "W_TUT_S11_Campaign_FTUE_C1_SKILLGAME_DONE",
            "W_TUT_S11_Campaign_FTUE_Claim_Player",
            "W_TUT_S11_Campaign_FTUE_Draft_Intro",
            "W_TUT_S9_Campaign_FTUE_UNLOCK_C2",
            "UNLOCK_KICKOFF_LOGIN",
            "UNLOCK_KICKOFF_LOGIN_0924",
        };
        for (const char* k : kCoreKeys) {
            unlocked_keys_.insert(k);
        }
    }

    std::string BuildAllUnlockKeysResponseLocked() const {
        std::vector<ProtoField> out;
        out.reserve(unlocked_keys_.size() + 1);
        const int64_t ts_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
        for (const auto& k : unlocked_keys_) {
            if (IsForbiddenReverseLockKey(k)) continue;
            // CRITICAL: UnlockKey.f10 (_hashedId) MUST equal Java String.hashCode(k)!
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeString(1, k),
                ProtoField::MakeVarint(9, ts_ms),
                ProtoField::MakeVarint(10, ComputeJavaStringHashCode(k)),
            }));
        }
        out.push_back(ProtoField::MakeVarint(5, kDefaultUserId));
        return pb::SerializeMessage(out);
    }

    // ------------------------------------------------------------------------
    // Store Real-Money -> In-Game Currency (COIN / Gems / FC Points) Converter
    // ------------------------------------------------------------------------
    static bool IsInGameCurrencyName(const std::string& cname) {
        return cname == "COIN" || cname == "CASH" || cname == "FIFAVOUCHER";
    }

    static bool LooksLikeStoreOfferGroup(const std::vector<ProtoField>& grp) {
        bool has_f10_grp = false;
        bool has_f11_grp = false;
        for (const auto& f : grp) {
            if (f.field_num == 10 && f.wire_type == 3) has_f10_grp = true;
            else if (f.field_num == 11 && f.wire_type == 3) has_f11_grp = true;
        }
        return has_f10_grp && has_f11_grp;
    }

    void TransformStoreOffersRecursiveLocked(std::vector<ProtoField>& fields) {
        for (auto& f : fields) {
            if (f.wire_type != 3) continue;

            if (LooksLikeStoreOfferGroup(f.group_fields)) {
                auto& grp = f.group_fields;

                // Extract f99 (purchase offer ID), offer strings, and f10.f1 reward pack IDs
                int64_t offer_id_99 = 0;
                std::string offer_nm1, offer_nm2, offer_odds;
                std::vector<int64_t> reward_pack_ids;
                std::vector<std::string> reward_pack_names;
                std::string sub_item_s3;
                bool is_starpass_offer = false;

                for (const auto& gf : grp) {
                    if (gf.field_num == 99 && gf.wire_type == 0) {
                        offer_id_99 = gf.SignedVarint();
                    } else if (gf.field_num == 1 && gf.wire_type == 2) {
                        offer_nm1 = gf.bytes_val;
                        if (util::ToLowerAscii(gf.bytes_val).find("starpass") != std::string::npos) {
                            is_starpass_offer = true;
                        }
                    } else if (gf.field_num == 2 && gf.wire_type == 2) {
                        offer_nm2 = gf.bytes_val;
                    } else if (gf.field_num == 28 && gf.wire_type == 2) {
                        offer_odds = gf.bytes_val;
                    } else if (gf.field_num == 10 && gf.wire_type == 3) {
                        for (const auto& rf : gf.group_fields) {
                            if (rf.field_num == 1 && rf.wire_type == 0) {
                                reward_pack_ids.push_back(rf.SignedVarint());
                            } else if (rf.field_num == 3 && rf.wire_type == 2 && !rf.bytes_val.empty()) {
                                sub_item_s3 = rf.bytes_val;
                            } else if (rf.field_num == 6 && rf.wire_type == 2) {
                                reward_pack_names.push_back(rf.bytes_val);
                                if (util::ToLowerAscii(rf.bytes_val).find("starpass") != std::string::npos) {
                                    is_starpass_offer = true;
                                }
                            }
                        }
                    }
                }

                if (offer_id_99 != 0 && !reward_pack_ids.empty()) {
                    offer_reward_packs_[offer_id_99] = reward_pack_ids;
                    if (is_starpass_offer) starpass_offer_ids_.insert(offer_id_99);
                }
                for (size_t r_idx = 0; r_idx < reward_pack_ids.size(); ++r_idx) {
                    const int64_t pid = reward_pack_ids[r_idx];
                    if (is_starpass_offer) starpass_offer_ids_.insert(pid);
                    if (reward_specs_.find(pid) == reward_specs_.end()) {
                        std::string hint = (r_idx < reward_pack_names.size() && !reward_pack_names[r_idx].empty())
                            ? reward_pack_names[r_idx]
                            : (!offer_nm2.empty() ? offer_nm2 : offer_nm1);
                        if (!sub_item_s3.empty()) hint += "_" + sub_item_s3;
                        if (!offer_odds.empty()) hint += "|" + offer_odds;
                        reward_specs_[pid] = InferExactPackSpecFromHintLocked(pid, hint);
                    }
                }
                if (offer_id_99 != 0 && reward_specs_.find(offer_id_99) == reward_specs_.end() && !reward_pack_ids.empty()) {
                    reward_specs_[offer_id_99] = reward_specs_[reward_pack_ids.front()];
                }

                // Remove purchase count/period/slot limits & buyable conditions, and extend end date (f9)
                pb::UpsertVarint(grp, 6, 0);
                pb::UpsertVarint(grp, 12, 0);
                pb::UpsertVarint(grp, 14, 0); // _slotsCompletionLimit = 0
                pb::UpsertVarint(grp, 18, 0); // _hideOnLimitReached = 0
                pb::UpsertVarint(grp, 29, 0); // _periodLimit = 0
                pb::RemoveField(grp, 21);     // Clear _conditionsUnLockList
                pb::RemoveField(grp, 30);     // Clear _periodInterval (e.g. "168h")
                pb::RemoveField(grp, 54);     // Clear _conditionsBuyableList
                for (auto& gf : grp) {
                    if (gf.field_num == 9 && gf.wire_type == 2 && gf.bytes_val.size() >= 10) {
                        gf.bytes_val = "2030/12/31 23:59";
                    }
                }

                // Check if primary price (f11) is real-money / ad-currency (e.g. 3PP_SILVER / IOS_ANDROID_MTX_* / ADCURRENCY)
                // Keep legitimate in-game event currencies (WW27_*, RTAC_*, STE27_*, etc., which we pre-fill to 9,999,999!)
                // OR convert MTX/3PP_SILVER/ADCURRENCY to 100 COIN!
                bool is_real_money = false;
                for (auto& gf : grp) {
                    if (gf.field_num == 11 && gf.wire_type == 3) {
                        std::string cname;
                        for (const auto& pf : gf.group_fields) {
                            if (pf.field_num == 4 && pf.wire_type == 2) cname = pf.bytes_val;
                        }
                        const bool is_mtx_or_ad =
                            cname.empty() ||
                            cname == "3PP_SILVER" ||
                            cname == "ADCURRENCY" ||
                            cname.rfind("IOS_ANDROID_MTX_", 0) == 0 ||
                            cname.rfind("MTX_", 0) == 0;
                        if (is_mtx_or_ad && !IsInGameCurrencyName(cname)) {
                            is_real_money = true;
                            gf.group_fields = {
                                ProtoField::MakeVarint(1, kCurrencyCoin),
                                ProtoField::MakeVarint(2, 100LL),
                                ProtoField::MakeString(4, "COIN"),
                            };
                        }
                    }
                }

                if (is_real_money) {
                    // Clear direct-purchase / StoreKit MTX flags so client calls game/store/buy/<id> directly!
                    pb::UpsertVarint(grp, 17, 0);
                    pb::RemoveField(grp, 19);
                    pb::RemoveField(grp, 20);

                    // Add secondary Gems/FC Points payment option (f13 GROUP)
                    pb::RemoveField(grp, 13);
                    grp.push_back(ProtoField::MakeGroup(13, {
                        ProtoField::MakeVarint(1, 1),
                        ProtoField::MakeGroup(2, {
                            ProtoField::MakeVarint(1, kCurrencyCashGems),
                            ProtoField::MakeVarint(2, 10LL),
                            ProtoField::MakeString(4, "CASH"),
                        }),
                    }));
                }
            } else {
                TransformStoreOffersRecursiveLocked(f.group_fields);
            }
        }
    }

    void IndexStoreOfferRewardsLocked() {
        for (const auto& kv : rpc_templates_) {
            if ((kv.first.rfind("game/store/get_config", 0) == 0 ||
                 kv.first.rfind("game/campaign/getMegaForCampaign/", 0) == 0 ||
                 (kv.first.rfind("game/campaign/", 0) == 0 && kv.first.find("/getMega") != std::string::npos)) &&
                !kv.second.empty()) {
                std::vector<ProtoField> parsed;
                if (pb::ParseMessage(kv.second, parsed)) {
                    TransformStoreOffersRecursiveLocked(parsed);
                }
            }
        }
    }

    std::string ConvertStoreConfigToInGameCurrencyLocked(const std::string& raw_cfg) {
        if (raw_cfg.empty()) return {};
        std::vector<ProtoField> fields;
        if (!pb::ParseMessage(raw_cfg, fields)) {
            return raw_cfg;
        }
        TransformStoreOffersRecursiveLocked(fields);
        return pb::SerializeMessage(fields);
    }

    // ------------------------------------------------------------------------
    // v2.0.7 Official Player Catalog, Pyramid OVR Odds, Anti-Duplicate RNG,
    // Exact Pack Contents & 2-Stage "Mở gói" Cover Animation Engine
    // ------------------------------------------------------------------------
    static int64_t EstimateMarketPriceForOvr(uint8_t ovr) {
        if (ovr >= 125) return 2050000000LL;
        if (ovr == 124) return 1550000000LL;
        if (ovr == 123) return 850000000LL;
        if (ovr == 122) return 580000000LL;
        if (ovr == 121) return 450000000LL;
        if (ovr == 120) return 320000000LL;
        if (ovr == 119) return 220000000LL;
        if (ovr == 118) return 145000000LL;
        if (ovr >= 115) return 60000000LL + static_cast<int64_t>(ovr - 115) * 25000000LL;
        if (ovr >= 110) return 18000000LL + static_cast<int64_t>(ovr - 110) * 7000000LL;
        if (ovr >= 90)  return 1000000LL + static_cast<int64_t>(ovr - 90) * 500000LL;
        return 25000LL;
    }

    static uint16_t InferProgramMaskFromText(const std::string& raw, int64_t cid) {
        std::string up = raw;
        for (char& c : up) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }
        uint16_t m = 0;
        if (up.find("WW27") != std::string::npos || up.find("WINTER_WONDERS") != std::string::npos) m |= kProgWw27;
        if (up.find("WS27") != std::string::npos || up.find("WS26") != std::string::npos || up.find("WINTER_SALE") != std::string::npos) m |= kProgWs27;
        if (up.find("RTAC") != std::string::npos || up.find("ASIAN_CUP") != std::string::npos) m |= kProgRtac;
        if (up.find("STELLAR") != std::string::npos || up.find("STE27") != std::string::npos) m |= kProgStellar;
        if (up.find("TOTY") != std::string::npos || up.find("TOTS") != std::string::npos) m |= kProgToty;
        if (up.find("ICON") != std::string::npos || up.find("HERO") != std::string::npos || (cid >= 30900000LL && cid <= 30999999LL)) m |= kProgIcon;
        if ((cid >= 19000000LL && cid <= 19999999LL) || up.find("BASE") != std::string::npos) m |= kProgBase;
        return (m != 0U) ? m : kProgEvent;
    }

    static uint16_t InferPosGroupMaskFromUpperName(const std::string& up) {
        if (up.find("_ATT") != std::string::npos) return kPosGrpAtt;
        if (up.find("_MID") != std::string::npos) return kPosGrpMid;
        if (up.find("_DEF") != std::string::npos) return kPosGrpDef;
        if (up.find("_GK") != std::string::npos)  return kPosGrpGk;
        return kPosGrpAny;
    }

    static uint16_t FifaPosToGroupMask(uint8_t pos) {
        if (pos == 0) return kPosGrpGk;
        if (pos >= 2 && pos <= 9) return kPosGrpDef;
        if (pos >= 10 && pos <= 19) return kPosGrpMid;
        return kPosGrpAtt; // 20..27 (CF, RW, ST, LW)
    }

    static void ParseOvrBoundsFromUpperName(const std::string& up, uint8_t& out_min, uint8_t& out_max) {
        std::vector<int> found_nums;
        bool has_plus = (up.find("PLUS") != std::string::npos);
        size_t i = 0;
        while (i < up.size()) {
            if (up[i] >= '0' && up[i] <= '9') {
                size_t j = i;
                int val = 0;
                while (j < up.size() && up[j] >= '0' && up[j] <= '9' && (j - i) < 4) {
                    val = val * 10 + (up[j] - '0');
                    ++j;
                }
                const bool left_ok = (i == 0 || up[i - 1] == '_' || up[i - 1] == '|');
                const bool right_plus = (j + 4 <= up.size() && up.compare(j, 4, "PLUS") == 0);
                const bool right_ok = (j == up.size() || up[j] == '_' || up[j] == '|' || right_plus);
                if (left_ok && right_ok && val >= 65 && val <= 128) {
                    found_nums.push_back(val);
                    if (right_plus) {
                        out_min = static_cast<uint8_t>(val);
                        out_max = static_cast<uint8_t>(std::max(val, 125));
                        return;
                    }
                }
                i = j;
            } else {
                ++i;
            }
        }
        if (found_nums.size() >= 2U) {
            const int a = found_nums[0];
            const int b = found_nums[1];
            out_min = static_cast<uint8_t>(std::min(a, b));
            out_max = static_cast<uint8_t>(std::max(a, b));
        } else if (found_nums.size() == 1U) {
            out_min = static_cast<uint8_t>(found_nums[0]);
            out_max = static_cast<uint8_t>(has_plus ? std::max(found_nums[0], 125) : found_nums[0]);
        }
    }

    int64_t ResolveCurrencyIdByNameLocked(const std::string& cname) const {
        auto it = currency_name_to_id_.find(cname);
        if (it != currency_name_to_id_.end()) return it->second;
        if (cname == "COIN") return kCurrencyCoin;
        if (cname == "CASH") return kCurrencyCashGems;
        if (cname == "FIFAVOUCHER") return kCurrencyFifaVoucher;
        if (cname == "XP") return kCurrencyXp;
        return ComputeJavaStringHashCode(cname);
    }

    int64_t PickVerifiedCoverPackLocked(int64_t pid, const std::string& pname) const {
        if (pid != 0 && animated_cover_pack_ids_.count(pid) > 0) return pid;
        std::string up = pname;
        for (char& c : up) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }
        if (up.find("RTAC") != std::string::npos) return kCoverPackRtac;
        if (up.find("STELLAR") != std::string::npos || up.find("STE27") != std::string::npos) return kCoverPackStellar;
        if (up.find("ICON") != std::string::npos) return kCoverPackIcon;
        if (up.find("TOTY") != std::string::npos || up.find("TOTS") != std::string::npos) return kCoverPackToty;
        if (up.find("WELCOME") != std::string::npos || up.find("STARTER") != std::string::npos) return kCoverPackWelcome;
        return kCoverPackWw27;
    }

    ExactPackRewardSpec InferExactPackSpecFromHintLocked(int64_t pid, const std::string& raw_hint) const {
        ExactPackRewardSpec spec;
        std::string up = raw_hint;
        for (char& c : up) {
            if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
        }

        if (up.find("STARPASS") != std::string::npos) {
            spec.flags |= 1U;
            spec.currencies.emplace_back(kCurrencyFifaVoucher, (up.find("BUNDLE") != std::string::npos) ? 2000LL : 1000LL);
            return spec;
        }
        if (up.find("MTX_ALL_") != std::string::npos ||
            up.find("MTX_FCPOINT_") != std::string::npos ||
            up.find("S8_CARDPACK_VOUCHER") != std::string::npos ||
            up.find("FP_OFFER") != std::string::npos ||
            up.find("DAILY_FP_PACK") != std::string::npos) {
            spec.currencies.emplace_back(kCurrencyFifaVoucher, 2000LL);
            return spec;
        }
        if (up.find("GEM_ADS") != std::string::npos ||
            up.find("FP_TO_GEMS") != std::string::npos ||
            (up.find("_GEM") != std::string::npos && up.find("PLAYER") == std::string::npos)) {
            spec.currencies.emplace_back(kCurrencyCashGems, 1000LL);
            return spec;
        }
        if (up.find("COINS_PACK") != std::string::npos || up.find("DAILY_RESOURCE_PACK") != std::string::npos) {
            spec.currencies.emplace_back(kCurrencyCoin, 250000LL);
            return spec;
        }
        if (up.find("TRAININGTRANSFER") != std::string::npos || up.find("TRAINING_TRANSFER") != std::string::npos) {
            spec.currencies.emplace_back(ResolveCurrencyIdByNameLocked("TRANSFER_CURRENCY"), 100LL);
            return spec;
        }
        if (up.find("TEAMSKILLMOVE") != std::string::npos || up.find("_LOGO_") != std::string::npos) {
            spec.currencies.emplace_back(kCurrencyCoin, 10000LL);
            return spec;
        }
        if (up.find("DRAFT") != std::string::npos ||
            up.find("VOUCHER") != std::string::npos ||
            up.find("TICKET") != std::string::npos) {
            int64_t t_id = 1822894268LL; // WW27/WS27 Draft Ticket
            if (up.find("STELLAR") != std::string::npos || up.find("STE27") != std::string::npos) t_id = -1082607864LL;
            else if (up.find("GACHA") != std::string::npos) t_id = kCurrencyGachaToken;
            else if (up.find("KICKOFF") != std::string::npos) t_id = -1579921728LL;
            int64_t cnt = (up.find("30") != std::string::npos) ? 30LL
                        : (up.find("25") != std::string::npos) ? 25LL
                        : (up.find("20") != std::string::npos) ? 20LL
                        : (up.find("10") != std::string::npos || up.find("BUNDLE") != std::string::npos) ? 10LL
                        : (up.find("_5_") != std::string::npos) ? 5LL : 1LL;
            spec.currencies.emplace_back(t_id, cnt);
            return spec;
        }
        if (up.find("RANK_UP") != std::string::npos || up.find("RANKUP") != std::string::npos) {
            spec.currencies.emplace_back(ResolveCurrencyIdByNameLocked("RANKUP_TOKEN"), 500LL);
            return spec;
        }
        if (up.find("SHARD") != std::string::npos) {
            spec.currencies.emplace_back(-755027055LL, 200LL);
            return spec;
        }
        if (up.rfind("BOUNS_", 0) == 0 ||
            (up.find("_BOUNS") != std::string::npos || up.find("_BONUS") != std::string::npos)) {
            spec.currencies.emplace_back(kCurrencyCashGems, 1000LL);
            spec.currencies.emplace_back(kCurrencyCoin, 500000LL);
            return spec;
        }

        uint8_t mn = 114, mx = 124;
        ParseOvrBoundsFromUpperName(up, mn, mx);
        RewardPlayerSlotSpec sl;
        sl.draw_count = (up.find("PLAYER_BUNDLE") != std::string::npos) ? 3U : 1U;
        sl.min_ovr = mn;
        sl.max_ovr = mx;
        sl.rank = (mn >= 122) ? 2U : 0U;
        sl.program_mask = InferProgramMaskFromText(up, 0);
        sl.pos_grp_mask = InferPosGroupMaskFromUpperName(up);
        spec.player_slots.push_back(std::move(sl));
        spec.visual_pack_id = PickVerifiedCoverPackLocked(pid, raw_hint);
        return spec;
    }

    void RebuildCatalogIdVectorLocked() {
        catalog_card_ids_.clear();
        catalog_card_ids_.reserve(player_catalog_.size());
        for (const auto& kv : player_catalog_) {
            catalog_card_ids_.push_back(kv.first);
        }
        std::sort(catalog_card_ids_.begin(), catalog_card_ids_.end());
    }

    void SeedMinimalFallbackCatalogLocked() {
        struct FallbackDef { int32_t cid; uint8_t ovr; uint8_t pos; int64_t pr; };
        static constexpr FallbackDef kFb[] = {
            {24055214, 125, 25, 2050000000LL}, {30904952, 124, 25, 1760000000LL},
            {30924096, 123, 18,  719000000LL}, {30904984, 122,  5,  671000000LL},
            {30904956, 122, 14,  536000000LL}, {24051706, 121,  5,  449000000LL},
            {24049587, 121,  5,  460000000LL}, {24049527, 121, 27,  465000000LL},
            {30904961, 120, 23,  330000000LL}, {24051705, 120,  5,  329000000LL},
            {24051704, 119, 27,  240000000LL}, {30904983, 119,  7,  190000000LL},
            {24055246, 118,  0,  140000000LL}, {24055360, 115,  0,   51800000LL},
            {24048672, 113, 23,   41500000LL}, {24053868, 112, 25,   34000000LL},
            {24048676, 112, 14,   24300000LL}, {24055330, 112, 14,   19500000LL},
            {24055366, 112,  3,   18100000LL},
        };
        for (const auto& d : kFb) {
            CatalogPlayerEntry e;
            e.card_def_id = d.cid;
            e.ovr = d.ovr;
            e.position = d.pos;
            e.program_mask = (d.cid >= 30900000) ? (kProgIcon | kProgWs27 | kProgWw27) : (kProgWw27 | kProgWs27 | kProgEvent);
            e.player_bio_id = 1000000 + d.cid;
            e.base_price = d.pr;
            player_catalog_[d.cid] = e;
            if (card_prices_.find(d.cid) == card_prices_.end()) card_prices_[d.cid] = d.pr;
        }
        RebuildCatalogIdVectorLocked();
    }

    void ParseKind5PlayerCatalogLocked(const std::string& buf) {
        if (buf.size() < 4U) return;
        uint32_t count = 0;
        std::memcpy(&count, buf.data(), 4);
        size_t off = 4;
        for (uint32_t i = 0; i < count && off + 20U <= buf.size(); ++i) {
            CatalogPlayerEntry e;
            std::memcpy(&e.card_def_id, buf.data() + off, 4);
            e.ovr = static_cast<uint8_t>(buf[off + 4]);
            e.position = static_cast<uint8_t>(buf[off + 5]);
            std::memcpy(&e.program_mask, buf.data() + off + 6, 2);
            std::memcpy(&e.player_bio_id, buf.data() + off + 8, 4);
            std::memcpy(&e.base_price, buf.data() + off + 12, 8);
            off += 20U;
            if (e.card_def_id > 0) {
                const int64_t cid = static_cast<int64_t>(e.card_def_id);
                player_catalog_[cid] = e;
                if (card_prices_.find(cid) == card_prices_.end() && e.base_price > 0) {
                    card_prices_[cid] = e.base_price;
                }
            }
        }
        RebuildCatalogIdVectorLocked();
    }

    void ParseKind6RewardSpecsLocked(const std::string& buf) {
        if (buf.size() < 4U) return;
        uint32_t count = 0;
        std::memcpy(&count, buf.data(), 4);
        size_t off = 4;
        for (uint32_t i = 0; i < count; ++i) {
            if (off + 19U > buf.size()) break;
            int64_t sid = 0;
            ExactPackRewardSpec sp;
            uint8_t n_curr = 0;
            uint8_t n_slot = 0;
            std::memcpy(&sid, buf.data() + off, 8);
            std::memcpy(&sp.visual_pack_id, buf.data() + off + 8, 8);
            sp.flags = static_cast<uint8_t>(buf[off + 16]);
            n_curr = static_cast<uint8_t>(buf[off + 17]);
            n_slot = static_cast<uint8_t>(buf[off + 18]);
            off += 19U;

            if (off + static_cast<size_t>(n_curr) * 16U > buf.size()) break;
            sp.currencies.reserve(n_curr);
            for (uint8_t c = 0; c < n_curr; ++c) {
                int64_t cid = 0, amt = 0;
                std::memcpy(&cid, buf.data() + off, 8);
                std::memcpy(&amt, buf.data() + off + 8, 8);
                off += 16U;
                sp.currencies.emplace_back(cid, amt);
            }

            bool ok = true;
            sp.player_slots.reserve(n_slot);
            for (uint8_t s = 0; s < n_slot; ++s) {
                if (off + 9U > buf.size()) { ok = false; break; }
                RewardPlayerSlotSpec sl;
                sl.draw_count = static_cast<uint8_t>(buf[off]);
                sl.min_ovr = static_cast<uint8_t>(buf[off + 1]);
                sl.max_ovr = static_cast<uint8_t>(buf[off + 2]);
                sl.rank = static_cast<uint8_t>(buf[off + 3]);
                std::memcpy(&sl.program_mask, buf.data() + off + 4, 2);
                std::memcpy(&sl.pos_grp_mask, buf.data() + off + 6, 2);
                const uint8_t n_exp = static_cast<uint8_t>(buf[off + 8]);
                off += 9U;
                if (off + static_cast<size_t>(n_exp) * 4U > buf.size()) { ok = false; break; }
                sl.explicit_card_ids.reserve(n_exp);
                for (uint8_t e = 0; e < n_exp; ++e) {
                    int32_t ecid = 0;
                    std::memcpy(&ecid, buf.data() + off, 4);
                    off += 4U;
                    if (ecid > 0) sl.explicit_card_ids.push_back(ecid);
                }
                sp.player_slots.push_back(std::move(sl));
            }
            if (!ok) break;
            reward_specs_[sid] = std::move(sp);
        }
    }

    void ParseKind7AnimatedPacksLocked(const std::string& buf) {
        if (buf.size() < 4U) return;
        uint32_t count = 0;
        std::memcpy(&count, buf.data(), 4);
        size_t off = 4;
        for (uint32_t i = 0; i < count && off + 4U <= buf.size(); ++i) {
            int32_t pid = 0;
            std::memcpy(&pid, buf.data() + off, 4);
            off += 4U;
            animated_cover_pack_ids_.insert(static_cast<int64_t>(pid));
        }
    }

    void ParseKind8CurrencyTableLocked(const std::string& buf) {
        if (buf.size() < 4U) return;
        uint32_t count = 0;
        std::memcpy(&count, buf.data(), 4);
        size_t off = 4;
        for (uint32_t i = 0; i < count; ++i) {
            if (off + 2U > buf.size()) break;
            uint16_t nlen = 0;
            std::memcpy(&nlen, buf.data() + off, 2);
            off += 2U;
            if (off + static_cast<size_t>(nlen) + 8U > buf.size()) break;
            std::string nm(buf.data() + off, nlen);
            off += nlen;
            int64_t cid = 0;
            std::memcpy(&cid, buf.data() + off, 8);
            off += 8U;
            if (!nm.empty()) currency_name_to_id_[std::move(nm)] = cid;
        }
    }

    void RecordRecentDrawLocked(int64_t card_def_id) {
        recent_drawn_card_defs_.push_back(card_def_id);
        while (recent_drawn_card_defs_.size() > 64U) {
            recent_drawn_card_defs_.pop_front();
        }
        ++rng_draw_counter_;
    }

    // Draws authentic player card_def_ids obeying:
    //   1) Strict [slot.min_ovr, slot.max_ovr] enforcement (e.g. 121+ pack NEVER drops < 121 OVR!)
    //   2) Position group & program matching
    //   3) Realistic pyramid OVR distribution with a slight high-OVR boost (0.50 per OVR step)
    //   4) Strong anti-duplicate down-weighting against recent 64 draws & owned roster cards
    std::vector<int64_t> DrawCardDefIdsForSlotLocked(const RewardPlayerSlotSpec& slot) {
        const size_t count = std::max<size_t>(1U, std::min<size_t>(20U, static_cast<size_t>(slot.draw_count)));
        std::unordered_set<int64_t> owned_defs;
        for (const auto& c : extra_cards_) {
            if (sold_card_instance_ids_.count(c.instance_id) == 0) owned_defs.insert(c.card_def_id);
        }
        for (const auto& kv : pending_unopened_packs_) {
            for (const auto& pk : kv.second) {
                for (const auto& pc : pk.cards) owned_defs.insert(pc.card_def_id);
            }
        }
        std::unordered_set<int64_t> recent_set(recent_drawn_card_defs_.begin(), recent_drawn_card_defs_.end());

        std::vector<const CatalogPlayerEntry*> candidates;
        if (!slot.explicit_card_ids.empty()) {
            for (int32_t ecid : slot.explicit_card_ids) {
                auto it = player_catalog_.find(static_cast<int64_t>(ecid));
                if (it != player_catalog_.end()) candidates.push_back(&it->second);
            }
        }

        if (candidates.empty()) {
            const uint8_t req_min = slot.min_ovr;
            const uint8_t req_max = std::max<uint8_t>(slot.min_ovr, slot.max_ovr);

            auto collect_matching = [&](bool enforce_prog, bool enforce_pos, uint8_t lo_ovr, uint8_t hi_ovr) {
                candidates.clear();
                for (int64_t cid : catalog_card_ids_) {
                    const auto& e = player_catalog_.at(cid);
                    if (e.ovr < lo_ovr || e.ovr > hi_ovr) continue;
                    if (enforce_pos && slot.pos_grp_mask != kPosGrpAny &&
                        (FifaPosToGroupMask(e.position) & slot.pos_grp_mask) == 0U) {
                        continue;
                    }
                    if (enforce_prog && slot.program_mask != 0U &&
                        (e.program_mask & slot.program_mask) == 0U) {
                        continue;
                    }
                    candidates.push_back(&e);
                }
            };

            collect_matching(true, true, req_min, req_max);
            if (candidates.empty()) collect_matching(false, true, req_min, req_max);
            if (candidates.empty()) collect_matching(false, false, req_min, req_max);
            if (candidates.empty()) collect_matching(false, false, req_min, 130);
            if (candidates.empty() && !catalog_card_ids_.empty()) {
                uint8_t max_cat_ovr = 65;
                for (int64_t cid : catalog_card_ids_) {
                    max_cat_ovr = std::max<uint8_t>(max_cat_ovr, player_catalog_.at(cid).ovr);
                }
                collect_matching(false, false, max_cat_ovr, max_cat_ovr);
            }
        }

        std::vector<int64_t> drawn;
        drawn.reserve(count);
        if (candidates.empty()) {
            for (size_t i = 0; i < count; ++i) {
                drawn.push_back(24055214LL);
            }
            return drawn;
        }

        uint8_t eff_min_ovr = 255;
        std::map<uint8_t, size_t> tier_counts;
        for (const auto* e : candidates) {
            eff_min_ovr = std::min<uint8_t>(eff_min_ovr, e->ovr);
            tier_counts[e->ovr] += 1U;
        }

        std::unordered_set<int64_t> in_this_pack;
        std::vector<double> weights(candidates.size(), 1.0);

        for (size_t d = 0; d < count; ++d) {
            for (size_t idx = 0; idx < candidates.size(); ++idx) {
                const auto* e = candidates[idx];
                const int step = static_cast<int>(e->ovr) - static_cast<int>(eff_min_ovr);
                const double tier_total_w = std::pow(0.50, static_cast<double>(std::max(0, step)));
                const double per_card_base = tier_total_w / static_cast<double>(std::max<size_t>(1U, tier_counts[e->ovr]));
                double penalty = 1.0;
                const int64_t cid = static_cast<int64_t>(e->card_def_id);
                if (in_this_pack.count(cid) > 0) penalty *= 0.0001;
                if (recent_set.count(cid) > 0)   penalty *= 0.03;
                if (owned_defs.count(cid) > 0)   penalty *= 0.15;
                weights[idx] = std::max(1e-12, per_card_base * penalty);
            }
            std::discrete_distribution<size_t> dist(weights.begin(), weights.end());
            const size_t picked_idx = dist(rng_);
            const int64_t picked_cid = static_cast<int64_t>(candidates[picked_idx]->card_def_id);
            drawn.push_back(picked_cid);
            in_this_pack.insert(picked_cid);
            recent_set.insert(picked_cid);
            RecordRecentDrawLocked(picked_cid);
        }
        return drawn;
    }

    int64_t NextSuperstarCardDefIdLocked(uint8_t min_ovr = 118, uint8_t max_ovr = 125) {
        RewardPlayerSlotSpec sl;
        sl.draw_count = 1;
        sl.min_ovr = min_ovr;
        sl.max_ovr = max_ovr;
        const auto res = DrawCardDefIdsForSlotLocked(sl);
        return res.empty() ? 24055214LL : res.front();
    }

    static std::vector<ProtoField> BuildPlayerCardFields(const OwnedPlayerCard& c,
                                                         bool include_lineup_chem = false,
                                                         bool is_active_starter = false) {
        std::vector<ProtoField> f = {
            ProtoField::MakeVarint(1, c.instance_id),
            ProtoField::MakeVarint(2, c.card_def_id),
            ProtoField::MakeVarint(4, 0),
            ProtoField::MakeVarint(5, c.level),
            ProtoField::MakeVarint(6, c.rank),
            ProtoField::MakeVarint(7, 0),
        };
        if (is_active_starter) {
            f.push_back(ProtoField::MakeVarint(9, 1));
        }
        f.push_back(ProtoField::MakeVarint(10, 1));
        if (include_lineup_chem) {
            f.push_back(ProtoField::MakeGroup(15, {
                ProtoField::MakeVarint(1, 0),
                ProtoField::MakeVarint(2, 0),
                ProtoField::MakeVarint(3, 0),
                ProtoField::MakeVarint(4, 0),
                ProtoField::MakeVarint(5, 0),
            }));
        }
        f.push_back(ProtoField::MakeVarint(16, 0));
        f.push_back(ProtoField::MakeVarint(25, c.obtained_ms));
        f.push_back(ProtoField::MakeVarint(26, 0));
        f.push_back(ProtoField::MakeVarint(40, 0));
        return f;
    }

    OwnedPlayerCard CreatePendingCardObjectLocked(int64_t card_def_id, int32_t rank) {
        OwnedPlayerCard card;
        card.instance_id = next_card_instance_id_++;
        card.card_def_id = card_def_id;
        card.rank = std::clamp<int32_t>(rank, 0, 5);
        card.level = 0;
        card.obtained_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
        return card;
    }

    OwnedPlayerCard AddCardToRosterLocked(int64_t card_def_id, int32_t rank) {
        OwnedPlayerCard card = CreatePendingCardObjectLocked(card_def_id, rank);
        extra_cards_.push_back(card);
        return card;
    }

    struct CurrencyDeltaRecord {
        int64_t currency_id = 0;
        int64_t old_amount  = 0;
        int64_t new_amount  = 0;
    };

    CurrencyDeltaRecord ApplyExactCurrencyCreditLocked(int64_t currency_id, int64_t delta_amount) {
        const int64_t amt = std::max<int64_t>(1LL, delta_amount);
        int64_t old_v = kRichTokenCap;
        int64_t new_v = kRichTokenCap;
        if (currency_id == kCurrencyCoin) {
            old_v = coins_;
            coins_ = kRichCurrencyCap;
            new_v = coins_;
        } else if (currency_id == kCurrencyCashGems) {
            old_v = gems_;
            gems_ = kRichCurrencyCap;
            new_v = gems_;
        } else if (currency_id == kCurrencyFifaVoucher) {
            old_v = fc_points_;
            fc_points_ = kRichCurrencyCap;
            new_v = fc_points_;
        } else if (currency_id == kCurrencyXp) {
            old_v = 88888LL;
            new_v = 88888LL + amt;
        } else {
            const int64_t prev_add = custom_currency_balances_[currency_id];
            old_v = std::min<int64_t>(kRichCurrencyCap, kRichTokenCap + prev_add);
            custom_currency_balances_[currency_id] = std::min<int64_t>(kRichCurrencyCap - kRichTokenCap, prev_add + amt);
            new_v = std::min<int64_t>(kRichCurrencyCap, kRichTokenCap + custom_currency_balances_[currency_id]);
        }
        return {currency_id, old_v, new_v};
    }

    std::vector<ProtoField> BuildExactPackItemViewListFieldsLocked(
        const std::vector<OwnedPlayerCard>& cards,
        const std::vector<std::pair<int64_t, int64_t>>& currencies,
        int64_t /*unopened_visual_pack_id*/,
        int64_t outer_pack_id,
        const std::vector<std::string>& unlock_keys_in_pack,
        bool skip_opening_popup = false) const {
        std::vector<ProtoField> out;

        // ALWAYS deliver real PlayerCard (f1=2, f2=PlayerCard) and GenericCurrency (f1=3, f3={id,amt})!
        // Never emit f1=4, f6=packId — Cppia PackItemView# defines f1=4/f6 as PACKITEM_USERLOGO!
        for (const auto& c : cards) {
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, 2),
                ProtoField::MakeGroup(2, BuildPlayerCardFields(c, false, false)),
            }));
        }
        for (const auto& [curr_id, amt] : currencies) {
            if (curr_id == 0 || amt <= 0) continue;
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, 3),
                ProtoField::MakeGroup(3, {
                    ProtoField::MakeVarint(1, curr_id),
                    ProtoField::MakeVarint(2, amt),
                }),
            }));
        }

        for (const auto& uk : unlock_keys_in_pack) {
            if (IsForbiddenReverseLockKey(uk)) continue;
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, 8),
                ProtoField::MakeString(12, uk),
            }));
        }
        out.push_back(ProtoField::MakeVarint(2, 0));
        out.push_back(ProtoField::MakeVarint(3, skip_opening_popup ? 1 : 0));
        out.push_back(ProtoField::MakeVarint(4, 0));
        if (outer_pack_id != 0) {
            out.push_back(ProtoField::MakeVarint(14, outer_pack_id));
        }
        out.push_back(ProtoField::MakeVarint(15, 0));
        return out;
    }

    std::string BuildPackItemViewListResponseLocked(
        const std::vector<OwnedPlayerCard>& cards,
        const std::vector<std::pair<int64_t, int64_t>>& currencies,
        int64_t pack_id,
        const std::vector<std::string>& unlock_keys_in_pack) const {
        return pb::SerializeMessage(
            BuildExactPackItemViewListFieldsLocked(cards, currencies, 0LL, pack_id, unlock_keys_in_pack, false));
    }

    void DeliverExactPacksViaNotification256Locked(const std::vector<int64_t>& pack_ids,
                                                   bool /*use_two_stage_cover_for_players*/ = false,
                                                   bool skip_opening_popup = false) {
        if (pack_ids.empty()) return;
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        std::vector<ProtoField> display_pack_items;
        std::vector<CurrencyDeltaRecord> deltas;
        std::vector<OwnedPlayerCard> immediately_added_cards;

        for (int64_t pid : pack_ids) {
            ExactPackRewardSpec spec;
            auto sit = reward_specs_.find(pid);
            if (sit != reward_specs_.end()) {
                spec = sit->second;
            } else {
                std::string pname;
                auto nit = live_cardpack_names_.find(pid);
                if (nit != live_cardpack_names_.end()) pname = nit->second;
                spec = InferExactPackSpecFromHintLocked(pid, pname);
            }

            if ((spec.flags & 1U) != 0U || starpass_offer_ids_.count(pid) > 0) {
                starpass_premium_ = true;
                starpass_level_ = 100;
            }

            if (spec.player_slots.empty()) {
                std::vector<std::pair<int64_t, int64_t>> currs = spec.currencies;
                if (currs.empty()) {
                    currs.emplace_back(kCurrencyCashGems, 500LL);
                }
                for (const auto& [cid, amt] : currs) {
                    deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
                }
                display_pack_items.push_back(ProtoField::MakeGroup(1, {
                    ProtoField::MakeGroup(1, BuildExactPackItemViewListFieldsLocked({}, currs, 0LL, pid, {}, skip_opening_popup)),
                }));
            } else {
                std::vector<OwnedPlayerCard> rolled_cards;
                for (const auto& slot : spec.player_slots) {
                    const auto cids = DrawCardDefIdsForSlotLocked(slot);
                    for (int64_t cid : cids) {
                        rolled_cards.push_back(CreatePendingCardObjectLocked(cid, static_cast<int32_t>(slot.rank)));
                    }
                }
                const int64_t vpack = PickVerifiedCoverPackLocked(
                    spec.visual_pack_id != 0 ? spec.visual_pack_id : pid,
                    live_cardpack_names_.count(pid) ? live_cardpack_names_.at(pid) : "");

                for (const auto& rc : rolled_cards) {
                    extra_cards_.push_back(rc);
                    immediately_added_cards.push_back(rc);
                }
                for (const auto& [cid, amt] : spec.currencies) {
                    deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
                }
                display_pack_items.push_back(ProtoField::MakeGroup(1, {
                    ProtoField::MakeGroup(1, BuildExactPackItemViewListFieldsLocked(
                        rolled_cards, spec.currencies, 0LL, vpack != 0 ? vpack : pid, {}, skip_opening_popup)),
                }));
            }
        }

        if (deltas.empty()) {
            deltas.push_back({kCurrencyCoin, coins_, coins_});
        }
        for (const auto& d : deltas) {
            display_pack_items.push_back(ProtoField::MakeGroup(2, {
                ProtoField::MakeVarint(1, d.currency_id),
                ProtoField::MakeVarint(2, d.old_amount),
                ProtoField::MakeVarint(3, d.new_amount),
            }));
        }

        if (!immediately_added_cards.empty()) {
            std::vector<ProtoField> added_grp;
            added_grp.reserve(immediately_added_cards.size());
            for (const auto& c : immediately_added_cards) {
                added_grp.push_back(ProtoField::MakeGroup(1, BuildPlayerCardFields(c, false, false)));
            }
            display_pack_items.push_back(ProtoField::MakeGroup(3, std::move(added_grp)));
        }

        pending_notifications_.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, next_notification_id_++),
            ProtoField::MakeVarint(2, 256LL),
            ProtoField::MakeVarint(5, kDefaultUserId),
            ProtoField::MakeVarint(6, now_sec),
            ProtoField::MakeGroup(64, std::move(display_pack_items)),
        }));
    }

    void DeliverPureCurrencyRewardNotificationLocked(
        int64_t pack_id,
        const std::vector<std::pair<int64_t, int64_t>>& currencies) {
        if (currencies.empty()) return;
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        std::vector<ProtoField> display_pack_items;
        std::vector<CurrencyDeltaRecord> deltas;
        for (const auto& [cid, amt] : currencies) {
            deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
        }
        display_pack_items.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeGroup(1, BuildExactPackItemViewListFieldsLocked({}, currencies, 0LL, pack_id, {})),
        }));
        for (const auto& d : deltas) {
            display_pack_items.push_back(ProtoField::MakeGroup(2, {
                ProtoField::MakeVarint(1, d.currency_id),
                ProtoField::MakeVarint(2, d.old_amount),
                ProtoField::MakeVarint(3, d.new_amount),
            }));
        }
        pending_notifications_.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, next_notification_id_++),
            ProtoField::MakeVarint(2, 256LL),
            ProtoField::MakeVarint(5, kDefaultUserId),
            ProtoField::MakeVarint(6, now_sec),
            ProtoField::MakeGroup(64, std::move(display_pack_items)),
        }));
    }

    void QueueDirectPlayerRevealNotificationLocked(int64_t pack_id,
                                                   const std::vector<OwnedPlayerCard>& cards,
                                                   int64_t notif_type = 256LL) {
        if (cards.empty()) return;
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        std::vector<ProtoField> display_pack_items;
        display_pack_items.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeGroup(1, BuildExactPackItemViewListFieldsLocked(cards, {}, 0LL, pack_id, {})),
        }));
        display_pack_items.push_back(ProtoField::MakeGroup(2, {
            ProtoField::MakeVarint(1, kCurrencyCoin),
            ProtoField::MakeVarint(2, coins_),
            ProtoField::MakeVarint(3, coins_),
        }));
        std::vector<ProtoField> added_cards_grp;
        added_cards_grp.reserve(cards.size());
        for (const auto& c : cards) {
            added_cards_grp.push_back(ProtoField::MakeGroup(1, BuildPlayerCardFields(c, false, false)));
        }
        display_pack_items.push_back(ProtoField::MakeGroup(3, std::move(added_cards_grp)));

        pending_notifications_.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, next_notification_id_++),
            ProtoField::MakeVarint(2, notif_type),
            ProtoField::MakeVarint(5, kDefaultUserId),
            ProtoField::MakeVarint(6, now_sec),
            ProtoField::MakeGroup(64, std::move(display_pack_items)),
        }));
    }

    void QueueCardsAddedOnlyNotificationLocked(const std::vector<OwnedPlayerCard>& cards,
                                               const std::vector<CurrencyDeltaRecord>& extra_deltas = {}) {
        if (cards.empty() && extra_deltas.empty()) return;
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        std::vector<ProtoField> display_pack_items;
        if (extra_deltas.empty()) {
            display_pack_items.push_back(ProtoField::MakeGroup(2, {
                ProtoField::MakeVarint(1, kCurrencyCoin),
                ProtoField::MakeVarint(2, coins_),
                ProtoField::MakeVarint(3, coins_),
            }));
        } else {
            for (const auto& d : extra_deltas) {
                display_pack_items.push_back(ProtoField::MakeGroup(2, {
                    ProtoField::MakeVarint(1, d.currency_id),
                    ProtoField::MakeVarint(2, d.old_amount),
                    ProtoField::MakeVarint(3, d.new_amount),
                }));
            }
        }
        if (!cards.empty()) {
            std::vector<ProtoField> added_cards_grp;
            added_cards_grp.reserve(cards.size());
            for (const auto& c : cards) {
                added_cards_grp.push_back(ProtoField::MakeGroup(1, BuildPlayerCardFields(c, false, false)));
            }
            display_pack_items.push_back(ProtoField::MakeGroup(3, std::move(added_cards_grp)));
        }
        pending_notifications_.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, next_notification_id_++),
            ProtoField::MakeVarint(2, 256LL),
            ProtoField::MakeVarint(5, kDefaultUserId),
            ProtoField::MakeVarint(6, now_sec),
            ProtoField::MakeGroup(64, std::move(display_pack_items)),
        }));
    }

    void QueueUserSnapshotNotificationLocked() {
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        std::vector<ProtoField> user_fields;
        const std::string tpl = FindTemplateLocked("game/user/load", "game/user/load");
        if (!tpl.empty()) {
            pb::ParseMessage(tpl, user_fields);
        }
        PatchUserFieldsLocked(user_fields);

        pending_notifications_.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 0),
            ProtoField::MakeVarint(2, 260), // NotificationType 260 = User Updated
            ProtoField::MakeVarint(3, kDefaultUserId),
            ProtoField::MakeVarint(5, kDefaultUserId),
            ProtoField::MakeVarint(6, now_sec),
            ProtoField::MakeGroup(29, std::move(user_fields)),
        }));
    }

    std::string DrainPendingNotificationsLocked(int64_t client_cursor = 0) {
        if (pending_notifications_.empty()) {
            return pb::SerializeMessage({ProtoField::MakeVarint(2, client_cursor)});
        }
        std::vector<ProtoField> out = std::move(pending_notifications_);
        pending_notifications_.clear();
        out.push_back(ProtoField::MakeVarint(2, client_cursor));
        return pb::SerializeMessage(out);
    }

    std::string HandleStoreBuyLocked(const std::string& path, const std::string& query) {
        // Parse buyId from game/store/buy/<buyId>, buy_with_wildcard/<buyId>/..., purchase_custom_item/<buyId>, buy_mtx/<buyId>
        int64_t buy_id = -1115862184LL;
        static const char* const kBuyPrefixes[] = {
            "game/store/buy/",
            "game/store/buy_with_wildcard/",
            "game/store/purchase_custom_item/",
            "game/store/buy_mtx_consume/",
            "game/store/buy_mtx/",
        };
        std::string id_tok;
        for (const char* pfx : kBuyPrefixes) {
            if (path.rfind(pfx, 0) == 0) {
                id_tok = path.substr(std::strlen(pfx));
                const size_t sl = id_tok.find('/');
                if (sl != std::string::npos) id_tok.resize(sl);
                break;
            }
        }
        try {
            if (!id_tok.empty()) buy_id = std::stoll(id_tok);
        } catch (...) {
        }

        int count = 1;
        const size_t cpos = query.find("count=");
        if (cpos != std::string::npos) {
            try {
                count = std::clamp(std::stoi(query.substr(cpos + 6)), 1, 10);
            } catch (...) {
            }
        }

        if (starpass_offer_ids_.count(buy_id) > 0) {
            starpass_premium_ = true;
            starpass_level_ = 100;
        }

        // Keep currencies permanently topped up so rich experience never depletes!
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;

        std::vector<int64_t> base_pack_ids;
        auto it = offer_reward_packs_.find(buy_id);
        if (it != offer_reward_packs_.end() && !it->second.empty()) {
            base_pack_ids = it->second;
        } else {
            base_pack_ids.push_back(buy_id);
        }

        std::vector<int64_t> expanded_pack_ids;
        expanded_pack_ids.reserve(base_pack_ids.size() * static_cast<size_t>(count));

        for (int c = 0; c < count; ++c) {
            for (int64_t pid : base_pack_ids) {
                expanded_pack_ids.push_back(pid);
            }
        }

        DeliverExactPacksViaNotification256Locked(expanded_pack_ids, false, false);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();

        std::vector<ProtoField> resp;
        resp.reserve(expanded_pack_ids.size());
        for (int64_t pid : expanded_pack_ids) {
            resp.push_back(ProtoField::MakeGroup(1, {ProtoField::MakeVarint(3, pid)}));
        }
        return pb::SerializeMessage(resp);
    }

    std::string HandleCardPackOpen2Locked(const std::string& path) {
        int64_t pack_id = 0;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            try {
                pack_id = std::stoll(path.substr(sl + 1));
            } catch (...) {
            }
        }

        std::vector<std::string> pack_unlocks;
        std::vector<std::pair<int64_t, int64_t>> tpl_currencies;
        const std::string tpl = (rpc_templates_.count(path) > 0) ? rpc_templates_.at(path) : std::string();
        if (!tpl.empty()) {
            std::vector<ProtoField> tf;
            if (pb::ParseMessage(tpl, tf)) {
                for (const auto& f : tf) {
                    if (f.field_num == 1 && f.wire_type == 3) {
                        for (const auto& sf : f.group_fields) {
                            if (sf.field_num == 12 && sf.wire_type == 2 && !sf.bytes_val.empty()) {
                                if (!IsForbiddenReverseLockKey(sf.bytes_val)) {
                                    pack_unlocks.push_back(sf.bytes_val);
                                    unlocked_keys_.insert(sf.bytes_val);
                                }
                            } else if (sf.field_num == 3 && sf.wire_type == 3) {
                                int64_t cid = 0, amt = 0;
                                for (const auto& cf : sf.group_fields) {
                                    if (cf.field_num == 1 && cf.wire_type == 0) cid = cf.SignedVarint();
                                    else if (cf.field_num == 2 && cf.wire_type == 0) amt = cf.SignedVarint();
                                }
                                if (cid != 0 && amt > 0) tpl_currencies.emplace_back(cid, amt);
                            }
                        }
                    }
                }
            }
        }

        auto qit = pending_unopened_packs_.find(pack_id);
        if ((qit == pending_unopened_packs_.end() || qit->second.empty()) && pack_id == 0) {
            for (auto it = pending_unopened_packs_.begin(); it != pending_unopened_packs_.end(); ++it) {
                if (!it->second.empty()) { qit = it; break; }
            }
        }
        if (qit != pending_unopened_packs_.end() && !qit->second.empty()) {
            PendingUnopenedPack popped = std::move(qit->second.front());
            qit->second.pop_front();
            if (qit->second.empty()) pending_unopened_packs_.erase(qit);

            for (const auto& c : popped.cards) {
                extra_cards_.push_back(c);
            }
            std::vector<CurrencyDeltaRecord> deltas;
            for (const auto& [cid, amt] : popped.currencies) {
                deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
            }
            QueueCardsAddedOnlyNotificationLocked(popped.cards, deltas);
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return BuildPackItemViewListResponseLocked(
                popped.cards, popped.currencies, pack_id != 0 ? pack_id : popped.visual_pack_id, pack_unlocks);
        }

        if (!tpl_currencies.empty() || !pack_unlocks.empty()) {
            std::vector<CurrencyDeltaRecord> deltas;
            for (const auto& [cid, amt] : tpl_currencies) {
                deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
            }
            QueueCardsAddedOnlyNotificationLocked({}, deltas);
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return BuildPackItemViewListResponseLocked({}, tpl_currencies, pack_id, pack_unlocks);
        }

        auto sit = reward_specs_.find(pack_id);
        if (sit != reward_specs_.end()) {
            std::vector<OwnedPlayerCard> cards;
            for (const auto& sl_spec : sit->second.player_slots) {
                for (int64_t cid : DrawCardDefIdsForSlotLocked(sl_spec)) {
                    cards.push_back(AddCardToRosterLocked(cid, static_cast<int32_t>(sl_spec.rank)));
                }
            }
            std::vector<CurrencyDeltaRecord> deltas;
            for (const auto& [cid, amt] : sit->second.currencies) {
                deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
            }
            QueueCardsAddedOnlyNotificationLocked(cards, deltas);
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return BuildPackItemViewListResponseLocked(cards, sit->second.currencies, pack_id, pack_unlocks);
        }

        const OwnedPlayerCard star = AddCardToRosterLocked(NextSuperstarCardDefIdLocked(115, 125), 2);
        QueueCardsAddedOnlyNotificationLocked({star});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return BuildPackItemViewListResponseLocked({star}, {}, pack_id, pack_unlocks);
    }

    std::string HandleCardPackOpenMultipleLocked() {
        std::vector<OwnedPlayerCard> all_opened_cards;
        std::vector<std::pair<int64_t, int64_t>> all_currencies;
        std::vector<CurrencyDeltaRecord> deltas;

        for (auto it = pending_unopened_packs_.begin(); it != pending_unopened_packs_.end();) {
            while (!it->second.empty()) {
                PendingUnopenedPack popped = std::move(it->second.front());
                it->second.pop_front();
                for (const auto& c : popped.cards) {
                    extra_cards_.push_back(c);
                    all_opened_cards.push_back(c);
                }
                for (const auto& [cid, amt] : popped.currencies) {
                    all_currencies.emplace_back(cid, amt);
                    deltas.push_back(ApplyExactCurrencyCreditLocked(cid, amt));
                }
            }
            it = pending_unopened_packs_.erase(it);
        }

        if (all_opened_cards.empty() && all_currencies.empty()) {
            all_opened_cards.push_back(AddCardToRosterLocked(NextSuperstarCardDefIdLocked(115, 125), 2));
            all_opened_cards.push_back(AddCardToRosterLocked(NextSuperstarCardDefIdLocked(118, 125), 3));
        }

        QueueCardsAddedOnlyNotificationLocked(all_opened_cards, deltas);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return BuildPackItemViewListResponseLocked(all_opened_cards, all_currencies, 0, {});
    }

    std::string HandleApplySelectablePackLocked(const std::string& path, const std::string& query) {
        int64_t sel_id = 0;
        try {
            sel_id = std::stoll(path.substr(std::strlen("game/card/pack/applySelectablePack/")));
        } catch (...) {
        }
        size_t chosen_idx = 0;
        const size_t ipos = query.find("index=");
        if (ipos != std::string::npos) {
            try {
                const int raw_idx = std::stoi(query.substr(ipos + 6));
                if (raw_idx >= 0) chosen_idx = static_cast<size_t>(raw_idx);
            } catch (...) {
            }
        }
        int64_t chosen_cid = 0;
        auto pit = pending_selectable_packs_.find(sel_id);
        if (pit != pending_selectable_packs_.end() && !pit->second.empty()) {
            chosen_cid = pit->second[chosen_idx % pit->second.size()];
            pending_selectable_packs_.erase(pit);
        } else {
            chosen_cid = NextSuperstarCardDefIdLocked(118, 125);
        }

        const OwnedPlayerCard added = AddCardToRosterLocked(chosen_cid, 4);
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        QueueCardsAddedOnlyNotificationLocked({added});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return BuildPackItemViewListResponseLocked({added}, {}, 0, {});
    }

    struct StaticPoolScheduleEntry {
        int64_t pool_id;
        int64_t draw_limit;
        int64_t begin_sec;
        int64_t end_sec;
        int64_t draw_rule_id;
        int64_t ticket_curr_id;
        int64_t alt_ticket_curr_id;
    };

    static const std::vector<StaticPoolScheduleEntry>& GetActivePlayerItemPools() {
        static const std::vector<StaticPoolScheduleEntry> kPools = {
            // Active S11 WW27 (Noel), WS27 (Winter Sale), STELLAR26 & Kickoff Pools verified from seq=246, 2061, 3465!
            { 1116976264LL, 999LL, 1789002000LL, 1924991999LL,  270298059LL, -1579921728LL,           0LL},
            { -396589400LL, 999LL, 1797469200LL, 1924991999LL,  402858832LL,  1822894268LL,           0LL}, // cardpool_S11_WW27_C
            { -396589399LL, 999LL, 1797469200LL, 1924991999LL,  402858832LL,  1822894268LL,           0LL}, // cardpool_S11_WW27_D
            { -396589398LL, 999LL, 1797469200LL, 1924991999LL,  402858832LL,  1822894268LL,           0LL}, // cardpool_S11_WW27_E
            { -396589397LL, 999LL, 1797469200LL, 1924991999LL,  402858832LL,  1822894268LL,           0LL}, // cardpool_S11_WW27_F
            { 1901218930LL, 999LL, 1797469200LL, 1924991999LL,  596589822LL,  1822894268LL,           0LL}, // cardpool_s11_WS27_1
            { 1901218931LL, 999LL, 1797469200LL, 1924991999LL,  596589822LL,  1822894268LL,           0LL}, // cardpool_s11_WS27_2
            {-1532274196LL, 999LL, 1797469200LL, 1924991999LL, 1082333038LL,  1822894268LL, -1082607864LL}, // cardpool_S11_STELLAR26_CAPRICORN
            {-1977187489LL, 999LL, 1789002000LL, 1924991999LL, -194867669LL, -1579921728LL,           0LL}, // cardpool_s10_wd0910_kickoff
            { 1862563689LL, 999LL, 1768266000LL, 1924991999LL,-1380885411LL, -1579921728LL,           0LL}, // cardpool_s10_kickoff
        };
        return kPools;
    }

    static int64_t LookupDrawRuleIdForPool(int64_t pool_id) {
        for (const auto& p : GetActivePlayerItemPools()) {
            if (p.pool_id == pool_id) return p.draw_rule_id;
        }
        return 402858832LL;
    }

    std::string HandlePlayerItemPoolGetDataLocked() const {
        const auto& pools = GetActivePlayerItemPools();
        std::vector<ProtoField> out;
        std::map<int64_t, int32_t> rule_totals;

        for (const auto& p : pools) {
            int32_t drawn = 0;
            auto dit = pool_draw_counts_.find(p.pool_id);
            if (dit != pool_draw_counts_.end()) {
                drawn = dit->second % 500;
            }
            rule_totals[p.draw_rule_id] += drawn;
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, p.pool_id),
                ProtoField::MakeVarint(2, drawn),
            }));
        }

        for (const auto& [rule_id, r_cnt] : rule_totals) {
            if (r_cnt > 0) {
                out.push_back(ProtoField::MakeGroup(2, {
                    ProtoField::MakeVarint(1, rule_id),
                    ProtoField::MakeVarint(2, r_cnt),
                    ProtoField::MakeVarint(3, r_cnt),
                    ProtoField::MakeVarint(3, 0LL),
                    ProtoField::MakeVarint(3, 0LL),
                }));
            }
        }

        for (const auto& p : pools) {
            std::vector<ProtoField> def_grp = {
                ProtoField::MakeVarint(1, p.pool_id),
                ProtoField::MakeVarint(2, p.draw_limit),
                ProtoField::MakeVarint(3, p.begin_sec),
                ProtoField::MakeVarint(4, p.end_sec),
                ProtoField::MakeVarint(5, p.draw_rule_id),
                ProtoField::MakeVarint(6, p.ticket_curr_id),
            };
            if (p.alt_ticket_curr_id != 0) {
                def_grp.push_back(ProtoField::MakeVarint(7, p.alt_ticket_curr_id));
            }
            out.push_back(ProtoField::MakeGroup(3, std::move(def_grp)));
        }
        return pb::SerializeMessage(out);
    }

    std::string HandlePlayerItemPoolPurchaseLocked(const std::string& plain_req) {
        // Verified from golden captures (seq=2168, 3566, 3830):
        //   Request: { f1: poolId, f2: drawType (1 = PLAYER_ITEM_POOL_ONE -> 1 card, 2 = PLAYER_ITEM_POOL_TEN -> 10 cards!), f3: backCurrencyId }
        //   Response: { f1 GROUP: { f1: poolId, f2: totalDrawn }, f2 GROUP: { f1: drawRuleId, f2: total, repeated f3: tierCounts }, repeated f3: tierPerCard }
        int64_t pool_id = 1116976264LL;
        int32_t draw_count = 1;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0 && f.SignedVarint() != 0) {
                pool_id = f.SignedVarint();
            } else if (f.field_num == 2 && f.wire_type == 0) {
                const int64_t dt = f.SignedVarint();
                if (dt == 2LL || dt == 10LL) {
                    draw_count = 10;
                } else if (dt > 2LL && dt <= 20LL) {
                    draw_count = static_cast<int32_t>(dt);
                } else {
                    draw_count = 1;
                }
            }
        }
        int32_t& slot_cnt = pool_draw_counts_[pool_id];
        if (slot_cnt + draw_count >= 900) slot_cnt = 0; // Keep below 999 limit for infinite drawing!
        const int32_t new_total = (slot_cnt += draw_count);
        const int64_t rule_id = LookupDrawRuleIdForPool(pool_id);

        RewardPlayerSlotSpec pool_slot;
        pool_slot.draw_count = static_cast<uint8_t>(std::clamp<int32_t>(draw_count, 1, 20));
        int64_t pool_cover_pack = kCoverPackWw27;
        int32_t tier1_min_ovr = 121;
        if (pool_id == 1116976264LL || pool_id == -1977187489LL || pool_id == 1862563689LL) {
            pool_slot.min_ovr = 108;
            pool_slot.max_ovr = 123;
            pool_slot.program_mask = kProgBase | kProgEvent;
            pool_cover_pack = kCoverPackWelcome;
            tier1_min_ovr = 115;
        } else if (pool_id == -1532274196LL) {
            pool_slot.min_ovr = 115;
            pool_slot.max_ovr = 125;
            pool_slot.program_mask = kProgStellar;
            pool_cover_pack = kCoverPackStellar;
        } else if (pool_id == 1901218930LL || pool_id == 1901218931LL) {
            pool_slot.min_ovr = 112;
            pool_slot.max_ovr = 125;
            pool_slot.program_mask = kProgWs27;
            pool_cover_pack = kCoverPackWw27;
        } else {
            pool_slot.min_ovr = 112;
            pool_slot.max_ovr = 125;
            pool_slot.program_mask = kProgWw27;
            pool_cover_pack = kCoverPackWw27;
        }
        const auto drawn_cids = DrawCardDefIdsForSlotLocked(pool_slot);

        std::vector<OwnedPlayerCard> awarded;
        awarded.reserve(drawn_cids.size());
        for (int64_t cid : drawn_cids) {
            awarded.push_back(AddCardToRosterLocked(cid, 0));
        }
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        QueueDirectPlayerRevealNotificationLocked(pool_cover_pack, awarded, 13003LL);
        QueueCardsAddedOnlyNotificationLocked(awarded);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();

        std::vector<ProtoField> resp = {
            ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, pool_id),
                ProtoField::MakeVarint(2, new_total),
            }),
            ProtoField::MakeGroup(2, {
                ProtoField::MakeVarint(1, rule_id),
                ProtoField::MakeVarint(2, new_total),
                ProtoField::MakeVarint(3, new_total),
                ProtoField::MakeVarint(3, 0LL),
                ProtoField::MakeVarint(3, 0LL),
            }),
        };
        for (int32_t i = 0; i < draw_count; ++i) {
            const int32_t ovr_i = (static_cast<size_t>(i) < awarded.size())
                ? static_cast<int32_t>(player_catalog_.count(awarded[static_cast<size_t>(i)].card_def_id)
                                       ? player_catalog_.at(awarded[static_cast<size_t>(i)].card_def_id).ovr
                                       : 118)
                : 118;
            resp.push_back(ProtoField::MakeVarint(3, (ovr_i >= tier1_min_ovr) ? 1LL : 2LL));
        }
        return pb::SerializeMessage(resp);
    }

    std::string HandleObjectiveOrBonusClaimByPathLocked(const std::string& path) {
        int64_t target_id = 0;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            const std::string tail = path.substr(sl + 1);
            if (IsSignedNumericIdSegment(tail)) {
                try {
                    target_id = std::stoll(tail);
                } catch (...) {
                }
            }
        }

        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;

        if (target_id != 0 && reward_specs_.find(target_id) != reward_specs_.end()) {
            DeliverExactPacksViaNotification256Locked({target_id}, true);
        } else {
            DeliverPureCurrencyRewardNotificationLocked(
                target_id, {{kCurrencyCashGems, 500LL}, {kCurrencyCoin, 250000LL}});
        }
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return {};
    }

    std::string HandleDailyQuestRefreshObjectiveLocked(const std::string& path) const {
        // Verified in Cppia (_onRefreshQuestSuccessed): returns single QuestProgressData { f1: objId, f2: status, f3: progressVal, f4: thresholds }
        int64_t obj_id = 0;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            try {
                obj_id = std::stoll(path.substr(sl + 1));
            } catch (...) {
            }
        }
        const std::string tpl = FindTemplateLocked("game/dailyQuests/getData/-787280279", "game/dailyQuests/getData/-787280279");
        std::vector<ProtoField> dq_fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, dq_fields)) {
            const std::vector<ProtoField>* first_qp = nullptr;
            for (const auto& f : dq_fields) {
                if (f.field_num == 3 && f.wire_type == 3) {
                    if (!first_qp) first_qp = &f.group_fields;
                    for (const auto& qf : f.group_fields) {
                        if (qf.field_num == 1 && qf.wire_type == 0 && obj_id != 0 && qf.SignedVarint() == obj_id) {
                            return pb::SerializeMessage(f.group_fields);
                        }
                    }
                }
            }
            if (first_qp != nullptr) {
                auto copy = *first_qp;
                if (obj_id != 0) pb::UpsertVarint(copy, 1, obj_id);
                return pb::SerializeMessage(copy);
            }
        }
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, obj_id != 0 ? obj_id : 1LL),
            ProtoField::MakeVarint(2, 1LL),
            ProtoField::MakeVarint(3, 1LL),
            ProtoField::MakeVarint(4, 1LL),
        });
    }

    std::string HandleDailyQuestClaimLocked(const std::string& path) {
        DeliverPureCurrencyRewardNotificationLocked(
            0LL, {{kCurrencyCashGems, 400LL}, {-1232482753LL, 100LL}});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        const std::string tpl = FindTemplateLocked("game/dailyQuests/getData/-787280279", "game/dailyQuests/getData/-787280279");
        std::vector<ProtoField> dq_fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, dq_fields)) {
            if (path.rfind("game/dailyQuests/claimRoundReward/", 0) == 0) {
                pb::UpsertVarint(dq_fields, 4, 1LL);
            }
            return pb::SerializeMessage(dq_fields);
        }
        return tpl;
    }

    std::string HandleCumulativeEventsGetDataLocked(const std::string& full_uri, const std::string& path) const {
        const std::string tpl = FindTemplateLocked(full_uri, path);
        std::vector<ProtoField> top;
        if (!tpl.empty() && pb::ParseMessage(tpl, top)) {
            for (auto& f : top) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    int64_t oid = 0;
                    for (const auto& sf : f.group_fields) {
                        if (sf.field_num == 1 && sf.wire_type == 0) oid = sf.SignedVarint();
                    }
                    if (oid != 0 && claimed_cumulative_objectives_.count(oid) > 0) {
                        pb::UpsertVarint(f.group_fields, 2, 1LL); // CumulativeEventsData._isClaimed = true
                    }
                }
            }
            return pb::SerializeMessage(top);
        }
        return tpl;
    }

    std::string HandleCumulativeEventsClaimBonusLocked(const std::string& path) {
        // Verified in Cppia & golden seq (15B): CumulativeEventsData { f1: _objectiveId, f2: _isClaimed (bool), f3: _thresholds }
        int64_t obj_id = -1368457400LL;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            try {
                obj_id = std::stoll(path.substr(sl + 1));
            } catch (...) {
            }
        }
        claimed_cumulative_objectives_.insert(obj_id);

        int64_t threshold_val = 1LL;
        const std::string get_tpl = FindTemplateLocked(
            "game/cumulativeEvents/getData/LOGINBONUS_260924",
            "game/cumulativeEvents/getData/LOGINBONUS_260924");
        std::vector<ProtoField> list_top;
        if (!get_tpl.empty() && pb::ParseMessage(get_tpl, list_top)) {
            for (const auto& f : list_top) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    int64_t fid = 0, fth = 1;
                    for (const auto& sf : f.group_fields) {
                        if (sf.field_num == 1 && sf.wire_type == 0) fid = sf.SignedVarint();
                        else if (sf.field_num == 3 && sf.wire_type == 0) fth = sf.SignedVarint();
                    }
                    if (fid == obj_id) {
                        threshold_val = fth;
                        break;
                    }
                }
            }
        }

        HandleObjectiveOrBonusClaimByPathLocked(path);
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, obj_id),
            ProtoField::MakeVarint(2, 1LL), // _isClaimed = true
            ProtoField::MakeVarint(3, threshold_val),
        });
    }

    // ------------------------------------------------------------------------
    // Full Premium Star Pass (StarPass10005)
    // ------------------------------------------------------------------------
    std::vector<ProtoField> BuildStarPassRecordFieldsLocked() const {
        const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
        const int64_t exp_sec = now_sec + 90LL * 86400LL;
        return {
            ProtoField::MakeVarint(1, 10005LL),                     // StarPass10005 (WW27)
            ProtoField::MakeVarint(2, starpass_level_),             // Level 100 (Max!)
            ProtoField::MakeVarint(3, 250LL),                       // levelProgress
            ProtoField::MakeVarint(4, 25000LL),                     // activeCredits
            ProtoField::MakeVarint(5, 1798506000LL),                // activeCreditLimitStartTime
            ProtoField::MakeVarint(6, 50000LL),                     // activeCreditsLimit
            ProtoField::MakeVarint(7, 100LL),                       // activeCreditBonusRatio
            ProtoField::MakeVarint(8, starpass_premium_ ? 1LL : 0LL), // premiumPassTicketPurchased = 1!
            ProtoField::MakeVarint(9, 10LL),                        // creditBonusTicketCount
            ProtoField::MakeVarint(10, 0LL),                        // loopRewardClaimedCount
            ProtoField::MakeVarint(11, starpass_normal_claimed_),   // normalRewardClaimedLevel
            ProtoField::MakeVarint(12, starpass_premium_claimed_),  // premiumRewardClaimedLevel
            ProtoField::MakeVarint(13, 250LL),                      // fvSystemValue
            ProtoField::MakeVarint(14, 250LL),                      // creditSystemValue
            ProtoField::MakeVarint(15, 1798537228LL),               // createdTime
            ProtoField::MakeVarint(16, exp_sec),                    // expiredTime
            ProtoField::MakeVarint(17, now_sec),                    // updatedTime
        };
    }

    std::string BuildStarPassGetResponseLocked() const {
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, kDefaultUserId),
            ProtoField::MakeGroup(2, BuildStarPassRecordFieldsLocked()),
        });
    }

    std::string HandleStarPassClaimLocked() {
        starpass_premium_ = true;
        starpass_level_ = 100;
        starpass_normal_claimed_ = 100;
        starpass_premium_claimed_ = 100;

        RewardPlayerSlotSpec sp_slot;
        sp_slot.draw_count = 2;
        sp_slot.min_ovr = 120;
        sp_slot.max_ovr = 125;
        sp_slot.rank = 4;
        sp_slot.program_mask = kProgWw27 | kProgIcon;

        ExactPackRewardSpec sp_spec;
        sp_spec.visual_pack_id = kCoverPackWw27;
        sp_spec.currencies = {
            {kCurrencyFifaVoucher, 2000LL},
            {kCurrencyCashGems, 5000LL},
            {ResolveCurrencyIdByNameLocked("RANKUP_TOKEN"), 1000LL},
        };
        sp_spec.player_slots = {sp_slot};
        reward_specs_[10005LL] = sp_spec;

        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        DeliverExactPacksViaNotification256Locked({10005LL}, true);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();

        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, BuildStarPassRecordFieldsLocked()),
        });
    }

    std::string HandleStarPassBuyProgressLocked() {
        // Verified in Cppia (_onBuyProgressComplete): RequestBuyProgress returns bare StarPassRecord { f1..f17 } (NO outer f1 GROUP!)
        starpass_premium_ = true;
        starpass_level_ = 100;
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage(BuildStarPassRecordFieldsLocked());
    }

    // ------------------------------------------------------------------------
    // Roster, Lineup Slot f6 Replacement, Player Leveling & Exchange
    // ------------------------------------------------------------------------
    void SeedRosterCounterFromTemplateLocked() {
        const std::string tpl = FindTemplateLocked("game/user/roster", "game/user/roster");
        if (tpl.empty()) return;
        std::vector<ProtoField> top;
        if (!pb::ParseMessage(tpl, top)) return;
        int64_t max_id = 1000LL;
        for (const auto& f : top) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& cf : f.group_fields) {
                    if (cf.field_num == 2 && cf.wire_type == 0) {
                        max_id = std::max<int64_t>(max_id, cf.SignedVarint() + 10);
                    } else if (cf.field_num == 1 && cf.wire_type == 3) {
                        int64_t inst_id = 0;
                        for (const auto& pf : cf.group_fields) {
                            if (pf.field_num == 1 && pf.wire_type == 0) {
                                inst_id = pf.SignedVarint();
                                max_id = std::max<int64_t>(max_id, inst_id + 10);
                            }
                        }
                        if (inst_id > 0) {
                            template_roster_ids_.insert(inst_id);
                            template_cards_[inst_id] = cf.group_fields;
                        }
                    }
                }
            } else if (f.field_num == 3 && f.wire_type == 3) {
                for (const auto& lf : f.group_fields) {
                    if (lf.field_num == 1 && lf.wire_type == 3) {
                        for (const auto& slot_grp : lf.group_fields) {
                            if ((slot_grp.field_num != 1 && slot_grp.field_num != 26) || slot_grp.wire_type != 3) {
                                continue;
                            }
                            int64_t slot_f6 = -1;
                            int64_t inst_id = 0;
                            const std::vector<ProtoField>* card_grp_ptr = nullptr;
                            for (const auto& sf : slot_grp.group_fields) {
                                if (sf.field_num == 6 && sf.wire_type == 0) {
                                    slot_f6 = sf.SignedVarint();
                                } else if (sf.field_num == 2 && sf.wire_type == 3) {
                                    card_grp_ptr = &sf.group_fields;
                                    for (const auto& pf : sf.group_fields) {
                                        if (pf.field_num == 1 && pf.wire_type == 0) {
                                            inst_id = pf.SignedVarint();
                                            max_id = std::max<int64_t>(max_id, inst_id + 10);
                                        }
                                    }
                                }
                            }
                            if (inst_id > 0 && card_grp_ptr != nullptr) {
                                if (template_cards_.find(inst_id) == template_cards_.end()) {
                                    template_cards_[inst_id] = *card_grp_ptr;
                                }
                                if (slot_grp.field_num == 1) {
                                    template_starter_ids_.insert(inst_id);
                                    if (slot_f6 >= 0) {
                                        template_starter_slots_[slot_f6] = inst_id;
                                    }
                                } else if (slot_grp.field_num == 26) {
                                    template_bench_ids_.push_back(inst_id);
                                }
                            }
                        }
                    }
                }
            }
        }
        if (next_card_instance_id_ <= max_id) {
            next_card_instance_id_ = max_id + 1;
        }
    }

    std::pair<int32_t, int32_t> GetCardLevelAndRankLocked(int64_t inst_id) const {
        auto uit = card_upgrades_.find(inst_id);
        if (uit != card_upgrades_.end()) return uit->second;
        for (const auto& c : extra_cards_) {
            if (c.instance_id == inst_id) return {c.level, c.rank};
        }
        auto tit = template_cards_.find(inst_id);
        if (tit != template_cards_.end()) {
            int32_t lvl = 0;
            int32_t rnk = 0;
            for (const auto& pf : tit->second) {
                if (pf.field_num == 5 && pf.wire_type == 0) lvl = static_cast<int32_t>(pf.SignedVarint());
                else if (pf.field_num == 6 && pf.wire_type == 0) rnk = static_cast<int32_t>(pf.SignedVarint());
            }
            return {lvl, rnk};
        }
        return {0, 0};
    }

    void SetCardLevelAndRankLocked(int64_t inst_id, int32_t new_lvl, int32_t new_rnk) {
        new_lvl = std::clamp<int32_t>(new_lvl, 0, 30);
        new_rnk = std::clamp<int32_t>(new_rnk, 0, 5);
        card_upgrades_[inst_id] = {new_lvl, new_rnk};
        for (auto& c : extra_cards_) {
            if (c.instance_id == inst_id) {
                c.level = new_lvl;
                c.rank = new_rnk;
            }
        }
    }

    std::vector<ProtoField> ResolvePlayerCardFieldsLocked(int64_t inst_id,
                                                          bool include_lineup_chem,
                                                          bool is_active_starter = false) const {
        if (inst_id <= 0) return {};
        for (const auto& c : extra_cards_) {
            if (c.instance_id == inst_id) {
                OwnedPlayerCard copy = c;
                auto uit = card_upgrades_.find(inst_id);
                if (uit != card_upgrades_.end()) {
                    copy.level = uit->second.first;
                    copy.rank = uit->second.second;
                }
                return BuildPlayerCardFields(copy, include_lineup_chem, is_active_starter);
            }
        }
        auto tit = template_cards_.find(inst_id);
        if (tit != template_cards_.end()) {
            std::vector<ProtoField> pf = tit->second;
            auto uit = card_upgrades_.find(inst_id);
            if (uit != card_upgrades_.end()) {
                pb::UpsertVarint(pf, 5, uit->second.first);
                pb::UpsertVarint(pf, 6, uit->second.second);
            }
            if (is_active_starter) {
                pb::UpsertVarint(pf, 9, 1LL);
            } else {
                pb::RemoveField(pf, 9);
            }
            if (include_lineup_chem) {
                bool has_f15 = false;
                for (const auto& f : pf) {
                    if (f.field_num == 15 && f.wire_type == 3) {
                        has_f15 = true;
                        break;
                    }
                }
                if (!has_f15) {
                    pf.push_back(ProtoField::MakeGroup(15, {
                        ProtoField::MakeVarint(1, 0),
                        ProtoField::MakeVarint(2, 0),
                        ProtoField::MakeVarint(3, 0),
                        ProtoField::MakeVarint(4, 0),
                        ProtoField::MakeVarint(5, 0),
                    }));
                }
            } else {
                pb::RemoveField(pf, 15);
            }
            return pf;
        }
        return {};
    }

    struct OwnedCardEvalMeta {
        int64_t instance_id   = 0;
        int64_t card_def_id   = 0;
        int32_t effective_ovr = 85;
        uint8_t position      = 14;
        int32_t player_bio_id = 0;
        int32_t level         = 0;
        int32_t rank          = 0;
        int64_t base_price    = 10000LL;
    };

    bool GetOwnedCardEvalMetaLocked(int64_t inst_id, OwnedCardEvalMeta& out) const {
        if (inst_id <= 0 || sold_card_instance_ids_.count(inst_id) > 0) return false;
        int64_t cid = 0;
        for (const auto& c : extra_cards_) {
            if (c.instance_id == inst_id) {
                cid = c.card_def_id;
                break;
            }
        }
        if (cid == 0) {
            auto tit = template_cards_.find(inst_id);
            if (tit != template_cards_.end()) {
                for (const auto& pf : tit->second) {
                    if (pf.field_num == 2 && pf.wire_type == 0) {
                        cid = pf.SignedVarint();
                        break;
                    }
                }
            }
        }
        if (cid <= 0) return false;

        const auto [lvl, rnk] = GetCardLevelAndRankLocked(inst_id);
        out.instance_id = inst_id;
        out.card_def_id = cid;
        out.level = lvl;
        out.rank = rnk;

        auto cit = player_catalog_.find(cid);
        if (cit != player_catalog_.end()) {
            out.effective_ovr = static_cast<int32_t>(cit->second.ovr) + rnk;
            out.position = cit->second.position;
            out.player_bio_id = cit->second.player_bio_id;
            out.base_price = cit->second.base_price;
        } else {
            auto pit = card_prices_.find(cid);
            out.base_price = (pit != card_prices_.end()) ? pit->second : 20000000LL;
            out.effective_ovr = ((out.base_price >= 400000000LL) ? 121 : (out.base_price >= 50000000LL ? 115 : 110)) + rnk;
            out.position = 14U;
            out.player_bio_id = static_cast<int32_t>(1000000LL + (cid % 89000000LL));
        }
        return true;
    }

    static uint8_t CanonicalFifaPosForSlotF6(int64_t slot_f6) {
        switch (slot_f6) {
            case 0:  return 0;
            case 2:  return 2;
            case 3:  return 3;
            case 4:
            case 5:
            case 6:
            case 9:  return 5;
            case 7:  return 7;
            case 8:  return 8;
            case 10:
            case 11: return 10;
            case 12: return 12;
            case 13:
            case 14:
            case 15: return 14;
            case 16: return 16;
            case 18: return 18;
            case 21: return 21;
            case 23: return 23;
            case 24:
            case 25:
            case 26: return 25;
            case 27: return 27;
            default: return 14;
        }
    }

    static bool AreNaturalAltPositions(uint8_t card_pos, uint8_t target_pos) {
        if (card_pos == target_pos) return true;
        if ((card_pos == 2 || card_pos == 3) && (target_pos == 2 || target_pos == 3)) return true;
        if ((card_pos == 7 || card_pos == 8) && (target_pos == 7 || target_pos == 8)) return true;
        if (card_pos == 5 && (target_pos == 3 || target_pos == 7 || target_pos == 10)) return true;
        if ((card_pos == 3 || card_pos == 7) && target_pos == 5) return true;
        if ((card_pos == 10 || card_pos == 14 || card_pos == 18) &&
            (target_pos == 10 || target_pos == 14 || target_pos == 18)) return true;
        if ((card_pos == 12 || card_pos == 23) && (target_pos == 12 || target_pos == 23 || target_pos == 14)) return true;
        if ((card_pos == 16 || card_pos == 27) && (target_pos == 16 || target_pos == 27 || target_pos == 14)) return true;
        if ((card_pos == 21 || card_pos == 25 || card_pos == 23 || card_pos == 27) &&
            (target_pos == 21 || target_pos == 25 || target_pos == 23 || target_pos == 27 || target_pos == 18)) return true;
        return false;
    }

    static int64_t ScoreCardForStarterSlot(const OwnedCardEvalMeta& c, int64_t slot_f6) {
        const uint8_t target_pos = CanonicalFifaPosForSlotF6(slot_f6);
        const int64_t price_tiebreak = std::min<int64_t>(99LL, c.base_price / 25000000LL);
        const int64_t base = static_cast<int64_t>(c.effective_ovr) * 1000LL +
                             static_cast<int64_t>(c.level) * 5LL +
                             price_tiebreak;
        if (target_pos == 0) {
            return (c.position == 0) ? (base + 500LL) : (base - 90000LL);
        }
        if (c.position == 0) {
            return base - 95000LL;
        }
        if (c.position == target_pos) {
            return base + 400LL;
        }
        if (AreNaturalAltPositions(c.position, target_pos)) {
            return base - 1000LL + 250LL;
        }
        if (FifaPosToGroupMask(c.position) == FifaPosToGroupMask(target_pos)) {
            return base - 2000LL + 100LL;
        }
        return base - 6000LL;
    }

    std::vector<int64_t> GetTemplateSlotF6OrderLocked() const {
        std::vector<int64_t> slot_f6s;
        const std::string tpl = FindTemplateLocked("game/user/roster", "game/user/roster");
        std::vector<ProtoField> top;
        if (!tpl.empty() && pb::ParseMessage(tpl, top)) {
            for (const auto& f : top) {
                if (f.field_num == 3 && f.wire_type == 3) {
                    for (const auto& lf : f.group_fields) {
                        if (lf.field_num == 1 && lf.wire_type == 3) {
                            for (const auto& sg : lf.group_fields) {
                                if (sg.field_num == 1 && sg.wire_type == 3) {
                                    for (const auto& sf : sg.group_fields) {
                                        if (sf.field_num == 6 && sf.wire_type == 0) {
                                            slot_f6s.push_back(sf.SignedVarint());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        if (slot_f6s.empty()) {
            slot_f6s = {0, 3, 4, 6, 7, 13, 15, 18, 23, 25, 27};
        }
        return slot_f6s;
    }

    void ComputeBestLineupAssignmentLocked(const std::vector<int64_t>& slot_f6_order,
                                           std::unordered_map<int64_t, int64_t>& out_starters_by_f6,
                                           std::vector<int64_t>& out_bench_7) const {
        out_starters_by_f6.clear();
        out_bench_7.clear();

        std::vector<OwnedCardEvalMeta> all_owned;
        all_owned.reserve(template_cards_.size() + extra_cards_.size());
        std::unordered_set<int64_t> seen_inst;

        for (const auto& kv : template_cards_) {
            if (!seen_inst.insert(kv.first).second) continue;
            OwnedCardEvalMeta m;
            if (GetOwnedCardEvalMetaLocked(kv.first, m)) all_owned.push_back(m);
        }
        for (const auto& ec : extra_cards_) {
            if (!seen_inst.insert(ec.instance_id).second) continue;
            OwnedCardEvalMeta m;
            if (GetOwnedCardEvalMetaLocked(ec.instance_id, m)) all_owned.push_back(m);
        }

        std::vector<int64_t> ordered_slots = slot_f6_order;
        std::stable_sort(ordered_slots.begin(), ordered_slots.end(), [](int64_t a, int64_t b) {
            return (a == 0) > (b == 0);
        });

        std::unordered_set<int64_t> used_inst;
        std::unordered_set<int32_t> used_bios;

        for (int64_t sf6 : ordered_slots) {
            int64_t best_score = -999999999LL;
            const OwnedCardEvalMeta* best_card = nullptr;
            for (const auto& c : all_owned) {
                if (used_inst.count(c.instance_id) > 0) continue;
                if (c.player_bio_id != 0 && used_bios.count(c.player_bio_id) > 0) continue;
                const int64_t sc = ScoreCardForStarterSlot(c, sf6);
                if (sc > best_score || (sc == best_score && best_card != nullptr && c.instance_id > best_card->instance_id)) {
                    best_score = sc;
                    best_card = &c;
                }
            }
            if (best_card != nullptr) {
                out_starters_by_f6[sf6] = best_card->instance_id;
                used_inst.insert(best_card->instance_id);
                if (best_card->player_bio_id != 0) used_bios.insert(best_card->player_bio_id);
            }
        }

        std::vector<const OwnedCardEvalMeta*> rem;
        rem.reserve(all_owned.size());
        for (const auto& c : all_owned) {
            if (used_inst.count(c.instance_id) > 0) continue;
            rem.push_back(&c);
        }
        std::sort(rem.begin(), rem.end(), [](const OwnedCardEvalMeta* a, const OwnedCardEvalMeta* b) {
            if (a->effective_ovr != b->effective_ovr) return a->effective_ovr > b->effective_ovr;
            if (a->base_price != b->base_price) return a->base_price > b->base_price;
            return a->instance_id > b->instance_id;
        });

        const size_t bench_cap = std::max<size_t>(7U, template_bench_ids_.size());
        for (const auto* c : rem) {
            if (out_bench_7.size() >= bench_cap) break;
            if (c->player_bio_id != 0 && used_bios.count(c->player_bio_id) > 0) continue;
            out_bench_7.push_back(c->instance_id);
            used_inst.insert(c->instance_id);
            if (c->player_bio_id != 0) used_bios.insert(c->player_bio_id);
        }
    }

    void ApplyLineupSlotsToClubLineupLocked(
        std::vector<ProtoField>& club_lineup_fields,
        std::set<int64_t>& out_active_starters,
        std::set<int64_t>& out_active_bench,
        const std::unordered_map<int64_t, int64_t>* custom_starter_map = nullptr,
        bool populate_best_lineup_f16 = true) const {
        if (!lineup_name_.empty()) {
            pb::UpsertString(club_lineup_fields, 11, lineup_name_);
        }
        int64_t eff_gameplan_id = (active_gameplan_id_ > 0) ? active_gameplan_id_ : 53LL;
        for (const auto& f : club_lineup_fields) {
            if (f.field_num == 13 && f.wire_type == 0 && active_gameplan_id_ <= 0 && f.SignedVarint() > 0) {
                eff_gameplan_id = f.SignedVarint();
            }
        }
        if (active_gameplan_id_ > 0) {
            pb::UpsertVarint(club_lineup_fields, 13, active_gameplan_id_);
        }

        std::vector<ProtoField> raw_template_snapshot;
        if (populate_best_lineup_f16) {
            raw_template_snapshot = club_lineup_fields;
        }

        std::vector<int64_t> slot_f6_order;
        std::map<int64_t, int64_t> active_slot_to_inst;
        int64_t sum_all_ovr = 0, cnt_all = 0;
        int64_t sum_att_ovr = 0, cnt_att = 0;
        int64_t sum_mid_ovr = 0, cnt_mid = 0;
        int64_t sum_def_ovr = 0, cnt_def = 0;
        std::unordered_set<int32_t> starter_bios;

        size_t bench_idx = 0;
        for (auto& slot_grp : club_lineup_fields) {
            if (slot_grp.field_num == 1 && slot_grp.wire_type == 3) {
                int64_t orig_inst_id = -1;
                int64_t slot_pos = -1;
                int64_t slot_f6 = -1;
                for (const auto& sf : slot_grp.group_fields) {
                    if (sf.field_num == 1 && sf.wire_type == 0) slot_pos = sf.SignedVarint();
                    else if (sf.field_num == 6 && sf.wire_type == 0) slot_f6 = sf.SignedVarint();
                    else if (sf.field_num == 2 && sf.wire_type == 3) {
                        for (const auto& pf : sf.group_fields) {
                            if (pf.field_num == 1 && pf.wire_type == 0) orig_inst_id = pf.SignedVarint();
                        }
                    }
                }
                if (slot_f6 >= 0) slot_f6_order.push_back(slot_f6);

                int64_t eff_inst_id = orig_inst_id;
                if (custom_starter_map != nullptr && slot_f6 >= 0) {
                    auto cit = custom_starter_map->find(slot_f6);
                    if (cit != custom_starter_map->end()) eff_inst_id = cit->second;
                } else {
                    if (slot_f6 >= 0) {
                        auto sit = lineup_slot_overrides_.find(slot_f6);
                        if (sit != lineup_slot_overrides_.end()) eff_inst_id = sit->second;
                    }
                    if (eff_inst_id == orig_inst_id) {
                        auto oit = lineup_overrides_.find(orig_inst_id);
                        if (oit != lineup_overrides_.end()) eff_inst_id = oit->second;
                        if (slot_pos >= 0) {
                            auto pit = lineup_overrides_.find(-1000LL - slot_pos);
                            if (pit != lineup_overrides_.end()) eff_inst_id = pit->second;
                        }
                    }
                }
                if (sold_card_instance_ids_.count(eff_inst_id) > 0) {
                    eff_inst_id = orig_inst_id;
                }

                std::vector<ProtoField> resolved = ResolvePlayerCardFieldsLocked(eff_inst_id, true, true);
                if (!resolved.empty()) {
                    for (auto& sf : slot_grp.group_fields) {
                        if (sf.field_num == 2 && sf.wire_type == 3) {
                            sf.group_fields = std::move(resolved);
                            break;
                        }
                    }
                    out_active_starters.insert(eff_inst_id);
                    if (slot_f6 >= 0) active_slot_to_inst[slot_f6] = eff_inst_id;
                } else if (orig_inst_id > 0) {
                    out_active_starters.insert(orig_inst_id);
                    eff_inst_id = orig_inst_id;
                    if (slot_f6 >= 0) active_slot_to_inst[slot_f6] = orig_inst_id;
                }

                OwnedCardEvalMeta meta;
                if (GetOwnedCardEvalMetaLocked(eff_inst_id, meta)) {
                    if (meta.player_bio_id != 0) starter_bios.insert(meta.player_bio_id);
                    sum_all_ovr += meta.effective_ovr;
                    ++cnt_all;
                    const uint16_t lmask = FifaPosToGroupMask(CanonicalFifaPosForSlotF6(slot_f6));
                    if (lmask == kPosGrpAtt) { sum_att_ovr += meta.effective_ovr; ++cnt_att; }
                    else if (lmask == kPosGrpMid) { sum_mid_ovr += meta.effective_ovr; ++cnt_mid; }
                    else { sum_def_ovr += meta.effective_ovr; ++cnt_def; }
                }
            }
        }

        for (auto it = club_lineup_fields.begin(); it != club_lineup_fields.end();) {
            if (it->field_num != 26 || it->wire_type != 3) {
                ++it;
                continue;
            }
            int64_t orig_sub_id = -1;
            for (const auto& sf : it->group_fields) {
                if (sf.field_num == 2 && sf.wire_type == 3) {
                    for (const auto& pf : sf.group_fields) {
                        if (pf.field_num == 1 && pf.wire_type == 0) orig_sub_id = pf.SignedVarint();
                    }
                }
            }
            const int64_t eff_sub_id = (bench_idx < bench_overrides_.size())
                ? bench_overrides_[bench_idx]
                : orig_sub_id;
            ++bench_idx;

            OwnedCardEvalMeta sub_meta;
            const bool sub_conflict =
                eff_sub_id <= 0 ||
                sold_card_instance_ids_.count(eff_sub_id) > 0 ||
                out_active_starters.count(eff_sub_id) > 0 ||
                out_active_bench.count(eff_sub_id) > 0 ||
                !GetOwnedCardEvalMetaLocked(eff_sub_id, sub_meta) ||
                (sub_meta.player_bio_id != 0 && starter_bios.count(sub_meta.player_bio_id) > 0);

            if (sub_conflict) {
                it = club_lineup_fields.erase(it);
                continue;
            }

            std::vector<ProtoField> resolved = ResolvePlayerCardFieldsLocked(eff_sub_id, true, false);
            if (resolved.empty()) {
                it = club_lineup_fields.erase(it);
                continue;
            }
            for (auto& sf : it->group_fields) {
                if (sf.field_num == 2 && sf.wire_type == 3) {
                    sf.group_fields = std::move(resolved);
                    break;
                }
            }
            out_active_bench.insert(eff_sub_id);
            if (sub_meta.player_bio_id != 0) starter_bios.insert(sub_meta.player_bio_id);
            sum_all_ovr += sub_meta.effective_ovr;
            ++cnt_all;
            ++it;
        }

        const auto ceil_avg = [](int64_t s, int64_t n, int64_t fb) -> int64_t {
            return (n > 0) ? ((s + n - 1LL) / n) : fb;
        };
        const int64_t total_ovr = ceil_avg(sum_all_ovr, cnt_all, 113LL);
        const int64_t att_ovr   = ceil_avg(sum_att_ovr, cnt_att, total_ovr);
        const int64_t mid_ovr   = ceil_avg(sum_mid_ovr, cnt_mid, total_ovr);
        const int64_t def_ovr   = ceil_avg(sum_def_ovr, cnt_def, total_ovr);

        pb::UpsertVarint(club_lineup_fields, 2, total_ovr);
        pb::UpsertVarint(club_lineup_fields, 3, att_ovr);
        pb::UpsertVarint(club_lineup_fields, 4, mid_ovr);
        pb::UpsertVarint(club_lineup_fields, 5, def_ovr);
        pb::UpsertVarint(club_lineup_fields, 8, 1LL);
        pb::UpsertVarint(club_lineup_fields, 17, 1LL);

        for (auto& f : club_lineup_fields) {
            if (f.field_num == 6 && f.wire_type == 3) {
                pb::UpsertVarint(f.group_fields, 1, eff_gameplan_id);
                pb::UpsertVarint(f.group_fields, 2, total_ovr);
            } else if (f.field_num == 22 && f.wire_type == 3) {
                pb::UpsertVarint(f.group_fields, 1, total_ovr);
            } else if (f.field_num == 31 && f.wire_type == 3) {
                pb::RemoveField(f.group_fields, 4);
                for (const auto& [sf6, s_inst] : active_slot_to_inst) {
                    f.group_fields.push_back(ProtoField::MakeGroup(4, {
                        ProtoField::MakeVarint(1, sf6),
                        ProtoField::MakeVarint(2, s_inst),
                    }));
                }
            }
        }

        bool is_current_best = false;
        if (populate_best_lineup_f16 && !slot_f6_order.empty()) {
            std::unordered_map<int64_t, int64_t> best_starters;
            std::vector<int64_t> best_bench;
            ComputeBestLineupAssignmentLocked(slot_f6_order, best_starters, best_bench);

            is_current_best = !best_starters.empty();
            for (const auto& [sf6, best_inst] : best_starters) {
                auto ait = active_slot_to_inst.find(sf6);
                if (ait == active_slot_to_inst.end() || ait->second != best_inst) {
                    is_current_best = false;
                    break;
                }
            }

            std::vector<ProtoField> best_lu = std::move(raw_template_snapshot);
            pb::RemoveField(best_lu, 9);
            pb::RemoveField(best_lu, 16);
            pb::RemoveField(best_lu, 26);
            pb::RemoveField(best_lu, 27);
            pb::RemoveField(best_lu, 29);
            pb::RemoveField(best_lu, 30);
            pb::RemoveField(best_lu, 31);

            std::set<int64_t> dummy_s, dummy_b;
            ApplyLineupSlotsToClubLineupLocked(best_lu, dummy_s, dummy_b, &best_starters, false);

            bool replaced_f16 = false;
            for (auto& f : club_lineup_fields) {
                if (f.field_num == 16 && f.wire_type == 3) {
                    f.group_fields = std::move(best_lu);
                    replaced_f16 = true;
                    break;
                }
            }
            if (!replaced_f16) {
                club_lineup_fields.push_back(ProtoField::MakeGroup(16, std::move(best_lu)));
            }
            // CRITICAL for StartLineupView._updateLineupAutoBuild:
            //   _autoButton.set_isInteractive(!lineup.get_isBestLineup());
            // Only mark f8=1 when the active XI actually matches the computed best XI!
            pb::UpsertVarint(club_lineup_fields, 8, is_current_best ? 1LL : 0LL);
            pb::UpsertVarint(club_lineup_fields, 17, 1LL);
            pb::UpsertVarint(club_lineup_fields, 34, is_current_best ? 1LL : 0LL);
            pb::UpsertVarint(club_lineup_fields, 35, is_current_best ? 1LL : 0LL);
        }
    }

    std::vector<ProtoField> BuildUserRosterFieldsLocked(bool include_active_lineup_f2 = true) const {
        const std::string tpl = FindTemplateLocked("game/user/roster", "game/user/roster");
        std::vector<ProtoField> top;
        if (!tpl.empty() && pb::ParseMessage(tpl, top)) {
            std::set<int64_t> active_starters;
            std::set<int64_t> active_bench;
            std::vector<ProtoField> active_club_lineup_copy;

            for (auto& f : top) {
                if (f.field_num == 3 && f.wire_type == 3) {
                    for (auto& lf : f.group_fields) {
                        if (lf.field_num == 1 && lf.wire_type == 3) {
                            ApplyLineupSlotsToClubLineupLocked(lf.group_fields, active_starters, active_bench);
                            if (active_club_lineup_copy.empty()) {
                                active_club_lineup_copy = lf.group_fields;
                            }
                        }
                    }
                }
            }

            bool patched_f1 = false;
            for (auto& f : top) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    patched_f1 = true;
                    std::set<int64_t> f1_present_ids;
                    std::vector<ProtoField> rebuilt_f1;
                    rebuilt_f1.reserve(template_cards_.size() + extra_cards_.size() + 4);

                    for (auto& cf : f.group_fields) {
                        if (cf.field_num == 1 && cf.wire_type == 3) {
                            int64_t inst_id = 0;
                            for (const auto& pf : cf.group_fields) {
                                if (pf.field_num == 1 && pf.wire_type == 0) inst_id = pf.SignedVarint();
                            }
                            if (inst_id > 0 &&
                                (sold_card_instance_ids_.count(inst_id) > 0 ||
                                 active_starters.count(inst_id) > 0 ||
                                 active_bench.count(inst_id) > 0)) {
                                continue;
                            }
                            if (inst_id > 0) {
                                auto card_fields = ResolvePlayerCardFieldsLocked(inst_id, false, false);
                                if (!card_fields.empty()) {
                                    rebuilt_f1.push_back(ProtoField::MakeGroup(1, std::move(card_fields)));
                                    f1_present_ids.insert(inst_id);
                                    continue;
                                }
                            }
                            rebuilt_f1.push_back(std::move(cf));
                        } else if (cf.field_num != 2) {
                            rebuilt_f1.push_back(std::move(cf));
                        }
                    }

                    for (const auto& kv : template_cards_) {
                        const int64_t orig_id = kv.first;
                        if (active_starters.count(orig_id) == 0 &&
                            active_bench.count(orig_id) == 0 &&
                            sold_card_instance_ids_.count(orig_id) == 0 &&
                            f1_present_ids.count(orig_id) == 0) {
                            auto card_fields = ResolvePlayerCardFieldsLocked(orig_id, false, false);
                            if (!card_fields.empty()) {
                                rebuilt_f1.push_back(ProtoField::MakeGroup(1, std::move(card_fields)));
                                f1_present_ids.insert(orig_id);
                            }
                        }
                    }

                    for (const auto& c : extra_cards_) {
                        if (sold_card_instance_ids_.count(c.instance_id) > 0) continue;
                        if (active_starters.count(c.instance_id) > 0) continue;
                        if (active_bench.count(c.instance_id) > 0) continue;
                        if (f1_present_ids.count(c.instance_id) > 0) continue;
                        rebuilt_f1.push_back(
                            ProtoField::MakeGroup(1, ResolvePlayerCardFieldsLocked(c.instance_id, false, false)));
                        f1_present_ids.insert(c.instance_id);
                    }

                    rebuilt_f1.push_back(ProtoField::MakeVarint(2, next_card_instance_id_));
                    f.group_fields = std::move(rebuilt_f1);
                }
            }
            if (!patched_f1) {
                std::vector<ProtoField> rgrp;
                for (const auto& c : extra_cards_) {
                    if (sold_card_instance_ids_.count(c.instance_id) > 0) continue;
                    if (active_starters.count(c.instance_id) > 0 || active_bench.count(c.instance_id) > 0) continue;
                    rgrp.push_back(ProtoField::MakeGroup(1, ResolvePlayerCardFieldsLocked(c.instance_id, false, false)));
                }
                rgrp.push_back(ProtoField::MakeVarint(2, next_card_instance_id_));
                top.insert(top.begin(), ProtoField::MakeGroup(1, std::move(rgrp)));
            }

            pb::RemoveField(top, 2);
            if (include_active_lineup_f2 && !active_club_lineup_copy.empty()) {
                auto f3_it = std::find_if(top.begin(), top.end(), [](const ProtoField& f) {
                    return f.field_num == 3 && f.wire_type == 3;
                });
                top.insert(f3_it, ProtoField::MakeGroup(2, std::move(active_club_lineup_copy)));
            }
            return top;
        }

        std::vector<ProtoField> rgrp;
        for (const auto& c : extra_cards_) {
            if (sold_card_instance_ids_.count(c.instance_id) > 0) continue;
            rgrp.push_back(ProtoField::MakeGroup(1, ResolvePlayerCardFieldsLocked(c.instance_id, false, false)));
        }
        rgrp.push_back(ProtoField::MakeVarint(2, next_card_instance_id_));
        return {ProtoField::MakeGroup(1, std::move(rgrp))};
    }

    std::string BuildUserRosterResponseLocked() const {
        return pb::SerializeMessage(BuildUserRosterFieldsLocked(true));
    }

    std::string HandleRefreshBestLineupsLocked() const {
        const auto roster_lineup = BuildUserRosterFieldsLocked(false);
        for (const auto& f : roster_lineup) {
            if (f.field_num == 3 && f.wire_type == 3) {
                return pb::SerializeMessage(f.group_fields);
            }
        }
        return {};
    }

    std::string HandleAutoBuildBestLineupLocked(const std::string& path) {
        const auto slot_f6s = GetTemplateSlotF6OrderLocked();
        std::unordered_map<int64_t, int64_t> best_starters;
        std::vector<int64_t> best_bench;
        ComputeBestLineupAssignmentLocked(slot_f6s, best_starters, best_bench);

        const bool bench_only = (path.find("/substitute/setBest") != std::string::npos);
        if (!bench_only && !best_starters.empty()) {
            lineup_overrides_.clear();
            for (const auto& [sf6, inst_id] : best_starters) {
                lineup_slot_overrides_[sf6] = inst_id;
            }
        }
        if (!best_bench.empty()) {
            bench_overrides_ = std::move(best_bench);
        }
        SaveStateToDiskLocked();
        return BuildUserRosterResponseLocked();
    }

    std::string HandleSubstituteMutationLocked(const std::string& path) {
        const size_t p_pos = path.find("/position/");
        const size_t c_pos = path.find("/cardId/");
        if (p_pos != std::string::npos && c_pos != std::string::npos && p_pos < c_pos) {
            try {
                const size_t idx_start = p_pos + std::strlen("/position/");
                const size_t sub_idx = static_cast<size_t>(
                    std::clamp<int>(std::stoi(path.substr(idx_start, c_pos - idx_start)), 0, 6));
                const int64_t new_inst = std::stoll(path.substr(c_pos + std::strlen("/cardId/")));
                if (bench_overrides_.size() < 7U) {
                    bench_overrides_ = template_bench_ids_;
                    if (bench_overrides_.size() < 7U) bench_overrides_.resize(7U, 0LL);
                }
                if (new_inst > 0 && sub_idx < bench_overrides_.size()) {
                    bench_overrides_[sub_idx] = new_inst;
                    SaveStateToDiskLocked();
                }
            } catch (...) {
            }
        }
        return BuildUserRosterResponseLocked();
    }

    std::string BuildClubLineupOnlyResponseLocked() const {
        const std::string tpl = FindTemplateLocked(
            "game/user/lineup/1190227809393352704", "game/user/lineup/1190227809393352704");
        std::vector<ProtoField> club_fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, club_fields)) {
            std::set<int64_t> dummy_starters, dummy_bench;
            ApplyLineupSlotsToClubLineupLocked(club_fields, dummy_starters, dummy_bench);
            return pb::SerializeMessage(club_fields);
        }
        return tpl;
    }

    int64_t CurrentCardAtSlotF6Locked(int64_t slot_f6) const {
        auto sit = lineup_slot_overrides_.find(slot_f6);
        if (sit != lineup_slot_overrides_.end()) return sit->second;
        auto tit = template_starter_slots_.find(slot_f6);
        if (tit != template_starter_slots_.end()) return tit->second;
        return -1;
    }

    std::string HandleReplaceCardOnLineupLocked(const std::string& path) {
        // Verified format: game/team/replaceCardOnLineup/<lineupId>/<slotTypeId_f6>/<newCardInstanceId>
        const size_t rpos = path.find("replaceCardOnLineup/");
        if (rpos != std::string::npos) {
            const std::string rest = path.substr(rpos + std::strlen("replaceCardOnLineup/"));
            const size_t s1 = rest.find('/');
            const size_t s2 = (s1 != std::string::npos) ? rest.find('/', s1 + 1) : std::string::npos;
            if (s1 != std::string::npos && s2 != std::string::npos) {
                try {
                    const int64_t slot_f6 = std::stoll(rest.substr(s1 + 1, s2 - s1 - 1));
                    const int64_t new_inst_id = std::stoll(rest.substr(s2 + 1));
                    const int64_t prev_at_target = CurrentCardAtSlotF6Locked(slot_f6);

                    // If new_inst_id is already placed in another starter slot, swap prev_at_target into that slot
                    for (const auto& kv : template_starter_slots_) {
                        const int64_t other_slot = kv.first;
                        if (other_slot == slot_f6) continue;
                        if (CurrentCardAtSlotF6Locked(other_slot) == new_inst_id && prev_at_target > 0) {
                            lineup_slot_overrides_[other_slot] = prev_at_target;
                        }
                    }

                    if (template_starter_slots_.count(slot_f6) > 0) {
                        lineup_slot_overrides_[slot_f6] = new_inst_id;
                    } else {
                        // Fallback if caller passed old card instance ID directly
                        lineup_slot_overrides_[slot_f6] = new_inst_id;
                        lineup_overrides_[slot_f6] = new_inst_id;
                    }
                    SaveStateToDiskLocked();
                } catch (...) {
                }
            }
        }
        return BuildUserRosterResponseLocked();
    }

    std::string HandleSwapLineupSlotsLocked(const std::string& path) {
        // Format: game/team/swapLineupSlots/<lineupId>/<slotA_f6>/<slotB_f6>
        const size_t spos = path.find("swapLineupSlots/");
        if (spos != std::string::npos) {
            const std::string rest = path.substr(spos + std::strlen("swapLineupSlots/"));
            const size_t s1 = rest.find('/');
            const size_t s2 = (s1 != std::string::npos) ? rest.find('/', s1 + 1) : std::string::npos;
            if (s1 != std::string::npos && s2 != std::string::npos) {
                try {
                    const int64_t slot_a = std::stoll(rest.substr(s1 + 1, s2 - s1 - 1));
                    const int64_t slot_b = std::stoll(rest.substr(s2 + 1));
                    const int64_t card_a = CurrentCardAtSlotF6Locked(slot_a);
                    const int64_t card_b = CurrentCardAtSlotF6Locked(slot_b);
                    if (card_a > 0 && card_b > 0) {
                        lineup_slot_overrides_[slot_a] = card_b;
                        lineup_slot_overrides_[slot_b] = card_a;
                        SaveStateToDiskLocked();
                    }
                } catch (...) {
                }
            }
        }
        return BuildUserRosterResponseLocked();
    }

    std::string HandlePlayerTrainLocked(const std::string& plain_req) {
        // TrainRequest { f1: _cardInvId, repeated f2: _costCardInvIdList } -> returns UserRoster
        int64_t target_inst_id = 0;
        std::vector<int64_t> cost_ids;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) target_inst_id = f.SignedVarint();
            else if (f.field_num == 2 && f.wire_type == 0) cost_ids.push_back(f.SignedVarint());
        }
        if (target_inst_id > 0) {
            for (int64_t cid : cost_ids) {
                if (cid > 0 && cid != target_inst_id) sold_card_instance_ids_.insert(cid);
            }
            const auto [cur_lvl, cur_rnk] = GetCardLevelAndRankLocked(target_inst_id);
            const int32_t gain = std::max<int32_t>(5, static_cast<int32_t>(cost_ids.size()) * 3);
            SetCardLevelAndRankLocked(target_inst_id, std::min<int32_t>(30, cur_lvl + gain), cur_rnk);
        }
        coins_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return BuildUserRosterResponseLocked();
    }

    std::string HandlePlayerRankUpLocked(const std::string& plain_req) {
        // RankUpRequest { f1: _cardInvId, repeated f2: _costCardInvIdList }
        // RankUpResponse { f1: _success = 1, f2 GROUP: _rosterLineup = UserRoster }
        int64_t target_inst_id = 0;
        std::vector<int64_t> cost_ids;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) target_inst_id = f.SignedVarint();
            else if (f.field_num == 2 && f.wire_type == 0) cost_ids.push_back(f.SignedVarint());
        }
        if (target_inst_id > 0) {
            for (int64_t cid : cost_ids) {
                if (cid > 0 && cid != target_inst_id) sold_card_instance_ids_.insert(cid);
            }
            const auto [cur_lvl, cur_rnk] = GetCardLevelAndRankLocked(target_inst_id);
            SetCardLevelAndRankLocked(target_inst_id, cur_lvl, std::min<int32_t>(5, cur_rnk + 1));
        }
        coins_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, 1LL), // 100% guaranteed Rank-Up success!
            ProtoField::MakeGroup(2, BuildUserRosterFieldsLocked()),
        });
    }

    std::string HandlePlayerSkillUpgradeOrResetLocked() {
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        return BuildUserRosterResponseLocked();
    }

    std::string HandlePlayerTrainingTransferLocked(const std::string& plain_req) {
        // TrainingTransferRequest { f1: _sourceCardInvId, f2: _targetCardInvId } -> returns UserRoster
        int64_t src_id = 0;
        int64_t dst_id = 0;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) src_id = f.SignedVarint();
            else if (f.field_num == 2 && f.wire_type == 0) dst_id = f.SignedVarint();
        }
        if (src_id > 0 && dst_id > 0 && src_id != dst_id) {
            const auto [src_lvl, src_rnk] = GetCardLevelAndRankLocked(src_id);
            const auto [dst_lvl, dst_rnk] = GetCardLevelAndRankLocked(dst_id);
            const int32_t transferred = std::max<int32_t>(src_lvl, 5);
            SetCardLevelAndRankLocked(src_id, 0, src_rnk);
            SetCardLevelAndRankLocked(dst_id, std::min<int32_t>(30, dst_lvl + transferred), dst_rnk);
        }
        coins_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return BuildUserRosterResponseLocked();
    }

    std::string HandlePlayerExchangeLocked(const std::string& plain_req) {
        // PlayerExchangeInput { f1: _exchangeId, f2: _exchangeNum, repeated f3: _materialsList }
        // PlayerExchangeOutput { f1: _exchangeId, f2: _exchangeNum, repeated f3 GROUP: _cardsList (PlayerCard) }
        int64_t exchange_id = 109600LL;
        int32_t exchange_num = 1;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) exchange_id = f.SignedVarint();
            else if (f.field_num == 2 && f.wire_type == 0) {
                exchange_num = std::clamp<int32_t>(static_cast<int32_t>(f.SignedVarint()), 1, 10);
            }
        }
        std::vector<OwnedPlayerCard> awarded;
        awarded.reserve(static_cast<size_t>(exchange_num));
        std::vector<ProtoField> out = {
            ProtoField::MakeVarint(1, exchange_id),
            ProtoField::MakeVarint(2, exchange_num),
        };
        for (int32_t i = 0; i < exchange_num; ++i) {
            const OwnedPlayerCard star = AddCardToRosterLocked(NextSuperstarCardDefIdLocked(116, 125), 4);
            awarded.push_back(star);
            out.push_back(ProtoField::MakeGroup(3, BuildPlayerCardFields(star, false, false)));
        }
        coins_ = kRichCurrencyCap;
        QueueDirectPlayerRevealNotificationLocked(exchange_id, awarded);
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage(out);
    }

    // ------------------------------------------------------------------------
    // Instant Transfer Market (TradeMarket) Engine
    // ------------------------------------------------------------------------
    int64_t LookupCardMarketPriceLocked(int64_t card_def_id, int32_t rank) const {
        int64_t base = 15000000LL;
        auto it = card_prices_.find(card_def_id);
        if (it != card_prices_.end() && it->second > 0) {
            base = it->second;
        }
        const int64_t mult = 1LL + static_cast<int64_t>(std::clamp<int32_t>(rank, 0, 5));
        return std::min<int64_t>(base * mult, 1800000000LL);
    }

    static void ExtractRequestedTradeCards(const std::string& plain_req,
                                           std::vector<std::pair<int64_t, int32_t>>& out_cards) {
        out_cards.clear();
        const auto fields = pb::ParseRequestPayload(plain_req);
        for (const auto& f : fields) {
            if (f.field_num == 1 && f.wire_type == 3) {
                int64_t cid = 0;
                int32_t rnk = 0;
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 1 && sf.wire_type == 0) {
                        cid = sf.SignedVarint();
                    } else if (sf.field_num == 2 && sf.wire_type == 0) {
                        rnk = static_cast<int32_t>(sf.SignedVarint());
                    } else if (sf.field_num == 1 && sf.wire_type == 3) {
                        // Also support 2-level nested Card group if caller wrapped CardPriceBaseInfo
                        for (const auto& nsf : sf.group_fields) {
                            if (nsf.field_num == 1 && nsf.wire_type == 0) cid = nsf.SignedVarint();
                            else if (nsf.field_num == 2 && nsf.wire_type == 0) rnk = static_cast<int32_t>(nsf.SignedVarint());
                        }
                    }
                }
                if (cid > 0) out_cards.emplace_back(cid, rnk);
            } else if (f.field_num == 1 && f.wire_type == 0 && f.SignedVarint() > 0) {
                out_cards.emplace_back(f.SignedVarint(), 0);
            }
        }
    }

    std::string BuildTradeMarketConfigLocked() const {
        const std::string tpl = FindTemplateLocked("game/trademarket/config", "game/trademarket/config");
        std::vector<ProtoField> fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, fields)) {
            for (auto& f : fields) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    pb::UpsertVarint(f.group_fields, 4, 50LL);  // maxTradeList = 50
                    pb::UpsertVarint(f.group_fields, 5, 0LL);   // maintenanceStart = 0 (never closed!)
                    pb::UpsertVarint(f.group_fields, 6, 0LL);   // maintenanceEnd = 0
                    pb::UpsertVarint(f.group_fields, 9, 25LL);  // maxNumPerBuy = 25
                    pb::UpsertVarint(f.group_fields, 11, 0LL);  // searchCoolDownTime = 0ms!
                }
            }
            return pb::SerializeMessage(fields);
        }
        return tpl;
    }

    std::string HandleTradeMarketFireCardLocked(const std::string& path) const {
        // Verified in Cppia: FireOutput { f1: _id, f2: _currencyValue }
        int64_t cid = 24055214LL;
        const std::string pfx = "game/trademarket/card/";
        if (path.rfind(pfx, 0) == 0) {
            std::string rest = path.substr(pfx.size());
            const size_t sl = rest.find('/');
            if (sl != std::string::npos) rest.resize(sl);
            try {
                cid = std::stoll(rest);
            } catch (...) {
            }
        }
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, cid),
            ProtoField::MakeVarint(2, 0LL),
        });
    }

    std::string HandleTradeMarketBasePriceLocked(const std::string& plain_req) const {
        // CRITICAL FIX for UNKNOWN ERROR[1000] on Daily Login Claim, BoxGacha & Store Pack Opening!
        // Verified against Cppia bytecode & golden captures (seq=3581, seq=3591):
        //   CardPriceBaseInfoOutput {
        //     repeated f1 GROUP (_basePriceInfosList: CardPriceBaseInfo) {
        //       f1 GROUP (_basePrice: CardBasePrice) {
        //         f1 GROUP (_card: Card) { f1: _cardId, f2: _rank },
        //         f2: _price,
        //         f3: _expireAt
        //       }
        //     }
        //   }
        //   Must have ALL 3 nested f1 GROUP levels!
        std::vector<std::pair<int64_t, int32_t>> req_cards;
        ExtractRequestedTradeCards(plain_req, req_cards);
        const int64_t exp_ms = static_cast<int64_t>(EffectiveSandboxEpochMs() + 3600000ULL);
        std::vector<ProtoField> out;
        out.reserve(req_cards.size());
        for (const auto& [cid, rnk] : req_cards) {
            const int64_t pr = LookupCardMarketPriceLocked(cid, rnk);
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeGroup(1, {
                        ProtoField::MakeVarint(1, cid),
                        ProtoField::MakeVarint(2, rnk),
                    }),
                    ProtoField::MakeVarint(2, pr),
                    ProtoField::MakeVarint(3, exp_ms),
                }),
            }));
        }
        return pb::SerializeMessage(out);
    }

    std::string HandleTradeMarketCardInfoLocked(const std::string& plain_req) const {
        std::vector<std::pair<int64_t, int32_t>> req_cards;
        ExtractRequestedTradeCards(plain_req, req_cards);
        const int64_t cid = req_cards.empty() ? 24055214LL : req_cards.front().first;
        const int32_t rnk = req_cards.empty() ? 0 : req_cards.front().second;
        const int64_t pr = LookupCardMarketPriceLocked(cid, rnk);
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, pr),
            ProtoField::MakeVarint(2, (pr * 9LL) / 10LL),
            ProtoField::MakeVarint(3, (pr * 11LL) / 10LL),
        });
    }

    std::string HandleTradeMarketOrderStateLocked(const std::string& plain_req) const {
        // Verified in Cppia: CardOrderStateInfoOutput { repeated f1 GROUP: CardOrderState { f1 GROUP: Card, f2: expireAt, f3: state } }
        std::vector<std::pair<int64_t, int32_t>> req_cards;
        ExtractRequestedTradeCards(plain_req, req_cards);
        const int64_t exp_ms = static_cast<int64_t>(EffectiveSandboxEpochMs() + 3600000ULL);
        std::vector<ProtoField> out;
        for (const auto& [cid, rnk] : req_cards) {
            // CardOrderState: f1=Card, f2=expireAt, f3=state (2 = CardTransState.SELL -> abundant stock!)
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, cid),
                    ProtoField::MakeVarint(2, rnk),
                }),
                ProtoField::MakeVarint(2, exp_ms),
                ProtoField::MakeVarint(3, 2LL),
            }));
        }
        return pb::SerializeMessage(out);
    }

    std::string HandleTradeMarketTransInfoLocked(const std::string& plain_req) const {
        std::vector<std::pair<int64_t, int32_t>> req_cards;
        ExtractRequestedTradeCards(plain_req, req_cards);
        const int64_t cid = req_cards.empty() ? 24055214LL : req_cards.front().first;
        const int32_t rnk = req_cards.empty() ? 0 : req_cards.front().second;
        const int64_t pr = LookupCardMarketPriceLocked(cid, rnk);
        const int64_t exp_ms = static_cast<int64_t>(EffectiveSandboxEpochMs() + 3600000ULL);

        // CardTransOutput: f1 GROUP = CardTransInfo { f1=type (2=SELL), f2=price, f3=count(99), f4=expireAt }
        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, 2LL), // Type.SELL = 2 (99 sellers ready right now!)
                ProtoField::MakeVarint(2, pr),
                ProtoField::MakeVarint(3, 99LL),
                ProtoField::MakeVarint(4, exp_ms),
            }),
        });
    }

    std::string HandleTradeMarketAllRankStateLocked(const std::string& path) const {
        // URI: game/trademarket/card/<cardId>/priceAndOrderState/allRank
        int64_t cid = 24055214LL;
        const std::string prefix = "game/trademarket/card/";
        if (path.rfind(prefix, 0) == 0) {
            std::string rest = path.substr(prefix.size());
            const size_t sl = rest.find('/');
            if (sl != std::string::npos) rest.resize(sl);
            try {
                cid = std::stoll(rest);
            } catch (...) {
            }
        }
        const int64_t exp_ms = static_cast<int64_t>(EffectiveSandboxEpochMs() + 3600000ULL);
        std::vector<ProtoField> list;
        for (int32_t rnk = 0; rnk <= 5; ++rnk) {
            const int64_t pr = LookupCardMarketPriceLocked(cid, rnk);
            list.push_back(ProtoField::MakeGroup(1, {
                // f1: CardBasePrice { f1=Card, f2=price, f3=expireAt }
                ProtoField::MakeGroup(1, {
                    ProtoField::MakeGroup(1, {
                        ProtoField::MakeVarint(1, cid),
                        ProtoField::MakeVarint(2, rnk),
                    }),
                    ProtoField::MakeVarint(2, pr),
                    ProtoField::MakeVarint(3, exp_ms),
                }),
                // f2: CardOrderState { f1=Card, f2=expireAt, f3=2 (SELL available!) }
                ProtoField::MakeGroup(2, {
                    ProtoField::MakeGroup(1, {
                        ProtoField::MakeVarint(1, cid),
                        ProtoField::MakeVarint(2, rnk),
                    }),
                    ProtoField::MakeVarint(2, exp_ms),
                    ProtoField::MakeVarint(3, 2LL),
                }),
            }));
        }
        return pb::SerializeMessage(list);
    }

    static ProtoField BuildOrderProtoGroup(const MarketOrderRecord& ord, uint32_t outer_field_num = 1) {
        OwnedPlayerCard pc;
        pc.instance_id = ord.card_inst_id;
        pc.card_def_id = ord.card_def_id;
        pc.rank = ord.rank;
        pc.level = 0;
        pc.obtained_ms = ord.created_ms;

        return ProtoField::MakeGroup(outer_field_num, {
            ProtoField::MakeVarint(1, ord.order_id),
            ProtoField::MakeVarint(2, ord.card_def_id),
            ProtoField::MakeVarint(3, ord.type),               // 1 = BUY, 2 = SELL
            ProtoField::MakeVarint(4, ord.state),              // 3 = COMPLETED (instantly fulfilled!)
            ProtoField::MakeVarint(5, ord.price),
            ProtoField::MakeVarint(6, ord.rank),
            ProtoField::MakeVarint(7, ord.created_ms + 604800000LL),
            ProtoField::MakeVarint(8, kDefaultUserId),
            ProtoField::MakeVarint(9, ord.created_ms),
            ProtoField::MakeVarint(10, 88888888LL),            // combineUid (matched seller)
            ProtoField::MakeVarint(11, ord.order_id + 900000LL), // combineOrderId
            ProtoField::MakeVarint(12, ord.created_ms),        // combineAt
            ProtoField::MakeVarint(13, 0LL),                   // level
            ProtoField::MakeGroup(14, BuildPlayerCardFields(pc, false)),
        });
    }

    std::string HandleTradeMarketInstantBuyLocked(const std::string& plain_req) {
        // Parse BuyInput { f1 GROUP (_card: { f1=_cardId, f2=_rank }), f2=_price, f3=_num, f4=_source }
        int64_t card_def_id = 0;
        int32_t rank = 0;
        int64_t price = 0;
        int32_t num = 1;

        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 1 && sf.wire_type == 0) card_def_id = sf.SignedVarint();
                    else if (sf.field_num == 2 && sf.wire_type == 0) rank = static_cast<int32_t>(sf.SignedVarint());
                }
            } else if (f.field_num == 2 && f.wire_type == 0) {
                price = f.SignedVarint();
            } else if (f.field_num == 3 && f.wire_type == 0) {
                num = static_cast<int32_t>(f.SignedVarint());
            }
        }

        if (card_def_id <= 0) card_def_id = NextSuperstarCardDefIdLocked();
        rank = std::clamp<int32_t>(rank, 0, 5);
        num = std::clamp<int32_t>(num, 1, 25);
        if (price <= 0) price = LookupCardMarketPriceLocked(card_def_id, rank);

        const int64_t now_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
        std::vector<ProtoField> buy_output;
        buy_output.reserve(static_cast<size_t>(num));

        for (int32_t i = 0; i < num; ++i) {
            MarketOrderRecord ord;
            ord.order_id = next_order_id_++;
            ord.card_def_id = card_def_id;
            ord.type = 1;  // Type.BUY = 1
            ord.state = 3; // State.COMPLETED = 3 -> Instantly bought & ready to claim!
            ord.price = price;
            ord.rank = rank;
            ord.created_ms = now_ms;
            ord.card_inst_id = next_card_instance_id_++;

            market_orders_.push_back(ord);
            buy_output.push_back(BuildOrderProtoGroup(ord, 1));
        }

        // Keep Coins at 999,999,999 so the player can buy unlimited squad superstars
        coins_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage(buy_output);
    }

    std::string HandleTradeMarketInstantSellLocked(const std::string& plain_req) {
        // Verified in Cppia:
        //   SellInput { repeated f1 GROUP (_inputsList: SellInputItem { f1: _id (cardInstId), f2: _price }) }
        //   SellOutput { repeated f1 GROUP (_outputsList: SellOutputItem { f1: _id (cardInstId), f2 GROUP: _order (Order) }) }
        const int64_t now_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
        std::vector<ProtoField> sell_output;

        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 3) {
                int64_t inst_id = 0;
                int64_t card_def = 24055214LL;
                int64_t price = 10000000LL;
                int32_t rank = 0;
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 1 && sf.wire_type == 0) inst_id = sf.SignedVarint();
                    else if (sf.field_num == 1 && sf.wire_type == 3) {
                        for (const auto& cf : sf.group_fields) {
                            if (cf.field_num == 1 && cf.wire_type == 0) inst_id = cf.SignedVarint();
                            else if (cf.field_num == 2 && cf.wire_type == 0) card_def = cf.SignedVarint();
                            else if (cf.field_num == 6 && cf.wire_type == 0) rank = static_cast<int32_t>(cf.SignedVarint());
                        }
                    } else if (sf.field_num == 2 && sf.wire_type == 0) {
                        price = sf.SignedVarint();
                    }
                }
                for (const auto& c : extra_cards_) {
                    if (c.instance_id == inst_id) {
                        card_def = c.card_def_id;
                        rank = c.rank;
                        break;
                    }
                }
                auto tit = template_cards_.find(inst_id);
                if (tit != template_cards_.end()) {
                    for (const auto& pf : tit->second) {
                        if (pf.field_num == 2 && pf.wire_type == 0) card_def = pf.SignedVarint();
                        else if (pf.field_num == 6 && pf.wire_type == 0) rank = static_cast<int32_t>(pf.SignedVarint());
                    }
                }
                if (inst_id > 0) sold_card_instance_ids_.insert(inst_id);

                MarketOrderRecord ord;
                ord.order_id = next_order_id_++;
                ord.card_def_id = card_def;
                ord.type = 2;  // Type.SELL = 2
                ord.state = 3; // State.COMPLETED = 3 -> Instantly sold!
                ord.price = price;
                ord.rank = rank;
                ord.created_ms = now_ms;
                ord.card_inst_id = inst_id > 0 ? inst_id : next_card_instance_id_++;

                market_orders_.push_back(ord);
                sell_output.push_back(ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, ord.card_inst_id),
                    BuildOrderProtoGroup(ord, 2),
                }));
            }
        }
        SaveStateToDiskLocked();
        return pb::SerializeMessage(sell_output);
    }

    std::string HandleTradeMarketMyOrdersLocked() const {
        std::vector<ProtoField> out;
        for (const auto& ord : market_orders_) {
            if (ord.state != 4 && ord.state != 5) {
                out.push_back(BuildOrderProtoGroup(ord, 1));
            }
        }
        return pb::SerializeMessage(out);
    }

    std::string HandleTradeMarketOrderDoneLocked(const std::string& plain_req) {
        // Verified in Cppia:
        //   OrderDoneInput  { repeated f1 varint: _orderIdsList }
        //   OrderDoneOutput {
        //     repeated f1 varint: _orderIdsList,
        //     repeated f2 GROUP:  _cardsList (PlayerCard),
        //     f3: _totalCurrency, f4: _commissionCurrency, f5: _monthlyPassDiscount, f6: _vipDiscount, f7: _finalCurrency
        //   }
        std::set<int64_t> target_ids;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) {
                target_ids.insert(f.SignedVarint());
            }
        }

        std::vector<int64_t> done_order_ids;
        std::vector<OwnedPlayerCard> newly_claimed_cards;
        int64_t total_sell_coins = 0;

        for (auto& ord : market_orders_) {
            if (ord.state == 4 || ord.state == 5) continue;
            if (!target_ids.empty() && target_ids.count(ord.order_id) == 0) continue;

            ord.state = 5; // State.DONE = 5
            done_order_ids.push_back(ord.order_id);
            if (ord.type == 1) {
                // Deliver bought player directly into persistent Roster!
                OwnedPlayerCard card;
                card.instance_id = ord.card_inst_id;
                card.card_def_id = ord.card_def_id;
                card.rank = ord.rank;
                card.level = 0;
                card.obtained_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
                extra_cards_.push_back(card);
                newly_claimed_cards.push_back(card);
            } else if (ord.type == 2) {
                total_sell_coins += ord.price;
            }
        }

        std::vector<ProtoField> out_fields;
        out_fields.reserve(done_order_ids.size() + newly_claimed_cards.size() + 5);
        for (int64_t oid : done_order_ids) {
            out_fields.push_back(ProtoField::MakeVarint(1, oid)); // f1 = _orderIdsList (varint!)
        }
        for (const auto& card : newly_claimed_cards) {
            out_fields.push_back(ProtoField::MakeGroup(2, BuildPlayerCardFields(card, false))); // f2 = _cardsList (GROUP!)
        }

        coins_ = kRichCurrencyCap;
        out_fields.push_back(ProtoField::MakeVarint(3, total_sell_coins)); // _totalCurrency
        out_fields.push_back(ProtoField::MakeVarint(4, 0LL));              // _commissionCurrency (0% tax!)
        out_fields.push_back(ProtoField::MakeVarint(5, 0LL));              // _monthlyPassDiscount
        out_fields.push_back(ProtoField::MakeVarint(6, 0LL));              // _vipDiscount
        out_fields.push_back(ProtoField::MakeVarint(7, total_sell_coins)); // _finalCurrency

        if (!newly_claimed_cards.empty()) {
            QueueCardsAddedOnlyNotificationLocked(newly_claimed_cards);
        }
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage(out_fields);
    }

    std::string HandleTradeMarketCancelOrderLocked(const std::string& plain_req) {
        std::vector<ProtoField> out;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) {
                const int64_t oid = f.SignedVarint();
                for (auto& ord : market_orders_) {
                    if (ord.order_id == oid) ord.state = 4; // State.CANCELED = 4
                }
                out.push_back(ProtoField::MakeVarint(1, oid)); // _successOrderIdsList
            }
        }
        SaveStateToDiskLocked();
        return pb::SerializeMessage(out);
    }

    std::string BuildTradeMarketLeaderboardLocked() const {
        return {};
    }

    // ------------------------------------------------------------------------
    // Extended Interactive Game Features (PVE Match, Formation, Dismantle, StarScout, TeamBadge, Stadiums, Watchlist)
    // ------------------------------------------------------------------------
    std::string HandleUserSearchLocked() const {
        std::vector<ProtoField> user_list_fields;
        for (int64_t uid : {int64_t{888000111222LL}, int64_t{888000333444LL}, kDefaultUserId}) {
            user_list_fields.push_back(ProtoField::MakeGroup(1, BuildRichUserFieldsForUidLocked(uid)));
        }
        user_list_fields.push_back(ProtoField::MakeVarint(2, kDefaultUserId));
        return pb::SerializeMessage(user_list_fields);
    }

    std::string HandleCardQuickSellLocked(const std::string& plain_req) {
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.wire_type == 0 && f.SignedVarint() > 0) {
                sold_card_instance_ids_.insert(f.SignedVarint());
            }
        }
        coins_ = kRichCurrencyCap;
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return {};
    }

    std::string HandleInbox2ClaimLocked(const std::string& plain_req) {
        std::vector<ProtoField> results;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) {
                results.push_back(ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, f.SignedVarint()),
                    ProtoField::MakeVarint(2, 0LL),
                }));
            }
        }
        DeliverPureCurrencyRewardNotificationLocked(0LL, {{kCurrencyCashGems, 500LL}, {kCurrencyCoin, 250000LL}});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return pb::SerializeMessage(results);
    }

    std::string HandleSetLineupFormationLocked(const std::string& path) {
        // Format: game/team/lineup/<lineupId>/gameplan/<gameplanId>
        const size_t gp_pos = path.find("/gameplan/");
        if (gp_pos != std::string::npos) {
            std::string rest = path.substr(gp_pos + std::strlen("/gameplan/"));
            const size_t sl = rest.find('/');
            if (sl != std::string::npos) rest.resize(sl);
            try {
                const int64_t gp_id = std::stoll(rest);
                if (gp_id > 0) {
                    active_gameplan_id_ = gp_id;
                    SaveStateToDiskLocked();
                }
            } catch (...) {
            }
        }
        return BuildUserRosterResponseLocked();
    }

    std::string HandleRenameLineupLocked(const std::string& plain_req, const std::string& query) {
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.wire_type == 2 && !f.bytes_val.empty() && util::IsValidPrintableUtf8(f.bytes_val)) {
                lineup_name_ = f.bytes_val;
                SaveStateToDiskLocked();
                break;
            }
        }
        const size_t qpos = query.find("lineUpName=");
        if (qpos != std::string::npos) {
            std::string nm = query.substr(qpos + std::strlen("lineUpName="));
            const size_t amp = nm.find('&');
            if (amp != std::string::npos) nm.resize(amp);
            if (!nm.empty() && util::IsValidPrintableUtf8(nm)) {
                lineup_name_ = nm;
                SaveStateToDiskLocked();
            }
        }
        return BuildUserRosterResponseLocked();
    }

    std::string HandleTeamSkillMoveLocked(const std::string& path) {
        // Default 4 equipped skill moves from golden baseline: 85, 44, 1, 84
        if (skill_moves_.empty()) {
            skill_moves_ = {85LL, 44LL, 1LL, 84LL};
        }
        if (path.rfind("game/teamSkillMove/set/", 0) == 0) {
            // Format: game/teamSkillMove/set/<slotIdx>/<skillId> or game/teamSkillMove/set/<skillId>
            const std::string rest = path.substr(std::strlen("game/teamSkillMove/set/"));
            const size_t sl = rest.find('/');
            try {
                if (sl != std::string::npos) {
                    const size_t slot_idx = static_cast<size_t>(std::max<int64_t>(0LL, std::stoll(rest.substr(0, sl))));
                    const int64_t sk_id = std::stoll(rest.substr(sl + 1));
                    if (sk_id > 0) {
                        skill_moves_[slot_idx % skill_moves_.size()] = sk_id;
                        SaveStateToDiskLocked();
                    }
                } else {
                    const int64_t sk_id = std::stoll(rest);
                    if (sk_id > 0) {
                        skill_moves_[0] = sk_id;
                        SaveStateToDiskLocked();
                    }
                }
            } catch (...) {
            }
        }
        std::vector<ProtoField> out;
        for (int64_t sk : skill_moves_) {
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, sk),
                ProtoField::MakeVarint(2, 1LL),
            }));
        }
        return pb::SerializeMessage(out);
    }

    std::string BuildItemExchangeDataListLocked() const {
        const std::string tpl = FindTemplateLocked("game/itemExchange/getDataList", "game/itemExchange/getDataList");
        std::vector<ProtoField> fields;
        const int64_t next_ref = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL) + 86400LL;
        if (!tpl.empty() && pb::ParseMessage(tpl, fields)) {
            for (auto& f : fields) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    pb::UpsertVarint(f.group_fields, 2, 0LL); // _value = 0 (unlimited quota remaining!)
                    pb::UpsertVarint(f.group_fields, 3, next_ref);
                }
            }
            return pb::SerializeMessage(fields);
        }
        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, 972661498LL),
                ProtoField::MakeVarint(2, 0LL),
                ProtoField::MakeVarint(3, next_ref),
            }),
        });
    }

    std::string HandleItemExchangeGetDataLocked(const std::string& path) const {
        int64_t did = 972661498LL;
        try {
            did = std::stoll(path.substr(std::strlen("game/itemExchange/getData/")));
        } catch (...) {
        }
        const int64_t next_ref = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL) + 86400LL;
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, did),
            ProtoField::MakeVarint(2, 0LL),
            ProtoField::MakeVarint(3, next_ref),
        });
    }

    std::string HandleItemExchangeDismantleLocked(const std::string& plain_req) {
        // DismantleRequest { f1: _dismantleId, repeated f2: _itemIdList }
        // DismantleResponse { f1 GROUP: _dismantleData, f2 GROUP: _rosterLineup (UserRoster) }
        int64_t dismantle_id = 972661498LL;
        for (const auto& f : pb::ParseRequestPayload(plain_req)) {
            if (f.field_num == 1 && f.wire_type == 0) {
                dismantle_id = f.SignedVarint();
            } else if (f.field_num == 2 && f.wire_type == 0 && f.SignedVarint() > 0) {
                sold_card_instance_ids_.insert(f.SignedVarint());
            }
        }
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        DeliverPureCurrencyRewardNotificationLocked(dismantle_id, {{-755027055LL, 150LL}, {kCurrencyCoin, 500000LL}});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();

        const int64_t next_ref = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL) + 86400LL;
        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, dismantle_id),
                ProtoField::MakeVarint(2, 0LL),
                ProtoField::MakeVarint(3, next_ref),
            }),
            ProtoField::MakeGroup(2, BuildUserRosterFieldsLocked()),
        });
    }

    std::string HandleStarScoutLocked(const std::string& path) {
        // Verified in Cppia bytecode: each StarScout RPC deserializes a DISTINCT Protobuf response class!
        //   - game/starScout/info       -> StarScoutInfoResponse    { f1 GROUP: StarScoutInfo, f2 bool: _refresh }
        //   - game/starScout/refresh    -> RefreshStarScoutResponse { f1 GROUP: StarScoutInfo } (NO f2!)
        //   - game/starScout/buyCard    -> BuyCardResponse          { f2 GROUP: StarScoutInfo } (f2 GROUP, NO f1!)
        //   - game/starScout/revealClue -> RevealClueResponse       { f1 varint: _revealCount }
        //   - game/starScout/selectClue -> SelectClueResponse       { repeated f1 GROUP: _clueInfoList }
        if (current_scout_card_def_id_ <= 0) {
            current_scout_card_def_id_ = top_superstar_pool_.empty() ? 24055214LL : top_superstar_pool_.front();
        }
        const auto build_scout_info_fields = [this]() -> std::vector<ProtoField> {
            return {
                ProtoField::MakeVarint(2, current_scout_card_def_id_),
                ProtoField::MakeVarint(3, 4LL),
                ProtoField::MakeVarint(4, 0LL),
                ProtoField::MakeVarint(5, 0LL),
            };
        };

        if (path == "game/starScout/revealClue") {
            return pb::SerializeMessage({ProtoField::MakeVarint(1, 4LL)});
        }
        if (path == "game/starScout/selectClue") {
            return {};
        }
        if (path == "game/starScout/refresh") {
            current_scout_card_def_id_ = NextSuperstarCardDefIdLocked(118, 125);
            SaveStateToDiskLocked();
            return pb::SerializeMessage({
                ProtoField::MakeGroup(1, build_scout_info_fields()),
            });
        }
        if (path == "game/starScout/buyCard") {
            const OwnedPlayerCard signed_star = AddCardToRosterLocked(current_scout_card_def_id_, 5);
            coins_ = kRichCurrencyCap;
            gems_ = kRichCurrencyCap;
            fc_points_ = kRichCurrencyCap;
            QueueDirectPlayerRevealNotificationLocked(7700001LL, {signed_star});
            QueueUserSnapshotNotificationLocked();
            current_scout_card_def_id_ = NextSuperstarCardDefIdLocked(118, 125);
            SaveStateToDiskLocked();
            return pb::SerializeMessage({
                ProtoField::MakeGroup(2, build_scout_info_fields()),
            });
        }
        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, build_scout_info_fields()),
            ProtoField::MakeVarint(2, 1LL),
        });
    }

    std::string HandleTeamBadgeLocked(const std::string& path, const std::string& plain_req) {
        if (path == "game/teambadge/getInfo" || path == "game/teambadge/badge/active") {
            return FindTemplateLocked("game/teambadge/getInfo", "game/teambadge/getInfo");
        }
        if (path == "game/teambadge/history/getInfo") {
            return FindTemplateLocked("game/teambadge/history/getInfo", "game/teambadge/history/getInfo");
        }
        if (path == "game/teambadge/equipAction") {
            // UserTeamBadgeEquipActionRequest { repeated f1 GROUP: TeamBadgeActionInfo { f1=action, f2=lineupId, f3=slotId, f4=badgeId } }
            for (const auto& f : pb::ParseRequestPayload(plain_req)) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    int64_t act = 1, slot_id = 1, badge_id = 0;
                    for (const auto& sf : f.group_fields) {
                        if (sf.field_num == 1 && sf.wire_type == 0) act = sf.SignedVarint();
                        else if (sf.field_num == 3 && sf.wire_type == 0) slot_id = sf.SignedVarint();
                        else if (sf.field_num == 4 && sf.wire_type == 0) badge_id = sf.SignedVarint();
                    }
                    if (act == 0 || badge_id <= 0) equipped_badges_.erase(slot_id);
                    else equipped_badges_[slot_id] = badge_id;
                }
            }
            SaveStateToDiskLocked();
        }
        if (path == "game/teambadge/equipAction" || path.rfind("game/teambadge/get/equipstate/", 0) == 0) {
            std::vector<ProtoField> out;
            for (const auto& [slot_id, badge_id] : equipped_badges_) {
                out.push_back(ProtoField::MakeGroup(1, {
                    ProtoField::MakeVarint(1, slot_id),
                    ProtoField::MakeVarint(2, badge_id),
                    ProtoField::MakeVarint(3, 3LL), // Max Level 3 badge!
                }));
            }
            return pb::SerializeMessage(out);
        }
        if (path == "game/teambadge/season/group/claimReward") {
            int64_t season_id = 5LL, badge_id = 1LL;
            for (const auto& f : pb::ParseRequestPayload(plain_req)) {
                if (f.field_num == 1 && f.wire_type == 0) season_id = f.SignedVarint();
                else if (f.field_num == 2 && f.wire_type == 0) badge_id = f.SignedVarint();
            }
            DeliverPureCurrencyRewardNotificationLocked(0LL, {{kCurrencyCashGems, 500LL}});
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return pb::SerializeMessage({
                ProtoField::MakeVarint(1, season_id),
                ProtoField::MakeVarint(2, badge_id),
                ProtoField::MakeVarint(3, 1LL),
            });
        }
        if (path == "game/teambadge/season/pass/claimReward") {
            int64_t season_id = 5LL;
            for (const auto& f : pb::ParseRequestPayload(plain_req)) {
                if (f.field_num == 1 && f.wire_type == 0) season_id = f.SignedVarint();
            }
            DeliverPureCurrencyRewardNotificationLocked(0LL, {{kCurrencyCashGems, 1000LL}});
            QueueUserSnapshotNotificationLocked();
            SaveStateToDiskLocked();
            return pb::SerializeMessage({
                ProtoField::MakeVarint(1, season_id),
                ProtoField::MakeVarint(2, 100LL),
            });
        }
        return FindTemplateLocked(path, path);
    }

    std::string BuildLockerRoomInitLocked() const {
        const std::string tpl = FindTemplateLocked("game/lockerRoom/init", "game/lockerRoom/init");
        std::vector<ProtoField> fields;
        if (!tpl.empty() && pb::ParseMessage(tpl, fields)) {
            if (locker_ball_id_ > 0) {
                pb::UpsertVarint(fields, 2, locker_ball_id_);
            }
            return pb::SerializeMessage(fields);
        }
        return pb::SerializeMessage({ProtoField::MakeVarint(2, locker_ball_id_ > 0 ? locker_ball_id_ : 1015LL)});
    }

    void UnlockAllStadiumPreviewsInListLocked(std::vector<ProtoField>& preview_list_fields) const {
        if (selected_stadium_id_ > 0) {
            pb::UpsertVarint(preview_list_fields, 3, selected_stadium_id_);
        }
        for (auto& sf : preview_list_fields) {
            if (sf.field_num == 4 && sf.wire_type == 3) {
                pb::UpsertVarint(sf.group_fields, 3, 1LL); // HomeStadiumPreview._isUnlock = 1!
            }
        }
    }

    std::string BuildUnlockedUserStadiumListLocked() const {
        const std::string tpl = FindTemplateLocked(
            "game/user/stadium/getUserStadiumList", "game/user/stadium/getUserStadiumList");
        std::vector<ProtoField> top;
        if (!tpl.empty() && pb::ParseMessage(tpl, top)) {
            for (auto& f : top) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    UnlockAllStadiumPreviewsInListLocked(f.group_fields);
                }
            }
            return pb::SerializeMessage(top);
        }
        return tpl;
    }

    std::string BuildUnlockedStadiumListForMatchTypeLocked(const std::string& path) const {
        int64_t req_mtype = 9LL;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos) {
            try {
                req_mtype = std::stoll(path.substr(sl + 1));
            } catch (...) {
            }
        }
        const std::string tpl = FindTemplateLocked(
            "game/user/stadium/getUserStadiumList", "game/user/stadium/getUserStadiumList");
        std::vector<ProtoField> top;
        if (!tpl.empty() && pb::ParseMessage(tpl, top)) {
            std::vector<ProtoField>* first_list = nullptr;
            for (auto& f : top) {
                if (f.field_num == 1 && f.wire_type == 3) {
                    if (!first_list) first_list = &f.group_fields;
                    int64_t mt = -1;
                    for (const auto& sf : f.group_fields) {
                        if (sf.field_num == 2 && sf.wire_type == 0) mt = sf.SignedVarint();
                    }
                    if (mt == req_mtype) {
                        UnlockAllStadiumPreviewsInListLocked(f.group_fields);
                        return pb::SerializeMessage(f.group_fields);
                    }
                }
            }
            if (first_list != nullptr) {
                auto copy = *first_list;
                pb::UpsertVarint(copy, 2, req_mtype);
                UnlockAllStadiumPreviewsInListLocked(copy);
                return pb::SerializeMessage(copy);
            }
        }
        return {};
    }

    std::string HandleSetHomeStadiumLocked(const std::string& path) {
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            try {
                const int64_t st_id = std::stoll(path.substr(sl + 1));
                if (st_id > 0) {
                    selected_stadium_id_ = st_id;
                    SaveStateToDiskLocked();
                }
            } catch (...) {
            }
        }
        return {};
    }

    std::string HandleSquadChallengeProgressLocked(const std::string& path) const {
        int64_t sc_id = 1065829841LL;
        const size_t sl = path.rfind('/');
        if (sl != std::string::npos && sl + 1 < path.size()) {
            try {
                sc_id = std::stoll(path.substr(sl + 1));
            } catch (...) {
            }
        }
        return pb::SerializeMessage({
            ProtoField::MakeVarint(1, sc_id),
            ProtoField::MakeVarint(2, 1LL),
        });
    }

    std::string HandlePveMatchCreateLocked(const std::string& path) {
        // Distinguish Skill Game (/team/) from full/half PVE match (/gameplan/ or match/create)
        const bool is_skill_game = (path.find("/team/") != std::string::npos);
        const char* tpl_key = is_skill_game
            ? "game/season/744120574/week/1/challenge/1/team/800041/campaign/1482622710/chapter/-630425033/stanza/744120574"
            : "game/season/2094809069/week/1/challenge/1/gameplan/53/lineup/1/campaign/1482622710/chapter/-630425033/stanza/2094809069";
        auto it = rpc_templates_.find(tpl_key);
        if (it == rpc_templates_.end()) {
            return {};
        }
        std::vector<ProtoField> fields;
        if (!pb::ParseMessage(it->second, fields)) {
            return it->second;
        }
        pb::UpsertVarint(fields, 1, next_match_id_++);
        pb::UpsertVarint(fields, 5, kDefaultUserId);
        if (locker_ball_id_ > 0) {
            pb::UpsertVarint(fields, 21, locker_ball_id_);
        }
        // Inject the user's actual live club lineup into the match so in-game squad matches My Team!
        if (!is_skill_game) {
            std::vector<ProtoField> live_lu;
            const std::string lu_bin = BuildClubLineupOnlyResponseLocked();
            if (!lu_bin.empty() && pb::ParseMessage(lu_bin, live_lu)) {
                bool replaced_lu = false;
                for (auto& f : fields) {
                    if (f.field_num == 3 && f.wire_type == 3) {
                        for (auto& sub : f.group_fields) {
                            if (sub.field_num == 1 && sub.wire_type == 3) {
                                sub.group_fields = live_lu;
                                replaced_lu = true;
                                break;
                            }
                        }
                        if (replaced_lu) break;
                    }
                }
            }
        }
        return pb::SerializeMessage(fields);
    }

    std::string HandlePveMatchUpdateLocked(const std::string& path) {
        // Extract stanza/challenge ID from path (e.g. game/season/challenge/update/<stanzaId>/1/1)
        const std::string pfx = "game/season/challenge/update/";
        if (path.rfind(pfx, 0) == 0) {
            std::string rest = path.substr(pfx.size());
            const size_t sl = rest.find('/');
            if (sl != std::string::npos) rest.resize(sl);
            if (IsSignedNumericIdSegment(rest)) {
                try {
                    completed_stanzas_.insert(std::stoll(rest));
                } catch (...) {
                }
            }
        }
        const char* tpl_key = (path.find("744120574") != std::string::npos)
            ? "game/season/challenge/update/744120574/1/1"
            : "game/season/challenge/update/2094809069/1/1";
        std::string resp;
        auto it = rpc_templates_.find(tpl_key);
        if (it != rpc_templates_.end()) {
            std::vector<ProtoField> fields;
            if (pb::ParseMessage(it->second, fields)) {
                const int64_t now_sec = static_cast<int64_t>(EffectiveSandboxEpochMs() / 1000ULL);
                pb::UpsertVarint(fields, 4, kDefaultUserId);
                pb::UpsertVarint(fields, 6, team_id_);
                pb::UpsertVarint(fields, 25, now_sec);
                pb::UpsertVarint(fields, 26, now_sec);
                resp = pb::SerializeMessage(fields);
            } else {
                resp = it->second;
            }
        }
        coins_ = kRichCurrencyCap;
        gems_ = kRichCurrencyCap;
        fc_points_ = kRichCurrencyCap;
        DeliverPureCurrencyRewardNotificationLocked(0LL, {{kCurrencyCoin, 250000LL}, {-1232482753LL, 100LL}});
        QueueUserSnapshotNotificationLocked();
        SaveStateToDiskLocked();
        return resp;
    }

    std::string BuildLikedCardsResponseLocked() const {
        const int64_t now_ms = static_cast<int64_t>(EffectiveSandboxEpochMs());
        std::vector<ProtoField> out;
        for (int64_t cid : liked_card_ids_) {
            out.push_back(ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, cid),
                ProtoField::MakeVarint(2, now_ms),
            }));
        }
        return pb::SerializeMessage(out);
    }

    std::string HandleToggleLikeCardLocked(const std::string& path, const std::string& query) {
        // Format: game/user/like/set/<cardId>?isLike=true|false (or game/user/like/set/<cardId>/<0|1>)
        std::string rest = path.substr(std::strlen("game/user/like/set/"));
        bool set_like = true;
        const size_t sl = rest.find('/');
        if (sl != std::string::npos) {
            const std::string flag_tok = util::ToLowerAscii(rest.substr(sl + 1));
            if (flag_tok == "0" || flag_tok == "false") set_like = false;
            rest.resize(sl);
        }
        const std::string low_q = util::ToLowerAscii(query);
        if (low_q.find("islike=false") != std::string::npos || low_q.find("islike=0") != std::string::npos) {
            set_like = false;
        }
        try {
            const int64_t cid = std::stoll(rest);
            if (cid > 0) {
                if (set_like) liked_card_ids_.insert(cid);
                else liked_card_ids_.erase(cid);
                SaveStateToDiskLocked();
            }
        } catch (...) {
        }
        return BuildLikedCardsResponseLocked();
    }

    std::string HandleTradeMarketHistoryPriceLocked(const std::string& plain_req) const {
        // Verified in Cppia bytecode:
        //   CardPriceHistoryInfoInput  { f1 GROUP: _card (Card { f1: _cardId, f2: _rank }) }
        //   CardPriceHistoryInfoOutput {
        //     f1 GROUP: _card (Card { f1: _cardId, f2: _rank }),
        //     f2 GROUP: _basePriceHistory (CardBasePriceHistory { repeated f1 varint: _priceList, f2 varint: _expireAt })
        //   }
        std::vector<std::pair<int64_t, int32_t>> req_cards;
        ExtractRequestedTradeCards(plain_req, req_cards);
        const int64_t cid = req_cards.empty() ? 24055214LL : req_cards.front().first;
        const int32_t rnk = req_cards.empty() ? 0 : req_cards.front().second;
        const int64_t pr = LookupCardMarketPriceLocked(cid, rnk);
        const int64_t exp_ms = static_cast<int64_t>(EffectiveSandboxEpochMs() + 3600000ULL);

        std::vector<ProtoField> history_fields;
        static constexpr int64_t kPctSteps[7] = {94, 96, 95, 98, 100, 99, 100};
        for (int64_t pct : kPctSteps) {
            history_fields.push_back(ProtoField::MakeVarint(1, (pr * pct) / 100LL));
        }
        history_fields.push_back(ProtoField::MakeVarint(2, exp_ms));

        return pb::SerializeMessage({
            ProtoField::MakeGroup(1, {
                ProtoField::MakeVarint(1, cid),
                ProtoField::MakeVarint(2, rnk),
            }),
            ProtoField::MakeGroup(2, std::move(history_fields)),
        });
    }

    // ------------------------------------------------------------------------
    // JSON Disk Persistence (Documents/LocalSandbox/sandbox_state.json)
    // ------------------------------------------------------------------------
    void LoadStateFromDiskLocked() {
        if (state_path_.empty() || !std::filesystem::exists(state_path_)) return;
        try {
            std::ifstream ifs(state_path_, std::ios::in | std::ios::binary);
            if (!ifs.is_open()) return;
            nlohmann::json j = nlohmann::json::parse(ifs, nullptr, false);
            if (j.is_discarded() || !j.is_object()) return;

            club_name_ = j.value("club_name", club_name_);
            team_id_ = j.value("team_id", team_id_);
            if (team_id_ <= 0 || team_id_ == 113296LL) team_id_ = 243LL;
            coins_ = std::clamp<int64_t>(j.value("coins", kRichCurrencyCap), 1000000LL, kRichCurrencyCap);
            gems_ = std::clamp<int64_t>(j.value("gems", kRichCurrencyCap), 1000000LL, kRichCurrencyCap);
            fc_points_ = std::clamp<int64_t>(j.value("fc_points", kRichCurrencyCap), 1000000LL, kRichCurrencyCap);
            account_level_ = std::clamp<int64_t>(j.value("account_level", kMaxAccountLevel), 1LL, 100LL);
            starpass_premium_ = j.value("starpass_premium", true);
            starpass_level_ = j.value("starpass_level", 100);
            starpass_normal_claimed_ = j.value("starpass_normal_claimed", 0);
            starpass_premium_claimed_ = j.value("starpass_premium_claimed", 0);
            next_card_instance_id_ = std::max<int64_t>(
                next_card_instance_id_, j.value("next_card_instance_id", next_card_instance_id_));
            next_order_id_ = std::max<int64_t>(
                next_order_id_, j.value("next_order_id", next_order_id_));

            if (j.contains("extra_cards") && j["extra_cards"].is_array()) {
                extra_cards_.clear();
                for (const auto& item : j["extra_cards"]) {
                    if (!item.is_object()) continue;
                    OwnedPlayerCard c;
                    c.instance_id = item.value("instance_id", int64_t{0});
                    c.card_def_id = item.value("card_def_id", int64_t{0});
                    c.rank = item.value("rank", 0);
                    c.level = item.value("level", 0);
                    c.obtained_ms = item.value("obtained_ms", int64_t{0});
                    if (c.instance_id > 0 && c.card_def_id > 0) {
                        extra_cards_.push_back(c);
                        next_card_instance_id_ = std::max<int64_t>(next_card_instance_id_, c.instance_id + 1);
                    }
                }
            }

            if (j.contains("market_orders") && j["market_orders"].is_array()) {
                market_orders_.clear();
                for (const auto& item : j["market_orders"]) {
                    if (!item.is_object()) continue;
                    MarketOrderRecord o;
                    o.order_id = item.value("order_id", int64_t{0});
                    o.card_def_id = item.value("card_def_id", int64_t{0});
                    o.type = item.value("type", 1);
                    o.state = item.value("state", 3);
                    o.price = item.value("price", int64_t{1000000});
                    o.rank = item.value("rank", 0);
                    o.created_ms = item.value("created_ms", int64_t{0});
                    o.card_inst_id = item.value("card_inst_id", int64_t{0});
                    if (o.order_id > 0) {
                        market_orders_.push_back(o);
                        next_order_id_ = std::max<int64_t>(next_order_id_, o.order_id + 1);
                    }
                }
            }

            // Only import persisted runtime unlock keys from schema >= 2.0.3; purge legacy 796-key v2.0.2 bloat!
            const std::string disk_schema = j.value("schema_version", std::string(""));
            unlocked_keys_ = baseline_unlock_keys_;
            EnsureMandatoryUnlockKeysLocked();
            if ((disk_schema == "2.0.3" || disk_schema == "2.0.4" || disk_schema == "2.0.5" ||
                 disk_schema == "2.0.6" || disk_schema == "2.0.7") &&
                j.contains("unlocked_keys") && j["unlocked_keys"].is_array()) {
                for (const auto& uk : j["unlocked_keys"]) {
                    if (uk.is_string()) {
                        const std::string ks = uk.get<std::string>();
                        if (!IsForbiddenReverseLockKey(ks) && ks.size() <= 96) {
                            unlocked_keys_.insert(ks);
                        }
                    }
                }
            }
            for (auto it = unlocked_keys_.begin(); it != unlocked_keys_.end();) {
                if (IsForbiddenReverseLockKey(*it)) it = unlocked_keys_.erase(it);
                else ++it;
            }

            lineup_name_ = j.value("lineup_name", lineup_name_);
            active_gameplan_id_ = j.value("active_gameplan_id", active_gameplan_id_);
            selected_stadium_id_ = j.value("selected_stadium_id", selected_stadium_id_);
            locker_ball_id_ = j.value("locker_ball_id", locker_ball_id_);
            user_logo_id_ = j.value("user_logo_id", user_logo_id_);
            current_scout_card_def_id_ = j.value("current_scout_card_def_id", current_scout_card_def_id_);
            if (j.contains("liked_card_ids") && j["liked_card_ids"].is_array()) {
                liked_card_ids_.clear();
                for (const auto& lid : j["liked_card_ids"]) {
                    if (lid.is_number_integer()) liked_card_ids_.insert(lid.get<int64_t>());
                }
            }
            if (j.contains("equipped_badges") && j["equipped_badges"].is_object()) {
                equipped_badges_.clear();
                for (auto it = j["equipped_badges"].begin(); it != j["equipped_badges"].end(); ++it) {
                    try {
                        equipped_badges_[std::stoll(it.key())] = it.value().get<int64_t>();
                    } catch (...) {
                    }
                }
            }

            if (j.contains("lineup_overrides") && j["lineup_overrides"].is_object()) {
                lineup_overrides_.clear();
                for (auto it = j["lineup_overrides"].begin(); it != j["lineup_overrides"].end(); ++it) {
                    try {
                        lineup_overrides_[std::stoll(it.key())] = it.value().get<int64_t>();
                    } catch (...) {
                    }
                }
            }

            if (j.contains("lineup_slot_overrides") && j["lineup_slot_overrides"].is_object()) {
                lineup_slot_overrides_.clear();
                for (auto it = j["lineup_slot_overrides"].begin(); it != j["lineup_slot_overrides"].end(); ++it) {
                    try {
                        lineup_slot_overrides_[std::stoll(it.key())] = it.value().get<int64_t>();
                    } catch (...) {
                    }
                }
            }

            if (j.contains("card_upgrades") && j["card_upgrades"].is_object()) {
                card_upgrades_.clear();
                for (auto it = j["card_upgrades"].begin(); it != j["card_upgrades"].end(); ++it) {
                    try {
                        if (!it.value().is_object()) continue;
                        const int64_t inst = std::stoll(it.key());
                        const int32_t lvl = std::clamp<int32_t>(it.value().value("level", 0), 0, 30);
                        const int32_t rnk = std::clamp<int32_t>(it.value().value("rank", 0), 0, 5);
                        card_upgrades_[inst] = {lvl, rnk};
                        for (auto& c : extra_cards_) {
                            if (c.instance_id == inst) {
                                c.level = lvl;
                                c.rank = rnk;
                            }
                        }
                    } catch (...) {
                    }
                }
            }

            if (j.contains("sold_card_ids") && j["sold_card_ids"].is_array()) {
                sold_card_instance_ids_.clear();
                for (const auto& sid : j["sold_card_ids"]) {
                    if (sid.is_number_integer()) sold_card_instance_ids_.insert(sid.get<int64_t>());
                }
            }
            if (j.contains("claimed_cumulative_objectives") && j["claimed_cumulative_objectives"].is_array()) {
                claimed_cumulative_objectives_.clear();
                for (const auto& coid : j["claimed_cumulative_objectives"]) {
                    if (coid.is_number_integer()) claimed_cumulative_objectives_.insert(coid.get<int64_t>());
                }
            }
            if (j.contains("bench_overrides") && j["bench_overrides"].is_array()) {
                bench_overrides_.clear();
                for (const auto& bid : j["bench_overrides"]) {
                    if (bid.is_number_integer()) bench_overrides_.push_back(bid.get<int64_t>());
                }
            }
            if (j.contains("recent_drawn_card_defs") && j["recent_drawn_card_defs"].is_array()) {
                recent_drawn_card_defs_.clear();
                for (const auto& rcid : j["recent_drawn_card_defs"]) {
                    if (rcid.is_number_integer()) recent_drawn_card_defs_.push_back(rcid.get<int64_t>());
                }
                while (recent_drawn_card_defs_.size() > 64U) recent_drawn_card_defs_.pop_front();
            }
            if (j.contains("custom_currency_balances") && j["custom_currency_balances"].is_object()) {
                custom_currency_balances_.clear();
                for (auto it = j["custom_currency_balances"].begin(); it != j["custom_currency_balances"].end(); ++it) {
                    try {
                        if (it.value().is_number_integer()) {
                            custom_currency_balances_[std::stoll(it.key())] = it.value().get<int64_t>();
                        }
                    } catch (...) {
                    }
                }
            }
            if (j.contains("pending_unopened_packs") && j["pending_unopened_packs"].is_array()) {
                pending_unopened_packs_.clear();
                for (const auto& pk : j["pending_unopened_packs"]) {
                    if (!pk.is_object()) continue;
                    PendingUnopenedPack p;
                    p.source_pack_id = pk.value("source_pack_id", int64_t{0});
                    p.visual_pack_id = pk.value("visual_pack_id", int64_t{0});
                    if (pk.contains("cards") && pk["cards"].is_array()) {
                        for (const auto& ci : pk["cards"]) {
                            if (!ci.is_object()) continue;
                            OwnedPlayerCard c;
                            c.instance_id = ci.value("instance_id", int64_t{0});
                            c.card_def_id = ci.value("card_def_id", int64_t{0});
                            c.rank = ci.value("rank", 0);
                            c.level = ci.value("level", 0);
                            c.obtained_ms = ci.value("obtained_ms", int64_t{0});
                            if (c.instance_id > 0 && c.card_def_id > 0) {
                                p.cards.push_back(c);
                                next_card_instance_id_ = std::max<int64_t>(next_card_instance_id_, c.instance_id + 1);
                            }
                        }
                    }
                    if (pk.contains("currencies") && pk["currencies"].is_array()) {
                        for (const auto& cu : pk["currencies"]) {
                            if (cu.is_array() && cu.size() == 2U && cu[0].is_number_integer() && cu[1].is_number_integer()) {
                                p.currencies.emplace_back(cu[0].get<int64_t>(), cu[1].get<int64_t>());
                            }
                        }
                    }
                    if (p.visual_pack_id != 0 && (!p.cards.empty() || !p.currencies.empty())) {
                        pending_unopened_packs_[p.visual_pack_id].push_back(std::move(p));
                    }
                }
            }
            rng_draw_counter_ = j.value("rng_draw_counter", rng_draw_counter_);
        } catch (...) {
        }
    }

    void SaveStateToDiskLocked() const {
        if (state_path_.empty()) return;
        try {
            std::error_code ec;
            const auto parent = std::filesystem::path(state_path_).parent_path();
            if (!parent.empty()) std::filesystem::create_directories(parent, ec);

            nlohmann::json j;
            j["schema_version"] = "2.0.7";
            j["club_name"] = util::SanitizeUtf8(club_name_.empty() ? "TranTrong FC" : club_name_);
            j["team_id"] = team_id_;
            j["lineup_name"] = util::SanitizeUtf8(lineup_name_);
            j["active_gameplan_id"] = active_gameplan_id_;
            j["selected_stadium_id"] = selected_stadium_id_;
            j["locker_ball_id"] = locker_ball_id_;
            j["user_logo_id"] = user_logo_id_;
            j["current_scout_card_def_id"] = current_scout_card_def_id_;
            j["coins"] = coins_;
            j["gems"] = gems_;
            j["fc_points"] = fc_points_;
            j["account_level"] = account_level_;
            j["starpass_premium"] = starpass_premium_;
            j["starpass_level"] = starpass_level_;
            j["starpass_normal_claimed"] = starpass_normal_claimed_;
            j["starpass_premium_claimed"] = starpass_premium_claimed_;
            j["next_card_instance_id"] = next_card_instance_id_;
            j["next_order_id"] = next_order_id_;

            nlohmann::json cards_arr = nlohmann::json::array();
            for (const auto& c : extra_cards_) {
                if (sold_card_instance_ids_.count(c.instance_id) > 0) continue;
                cards_arr.push_back({
                    {"instance_id", c.instance_id},
                    {"card_def_id", c.card_def_id},
                    {"rank", c.rank},
                    {"level", c.level},
                    {"obtained_ms", c.obtained_ms},
                });
            }
            j["extra_cards"] = std::move(cards_arr);

            nlohmann::json orders_arr = nlohmann::json::array();
            for (const auto& o : market_orders_) {
                if (o.state == 4 || o.state == 5) continue;
                orders_arr.push_back({
                    {"order_id", o.order_id},
                    {"card_def_id", o.card_def_id},
                    {"type", o.type},
                    {"state", o.state},
                    {"price", o.price},
                    {"rank", o.rank},
                    {"created_ms", o.created_ms},
                    {"card_inst_id", o.card_inst_id},
                });
            }
            j["market_orders"] = std::move(orders_arr);

            nlohmann::json lo_obj = nlohmann::json::object();
            for (const auto& kv : lineup_overrides_) {
                lo_obj[std::to_string(kv.first)] = kv.second;
            }
            j["lineup_overrides"] = std::move(lo_obj);

            nlohmann::json lso_obj = nlohmann::json::object();
            for (const auto& kv : lineup_slot_overrides_) {
                lso_obj[std::to_string(kv.first)] = kv.second;
            }
            j["lineup_slot_overrides"] = std::move(lso_obj);

            nlohmann::json cu_obj = nlohmann::json::object();
            for (const auto& kv : card_upgrades_) {
                cu_obj[std::to_string(kv.first)] = {
                    {"level", kv.second.first},
                    {"rank", kv.second.second},
                };
            }
            j["card_upgrades"] = std::move(cu_obj);

            nlohmann::json sold_arr = nlohmann::json::array();
            for (int64_t sid : sold_card_instance_ids_) {
                sold_arr.push_back(sid);
            }
            j["sold_card_ids"] = std::move(sold_arr);

            nlohmann::json liked_arr = nlohmann::json::array();
            for (int64_t lid : liked_card_ids_) {
                liked_arr.push_back(lid);
            }
            j["liked_card_ids"] = std::move(liked_arr);

            nlohmann::json badge_obj = nlohmann::json::object();
            for (const auto& [slot_id, badge_id] : equipped_badges_) {
                badge_obj[std::to_string(slot_id)] = badge_id;
            }
            j["equipped_badges"] = std::move(badge_obj);

            nlohmann::json uk_arr = nlohmann::json::array();
            for (const auto& uk : unlocked_keys_) {
                if (!IsForbiddenReverseLockKey(uk)) uk_arr.push_back(uk);
            }
            j["unlocked_keys"] = std::move(uk_arr);

            nlohmann::json cco_arr = nlohmann::json::array();
            for (int64_t coid : claimed_cumulative_objectives_) {
                cco_arr.push_back(coid);
            }
            j["claimed_cumulative_objectives"] = std::move(cco_arr);

            nlohmann::json bo_arr = nlohmann::json::array();
            for (int64_t bid : bench_overrides_) {
                bo_arr.push_back(bid);
            }
            j["bench_overrides"] = std::move(bo_arr);

            nlohmann::json rd_arr = nlohmann::json::array();
            for (int64_t rcid : recent_drawn_card_defs_) {
                rd_arr.push_back(rcid);
            }
            j["recent_drawn_card_defs"] = std::move(rd_arr);

            nlohmann::json ccb_obj = nlohmann::json::object();
            for (const auto& [ccid, amt] : custom_currency_balances_) {
                if (amt > 0) ccb_obj[std::to_string(ccid)] = amt;
            }
            j["custom_currency_balances"] = std::move(ccb_obj);

            nlohmann::json pup_arr = nlohmann::json::array();
            for (const auto& [vpid, q] : pending_unopened_packs_) {
                (void)vpid;
                for (const auto& pk : q) {
                    nlohmann::json pc_arr = nlohmann::json::array();
                    for (const auto& c : pk.cards) {
                        pc_arr.push_back({
                            {"instance_id", c.instance_id},
                            {"card_def_id", c.card_def_id},
                            {"rank", c.rank},
                            {"level", c.level},
                            {"obtained_ms", c.obtained_ms},
                        });
                    }
                    nlohmann::json cu_arr = nlohmann::json::array();
                    for (const auto& [cid, amt] : pk.currencies) {
                        cu_arr.push_back(nlohmann::json::array({cid, amt}));
                    }
                    pup_arr.push_back({
                        {"source_pack_id", pk.source_pack_id},
                        {"visual_pack_id", pk.visual_pack_id},
                        {"cards", std::move(pc_arr)},
                        {"currencies", std::move(cu_arr)},
                    });
                }
            }
            j["pending_unopened_packs"] = std::move(pup_arr);
            j["rng_draw_counter"] = rng_draw_counter_;
            j["credit"] = "Tran Trong";

            std::ofstream ofs(state_path_, std::ios::out | std::ios::trunc | std::ios::binary);
            if (ofs.is_open()) {
                ofs << j.dump(2, ' ', false, nlohmann::json::error_handler_t::replace) << "\n";
            }
        } catch (...) {
        }
    }

    mutable std::mutex mtx_;
    bool baseline_loaded_{false};
    std::string state_path_;

    std::unordered_map<std::string, std::string> rpc_templates_;
    std::unordered_map<std::string, std::string> http_templates_;
    std::unordered_map<int64_t, int64_t> card_prices_;
    std::vector<int64_t> top_superstar_pool_;

    std::unordered_map<int64_t, CatalogPlayerEntry> player_catalog_;
    std::vector<int64_t> catalog_card_ids_;
    std::unordered_map<int64_t, ExactPackRewardSpec> reward_specs_;
    std::unordered_set<int64_t> animated_cover_pack_ids_;
    std::unordered_map<int64_t, std::string> live_cardpack_names_;
    std::unordered_map<std::string, int64_t> currency_name_to_id_;
    std::map<int64_t, int64_t> custom_currency_balances_;
    std::map<int64_t, std::deque<PendingUnopenedPack>> pending_unopened_packs_;
    std::deque<int64_t> recent_drawn_card_defs_;
    mutable std::mt19937_64 rng_;
    uint64_t rng_draw_counter_{0};

    std::unordered_map<int64_t, std::vector<int64_t>> offer_reward_packs_;
    std::set<int64_t> starpass_offer_ids_;
    std::set<std::string> unlocked_keys_;
    std::set<std::string> baseline_unlock_keys_;

    std::string club_name_{"TranTrong FC"};
    int64_t team_id_{243LL};
    std::string lineup_name_;
    int64_t active_gameplan_id_{0LL};
    int64_t selected_stadium_id_{0LL};
    int64_t locker_ball_id_{1015LL};
    int64_t user_logo_id_{0LL};
    int64_t current_scout_card_def_id_{24055214LL};
    int64_t next_match_id_{1190250000000000001LL};
    std::vector<int64_t> skill_moves_{85LL, 44LL, 1LL, 84LL};
    std::set<int64_t> liked_card_ids_;
    std::map<int64_t, int64_t> equipped_badges_;
    std::string saved_manager_tactic_;
    int64_t coins_{kRichCurrencyCap};
    int64_t gems_{kRichCurrencyCap};
    int64_t fc_points_{kRichCurrencyCap};
    int64_t account_level_{kMaxAccountLevel};

    bool starpass_premium_{true};
    int32_t starpass_level_{100};
    int32_t starpass_normal_claimed_{0};
    int32_t starpass_premium_claimed_{0};

    int64_t next_card_instance_id_{50000LL};
    int64_t next_order_id_{900001LL};
    int64_t next_notification_id_{1190240000000000001LL};

    std::vector<OwnedPlayerCard> extra_cards_;
    std::set<int64_t> sold_card_instance_ids_;
    std::vector<MarketOrderRecord> market_orders_;
    std::unordered_map<int64_t, int64_t> lineup_overrides_;
    std::unordered_map<int64_t, int64_t> lineup_slot_overrides_;
    std::unordered_map<int64_t, std::pair<int32_t, int32_t>> card_upgrades_;
    std::unordered_map<int64_t, std::vector<ProtoField>> template_cards_;
    std::set<int64_t> template_roster_ids_;
    std::set<int64_t> template_starter_ids_;
    std::unordered_map<int64_t, int64_t> template_starter_slots_;
    std::vector<int64_t> template_bench_ids_;
    std::vector<int64_t> bench_overrides_;
    std::unordered_map<int64_t, std::vector<int64_t>> pending_selectable_packs_;
    std::unordered_map<int64_t, int32_t> pool_draw_counts_;
    std::unordered_map<int64_t, BoxGachaRuntimeState> box_gacha_states_;
    std::set<int64_t> claimed_cumulative_objectives_;
    std::unordered_set<int64_t> completed_stanzas_;
    std::vector<ProtoField> pending_notifications_;

    std::atomic<uint64_t> handled_rpcs_{0};
    std::atomic<uint64_t> traced_batches_{0};
};

// ============================================================================
// 4. Loopback HTTP/1.1 Server (127.0.0.1:<ephemeral_port> for DirtySDK ProtoSSL)
// ============================================================================
class FCMobileLoopbackHttpServer {
public:
    static FCMobileLoopbackHttpServer& Instance() {
        static FCMobileLoopbackHttpServer s_srv;
        return s_srv;
    }

    int Start() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (running_.load() && bound_port_ > 0) {
            return bound_port_;
        }

#ifdef SIGPIPE
        std::signal(SIGPIPE, SIG_IGN);
#endif

        svr_ = std::make_unique<httplib::Server>();
        svr_->set_tcp_nodelay(true);
        svr_->set_keep_alive_max_count(1024);
        // Recycle idle DirtySDK keep-alive sockets within 5s so parallel channels never starve the 32-thread pool!
        svr_->set_keep_alive_timeout(5);
        svr_->set_read_timeout(5, 0);
        svr_->set_write_timeout(5, 0);
        svr_->set_socket_options([](auto sock) {
            httplib::default_socket_options(sock);
#ifdef SO_NOSIGPIPE
            int yes = 1;
            setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE,
                       reinterpret_cast<const void*>(&yes), sizeof(yes));
#endif
        });

        auto handler = [](const httplib::Request& req, httplib::Response& res) {
            std::string full_target = req.path;
            if (!req.params.empty()) {
                // Reconstruct raw query if present
                size_t qmark = req.target.find('?');
                if (qmark != std::string::npos) {
                    full_target = req.target;
                }
            } else if (!req.target.empty()) {
                full_target = req.target;
            }

            int status = 200;
            std::string ctype = "application/x.binary";
            std::string resp_body;
            FCMobileRichSandboxEngine::Instance().DispatchHttpRequest(
                req.method, full_target, req.body, status, ctype, resp_body);

            res.status = status;
            if (status != 204) {
                res.set_content(resp_body, ctype);
            }
        };

        svr_->Get(".*", handler);
        svr_->Post(".*", handler);
        svr_->Put(".*", handler);
        svr_->Patch(".*", handler);
        svr_->Delete(".*", handler);
        svr_->Options(".*", handler);

        const int port = svr_->bind_to_any_port("127.0.0.1");
        if (port <= 0) {
            svr_.reset();
            return 0;
        }

        bound_port_ = port;
        running_.store(true);
        worker_ = std::thread([this]() {
            if (svr_) {
                svr_->listen_after_bind();
            }
            running_.store(false);
        });
        return bound_port_;
    }

    void Stop() {
        std::lock_guard<std::mutex> lk(mtx_);
        if (svr_) {
            svr_->stop();
        }
        if (worker_.joinable()) {
            worker_.join();
        }
        svr_.reset();
        bound_port_ = 0;
        running_.store(false);
    }

    int Port() const { return bound_port_; }
    bool IsRunning() const { return running_.load(); }

private:
    FCMobileLoopbackHttpServer() = default;
    ~FCMobileLoopbackHttpServer() { Stop(); }

    std::mutex mtx_;
    std::unique_ptr<httplib::Server> svr_;
    std::thread worker_;
    int bound_port_{0};
    std::atomic<bool> running_{false};
};

} // namespace fcmobile::sandbox
