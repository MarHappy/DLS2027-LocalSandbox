#pragma once
// DLS27MultiplayerProtocol.hpp
// Pure C++17 Wire Codecs for DLS 2027 (com.firsttouch.dls7 v27.040 arm64) Solo Multiplayer:
//   1. Native CFTTNet RakNet 0x86 MatchCriteria (0xf4 B) & MatchFound (0x164 B = 0x104 + 0x60) zlib codecs
//   2. 96-byte OpponentInfo (`0x10218e400..0x10218e45f`) Home (`+0x11 = 0`) / Away (`+0x11 = 1`) builder
//   3. Native `tTeamData` Adler32 seed (`0x948dee3e`) helper
//   4. MQTT v3.1.1 Binary WebSocket Packet Codec (CONNECT, CONNACK, SUBSCRIBE, SUBACK, QoS-0 PUBLISH, PING)
//   5. Multi-Channel UDP-over-WebSocket Tunnel Multiplexer (`MatchingServer` ch=1, `GameServer` ch=2, `Control` ch=3)
//   6. Local Wi-Fi / Personal Hotspot UDP Broadcast Auto-Discovery Beacon Codec

#include <zlib.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <random>
#include <string>
#include <vector>

namespace sandbox {
namespace mp {

// Verified from DLS v27.040 ARM64:
//   - MatchingServer incoming password @ `0x100e641ec`: `"FTT_ONLINE_V_0_0_5\x01"` (19 bytes, byte 18 == 0x01)
//   - GameServer incoming password @ `0x100e64314`: none (nullptr, 0)
//   - Default MatchingServer global @ `0x1023ec4b8` (`char[256]`) & port @ `0x1023ec5b8` (`uint16_t` = 36100)
//   - OpponentInfo global @ `0x10218e400` (`0x60` = 96 bytes), checksum @ `0x10218e40c` (`uint32_t`),
//     Home/Away flag @ `0x10218e411` (`uint8_t`: 0 = Home state 4, 1 = Away state 8)
static constexpr uint8_t kPacketIdDlsMatchmaking       = 0x86;
static constexpr size_t  kDlsCriteriaStructSize        = 0xF4;  // 244 bytes
static constexpr size_t  kDlsOpponentInfoSize          = 0x60;  // 96 bytes
static constexpr size_t  kDlsMatchFoundUncompSize      = 0x164; // 356 bytes (4 + 256 + 96)
static constexpr uint32_t kDlsTeamAdler32Seed          = 0x948DEE3Eu;

static constexpr uint16_t kDefaultMatchingPort         = 36100;
static constexpr uint16_t kDefaultLanDiscoveryPort     = 36101;
static constexpr uint16_t kDefaultJoinerMatchProxyPort = 36102;
static constexpr uint16_t kDefaultGameServerPort       = 36105;
static constexpr uint16_t kDefaultJoinerGameProxyPort  = 36106;

inline const std::array<uint8_t, 19>& GetMatchingServerPassword() {
    static const std::array<uint8_t, 19> kPw = {
        'F', 'T', 'T', '_', 'O', 'N', 'L', 'I', 'N', 'E',
        '_', 'V', '_', '0', '_', '0', '_', '5', 0x01
    };
    return kPw;
}

// ==================== 1. CFTTNet 0x86 MatchCriteria & MatchFound Codecs ====================

struct DecodedMatchCriteria {
    uint8_t     protocol_tag{0};
    std::string client_version; // e.g. "IP_DLS_27040"
    std::string club_tag;       // criteria + 0x10 (16 bytes)
    std::string match_code;     // criteria + 0x9c (32 bytes, Friend Match code)
    uint64_t    user_token_id{0}; // criteria + 0xcc (8 bytes LE)
    std::array<uint8_t, kDlsCriteriaStructSize> raw_criteria{};
};

inline std::string ExtractBoundedCString(const uint8_t* ptr, size_t max_len) {
    size_t n = 0;
    while (n < max_len && ptr[n] != 0) {
        ++n;
    }
    std::string s(reinterpret_cast<const char*>(ptr), n);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\r' || s.back() == '\n' || s.back() == '\t')) {
        s.pop_back();
    }
    return s;
}

// Decodes client -> MatchingServer packet `0x86`:
//   `[0x86][uint16_le uncomp_len][zlib_compressed_payload...]`
//   Uncompressed payload (`0xF9` = 249 bytes):
//     `uncomp[0] = 0x00`
//     `uncomp[1..4] = uint32_le(0xF4)`
//     `uncomp[5..248] = criteria[0..0xF3]`
inline bool TryDecodeMatchCriteriaPacket(const uint8_t* pkt_data,
                                         size_t pkt_len,
                                         DecodedMatchCriteria& out) {
    if (pkt_data == nullptr || pkt_len < 12 || pkt_data[0] != kPacketIdDlsMatchmaking) {
        return false;
    }
    uint16_t declared_uncomp = static_cast<uint16_t>(pkt_data[1]) |
                               (static_cast<uint16_t>(pkt_data[2]) << 8);
    if (declared_uncomp < 32 || declared_uncomp > 4096) {
        return false;
    }

    std::vector<uint8_t> uncomp(static_cast<size_t>(declared_uncomp), 0);
    uLongf dest_len = static_cast<uLongf>(declared_uncomp);
    int rc = uncompress(reinterpret_cast<Bytef*>(uncomp.data()),
                        &dest_len,
                        reinterpret_cast<const Bytef*>(pkt_data + 3),
                        static_cast<uLong>(pkt_len - 3));
    if (rc != Z_OK || dest_len < 5) {
        return false;
    }

    if (uncomp[0] != 0x00) {
        return false;
    }
    uint32_t crit_len = static_cast<uint32_t>(uncomp[1]) |
                        (static_cast<uint32_t>(uncomp[2]) << 8) |
                        (static_cast<uint32_t>(uncomp[3]) << 16) |
                        (static_cast<uint32_t>(uncomp[4]) << 24);
    if (crit_len + 5u > dest_len || crit_len < 0xB0u) {
        return false;
    }

    out = DecodedMatchCriteria{};
    const uint8_t* crit = uncomp.data() + 5;
    const size_t copy_n = std::min<size_t>(crit_len, kDlsCriteriaStructSize);
    std::memcpy(out.raw_criteria.data(), crit, copy_n);

    out.protocol_tag   = out.raw_criteria[0x00];
    out.client_version = ExtractBoundedCString(&out.raw_criteria[0x01], 15);
    out.club_tag       = ExtractBoundedCString(&out.raw_criteria[0x10], 16);
    out.match_code     = ExtractBoundedCString(&out.raw_criteria[0x9C], 32);
    if (copy_n >= 0xD4) {
        uint64_t uid = 0;
        for (int i = 0; i < 8; ++i) {
            uid |= (static_cast<uint64_t>(out.raw_criteria[0xCC + static_cast<size_t>(i)]) << (i * 8));
        }
        out.user_token_id = uid;
    }
    return true;
}

// Helper to build a synthetic client `0x86` MatchCriteria packet (used in CI unit tests)
inline bool EncodeMatchCriteriaPacketForTest(const std::string& match_code,
                                             const std::string& club_tag,
                                             uint64_t user_token_id,
                                             std::vector<uint8_t>& out_pkt) {
    std::array<uint8_t, 5 + kDlsCriteriaStructSize> uncomp{};
    uncomp[0] = 0x00;
    const uint32_t clen = static_cast<uint32_t>(kDlsCriteriaStructSize);
    uncomp[1] = static_cast<uint8_t>(clen & 0xFFu);
    uncomp[2] = static_cast<uint8_t>((clen >> 8) & 0xFFu);
    uncomp[3] = static_cast<uint8_t>((clen >> 16) & 0xFFu);
    uncomp[4] = static_cast<uint8_t>((clen >> 24) & 0xFFu);

    uint8_t* crit = uncomp.data() + 5;
    crit[0x00] = 0x04;
    const char* ver = "IP_DLS_27040";
    std::memcpy(&crit[0x01], ver, std::strlen(ver));
    if (!club_tag.empty()) {
        std::memcpy(&crit[0x10], club_tag.data(), std::min<size_t>(club_tag.size(), 15));
    }
    crit[0x34] = 0x01;
    if (!match_code.empty()) {
        std::memcpy(&crit[0x9C], match_code.data(), std::min<size_t>(match_code.size(), 31));
    }
    for (int i = 0; i < 8; ++i) {
        crit[0xCC + i] = static_cast<uint8_t>((user_token_id >> (i * 8)) & 0xFFu);
    }

    uLongf bound = compressBound(static_cast<uLong>(uncomp.size()));
    std::vector<uint8_t> comp(bound > 0 ? static_cast<size_t>(bound) : 64u, 0);
    uLongf comp_len = static_cast<uLongf>(comp.size());
    if (compress2(reinterpret_cast<Bytef*>(comp.data()),
                  &comp_len,
                  reinterpret_cast<const Bytef*>(uncomp.data()),
                  static_cast<uLong>(uncomp.size()),
                  6) != Z_OK) {
        return false;
    }

    const uint16_t ulen = static_cast<uint16_t>(uncomp.size());
    out_pkt.clear();
    out_pkt.reserve(3 + static_cast<size_t>(comp_len));
    out_pkt.push_back(kPacketIdDlsMatchmaking);
    out_pkt.push_back(static_cast<uint8_t>(ulen & 0xFFu));
    out_pkt.push_back(static_cast<uint8_t>((ulen >> 8) & 0xFFu));
    out_pkt.insert(out_pkt.end(), comp.begin(), comp.begin() + static_cast<size_t>(comp_len));
    return true;
}

// Builds the 96-byte `OpponentInfo` block (`0x10218e400..0x10218e45f`):
//   - `+0x00..0x07`: opponent 64-bit user/session ID (`0x1007105c4`)
//   - `+0x08..0x0b`: net frame step mode (`uint32_t` = 2 @ `0x1006fd4a0`)
//   - `+0x0c..0x0f`: initial team checksum seed (`0x948dee3e`, dynamically synced via `adler32` hook)
//   - `+0x11`: Home (`0` -> `state = 4`) vs Away (`1` -> `state = 8`) role selector (`0x10070b1f4`)
//   - `+0x13`: frame delay tick (`2` @ `0x1006fd4a4`)
//   - `+0x16`: `0` (skips real-team kit enforcement @ `0x10070bd10`)
inline std::array<uint8_t, kDlsOpponentInfoSize> BuildOpponentInfoBlock(
    bool recipient_is_away,
    uint64_t opponent_user_id,
    uint32_t initial_team_checksum = kDlsTeamAdler32Seed) {
    std::array<uint8_t, kDlsOpponentInfoSize> info{};
    if (opponent_user_id == 0) {
        opponent_user_id = recipient_is_away ? 0x27040A01ULL : 0x27040B02ULL;
    }
    for (int i = 0; i < 8; ++i) {
        info[static_cast<size_t>(i)] = static_cast<uint8_t>((opponent_user_id >> (i * 8)) & 0xFFu);
    }
    const uint32_t net_step_mode = 2u;
    std::memcpy(&info[0x08], &net_step_mode, 4);
    std::memcpy(&info[0x0C], &initial_team_checksum, 4);
    info[0x11] = recipient_is_away ? 0x01 : 0x00;
    info[0x13] = 0x02;
    info[0x16] = 0x00;
    return info;
}

// Encodes MatchingServer -> Client `0x86` Match-Found packet (`0x164` = 356 uncompressed bytes):
//   Verified at `0x100e64df8..0x100e64ef0`:
//     `uncomp_len` MUST equal `0x104 + 0x60 == 0x164` (`[x19 + 0x2c0] == 0x60`)!
//     `uncomp[0] = 0x01` (Match Found -> `event 0x18` @ `0x10070a6a8`)
//     `uncomp[1] = 0x00` (`cbnz w8, fail` @ `0x100e64e38`)
//     `uncomp[2..3] = uint16_le(game_server_port)`
//     `uncomp[4..0x103] = char game_server_host[256]` (IPv4 dotted literal)
//     `uncomp[0x104..0x163] = uint8_t opponent_info[96]`
inline bool EncodeMatchFoundPacket(const std::string& game_server_host,
                                   uint16_t game_server_port,
                                   bool recipient_is_away,
                                   uint64_t opponent_user_id,
                                   std::vector<uint8_t>& out_pkt,
                                   uint32_t initial_team_checksum = kDlsTeamAdler32Seed) {
    if (game_server_host.empty() || game_server_host.size() >= 256 || game_server_port == 0) {
        return false;
    }

    std::array<uint8_t, kDlsMatchFoundUncompSize> uncomp{};
    uncomp[0] = 0x01;
    uncomp[1] = 0x00;
    uncomp[2] = static_cast<uint8_t>(game_server_port & 0xFFu);
    uncomp[3] = static_cast<uint8_t>((game_server_port >> 8) & 0xFFu);
    std::memcpy(&uncomp[4], game_server_host.data(), game_server_host.size());

    const auto opp = BuildOpponentInfoBlock(recipient_is_away, opponent_user_id, initial_team_checksum);
    std::memcpy(&uncomp[0x104], opp.data(), opp.size());

    uLongf bound = compressBound(static_cast<uLong>(uncomp.size()));
    std::vector<uint8_t> comp(bound > 0 ? static_cast<size_t>(bound) : 128u, 0);
    uLongf comp_len = static_cast<uLongf>(comp.size());
    if (compress2(reinterpret_cast<Bytef*>(comp.data()),
                  &comp_len,
                  reinterpret_cast<const Bytef*>(uncomp.data()),
                  static_cast<uLong>(uncomp.size()),
                  6) != Z_OK) {
        return false;
    }

    const uint16_t ulen = static_cast<uint16_t>(uncomp.size());
    out_pkt.clear();
    out_pkt.reserve(3 + static_cast<size_t>(comp_len));
    out_pkt.push_back(kPacketIdDlsMatchmaking);
    out_pkt.push_back(static_cast<uint8_t>(ulen & 0xFFu));
    out_pkt.push_back(static_cast<uint8_t>((ulen >> 8) & 0xFFu));
    out_pkt.insert(out_pkt.end(), comp.begin(), comp.begin() + static_cast<size_t>(comp_len));
    return true;
}

struct DecodedMatchFound {
    uint16_t game_server_port{0};
    std::string game_server_host;
    std::array<uint8_t, kDlsOpponentInfoSize> opponent_info{};
    bool is_away() const { return opponent_info[0x11] != 0; }
    uint32_t team_checksum() const {
        uint32_t v = 0;
        std::memcpy(&v, &opponent_info[0x0C], 4);
        return v;
    }
};

inline bool TryDecodeMatchFoundPacket(const uint8_t* pkt_data,
                                      size_t pkt_len,
                                      DecodedMatchFound& out) {
    if (pkt_data == nullptr || pkt_len < 12 || pkt_data[0] != kPacketIdDlsMatchmaking) {
        return false;
    }
    uint16_t ulen = static_cast<uint16_t>(pkt_data[1]) |
                    (static_cast<uint16_t>(pkt_data[2]) << 8);
    if (ulen != kDlsMatchFoundUncompSize) {
        return false;
    }

    std::array<uint8_t, kDlsMatchFoundUncompSize> uncomp{};
    uLongf dest_len = static_cast<uLongf>(uncomp.size());
    if (uncompress(reinterpret_cast<Bytef*>(uncomp.data()),
                   &dest_len,
                   reinterpret_cast<const Bytef*>(pkt_data + 3),
                   static_cast<uLong>(pkt_len - 3)) != Z_OK ||
        dest_len != kDlsMatchFoundUncompSize) {
        return false;
    }
    if (uncomp[0] != 0x01 || uncomp[1] != 0x00) {
        return false;
    }

    out = DecodedMatchFound{};
    out.game_server_port = static_cast<uint16_t>(uncomp[2]) |
                           (static_cast<uint16_t>(uncomp[3]) << 8);
    out.game_server_host = ExtractBoundedCString(&uncomp[4], 256);
    std::memcpy(out.opponent_info.data(), &uncomp[0x104], kDlsOpponentInfoSize);
    return !out.game_server_host.empty() && out.game_server_port != 0;
}

// Exact Adler32 over 10 int32->double player stats per player (`0x10070ba34..0x10070bb98`)
inline uint32_t ComputePlayerStatsChainAdler32(const std::vector<std::array<int32_t, 10>>& players_stats) {
    uLong running = static_cast<uLong>(kDlsTeamAdler32Seed);
    for (const auto& st : players_stats) {
        for (int i = 0; i < 10; ++i) {
            double d = static_cast<double>(st[static_cast<size_t>(i)]);
            uint8_t bytes[8];
            std::memcpy(bytes, &d, 8);
            running = adler32(running, reinterpret_cast<const Bytef*>(bytes), 8);
        }
    }
    return static_cast<uint32_t>(running);
}

// ==================== 2. MQTT v3.1.1 Binary WebSocket Frame Codec ====================

class MqttBinaryCodec {
public:
    static void AppendRemainingLength(std::vector<uint8_t>& out, size_t rem_len) {
        do {
            uint8_t encoded = static_cast<uint8_t>(rem_len % 128u);
            rem_len /= 128u;
            if (rem_len > 0) {
                encoded |= 0x80u;
            }
            out.push_back(encoded);
        } while (rem_len > 0);
    }

    static bool DecodeRemainingLength(const uint8_t* data,
                                      size_t len,
                                      size_t& out_rem_len,
                                      size_t& out_header_offset) {
        if (data == nullptr || len < 2) return false;
        size_t multiplier = 1;
        size_t value = 0;
        size_t idx = 1;
        while (true) {
            if (idx >= len || idx > 4) return false;
            uint8_t encoded = data[idx++];
            value += static_cast<size_t>(encoded & 0x7Fu) * multiplier;
            if ((encoded & 0x80u) == 0) break;
            multiplier *= 128u;
        }
        out_rem_len = value;
        out_header_offset = idx;
        return (out_header_offset + out_rem_len) <= len;
    }

    static void AppendUtf8String(std::vector<uint8_t>& buf, const std::string& s) {
        const uint16_t n = static_cast<uint16_t>(std::min<size_t>(s.size(), 65535u));
        buf.push_back(static_cast<uint8_t>((n >> 8) & 0xFFu));
        buf.push_back(static_cast<uint8_t>(n & 0xFFu));
        buf.insert(buf.end(), s.begin(), s.begin() + n);
    }

    static std::vector<uint8_t> BuildConnectPacket(const std::string& client_id,
                                                   uint16_t keepalive_sec = 30) {
        std::vector<uint8_t> body;
        body.reserve(16 + client_id.size());
        // Protocol Name "MQTT", Level 4 (v3.1.1), CleanSession = 0x02
        AppendUtf8String(body, "MQTT");
        body.push_back(0x04);
        body.push_back(0x02);
        body.push_back(static_cast<uint8_t>((keepalive_sec >> 8) & 0xFFu));
        body.push_back(static_cast<uint8_t>(keepalive_sec & 0xFFu));
        AppendUtf8String(body, client_id);

        std::vector<uint8_t> pkt;
        pkt.reserve(5 + body.size());
        pkt.push_back(0x10); // CONNECT
        AppendRemainingLength(pkt, body.size());
        pkt.insert(pkt.end(), body.begin(), body.end());
        return pkt;
    }

    static bool IsConnAckAccepted(const uint8_t* data, size_t len) {
        return data != nullptr && len >= 4 && data[0] == 0x20 && data[1] == 0x02 && data[3] == 0x00;
    }

    static std::vector<uint8_t> BuildSubscribePacket(uint16_t packet_id, const std::string& topic) {
        std::vector<uint8_t> body;
        body.reserve(6 + topic.size());
        body.push_back(static_cast<uint8_t>((packet_id >> 8) & 0xFFu));
        body.push_back(static_cast<uint8_t>(packet_id & 0xFFu));
        AppendUtf8String(body, topic);
        body.push_back(0x00); // QoS 0

        std::vector<uint8_t> pkt;
        pkt.reserve(5 + body.size());
        pkt.push_back(0x82); // SUBSCRIBE
        AppendRemainingLength(pkt, body.size());
        pkt.insert(pkt.end(), body.begin(), body.end());
        return pkt;
    }

    static bool IsSubAck(const uint8_t* data, size_t len) {
        return data != nullptr && len >= 5 && (data[0] & 0xF0u) == 0x90u && (data[4] & 0x80u) == 0;
    }

    static std::vector<uint8_t> BuildPublishPacket(const std::string& topic,
                                                   const uint8_t* payload,
                                                   size_t payload_len) {
        std::vector<uint8_t> body;
        body.reserve(2 + topic.size() + payload_len);
        AppendUtf8String(body, topic);
        if (payload != nullptr && payload_len > 0) {
            body.insert(body.end(), payload, payload + payload_len);
        }

        std::vector<uint8_t> pkt;
        pkt.reserve(5 + body.size());
        pkt.push_back(0x30); // QoS 0 PUBLISH, no retain, no dup
        AppendRemainingLength(pkt, body.size());
        pkt.insert(pkt.end(), body.begin(), body.end());
        return pkt;
    }

    static bool TryParsePublishPacket(const uint8_t* data,
                                      size_t len,
                                      std::string& out_topic,
                                      std::vector<uint8_t>& out_payload) {
        if (data == nullptr || len < 4 || (data[0] & 0xF0u) != 0x30u) {
            return false;
        }
        size_t rem_len = 0;
        size_t pos = 0;
        if (!DecodeRemainingLength(data, len, rem_len, pos)) {
            return false;
        }
        const size_t pkt_end = pos + rem_len;
        if (pos + 2 > pkt_end) return false;
        uint16_t topic_len = (static_cast<uint16_t>(data[pos]) << 8) |
                             static_cast<uint16_t>(data[pos + 1]);
        pos += 2;
        if (pos + topic_len > pkt_end) return false;
        out_topic.assign(reinterpret_cast<const char*>(data + pos), topic_len);
        pos += topic_len;

        const uint8_t qos = static_cast<uint8_t>((data[0] >> 1) & 0x03u);
        if (qos > 0) {
            if (pos + 2 > pkt_end) return false;
            pos += 2; // skip packet identifier
        }

        out_payload.assign(data + pos, data + pkt_end);
        return true;
    }

    static std::vector<uint8_t> BuildPingReqPacket() {
        return {0xC0, 0x00};
    }

    static bool IsPingResp(const uint8_t* data, size_t len) {
        return data != nullptr && len >= 2 && (data[0] & 0xF0u) == 0xD0u;
    }
};

// ==================== 3. UDP-over-WebSocket Tunnel Multiplexer & LAN Beacon ====================

enum class TunnelChannel : uint8_t {
    kMatchingUdp = 1,
    kGameUdp     = 2,
    kControlPing = 3
};

struct TunnelDatagram {
    TunnelChannel channel{TunnelChannel::kMatchingUdp};
    uint8_t       sender_role{0}; // 0 = Host, 1 = Joiner
    uint16_t      seq{0};
    std::vector<uint8_t> payload;
};

static constexpr uint8_t kTunnelMagicByte = 0xD7;

inline std::vector<uint8_t> EncodeTunnelDatagram(TunnelChannel channel,
                                                 uint8_t sender_role,
                                                 uint16_t seq,
                                                 const uint8_t* data,
                                                 size_t len) {
    std::vector<uint8_t> out;
    out.reserve(5 + len);
    out.push_back(kTunnelMagicByte);
    out.push_back(static_cast<uint8_t>(channel));
    out.push_back(sender_role);
    out.push_back(static_cast<uint8_t>(seq & 0xFFu));
    out.push_back(static_cast<uint8_t>((seq >> 8) & 0xFFu));
    if (data != nullptr && len > 0) {
        out.insert(out.end(), data, data + len);
    }
    return out;
}

inline bool TryDecodeTunnelDatagram(const uint8_t* frame,
                                    size_t frame_len,
                                    TunnelDatagram& out) {
    if (frame == nullptr || frame_len < 5 || frame[0] != kTunnelMagicByte) {
        return false;
    }
    uint8_t ch = frame[1];
    if (ch < 1 || ch > 3) return false;
    out.channel     = static_cast<TunnelChannel>(ch);
    out.sender_role = frame[2];
    out.seq         = static_cast<uint16_t>(frame[3]) | (static_cast<uint16_t>(frame[4]) << 8);
    out.payload.assign(frame + 5, frame + frame_len);
    return true;
}

struct LanHostBeacon {
    std::string room_code;
    std::string club_name;
    std::string host_ip;
    uint16_t    matching_port{kDefaultMatchingPort};
    uint16_t    game_port{kDefaultGameServerPort};
};

inline std::string SanitizeBeaconToken(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    for (unsigned char c : raw) {
        if (c == '|' || c == '\r' || c == '\n') {
            out.push_back(' ');
        } else {
            out.push_back(static_cast<char>(c));
        }
    }
    if (out.empty()) out = "DLS27 FC";
    if (out.size() > 28) out.resize(28);
    return out;
}

inline std::string BuildLanDiscoverProbe() {
    return "DLS27_SOLO_V5|DISCOVER";
}

inline bool IsLanDiscoverProbe(const std::string& msg) {
    return msg.rfind("DLS27_SOLO_V5|DISCOVER", 0) == 0;
}

inline std::string BuildLanHostAnnounce(const std::string& room_code,
                                        const std::string& club_name,
                                        uint16_t matching_port,
                                        uint16_t game_port) {
    char buf[160];
    std::snprintf(buf,
                  sizeof(buf),
                  "DLS27_SOLO_V5|HOST|%s|%s|%u|%u",
                  SanitizeBeaconToken(room_code).c_str(),
                  SanitizeBeaconToken(club_name).c_str(),
                  static_cast<unsigned>(matching_port),
                  static_cast<unsigned>(game_port));
    return std::string(buf);
}

inline bool TryParseLanHostAnnounce(const std::string& msg,
                                    const std::string& sender_ip,
                                    LanHostBeacon& out) {
    if (msg.rfind("DLS27_SOLO_V5|HOST|", 0) != 0) {
        return false;
    }
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= msg.size()) {
        size_t bar = msg.find('|', start);
        if (bar == std::string::npos) {
            parts.push_back(msg.substr(start));
            break;
        }
        parts.push_back(msg.substr(start, bar - start));
        start = bar + 1;
    }
    if (parts.size() < 6) return false;
    int mport = std::atoi(parts[4].c_str());
    int gport = std::atoi(parts[5].c_str());
    if (mport <= 0 || mport > 65535 || gport <= 0 || gport > 65535) return false;

    out.room_code     = parts[2];
    out.club_name     = parts[3];
    out.host_ip       = sender_ip;
    out.matching_port = static_cast<uint16_t>(mport);
    out.game_port     = static_cast<uint16_t>(gport);
    return !out.room_code.empty();
}

inline std::string NormalizeRoomCode(const std::string& input) {
    std::string digits;
    for (unsigned char c : input) {
        if (std::isalnum(c)) {
            digits.push_back(static_cast<char>(std::toupper(c)));
        }
    }
    return digits;
}

inline std::string GenerateSixDigitRoomCode(uint32_t seed_entropy) {
    std::mt19937 rng(seed_entropy ^ 0x5A17D270u);
    std::uniform_int_distribution<int> dist(100000, 999999);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%06d", dist(rng));
    return std::string(buf);
}

} // namespace mp
} // namespace sandbox
