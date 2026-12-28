#pragma once
// DLS27MultiplayerEngine.h
// Native Wi-Fi / Hotspot LAN & Cross-Network Remote Online Solo Multiplayer Engine
// for DLS 2027 (com.firsttouch.dls7 v27.040 arm64).

#include <cstdint>
#include <string>
#include <vector>

namespace sandbox {
namespace mp {

enum class SoloSessionMode {
    kInactive = 0,
    kLanHost  = 1,
    kLanJoin  = 2,
    kOnlineHost = 3,
    kOnlineJoin = 4,
    kDirectIpJoin = 5
};

struct DiscoveredLanRoom {
    std::string room_code;
    std::string club_name;
    std::string host_ip;
    uint16_t    matching_port{36100};
    uint16_t    game_port{36105};
};

struct SoloStatusSnapshot {
    SoloSessionMode mode{SoloSessionMode::kInactive};
    bool            binary_verified{false};
    bool            relay_connected{false};
    std::string     room_code;
    std::string     local_lan_ip;
    std::string     target_endpoint;
    int             matching_clients{0};
    int             game_clients{0};
    uint64_t        relayed_packets{0};
    std::string     status_vi;
};

class DLS27MultiplayerEngine {
public:
    static DLS27MultiplayerEngine& Instance();

    // Installs W^X safe `adler32` rebinding for live `OpponentInfo` checksum sync (`0x10218e40c`)
    // and verifies DLS v27.040 main executable slide. Safe to call during constructor or first use.
    void InitializeHooks() noexcept;

    // 1. Same Wi-Fi / Personal Hotspot (LAN) Host
    bool StartLanHostRoom(const std::string& host_club_name, std::string& out_message_vi) noexcept;

    // 2. Same Wi-Fi / Personal Hotspot (LAN) Auto-Discovery Scan (~650 ms non-blocking UDP broadcast)
    std::vector<DiscoveredLanRoom> ScanLanRooms(int timeout_ms = 650) noexcept;

    // 3. Join a discovered LAN room or manual LAN / Tailscale / Direct IP[:Port]
    bool JoinLanOrDirectIpRoom(const std::string& host_ip_or_endpoint,
                               const std::string& optional_room_code,
                               bool is_lan_mode,
                               std::string& out_message_vi) noexcept;

    // 4. Cross-Network Remote Online Host (6-digit Room Code over WSS MQTT binary tunnel)
    bool StartOnlineHostRoom(const std::string& host_club_name, std::string& out_message_vi) noexcept;

    // 5. Cross-Network Remote Online Join (6-digit Room Code over WSS MQTT binary tunnel)
    bool JoinOnlineRoomByCode(const std::string& room_code_input, std::string& out_message_vi) noexcept;

    // 6. Stop active Solo room/tunnel and restore official `dls7match.ftpub.net:36100`
    void StopSoloSession(std::string* out_message_vi = nullptr) noexcept;

    // Live status snapshot for 3-finger Vietnamese menu header
    SoloStatusSnapshot GetStatusSnapshot() const noexcept;

    // Returns primary active local Wi-Fi / Hotspot IPv4 (`en0`, `bridge100`, `ap1`, `utun*`)
    static std::string DetectPrimaryLocalIPv4() noexcept;

private:
    DLS27MultiplayerEngine() = default;
};

} // namespace mp
} // namespace sandbox
