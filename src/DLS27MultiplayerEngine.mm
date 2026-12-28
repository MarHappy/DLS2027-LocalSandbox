// DLS27MultiplayerEngine.mm
// Native ARM64 Wi-Fi LAN & Remote Online Solo Multiplayer Engine for DLS 2027 v27.040.
//   - Embedded Native `RakNet::RakPeer` MatchingServer (`0.0.0.0:36100`) & GameServer (`0.0.0.0:36105`)
//   - Live W^X-compliant `adler32` GOT hook keeping `OpponentInfo.teamChecksum` (`0x10218e40c`)
//     synchronized with full 100-stat & 37 Special Player modded squads (zero `GCR_TEAMCHKSUM_ERROR`)
//   - Multi-interface (`en0` / `bridge100` / `ap1`) Wi-Fi & Personal Hotspot UDP broadcast discovery
//   - Zero-config Cross-Network 6-digit Room Code UDP-over-WebSocket MQTT v3.1.1 binary relay tunnel

#import <Foundation/Foundation.h>
#include "DLS27MultiplayerEngine.h"
#include "DLS27MultiplayerProtocol.hpp"
#include "MachORebind.hpp"
#include "SandboxAssetDelivery.h"
#include "SandboxServer.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
#include <zlib.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace {

// ==================== Verified DLS v27.040 ARM64 Main Executable Offsets ====================
// Unslid base = `0x100000000`; runtime address = `g_dls_slide + VA`.

static constexpr uintptr_t kVaSignatureIpDlsFmt     = 0x101C85FE5ULL; // "IP_DLS_%i"
static constexpr uintptr_t kVaMatchingServerHost    = 0x1023EC4B8ULL; // char[256] ("dls7match.ftpub.net")
static constexpr uintptr_t kVaMatchingServerPort    = 0x1023EC5B8ULL; // uint16_t (36100)
static constexpr uintptr_t kVaOpponentTeamChecksum  = 0x10218E40CULL; // uint32_t inside OpponentInfo[96]

static constexpr uintptr_t kVaRakPeerCtor           = 0x100DE058CULL;
static constexpr uintptr_t kVaRakPeerDtor           = 0x100DE1120ULL;
static constexpr uintptr_t kVaRakPeerStartup        = 0x100DE1524ULL;
static constexpr uintptr_t kVaRakPeerSetMaxIncoming = 0x100DE3000ULL;
static constexpr uintptr_t kVaRakPeerSetIncomingPw  = 0x100DE30B8ULL;
static constexpr uintptr_t kVaRakPeerShutdown       = 0x100DE3AE8ULL;
static constexpr uintptr_t kVaRakPeerSend           = 0x100DE4AA8ULL;
static constexpr uintptr_t kVaRakPeerReceive        = 0x100DE5E94ULL;
static constexpr uintptr_t kVaRakPeerDeallocPacket  = 0x100DE65C8ULL;

// Verified at `0x100de17a8`: `sizeof(RawSocketDescriptor) == 0x34` (52 bytes)
struct RawSocketDescriptor {
    uint16_t port;               // +0x00
    char     hostAddress[32];    // +0x02
    int16_t  socketFamily;       // +0x22 (`AF_INET` = 2)
    uint16_t ps3Port;            // +0x24 (0)
    uint8_t  reservedPad[10];    // +0x26..0x2F (0)
    uint32_t extraSocketOptions; // +0x30 (0)
};
static_assert(sizeof(RawSocketDescriptor) == 0x34, "RawSocketDescriptor must be 0x34 bytes");

// Verified at `0x100de4b18..0x100de4b84`: `AddressOrGUID` passed by pointer in `x6` (`0x98` = 152 bytes)
struct RawAddressOrGUID {
    uint8_t rakNetGuid[16];     // +0x00..0x0F (`pkt + 0x88`)
    uint8_t systemAddress[136]; // +0x10..0x97 (`pkt + 0x00`, `0x88` bytes)
};
static_assert(sizeof(RawAddressOrGUID) == 0x98, "RawAddressOrGUID must be 0x98 bytes");

using FnRakPeerCtor           = void* (*)(void* self);
using FnRakPeerDtor           = void* (*)(void* self);
using FnRakPeerStartup        = int (*)(void* self,
                                        uint32_t maxConnections,
                                        RawSocketDescriptor* descriptors,
                                        uint32_t descriptorCount,
                                        int threadPriority);
using FnRakPeerSetMaxIncoming = void (*)(void* self, uint16_t maxIncoming);
using FnRakPeerSetIncomingPw  = void (*)(void* self, const char* pw, int pwLen, uint8_t extraFlag);
using FnRakPeerShutdown       = void (*)(void* self,
                                         uint32_t blockDurationMs,
                                         uint8_t orderingChannel,
                                         int disconnectionPriority);
using FnRakPeerSend           = uint32_t (*)(void* self,
                                             const char* data,
                                             int length,
                                             int priority,
                                             int reliability,
                                             char orderingChannel,
                                             const RawAddressOrGUID* target,
                                             bool broadcast,
                                             uint32_t forceReceiptNumber);
using FnRakPeerReceive        = uint8_t* (*)(void* self);
using FnRakPeerDeallocPacket  = void (*)(void* self, uint8_t* pkt);

struct DlsNativeSymbols {
    bool                    verified{false};
    intptr_t                slide{0};
    char*                   matching_host_buf{nullptr};
    uint16_t*               matching_port_ptr{nullptr};
    volatile uint32_t*      opponent_checksum_ptr{nullptr};
    FnRakPeerCtor           rak_ctor{nullptr};
    FnRakPeerDtor           rak_dtor{nullptr};
    FnRakPeerStartup        rak_startup{nullptr};
    FnRakPeerSetMaxIncoming rak_set_max_inc{nullptr};
    FnRakPeerSetIncomingPw  rak_set_inc_pw{nullptr};
    FnRakPeerShutdown       rak_shutdown{nullptr};
    FnRakPeerSend           rak_send{nullptr};
    FnRakPeerReceive        rak_receive{nullptr};
    FnRakPeerDeallocPacket  rak_dealloc_pkt{nullptr};
};

DlsNativeSymbols g_syms{};
std::once_flag   g_init_once;
std::atomic<bool> g_solo_active{false};

uLong (*orig_adler32)(uLong, const Bytef*, uInt) = nullptr;

// Synchronizes `OpponentInfo.teamChecksum` (`0x10218e40c`) on-the-fly during `0x10070ba34..0x10070bb98`
// whenever a Solo match is active, without ever altering `adler32`'s true return value for zlib/pak!
uLong hook_adler32(uLong adler, const Bytef* buf, uInt len) {
    uLong result = orig_adler32 ? orig_adler32(adler, buf, len) : ::adler32(adler, buf, len);
    if (g_solo_active.load(std::memory_order_relaxed) &&
        g_syms.verified &&
        g_syms.opponent_checksum_ptr != nullptr &&
        buf != nullptr &&
        len == 8) {
        thread_local uint32_t tl_expected_chain = 0;
        thread_local bool tl_chain_active = false;
        const uint32_t in32  = static_cast<uint32_t>(adler);
        const uint32_t out32 = static_cast<uint32_t>(result);
        if (in32 == sandbox::mp::kDlsTeamAdler32Seed) {
            tl_chain_active   = true;
            tl_expected_chain = out32;
            *g_syms.opponent_checksum_ptr = out32;
        } else if (tl_chain_active && in32 == tl_expected_chain) {
            tl_expected_chain = out32;
            *g_syms.opponent_checksum_ptr = out32;
        }
    }
    return result;
}

void ResolveDlsMainBinaryOnce() {
    const uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        if (mh == nullptr || mh->magic != MH_MAGIC_64 || mh->filetype != MH_EXECUTE) {
            continue;
        }
        const intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const char* sig_ptr = reinterpret_cast<const char*>(static_cast<uintptr_t>(slide) + kVaSignatureIpDlsFmt);
        if (std::memcmp(sig_ptr, "IP_DLS_", 7) != 0) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "SOLO_INIT", "MH_EXECUTE found but signature mismatch (not v27.040)");
            return;
        }

        const uintptr_t s = static_cast<uintptr_t>(slide);
        g_syms.slide                 = slide;
        g_syms.matching_host_buf     = reinterpret_cast<char*>(s + kVaMatchingServerHost);
        g_syms.matching_port_ptr     = reinterpret_cast<uint16_t*>(s + kVaMatchingServerPort);
        g_syms.opponent_checksum_ptr = reinterpret_cast<volatile uint32_t*>(s + kVaOpponentTeamChecksum);

        g_syms.rak_ctor        = reinterpret_cast<FnRakPeerCtor>(s + kVaRakPeerCtor);
        g_syms.rak_dtor        = reinterpret_cast<FnRakPeerDtor>(s + kVaRakPeerDtor);
        g_syms.rak_startup     = reinterpret_cast<FnRakPeerStartup>(s + kVaRakPeerStartup);
        g_syms.rak_set_max_inc = reinterpret_cast<FnRakPeerSetMaxIncoming>(s + kVaRakPeerSetMaxIncoming);
        g_syms.rak_set_inc_pw  = reinterpret_cast<FnRakPeerSetIncomingPw>(s + kVaRakPeerSetIncomingPw);
        g_syms.rak_shutdown    = reinterpret_cast<FnRakPeerShutdown>(s + kVaRakPeerShutdown);
        g_syms.rak_send        = reinterpret_cast<FnRakPeerSend>(s + kVaRakPeerSend);
        g_syms.rak_receive     = reinterpret_cast<FnRakPeerReceive>(s + kVaRakPeerReceive);
        g_syms.rak_dealloc_pkt = reinterpret_cast<FnRakPeerDeallocPacket>(s + kVaRakPeerDeallocPacket);
        g_syms.verified        = true;

        sandbox::server::BootTraceLogger::Instance().Log(
            "SOLO_INIT", "Verified DLS v27.040 MH_EXECUTE RakPeer ABI & MatchingServer pointers");
        return;
    }
}

// Helper to extract fields from `RakNet::Packet*` (`0x100e64834..0x100e64a60`)
inline RawAddressOrGUID ExtractPacketSender(const uint8_t* pkt) {
    RawAddressOrGUID out{};
    std::memcpy(out.rakNetGuid, pkt + 0x88, 16);
    std::memcpy(out.systemAddress, pkt + 0x00, 136);
    return out;
}

inline uint64_t ExtractPacketGuid64(const uint8_t* pkt) {
    uint64_t g = 0;
    std::memcpy(&g, pkt + 0x88, 8);
    return g;
}

inline uint32_t ExtractPacketLength(const uint8_t* pkt) {
    uint32_t len = 0;
    std::memcpy(&len, pkt + 0x98, 4);
    return len;
}

inline const uint8_t* ExtractPacketData(const uint8_t* pkt) {
    const uint8_t* ptr = nullptr;
    std::memcpy(&ptr, pkt + 0xA0, sizeof(ptr));
    return ptr;
}

inline void ExtractPacketIpv4AndPort(const uint8_t* pkt, std::string& out_ip, uint16_t& out_port) {
    out_ip.clear();
    out_port = 0;
    const uint8_t fam = pkt[1];
    uint16_t net_port = 0;
    std::memcpy(&net_port, pkt + 2, 2);
    out_port = ntohs(net_port);
    if (fam == AF_INET) {
        struct in_addr a{};
        std::memcpy(&a, pkt + 4, 4);
        char buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &a, buf, sizeof(buf)) != nullptr) {
            out_ip = buf;
        }
    }
}

void ApplyMatchingServerOverride(const std::string& host, uint16_t port) {
    if (!g_syms.verified || g_syms.matching_host_buf == nullptr || g_syms.matching_port_ptr == nullptr) {
        return;
    }
    char tmp[256]{};
    const size_t n = std::min<size_t>(host.size(), 255u);
    std::memcpy(tmp, host.data(), n);
    std::memcpy(g_syms.matching_host_buf, tmp, sizeof(tmp));
    *g_syms.matching_port_ptr = port;
}

void RestoreDefaultMatchingServer() {
    ApplyMatchingServerOverride("dls7match.ftpub.net", sandbox::mp::kDefaultMatchingPort);
}

struct LocalInterfaceInfo {
    std::string name;
    std::string ip;
    std::string broadcast_ip;
    int         priority{0};
};

std::vector<LocalInterfaceInfo> EnumerateActiveIPv4Interfaces() {
    std::vector<LocalInterfaceInfo> list;
    struct ifaddrs* ifaddr = nullptr;
    if (getifaddrs(&ifaddr) != 0 || ifaddr == nullptr) {
        return list;
    }

    for (struct ifaddrs* ifa = ifaddr; ifa != nullptr; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == nullptr || ifa->ifa_addr->sa_family != AF_INET) continue;
        if ((ifa->ifa_flags & IFF_UP) == 0 || (ifa->ifa_flags & IFF_LOOPBACK) != 0) continue;

        std::string ifname = ifa->ifa_name ? ifa->ifa_name : "";
        // Skip cellular PDP interfaces (`pdp_ip*`) for LAN discovery
        if (ifname.rfind("pdp_ip", 0) == 0) continue;

        const auto* sin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_addr);
        char ip_buf[INET_ADDRSTRLEN]{};
        if (inet_ntop(AF_INET, &sin->sin_addr, ip_buf, sizeof(ip_buf)) == nullptr) continue;
        std::string ip_str = ip_buf;
        if (ip_str.rfind("169.254.", 0) == 0 || ip_str == "0.0.0.0") continue;

        std::string bcast_str = "255.255.255.255";
        if ((ifa->ifa_flags & IFF_BROADCAST) != 0 && ifa->ifa_broadaddr != nullptr &&
            ifa->ifa_broadaddr->sa_family == AF_INET) {
            const auto* bsin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_broadaddr);
            char bbuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &bsin->sin_addr, bbuf, sizeof(bbuf)) != nullptr) {
                bcast_str = bbuf;
            }
        } else if (ifa->ifa_netmask != nullptr && ifa->ifa_netmask->sa_family == AF_INET) {
            const auto* msin = reinterpret_cast<const struct sockaddr_in*>(ifa->ifa_netmask);
            struct in_addr calc{};
            calc.s_addr = sin->sin_addr.s_addr | (~msin->sin_addr.s_addr);
            char bbuf[INET_ADDRSTRLEN]{};
            if (inet_ntop(AF_INET, &calc, bbuf, sizeof(bbuf)) != nullptr) {
                bcast_str = bbuf;
            }
        }

        int prio = 10;
        if (ifname == "en0") prio = 100;                                          // Wi-Fi
        else if (ifname.rfind("bridge", 0) == 0 || ifname == "ap1") prio = 95;    // iOS Personal Hotspot
        else if (ifname.rfind("en", 0) == 0) prio = 80;
        else if (ifname.rfind("utun", 0) == 0 || ifname.rfind("ppp", 0) == 0) prio = 60; // Tailscale / VPN

        list.push_back({ifname, ip_str, bcast_str, prio});
    }
    freeifaddrs(ifaddr);

    std::sort(list.begin(), list.end(), [](const LocalInterfaceInfo& a, const LocalInterfaceInfo& b) {
        return a.priority > b.priority;
    });
    return list;
}

int CreateBoundUdpSocket(const char* bind_ip, uint16_t& inout_port, bool allow_port_fallback, bool enable_broadcast) {
    for (int attempt = 0; attempt < (allow_port_fallback ? 12 : 1); ++attempt) {
        uint16_t candidate = static_cast<uint16_t>(inout_port + attempt);
        int fd = ::socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (fd < 0) return -1;

        int one = 1;
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
#ifdef SO_REUSEPORT
        ::setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one));
#endif
#ifdef SO_NOSIGPIPE
        ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
        if (enable_broadcast) {
            ::setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof(one));
        }

        int flags = ::fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }

        struct sockaddr_in addr{};
        addr.sin_len    = sizeof(addr);
        addr.sin_family = AF_INET;
        addr.sin_port   = htons(candidate);
        addr.sin_addr.s_addr = (bind_ip == nullptr || bind_ip[0] == '\0')
                                   ? htonl(INADDR_ANY)
                                   : inet_addr(bind_ip);

        if (::bind(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0) {
            if (candidate == 0) {
                struct sockaddr_in actual{};
                socklen_t alen = sizeof(actual);
                if (::getsockname(fd, reinterpret_cast<struct sockaddr*>(&actual), &alen) == 0) {
                    candidate = ntohs(actual.sin_port);
                }
            }
            inout_port = candidate;
            return fd;
        }
        ::close(fd);
    }
    return -1;
}

// ==================== WebSocket MQTT Binary Relay Tunnel ====================

class WebSocketMqttTunnel : public std::enable_shared_from_this<WebSocketMqttTunnel> {
public:
    using OnFrameCallback = std::function<void(const sandbox::mp::TunnelDatagram&)>;

    WebSocketMqttTunnel(std::string room_code, bool is_host, OnFrameCallback on_frame)
        : room_code_(std::move(room_code)),
          is_host_(is_host),
          on_frame_(std::move(on_frame)) {
        pub_topic_ = "dls27/v5/solo/" + room_code_ + (is_host_ ? "/h2c" : "/c2h");
        sub_topic_ = "dls27/v5/solo/" + room_code_ + (is_host_ ? "/c2h" : "/h2c");
    }

    ~WebSocketMqttTunnel() {
        Stop();
    }

    void Start() {
        if (running_.exchange(true)) return;
        std::shared_ptr<WebSocketMqttTunnel> self_keep = shared_from_this();
        worker_ = std::thread([self_keep]() {
            pthread_setname_np("com.dls2027.solo.wss");
            self_keep->RunLoop();
        });
    }

    void Stop() {
        if (!running_.exchange(false)) return;
        CloseCurrentTask();
        if (worker_.joinable()) {
            worker_.join();
        }
    }

    bool IsConnected() const noexcept {
        return mqtt_ready_.load(std::memory_order_relaxed);
    }

    std::string ActiveBrokerName() const {
        std::lock_guard<std::mutex> lk(mtx_);
        return active_broker_label_;
    }

    void SendDatagram(sandbox::mp::TunnelChannel ch, const uint8_t* data, size_t len) {
        if (!mqtt_ready_.load(std::memory_order_relaxed)) return;
        const uint16_t seq = tx_seq_.fetch_add(1, std::memory_order_relaxed);
        const uint8_t role = is_host_ ? 0 : 1;
        auto tunnel_bytes = sandbox::mp::EncodeTunnelDatagram(ch, role, seq, data, len);
        auto mqtt_pub = sandbox::mp::MqttBinaryCodec::BuildPublishPacket(
            pub_topic_, tunnel_bytes.data(), tunnel_bytes.size());
        SendRawMqttBytes(mqtt_pub);
    }

private:
    void CloseCurrentTask() {
        NSURLSessionWebSocketTask *task = nil;
        NSURLSession *sess = nil;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            task = ws_task_;
            sess = url_session_;
            ws_task_ = nil;
            url_session_ = nil;
        }
        mqtt_ready_.store(false, std::memory_order_relaxed);
        if (task != nil) {
            [task cancelWithCloseCode:NSURLSessionWebSocketCloseCodeNormalClosure reason:nil];
        }
        if (sess != nil) {
            [sess invalidateAndCancel];
        }
    }

    void SendRawMqttBytes(const std::vector<uint8_t>& raw) {
        NSURLSessionWebSocketTask *task = nil;
        {
            std::lock_guard<std::mutex> lk(mtx_);
            task = ws_task_;
        }
        if (task == nil || raw.empty()) return;
        NSData *nsData = [NSData dataWithBytes:raw.data() length:raw.size()];
        NSURLSessionWebSocketMessage *msg = [[NSURLSessionWebSocketMessage alloc] initWithData:nsData];
        [task sendMessage:msg completionHandler:^(__unused NSError * _Nullable err) {
        }];
    }

    bool ConnectAndRunSingleBroker(const char* wss_url_cstr, const char* label) {
        @autoreleasepool {
            CloseCurrentTask();
            connack_received_.store(false);
            suback_received_.store(false);
            ws_failed_.store(false);

            NSURLSessionConfiguration *cfg = [NSURLSessionConfiguration ephemeralSessionConfiguration];
            SandboxMarkCleanURLSessionConfiguration(cfg);
            cfg.timeoutIntervalForRequest = 8.0;
            cfg.timeoutIntervalForResource = 3600.0;
            cfg.protocolClasses = @[];

            NSURLSession *sess = [NSURLSession sessionWithConfiguration:cfg];
            NSURL *url = [NSURL URLWithString:[NSString stringWithUTF8String:wss_url_cstr]];
            NSURLSessionWebSocketTask *task = [sess webSocketTaskWithURL:url protocols:@[@"mqtt"]];
            task.maximumMessageSize = 512 * 1024;

            {
                std::lock_guard<std::mutex> lk(mtx_);
                url_session_ = sess;
                ws_task_ = task;
                active_broker_label_ = label;
            }

            const uint64_t gen = generation_.fetch_add(1) + 1;
            ArmReceiveLoop(task, gen);
            [task resume];

            char cid_buf[64];
            std::snprintf(cid_buf,
                          sizeof(cid_buf),
                          "dls27_%s_%s_%u",
                          is_host_ ? "h" : "j",
                          room_code_.c_str(),
                          static_cast<unsigned>(std::time(nullptr) & 0xFFFFu) ^
                              static_cast<unsigned>(reinterpret_cast<uintptr_t>(this) & 0xFFFFu));
            SendRawMqttBytes(sandbox::mp::MqttBinaryCodec::BuildConnectPacket(cid_buf, 25));

            // Wait up to 4.5s for MQTT CONNACK
            for (int i = 0; i < 90 && running_.load(); ++i) {
                if (ws_failed_.load()) return false;
                if (connack_received_.load()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (!connack_received_.load() || !running_.load()) return false;

            SendRawMqttBytes(sandbox::mp::MqttBinaryCodec::BuildSubscribePacket(1, sub_topic_));
            for (int i = 0; i < 60 && running_.load(); ++i) {
                if (ws_failed_.load()) return false;
                if (suback_received_.load()) break;
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            if (!suback_received_.load() || !running_.load()) return false;

            mqtt_ready_.store(true, std::memory_order_release);
            sandbox::server::BootTraceLogger::Instance().Log(
                "SOLO_WSS", std::string("Connected MQTT relay ") + label + " room=" + room_code_);

            // Send initial control hello
            const char* hello = is_host_ ? "HOST_READY" : "JOIN_READY";
            SendDatagram(sandbox::mp::TunnelChannel::kControlPing,
                         reinterpret_cast<const uint8_t*>(hello),
                         std::strlen(hello));

            auto last_ping = std::chrono::steady_clock::now();
            while (running_.load() && !ws_failed_.load()) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                auto now = std::chrono::steady_clock::now();
                if (std::chrono::duration_cast<std::chrono::seconds>(now - last_ping).count() >= 15) {
                    SendRawMqttBytes(sandbox::mp::MqttBinaryCodec::BuildPingReqPacket());
                    const char* hb = is_host_ ? "HB_H" : "HB_J";
                    SendDatagram(sandbox::mp::TunnelChannel::kControlPing,
                                 reinterpret_cast<const uint8_t*>(hb),
                                 4);
                    last_ping = now;
                }
            }
            mqtt_ready_.store(false, std::memory_order_relaxed);
            return false;
        }
    }

    void ArmReceiveLoop(NSURLSessionWebSocketTask *task, uint64_t expected_gen) {
        if (task == nil || !running_.load()) return;
        std::weak_ptr<WebSocketMqttTunnel> weak_self = shared_from_this();
        [task receiveMessageWithCompletionHandler:^(NSURLSessionWebSocketMessage * _Nullable message,
                                                    NSError * _Nullable error) {
            auto self_ptr = weak_self.lock();
            if (!self_ptr) return;
            if (self_ptr->generation_.load() != expected_gen || !self_ptr->running_.load()) {
                return;
            }
            if (error != nil || message == nil) {
                self_ptr->ws_failed_.store(true);
                return;
            }
            NSData *rawData = message.data;
            if (rawData == nil && message.string != nil) {
                rawData = [message.string dataUsingEncoding:NSISOLatin1StringEncoding];
            }
            if (rawData != nil && rawData.length > 0) {
                self_ptr->HandleIncomingMqttPacket(
                    reinterpret_cast<const uint8_t*>(rawData.bytes), rawData.length);
            }
            self_ptr->ArmReceiveLoop(task, expected_gen);
        }];
    }

    void HandleIncomingMqttPacket(const uint8_t* bytes, size_t len) {
        if (sandbox::mp::MqttBinaryCodec::IsConnAckAccepted(bytes, len)) {
            connack_received_.store(true);
            return;
        }
        if (sandbox::mp::MqttBinaryCodec::IsSubAck(bytes, len)) {
            suback_received_.store(true);
            return;
        }
        if (sandbox::mp::MqttBinaryCodec::IsPingResp(bytes, len)) {
            return;
        }
        std::string topic;
        std::vector<uint8_t> payload;
        if (sandbox::mp::MqttBinaryCodec::TryParsePublishPacket(bytes, len, topic, payload)) {
            sandbox::mp::TunnelDatagram dg;
            if (sandbox::mp::TryDecodeTunnelDatagram(payload.data(), payload.size(), dg)) {
                const uint8_t my_role = is_host_ ? 0 : 1;
                if (dg.sender_role != my_role && on_frame_) {
                    on_frame_(dg);
                }
            }
        }
    }

    void RunLoop() {
        // Deterministic primary -> backup broker order so both Host & Joiner converge on the same broker
        static constexpr const char* kBrokers[2][2] = {
            {"wss://broker.emqx.io:8084/mqtt", "EMQX-Cloud"},
            {"wss://broker.hivemq.com:8884/mqtt", "HiveMQ-Cloud"}
        };
        size_t idx = 0;
        while (running_.load()) {
            ConnectAndRunSingleBroker(kBrokers[idx][0], kBrokers[idx][1]);
            if (!running_.load()) break;
            idx = (idx + 1) % 2;
            std::this_thread::sleep_for(std::chrono::milliseconds(400));
        }
        CloseCurrentTask();
    }

    std::string room_code_;
    bool        is_host_{false};
    std::string pub_topic_;
    std::string sub_topic_;
    OnFrameCallback on_frame_;

    mutable std::mutex mtx_;
    NSURLSession *url_session_{nil};
    NSURLSessionWebSocketTask *ws_task_{nil};
    std::string active_broker_label_;

    std::atomic<bool> running_{false};
    std::atomic<bool> connack_received_{false};
    std::atomic<bool> suback_received_{false};
    std::atomic<bool> mqtt_ready_{false};
    std::atomic<bool> ws_failed_{false};
    std::atomic<uint64_t> generation_{0};
    std::atomic<uint16_t> tx_seq_{1};
    std::thread worker_;
};

// ==================== Active Solo Runtime Session State ====================

struct PendingMatchingPeer {
    bool             active{false};
    uint64_t         guid64{0};
    RawAddressOrGUID addr{};
    std::string      source_ip;
    uint16_t         source_port{0};
    bool             via_online_bridge{false};
    sandbox::mp::DecodedMatchCriteria criteria{};
    bool             has_criteria{false};
};

struct ActiveGamePeer {
    bool             connected{false};
    uint64_t         guid64{0};
    RawAddressOrGUID addr{};
};

struct SoloSessionController {
    mutable std::mutex mtx;
    sandbox::mp::SoloSessionMode mode{sandbox::mp::SoloSessionMode::kInactive};
    std::string room_code;
    std::string club_name{"DLS27 FC"};
    std::string local_lan_ip{"127.0.0.1"};
    std::string target_match_host{"dls7match.ftpub.net"};
    uint16_t    target_match_port{sandbox::mp::kDefaultMatchingPort};
    uint16_t    host_matching_port{sandbox::mp::kDefaultMatchingPort};
    uint16_t    host_game_port{sandbox::mp::kDefaultGameServerPort};
    uint16_t    joiner_match_proxy_port{sandbox::mp::kDefaultJoinerMatchProxyPort};
    uint16_t    joiner_game_proxy_port{sandbox::mp::kDefaultJoinerGameProxyPort};

    std::atomic<bool>     running{false};
    std::atomic<int>      matching_client_count{0};
    std::atomic<int>      game_client_count{0};
    std::atomic<uint64_t> relayed_packet_count{0};
    std::atomic<bool>     remote_peer_seen_on_tunnel{false};

    int lan_beacon_fd{-1};
    int bridge_match_fd{-1};
    int bridge_game_fd{-1};
    uint16_t host_bridge_match_local_port{0};

    struct sockaddr_in joiner_last_match_client{};
    bool               has_joiner_match_client{false};
    struct sockaddr_in joiner_last_game_client{};
    bool               has_joiner_game_client{false};
    std::mutex         udp_bridge_mtx;

    std::shared_ptr<WebSocketMqttTunnel> ws_tunnel;
    std::thread session_thread;

    void StopAll() {
        g_solo_active.store(false, std::memory_order_relaxed);
        running.store(false, std::memory_order_release);
        if (ws_tunnel) {
            ws_tunnel->Stop();
            ws_tunnel.reset();
        }
        if (session_thread.joinable()) {
            session_thread.join();
        }
        CloseSockets();
        RestoreDefaultMatchingServer();

        std::lock_guard<std::mutex> lk(mtx);
        mode = sandbox::mp::SoloSessionMode::kInactive;
        room_code.clear();
        matching_client_count.store(0);
        game_client_count.store(0);
        relayed_packet_count.store(0);
        remote_peer_seen_on_tunnel.store(false);
    }

    void CloseSockets() {
        std::lock_guard<std::mutex> blk(udp_bridge_mtx);
        if (lan_beacon_fd >= 0) { ::close(lan_beacon_fd); lan_beacon_fd = -1; }
        if (bridge_match_fd >= 0) { ::close(bridge_match_fd); bridge_match_fd = -1; }
        if (bridge_game_fd >= 0) { ::close(bridge_game_fd); bridge_game_fd = -1; }
        has_joiner_match_client = false;
        has_joiner_game_client  = false;
        host_bridge_match_local_port = 0;
    }

    void OnIncomingTunnelDatagram(const sandbox::mp::TunnelDatagram& dg) {
        remote_peer_seen_on_tunnel.store(true, std::memory_order_relaxed);
        if (dg.channel == sandbox::mp::TunnelChannel::kControlPing) {
            return;
        }
        if (dg.payload.empty()) return;

        std::lock_guard<std::mutex> blk(udp_bridge_mtx);
        if (mode == sandbox::mp::SoloSessionMode::kOnlineHost) {
            // Host side: forward Joiner's UDP datagram into local MatchingServer or GameServer
            int fd = (dg.channel == sandbox::mp::TunnelChannel::kMatchingUdp) ? bridge_match_fd : bridge_game_fd;
            uint16_t dst_port = (dg.channel == sandbox::mp::TunnelChannel::kMatchingUdp)
                                    ? host_matching_port
                                    : host_game_port;
            if (fd >= 0) {
                struct sockaddr_in dst{};
                dst.sin_len         = sizeof(dst);
                dst.sin_family      = AF_INET;
                dst.sin_port        = htons(dst_port);
                dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                ::sendto(fd, dg.payload.data(), dg.payload.size(), 0,
                         reinterpret_cast<const struct sockaddr*>(&dst), sizeof(dst));
            }
        } else if (mode == sandbox::mp::SoloSessionMode::kOnlineJoin) {
            // Joiner side: deliver Host's UDP reply back to Joiner's local CFTTNet RakPeer client socket
            if (dg.channel == sandbox::mp::TunnelChannel::kMatchingUdp &&
                bridge_match_fd >= 0 && has_joiner_match_client) {
                ::sendto(bridge_match_fd, dg.payload.data(), dg.payload.size(), 0,
                         reinterpret_cast<const struct sockaddr*>(&joiner_last_match_client),
                         sizeof(joiner_last_match_client));
            } else if (dg.channel == sandbox::mp::TunnelChannel::kGameUdp &&
                       bridge_game_fd >= 0 && has_joiner_game_client) {
                ::sendto(bridge_game_fd, dg.payload.data(), dg.payload.size(), 0,
                         reinterpret_cast<const struct sockaddr*>(&joiner_last_game_client),
                         sizeof(joiner_last_game_client));
            }
        }
    }

    void PumpUdpBridgeSocketsToTunnel() {
        if (!ws_tunnel || !ws_tunnel->IsConnected()) return;
        uint8_t buf[65536];

        std::lock_guard<std::mutex> blk(udp_bridge_mtx);
        if (bridge_match_fd >= 0) {
            while (true) {
                struct sockaddr_in src{};
                socklen_t slen = sizeof(src);
                ssize_t n = ::recvfrom(bridge_match_fd, buf, sizeof(buf), 0,
                                       reinterpret_cast<struct sockaddr*>(&src), &slen);
                if (n <= 0) break;
                if (mode == sandbox::mp::SoloSessionMode::kOnlineJoin) {
                    joiner_last_match_client = src;
                    has_joiner_match_client  = true;
                }
                ws_tunnel->SendDatagram(sandbox::mp::TunnelChannel::kMatchingUdp,
                                        buf, static_cast<size_t>(n));
            }
        }
        if (bridge_game_fd >= 0) {
            while (true) {
                struct sockaddr_in src{};
                socklen_t slen = sizeof(src);
                ssize_t n = ::recvfrom(bridge_game_fd, buf, sizeof(buf), 0,
                                       reinterpret_cast<struct sockaddr*>(&src), &slen);
                if (n <= 0) break;
                if (mode == sandbox::mp::SoloSessionMode::kOnlineJoin) {
                    joiner_last_game_client = src;
                    has_joiner_game_client  = true;
                }
                ws_tunnel->SendDatagram(sandbox::mp::TunnelChannel::kGameUdp,
                                        buf, static_cast<size_t>(n));
            }
        }
    }

    void PumpLanDiscoveryBeacon() {
        if (lan_beacon_fd < 0) return;
        char buf[512];
        while (true) {
            struct sockaddr_in src{};
            socklen_t slen = sizeof(src);
            ssize_t n = ::recvfrom(lan_beacon_fd, buf, sizeof(buf) - 1, 0,
                                   reinterpret_cast<struct sockaddr*>(&src), &slen);
            if (n <= 0) break;
            buf[n] = '\0';
            std::string req(buf, static_cast<size_t>(n));
            if (sandbox::mp::IsLanDiscoverProbe(req)) {
                std::string reply;
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    reply = sandbox::mp::BuildLanHostAnnounce(
                        room_code, club_name, host_matching_port, host_game_port);
                }
                ::sendto(lan_beacon_fd, reply.data(), reply.size(), 0,
                         reinterpret_cast<const struct sockaddr*>(&src), slen);
            }
        }
    }

    void RunHostServerLoop() {
        pthread_setname_np("com.dls2027.solo.host");

        void* match_peer = std::calloc(1, 0x1000);
        void* game_peer  = std::calloc(1, 0x1000);
        if (match_peer == nullptr || game_peer == nullptr) {
            std::free(match_peer);
            std::free(game_peer);
            return;
        }

        g_syms.rak_ctor(match_peer);
        g_syms.rak_ctor(game_peer);

        bool match_started = false;
        bool game_started  = false;

        for (int attempt = 0; attempt < 10; ++attempt) {
            uint16_t cand = static_cast<uint16_t>(sandbox::mp::kDefaultMatchingPort + attempt);
            RawSocketDescriptor sd{};
            sd.port         = cand;
            sd.socketFamily = AF_INET;
            if (g_syms.rak_startup(match_peer, 8, &sd, 1, -99999) == 0) {
                host_matching_port = cand;
                match_started = true;
                break;
            }
        }
        for (int attempt = 0; attempt < 10; ++attempt) {
            uint16_t cand = static_cast<uint16_t>(sandbox::mp::kDefaultGameServerPort + attempt);
            if (cand == host_matching_port) continue;
            RawSocketDescriptor sd{};
            sd.port         = cand;
            sd.socketFamily = AF_INET;
            if (g_syms.rak_startup(game_peer, 8, &sd, 1, -99999) == 0) {
                host_game_port = cand;
                game_started = true;
                break;
            }
        }

        if (!match_started || !game_started) {
            sandbox::server::BootTraceLogger::Instance().Log(
                "SOLO_ERR", "Failed to bind RakPeer MatchingServer or GameServer");
            if (match_started) g_syms.rak_shutdown(match_peer, 20, 0, 3);
            if (game_started)  g_syms.rak_shutdown(game_peer, 20, 0, 3);
            g_syms.rak_dtor(match_peer);
            g_syms.rak_dtor(game_peer);
            std::free(match_peer);
            std::free(game_peer);
            return;
        }

        const auto& pw = sandbox::mp::GetMatchingServerPassword();
        g_syms.rak_set_max_inc(match_peer, 8);
        g_syms.rak_set_inc_pw(match_peer, reinterpret_cast<const char*>(pw.data()), static_cast<int>(pw.size()), 0);

        g_syms.rak_set_max_inc(game_peer, 8);
        g_syms.rak_set_inc_pw(game_peer, nullptr, 0, 0);

        {
            std::lock_guard<std::mutex> lk(mtx);
            target_match_host = "127.0.0.1";
            target_match_port = host_matching_port;
        }
        ApplyMatchingServerOverride("127.0.0.1", host_matching_port);
        if (g_syms.opponent_checksum_ptr != nullptr) {
            *g_syms.opponent_checksum_ptr = sandbox::mp::kDlsTeamAdler32Seed;
        }

        sandbox::server::BootTraceLogger::Instance().Log(
            "SOLO_HOST",
            "RakPeer servers ready: MatchPort=" + std::to_string(host_matching_port) +
            " GamePort=" + std::to_string(host_game_port));

        std::vector<PendingMatchingPeer> match_waiters;
        ActiveGamePeer game_slots[2]{};
        int guard_tick = 0;

        while (running.load(std::memory_order_acquire)) {
            bool did_work = false;

            if (mode == sandbox::mp::SoloSessionMode::kLanHost) {
                PumpLanDiscoveryBeacon();
            } else if (mode == sandbox::mp::SoloSessionMode::kOnlineHost) {
                PumpUdpBridgeSocketsToTunnel();
            }

            // Keep `0x1023ec4b8:0x1023ec5b8` pinned to local Host MatchingServer even if Config reloads
            if (++guard_tick >= 200) {
                guard_tick = 0;
                ApplyMatchingServerOverride("127.0.0.1", host_matching_port);
            }

            // 1. Pump MatchingServer (`36100`)
            while (uint8_t* pkt = g_syms.rak_receive(match_peer)) {
                did_work = true;
                const uint32_t plen   = ExtractPacketLength(pkt);
                const uint8_t* pdata  = ExtractPacketData(pkt);
                const uint64_t guid64 = ExtractPacketGuid64(pkt);

                if (pdata != nullptr && plen > 0) {
                    const uint8_t pid = pdata[0];
                    if (pid == 0x13) { // ID_NEW_INCOMING_CONNECTION
                        std::string sip;
                        uint16_t sport = 0;
                        ExtractPacketIpv4AndPort(pkt, sip, sport);
                        bool via_bridge = (sip == "127.0.0.1" && host_bridge_match_local_port != 0 &&
                                           sport == host_bridge_match_local_port);
                        bool exists = false;
                        for (auto& w : match_waiters) {
                            if (w.active && w.guid64 == guid64) {
                                exists = true;
                                break;
                            }
                        }
                        if (!exists) {
                            PendingMatchingPeer wp{};
                            wp.active            = true;
                            wp.guid64            = guid64;
                            wp.addr              = ExtractPacketSender(pkt);
                            wp.source_ip         = sip;
                            wp.source_port       = sport;
                            wp.via_online_bridge = via_bridge;
                            match_waiters.push_back(std::move(wp));
                        }
                    } else if (pid == 0x15 || pid == 0x16) { // Disconnect / Lost
                        for (auto& w : match_waiters) {
                            if (w.guid64 == guid64) w.active = false;
                        }
                    } else if (pid == sandbox::mp::kPacketIdDlsMatchmaking) {
                        sandbox::mp::DecodedMatchCriteria crit{};
                        if (sandbox::mp::TryDecodeMatchCriteriaPacket(pdata, plen, crit)) {
                            std::string sip;
                            uint16_t sport = 0;
                            ExtractPacketIpv4AndPort(pkt, sip, sport);
                            bool via_bridge = (sip == "127.0.0.1" && host_bridge_match_local_port != 0 &&
                                               sport == host_bridge_match_local_port);

                            PendingMatchingPeer* self_w = nullptr;
                            for (auto& w : match_waiters) {
                                if (w.active && w.guid64 == guid64) {
                                    self_w = &w;
                                    break;
                                }
                            }
                            if (self_w == nullptr) {
                                PendingMatchingPeer wp{};
                                wp.active            = true;
                                wp.guid64            = guid64;
                                wp.addr              = ExtractPacketSender(pkt);
                                wp.source_ip         = sip;
                                wp.source_port       = sport;
                                wp.via_online_bridge = via_bridge;
                                match_waiters.push_back(std::move(wp));
                                self_w = &match_waiters.back();
                            }
                            self_w->criteria     = crit;
                            self_w->has_criteria = true;
                        }
                    }
                }
                g_syms.rak_dealloc_pkt(match_peer, pkt);
            }

            // Clean inactive waiters & check if 2 players are ready to pair
            match_waiters.erase(
                std::remove_if(match_waiters.begin(), match_waiters.end(),
                               [](const PendingMatchingPeer& w) { return !w.active; }),
                match_waiters.end());
            matching_client_count.store(static_cast<int>(match_waiters.size()), std::memory_order_relaxed);

            if (match_waiters.size() >= 2) {
                int idx_a = -1, idx_b = -1;
                for (size_t i = 0; i < match_waiters.size() && idx_a < 0; ++i) {
                    if (!match_waiters[i].has_criteria) continue;
                    for (size_t j = i + 1; j < match_waiters.size(); ++j) {
                        if (!match_waiters[j].has_criteria) continue;
                        // Pair if MatchCodes match (case-insensitive) OR if either entered room code / same private Solo room
                        const std::string ca = sandbox::mp::NormalizeRoomCode(match_waiters[i].criteria.match_code);
                        const std::string cb = sandbox::mp::NormalizeRoomCode(match_waiters[j].criteria.match_code);
                        if (ca == cb || ca.empty() || cb.empty()) {
                            idx_a = static_cast<int>(i);
                            idx_b = static_cast<int>(j);
                            break;
                        }
                    }
                }

                if (idx_a >= 0 && idx_b >= 0) {
                    auto& pa = match_waiters[static_cast<size_t>(idx_a)];
                    auto& pb = match_waiters[static_cast<size_t>(idx_b)];

                    // Put local Host player as Home (`is_away = false`) and remote Friend as Away (`is_away = true`)
                    const bool a_is_local_host = (pa.source_ip == "127.0.0.1" && !pa.via_online_bridge);
                    PendingMatchingPeer& home_p = a_is_local_host ? pa : pb;
                    PendingMatchingPeer& away_p = a_is_local_host ? pb : pa;

                    std::string current_lan_ip;
                    {
                        std::lock_guard<std::mutex> lk(mtx);
                        current_lan_ip = local_lan_ip;
                    }
                    if (current_lan_ip.empty() || current_lan_ip == "0.0.0.0") {
                        current_lan_ip = sandbox::mp::DLS27MultiplayerEngine::DetectPrimaryLocalIPv4();
                    }

                    auto resolve_endpoint_for_peer = [&](const PendingMatchingPeer& peer,
                                                         std::string& out_gs_host,
                                                         uint16_t& out_gs_port) {
                        if (peer.via_online_bridge) {
                            // Remote Online Joiner connects via its local UDP GameServer tunnel proxy `127.0.0.1:36106`
                            out_gs_host = "127.0.0.1";
                            out_gs_port = sandbox::mp::kDefaultJoinerGameProxyPort;
                        } else if (peer.source_ip == "127.0.0.1") {
                            out_gs_host = "127.0.0.1";
                            out_gs_port = host_game_port;
                        } else {
                            out_gs_host = current_lan_ip;
                            out_gs_port = host_game_port;
                        }
                    };

                    std::string home_gs_host, away_gs_host;
                    uint16_t home_gs_port = host_game_port, away_gs_port = host_game_port;
                    resolve_endpoint_for_peer(home_p, home_gs_host, home_gs_port);
                    resolve_endpoint_for_peer(away_p, away_gs_host, away_gs_port);

                    std::vector<uint8_t> pkt_for_home, pkt_for_away;
                    if (sandbox::mp::EncodeMatchFoundPacket(
                            home_gs_host, home_gs_port, false /* HOME */,
                            away_p.criteria.user_token_id, pkt_for_home) &&
                        sandbox::mp::EncodeMatchFoundPacket(
                            away_gs_host, away_gs_port, true /* AWAY */,
                            home_p.criteria.user_token_id, pkt_for_away)) {
                        g_syms.rak_send(match_peer,
                                        reinterpret_cast<const char*>(pkt_for_home.data()),
                                        static_cast<int>(pkt_for_home.size()),
                                        0, 3, 0, &home_p.addr, false, 0);
                        g_syms.rak_send(match_peer,
                                        reinterpret_cast<const char*>(pkt_for_away.data()),
                                        static_cast<int>(pkt_for_away.size()),
                                        0, 3, 0, &away_p.addr, false, 0);
                        sandbox::server::BootTraceLogger::Instance().Log(
                            "SOLO_PAIR",
                            "Paired 2 Solo players -> Home(" + home_gs_host + ":" + std::to_string(home_gs_port) +
                            ") vs Away(" + away_gs_host + ":" + std::to_string(away_gs_port) + ")");
                    }
                    home_p.has_criteria = false;
                    away_p.has_criteria = false;
                }
            }

            // 2. Pump GameServer (`36105`) — ultra-low-latency 1v1 packet relay
            while (uint8_t* pkt = g_syms.rak_receive(game_peer)) {
                did_work = true;
                const uint32_t plen   = ExtractPacketLength(pkt);
                const uint8_t* pdata  = ExtractPacketData(pkt);
                const uint64_t guid64 = ExtractPacketGuid64(pkt);

                if (pdata != nullptr && plen > 0) {
                    const uint8_t pid = pdata[0];
                    if (pid == 0x13) { // ID_NEW_INCOMING_CONNECTION
                        if ((game_slots[0].connected && game_slots[0].guid64 == guid64) ||
                            (game_slots[1].connected && game_slots[1].guid64 == guid64)) {
                            // Already registered
                        } else if (!game_slots[0].connected) {
                            game_slots[0].connected = true;
                            game_slots[0].guid64    = guid64;
                            game_slots[0].addr      = ExtractPacketSender(pkt);
                        } else if (!game_slots[1].connected) {
                            game_slots[1].connected = true;
                            game_slots[1].guid64    = guid64;
                            game_slots[1].addr      = ExtractPacketSender(pkt);
                        } else {
                            // Replace stale slot 1 on quick rematch
                            game_slots[1].connected = true;
                            game_slots[1].guid64    = guid64;
                            game_slots[1].addr      = ExtractPacketSender(pkt);
                        }
                        int gc = (game_slots[0].connected ? 1 : 0) + (game_slots[1].connected ? 1 : 0);
                        game_client_count.store(gc, std::memory_order_relaxed);
                    } else if (pid == 0x15 || pid == 0x16) { // Disconnected
                        for (int s = 0; s < 2; ++s) {
                            if (game_slots[s].connected && game_slots[s].guid64 == guid64) {
                                game_slots[s].connected = false;
                            }
                        }
                        int gc = (game_slots[0].connected ? 1 : 0) + (game_slots[1].connected ? 1 : 0);
                        game_client_count.store(gc, std::memory_order_relaxed);
                    } else if (pid >= 0x80) {
                        // Forward custom DLS CNetPacket frame directly to the opponent slot!
                        int dst_slot = -1;
                        if (game_slots[0].connected && game_slots[0].guid64 == guid64) {
                            dst_slot = 1;
                        } else if (game_slots[1].connected && game_slots[1].guid64 == guid64) {
                            dst_slot = 0;
                        }
                        if (dst_slot >= 0 && game_slots[dst_slot].connected) {
                            g_syms.rak_send(game_peer,
                                            reinterpret_cast<const char*>(pdata),
                                            static_cast<int>(plen),
                                            0 /* IMMEDIATE_PRIORITY */,
                                            3 /* RELIABLE_ORDERED */,
                                            0,
                                            &game_slots[dst_slot].addr,
                                            false,
                                            0);
                            relayed_packet_count.fetch_add(1, std::memory_order_relaxed);
                        }
                    }
                }
                g_syms.rak_dealloc_pkt(game_peer, pkt);
            }

            if (!did_work) {
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            }
        }

        g_syms.rak_shutdown(match_peer, 40, 0, 3);
        g_syms.rak_shutdown(game_peer, 40, 0, 3);
        g_syms.rak_dtor(match_peer);
        g_syms.rak_dtor(game_peer);
        std::free(match_peer);
        std::free(game_peer);
    }

    void RunJoinerLoop() {
        pthread_setname_np("com.dls2027.solo.join");
        if (g_syms.opponent_checksum_ptr != nullptr) {
            *g_syms.opponent_checksum_ptr = sandbox::mp::kDlsTeamAdler32Seed;
        }
        int guard_tick = 0;
        while (running.load(std::memory_order_acquire)) {
            if (mode == sandbox::mp::SoloSessionMode::kOnlineJoin) {
                PumpUdpBridgeSocketsToTunnel();
            }
            if (++guard_tick >= 200) {
                guard_tick = 0;
                std::string host_copy;
                uint16_t port_copy = sandbox::mp::kDefaultMatchingPort;
                {
                    std::lock_guard<std::mutex> lk(mtx);
                    host_copy = target_match_host;
                    port_copy = target_match_port;
                }
                ApplyMatchingServerOverride(host_copy, port_copy);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
};

SoloSessionController g_ctrl;

bool ParseHostAndOptionalPort(const std::string& raw, std::string& out_host, uint16_t& inout_port) {
    std::string s;
    for (unsigned char c : raw) {
        if (!std::isspace(c)) s.push_back(static_cast<char>(c));
    }
    if (s.empty()) return false;
    size_t colon = s.rfind(':');
    if (colon != std::string::npos) {
        std::string h = s.substr(0, colon);
        std::string p = s.substr(colon + 1);
        int port_val = std::atoi(p.c_str());
        if (port_val > 0 && port_val <= 65535 && !h.empty()) {
            out_host = h;
            inout_port = static_cast<uint16_t>(port_val);
            return true;
        }
    }
    out_host = s;
    return true;
}

} // namespace

namespace sandbox {
namespace mp {

DLS27MultiplayerEngine& DLS27MultiplayerEngine::Instance() {
    static DLS27MultiplayerEngine s_inst;
    return s_inst;
}

void DLS27MultiplayerEngine::InitializeHooks() noexcept {
    std::call_once(g_init_once, []() {
        ResolveDlsMainBinaryOnce();
        sandbox::hook::InstallRebindings({
            {"adler32", reinterpret_cast<void*>(&hook_adler32), reinterpret_cast<void**>(&orig_adler32)}
        });
    });
}

std::string DLS27MultiplayerEngine::DetectPrimaryLocalIPv4() noexcept {
    auto ifs = EnumerateActiveIPv4Interfaces();
    if (!ifs.empty()) {
        return ifs.front().ip;
    }
    return "127.0.0.1";
}

bool DLS27MultiplayerEngine::StartLanHostRoom(const std::string& host_club_name,
                                              std::string& out_message_vi) noexcept {
    InitializeHooks();
    if (!g_syms.verified) {
        out_message_vi = "Không tìm thấy chữ ký nhị phân DLS v27.040 để mở máy chủ nội bộ.";
        return false;
    }

    g_ctrl.StopAll();

    const std::string lan_ip = DetectPrimaryLocalIPv4();
    const uint32_t seed = static_cast<uint32_t>(std::time(nullptr)) ^
                          static_cast<uint32_t>(inet_addr(lan_ip.c_str()));
    const std::string code = GenerateSixDigitRoomCode(seed).substr(0, 5);

    uint16_t beacon_port = kDefaultLanDiscoveryPort;
    int bfd = CreateBoundUdpSocket("0.0.0.0", beacon_port, false, true);

    {
        std::lock_guard<std::mutex> lk(g_ctrl.mtx);
        g_ctrl.mode        = SoloSessionMode::kLanHost;
        g_ctrl.room_code   = code;
        g_ctrl.club_name   = host_club_name.empty() ? "DLS27 FC" : host_club_name;
        g_ctrl.local_lan_ip = lan_ip;
        g_ctrl.lan_beacon_fd = bfd;
    }

    g_solo_active.store(true, std::memory_order_release);
    g_ctrl.running.store(true, std::memory_order_release);
    g_ctrl.session_thread = std::thread([]() { g_ctrl.RunHostServerLoop(); });

    std::this_thread::sleep_for(std::chrono::milliseconds(35));

    out_message_vi = "Đã mở Phòng Chủ Wi-Fi! IP: " + lan_ip + " | Mã Trận: " + code +
                     " -> Vào Live -> Giao Hữu Bạn Bè nhập mã " + code;
    return true;
}

std::vector<DiscoveredLanRoom> DLS27MultiplayerEngine::ScanLanRooms(int timeout_ms) noexcept {
    InitializeHooks();
    std::vector<DiscoveredLanRoom> found;

    uint16_t ephemeral = 0;
    int fd = CreateBoundUdpSocket("0.0.0.0", ephemeral, false, true);
    if (fd < 0) return found;

    const std::string probe = BuildLanDiscoverProbe();
    const auto ifs = EnumerateActiveIPv4Interfaces();

    auto send_probe_batch = [&]() {
        struct sockaddr_in global_bcast{};
        global_bcast.sin_len         = sizeof(global_bcast);
        global_bcast.sin_family      = AF_INET;
        global_bcast.sin_port        = htons(kDefaultLanDiscoveryPort);
        global_bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
        ::sendto(fd, probe.data(), probe.size(), 0,
                 reinterpret_cast<const struct sockaddr*>(&global_bcast), sizeof(global_bcast));

        for (const auto& iface : ifs) {
            struct sockaddr_in sub_bcast{};
            sub_bcast.sin_len         = sizeof(sub_bcast);
            sub_bcast.sin_family      = AF_INET;
            sub_bcast.sin_port        = htons(kDefaultLanDiscoveryPort);
            sub_bcast.sin_addr.s_addr = inet_addr(iface.broadcast_ip.c_str());
            if (sub_bcast.sin_addr.s_addr != INADDR_NONE) {
                ::sendto(fd, probe.data(), probe.size(), 0,
                         reinterpret_cast<const struct sockaddr*>(&sub_bcast), sizeof(sub_bcast));
            }
            // Common iOS Personal Hotspot gateway IPs (`172.20.10.1`) where broadcast may be filtered
            if (iface.ip.rfind("172.20.10.", 0) == 0) {
                for (int host_octet = 1; host_octet <= 14; ++host_octet) {
                    char gw[32];
                    std::snprintf(gw, sizeof(gw), "172.20.10.%d", host_octet);
                    sub_bcast.sin_addr.s_addr = inet_addr(gw);
                    ::sendto(fd, probe.data(), probe.size(), 0,
                             reinterpret_cast<const struct sockaddr*>(&sub_bcast), sizeof(sub_bcast));
                }
            }
        }
    };

    const int rounds = 3;
    const int slice_ms = std::max(80, timeout_ms / rounds);
    for (int r = 0; r < rounds; ++r) {
        send_probe_batch();
        auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(slice_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(fd, &rfds);
            struct timeval tv{};
            tv.tv_sec  = 0;
            tv.tv_usec = 40 * 1000;
            if (::select(fd + 1, &rfds, nullptr, nullptr, &tv) > 0) {
                char buf[512];
                struct sockaddr_in src{};
                socklen_t slen = sizeof(src);
                ssize_t n = ::recvfrom(fd, buf, sizeof(buf) - 1, 0,
                                       reinterpret_cast<struct sockaddr*>(&src), &slen);
                if (n > 0) {
                    buf[n] = '\0';
                    char sip[INET_ADDRSTRLEN]{};
                    if (inet_ntop(AF_INET, &src.sin_addr, sip, sizeof(sip)) != nullptr) {
                        LanHostBeacon b{};
                        if (TryParseLanHostAnnounce(std::string(buf, static_cast<size_t>(n)), sip, b)) {
                            bool dup = false;
                            for (const auto& ex : found) {
                                if (ex.host_ip == b.host_ip && ex.matching_port == b.matching_port) {
                                    dup = true;
                                    break;
                                }
                            }
                            if (!dup) {
                                found.push_back({b.room_code, b.club_name, b.host_ip, b.matching_port, b.game_port});
                            }
                        }
                    }
                }
            }
        }
        if (!found.empty()) break;
    }

    ::close(fd);
    return found;
}

bool DLS27MultiplayerEngine::JoinLanOrDirectIpRoom(const std::string& host_ip_or_endpoint,
                                                   const std::string& optional_room_code,
                                                   bool is_lan_mode,
                                                   std::string& out_message_vi) noexcept {
    InitializeHooks();
    if (!g_syms.verified) {
        out_message_vi = "Không tìm thấy chữ ký nhị phân DLS v27.040.";
        return false;
    }

    std::string host;
    uint16_t port = kDefaultMatchingPort;
    if (!ParseHostAndOptionalPort(host_ip_or_endpoint, host, port)) {
        out_message_vi = "Địa chỉ IP chủ phòng không hợp lệ.";
        return false;
    }

    g_ctrl.StopAll();

    const std::string code = NormalizeRoomCode(optional_room_code);
    {
        std::lock_guard<std::mutex> lk(g_ctrl.mtx);
        g_ctrl.mode              = is_lan_mode ? SoloSessionMode::kLanJoin : SoloSessionMode::kDirectIpJoin;
        g_ctrl.room_code         = code.empty() ? "12345" : code;
        g_ctrl.local_lan_ip      = DetectPrimaryLocalIPv4();
        g_ctrl.target_match_host = host;
        g_ctrl.target_match_port = port;
    }

    ApplyMatchingServerOverride(host, port);
    g_solo_active.store(true, std::memory_order_release);
    g_ctrl.running.store(true, std::memory_order_release);
    g_ctrl.session_thread = std::thread([]() { g_ctrl.RunJoinerLoop(); });

    out_message_vi = "Đã kết nối tới phòng " + host + ":" + std::to_string(port) +
                     " -> Vào Live -> Giao Hữu Bạn Bè nhập mã: " +
                     (code.empty() ? std::string("cùng mã với chủ phòng") : code);
    return true;
}

bool DLS27MultiplayerEngine::StartOnlineHostRoom(const std::string& host_club_name,
                                                 std::string& out_message_vi) noexcept {
    InitializeHooks();
    if (!g_syms.verified) {
        out_message_vi = "Không tìm thấy chữ ký nhị phân DLS v27.040.";
        return false;
    }

    g_ctrl.StopAll();

    const uint32_t seed = static_cast<uint32_t>(std::time(nullptr)) ^
                          static_cast<uint32_t>(arc4random());
    const std::string code = GenerateSixDigitRoomCode(seed);

    uint16_t b_mport = 0;
    uint16_t b_gport = 0;
    int bm_fd = CreateBoundUdpSocket("127.0.0.1", b_mport, false, false);
    int bg_fd = CreateBoundUdpSocket("127.0.0.1", b_gport, false, false);
    if (bm_fd < 0 || bg_fd < 0) {
        if (bm_fd >= 0) ::close(bm_fd);
        if (bg_fd >= 0) ::close(bg_fd);
        out_message_vi = "Không thể mở cổng cầu nối UDP cục bộ cho phòng Online.";
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(g_ctrl.mtx);
        g_ctrl.mode                         = SoloSessionMode::kOnlineHost;
        g_ctrl.room_code                    = code;
        g_ctrl.club_name                    = host_club_name.empty() ? "DLS27 FC" : host_club_name;
        g_ctrl.local_lan_ip                 = DetectPrimaryLocalIPv4();
        g_ctrl.bridge_match_fd              = bm_fd;
        g_ctrl.bridge_game_fd               = bg_fd;
        g_ctrl.host_bridge_match_local_port = b_mport;
    }

    g_ctrl.ws_tunnel = std::make_shared<WebSocketMqttTunnel>(
        code, true /* is_host */,
        [](const TunnelDatagram& dg) { g_ctrl.OnIncomingTunnelDatagram(dg); });
    g_ctrl.ws_tunnel->Start();

    g_solo_active.store(true, std::memory_order_release);
    g_ctrl.running.store(true, std::memory_order_release);
    g_ctrl.session_thread = std::thread([]() { g_ctrl.RunHostServerLoop(); });

    out_message_vi = "Đã tạo Phòng Online! Mã Phòng: " + code +
                     " -> Gửi mã này cho bạn bè, rồi cả 2 vào Live -> Giao Hữu Bạn Bè nhập " + code;
    return true;
}

bool DLS27MultiplayerEngine::JoinOnlineRoomByCode(const std::string& room_code_input,
                                                  std::string& out_message_vi) noexcept {
    InitializeHooks();
    if (!g_syms.verified) {
        out_message_vi = "Không tìm thấy chữ ký nhị phân DLS v27.040.";
        return false;
    }

    const std::string code = NormalizeRoomCode(room_code_input);
    if (code.size() < 4 || code.size() > 12) {
        out_message_vi = "Mã phòng từ xa không hợp lệ (hãy nhập mã 6 số bạn bè gửi).";
        return false;
    }

    g_ctrl.StopAll();

    uint16_t proxy_mport = kDefaultJoinerMatchProxyPort;
    uint16_t proxy_gport = kDefaultJoinerGameProxyPort;
    int pm_fd = CreateBoundUdpSocket("127.0.0.1", proxy_mport, true, false);
    // NOTE: GameServer proxy MUST bind `36106` (`kDefaultJoinerGameProxyPort`) so Host's 0x86 reply matches
    int pg_fd = CreateBoundUdpSocket("127.0.0.1", proxy_gport, false, false);
    if (pm_fd < 0 || pg_fd < 0) {
        if (pm_fd >= 0) ::close(pm_fd);
        if (pg_fd >= 0) ::close(pg_fd);
        out_message_vi = "Không thể mở cổng proxy UDP cục bộ (36102/36106).";
        return false;
    }

    {
        std::lock_guard<std::mutex> lk(g_ctrl.mtx);
        g_ctrl.mode                    = SoloSessionMode::kOnlineJoin;
        g_ctrl.room_code               = code;
        g_ctrl.local_lan_ip            = DetectPrimaryLocalIPv4();
        g_ctrl.joiner_match_proxy_port = proxy_mport;
        g_ctrl.joiner_game_proxy_port  = proxy_gport;
        g_ctrl.target_match_host       = "127.0.0.1";
        g_ctrl.target_match_port       = proxy_mport;
        g_ctrl.bridge_match_fd         = pm_fd;
        g_ctrl.bridge_game_fd          = pg_fd;
    }

    ApplyMatchingServerOverride("127.0.0.1", proxy_mport);

    g_ctrl.ws_tunnel = std::make_shared<WebSocketMqttTunnel>(
        code, false /* is_host */,
        [](const TunnelDatagram& dg) { g_ctrl.OnIncomingTunnelDatagram(dg); });
    g_ctrl.ws_tunnel->Start();

    g_solo_active.store(true, std::memory_order_release);
    g_ctrl.running.store(true, std::memory_order_release);
    g_ctrl.session_thread = std::thread([]() { g_ctrl.RunJoinerLoop(); });

    out_message_vi = "Đang kết nối Phòng Online [" + code +
                     "] -> Hãy vào Live -> Giao Hữu Bạn Bè nhập mã " + code;
    return true;
}

void DLS27MultiplayerEngine::StopSoloSession(std::string* out_message_vi) noexcept {
    InitializeHooks();
    g_ctrl.StopAll();
    if (out_message_vi != nullptr) {
        *out_message_vi = "Đã ngắt phòng Solo và khôi phục máy chủ mặc định.";
    }
}

SoloStatusSnapshot DLS27MultiplayerEngine::GetStatusSnapshot() const noexcept {
    SoloStatusSnapshot s{};
    s.binary_verified = g_syms.verified;
    s.matching_clients = g_ctrl.matching_client_count.load(std::memory_order_relaxed);
    s.game_clients     = g_ctrl.game_client_count.load(std::memory_order_relaxed);
    s.relayed_packets  = g_ctrl.relayed_packet_count.load(std::memory_order_relaxed);
    s.relay_connected  = (g_ctrl.ws_tunnel != nullptr && g_ctrl.ws_tunnel->IsConnected());

    std::lock_guard<std::mutex> lk(g_ctrl.mtx);
    s.mode            = g_ctrl.mode;
    s.room_code       = g_ctrl.room_code;
    s.local_lan_ip    = g_ctrl.local_lan_ip.empty() ? DetectPrimaryLocalIPv4() : g_ctrl.local_lan_ip;
    s.target_endpoint = g_ctrl.target_match_host + ":" + std::to_string(g_ctrl.target_match_port);

    switch (s.mode) {
        case SoloSessionMode::kInactive:
            s.status_vi = "SOLO: Tắt (Chạm nút Solo bên dưới để đá với bạn bè)";
            break;
        case SoloSessionMode::kLanHost:
            s.status_vi = "SOLO WI-FI [CHỦ PHÒNG] | IP: " + s.local_lan_ip +
                          " | Mã: " + s.room_code +
                          " | Kết nối: " + std::to_string(s.game_clients > 0 ? s.game_clients : s.matching_clients) + "/2";
            break;
        case SoloSessionMode::kLanJoin:
            s.status_vi = "SOLO WI-FI [KHÁCH] -> " + s.target_endpoint +
                          " | Mã Giao Hữu: " + s.room_code;
            break;
        case SoloSessionMode::kOnlineHost:
            s.status_vi = std::string("SOLO ONLINE [CHỦ] | Mã Phòng: ") + s.room_code +
                          " | Relay: " + (s.relay_connected ? "Đã nối" : "Đang nối...") +
                          " | Người chơi: " + std::to_string(s.game_clients > 0 ? s.game_clients : s.matching_clients) + "/2";
            break;
        case SoloSessionMode::kOnlineJoin:
            s.status_vi = std::string("SOLO ONLINE [KHÁCH] | Mã Phòng: ") + s.room_code +
                          " | Relay: " + (s.relay_connected ? "Đã nối" : "Đang nối...") +
                          (g_ctrl.remote_peer_seen_on_tunnel.load() ? " (Thấy chủ phòng)" : "");
            break;
        case SoloSessionMode::kDirectIpJoin:
            s.status_vi = "SOLO IP TRỰC TIẾP -> " + s.target_endpoint +
                          " | Mã: " + s.room_code;
            break;
    }
    return s;
}

} // namespace mp
} // namespace sandbox
