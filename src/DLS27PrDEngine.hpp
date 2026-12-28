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
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <string>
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

        std::string outer_type = outer.value("type", "");
        if (outer_type != "zob") {
            out_plain_req = std::move(outer);
            out_tx_type   = outer_type;
            return !out_tx_type.empty();
        }

        if (!outer.contains("values") || !outer["values"].is_object()) return false;
        std::string zob_b64 = outer["values"].value("zob", "");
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

        out_tx_type   = inner.value("type", "");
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

        LoadCachedConfigLocked();
        if (!LoadPrdStateFromDiskLocked()) {
            // Attempt zero-friction takeover from host's existing DOCS:RemoteProfile.dat
            if (TryImportHostRemoteProfileDatLocked()) {
                if (IsCareerInitializedLocked()) {
                    EnforceFullResourcesLocked(prd_state_);
                    EnsureSeasonPassActivatedLocked(prd_state_);
                    EnsureAllFeaturesUnlockedLocked(prd_state_);
                    EnsureStarMarketPopulatedLocked(false);
                }
                SavePrdStateToDiskLocked();
            }
        } else if (IsCareerInitializedLocked()) {
            EnforceFullResourcesLocked(prd_state_);
            EnsureSeasonPassActivatedLocked(prd_state_);
            EnsureAllFeaturesUnlockedLocked(prd_state_);
            SavePrdStateToDiskLocked();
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
        const json values = plain_req.value("values", json::object());
        const int64_t client_cdbv = values.value("CDBv", 0LL);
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
            out_server_tr = outer_resp.value("TR", "MISSING_TR");

            json plain_req;
            std::string tx_type;
            TryDecodeZobRequest(raw_req_body, plain_req, tx_type);

            std::lock_guard<std::mutex> lk(mtx_);

            // 1. Cache authentic untouched server `Config` (`b&z` + `el`) whenever present.
            //    CRITICAL (v4.6): Never overwrite `Config[iOS].AssetDelivery` — preserving official
            //    `PreCaptainPopup`, `PostCaptainPopup`, `JITWaitGame`, and `JITWaitUnveil` keys prevents
            //    onboarding state mismatches during `NEWUSER` Captain Selection.
            if (outer_resp.contains("Config") && outer_resp["Config"].is_object() &&
                outer_resp["Config"].contains("b&z") && outer_resp["Config"].contains("el")) {
                cached_config_block_ = outer_resp["Config"];
                has_cached_config_   = true;
                SaveCachedConfigLocked();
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
                return BootstrapInterceptAction::kForwardOriginalSuccess;
            }

            EnforceFullResourcesLocked(prd_state_);
            EnsureSeasonPassActivatedLocked(prd_state_);
            EnsureAllFeaturesUnlockedLocked(prd_state_);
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
                resp_prf["SPa"] = prd_state_["Prf"]["SPa"];
            }
            resp_prf["DrT"]["CKU"] = true;
            resp_prf["DrT"]["CLU"] = true;
            resp_prf["DrT"]["KTU"] = prd_state_["Prf"]["DrT"]["KTU"];
            resp_prf["DrT"]["LTU"] = prd_state_["Prf"]["DrT"]["LTU"];
            resp_prf["DrT"]["OfU"] = prd_state_["Prf"]["DrT"]["OfU"];
            SavePrdStateToDiskLocked();

            const json* cfg_ptr = (outer_resp.contains("Config") && outer_resp["Config"].is_object())
                                      ? &outer_resp["Config"]
                                      : nullptr;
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
        try {
            json plain_req;
            std::string tx_type;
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
            const json values = plain_req.value("values", json::object());

            std::lock_guard<std::mutex> lk(mtx_);
            EnsureStateReadyLocked();
            last_tx_type_ = tx_type;
            tx_counter_++;

            // 1. Always merge client's incremental `PMd` diff so lineup swaps, tactics, kits,
            //    badges, offline exhibition rewards, healing, and onboarding flags persist 1:1.
            if (values.contains("PMd") && values["PMd"].is_object()) {
                MergePrDIncremental(prd_state_, values["PMd"]);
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
                pending_qa_star_market_ = false;
                force_qa_full_sync      = true;
            }
            if (pending_qa_max_season_pass_) {
                EnsureSeasonPassActivatedLocked(prd_state_);
                prd_state_["Prf"]["SPa"]["CuT"] = 21;
                prd_state_["Prf"]["SPa"]["SXP"] = std::max<int32_t>(prd_state_["Prf"]["SPa"].value("SXP", 0), 8800);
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
                    EnsureStarMarketPopulatedLocked(false);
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

                // Match authentic official `CAREERINIT` (`TC3 Row #1`) incremental `MdA = 1` schema
                // whenever client already holds a valid `NEWUSER` profile (`UId > 0`); send full `PrD`
                // only on pure offline first boot where client had no prior `NEWUSER`.
                const bool client_has_uid = prd_state_.value("UId", 0LL) > 0 && values.value("UId", 0LL) > 0;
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
                extra = {
                    {"PlayerID", values.value("PID", 18169)},
                    {"TeamID", 58},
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
            } else if (tx_type == "FORMBOOST") {
                HandleFormBoostLocked(values, prd_delta, extra);
            } else if (tx_type == "USEAGENTSCOUT" || tx_type == "USE_DREAM_STAR_AGENT" || tx_type == "USE_DYNAMIC_AGENT") {
                HandleAgentOrScoutLocked(tx_type, values, prd_delta, extra);
            } else if (tx_type == "DISCARDSCOUT") {
                prd_state_["Prf"]["ScPl"] = json::array();
                prd_delta["Prf"]["ScPl"]  = json::array();
            } else if (tx_type == "TRANSFERMARKETFREFRESH" || tx_type == "SPECIALPLAYERS_REFRESH" || tx_type == "DEVELOPEDPLAYERSREFRESH") {
                EnsureStarMarketPopulatedLocked(true);
                prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
                prd_delta["Prf"]["TrMP"] = prd_state_["Prf"]["TrMP"];
            } else if (tx_type == "LOCKTRANSFERMARKETPLAYER") {
                HandleLockMarketPlayerLocked(values, prd_delta);
            } else if (tx_type == "USEPHYSIO" || tx_type == "VIDEOWATCHED_ENERGY") {
                HealFullSquadLocked();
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
            } else if (tx_type == "DAILYOBJECTIVESCOLLECTREWARDS") {
                HandleDailyObjectivesCollectLocked(values, prd_delta, extra);
            } else if (tx_type == "DREAMPOINTSBOOST_BUY") {
                extra["PBL"] = values.value("Lev", 2);
            } else if (tx_type == "CLAIMANNUITYREWARD" || tx_type == "STARTFREEANNUITY") {
                extra["AnID"] = values.value("ID", 1);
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
                }
                inner_resp["PrD"] = std::move(prd_delta);
            }
            inner_resp["Extra"] = std::move(extra);

            // Attach cached `Config` if client requested cold config (`CDBv == 0`)
            const json* cfg_ptr = nullptr;
            if ((values.value("CDBv", 270100LL) == 0 || tx_type == "NEWUSER") && has_cached_config_) {
                cfg_ptr = &cached_config_block_;
            }

            json outer_resp = EncodeBzResponse(inner_resp, cfg_ptr);
            return outer_resp.dump(-1, ' ', false, json::error_handler_t::replace);
        } catch (...) {
            out_decoded_tx_type = "EXCEPTION_RECOVERED";
            json safe_inner = {{"MdA", 1}, {"Extra", json::object()}};
            return EncodeBzResponse(safe_inner).dump(-1, ' ', false, json::error_handler_t::replace);
        }
    }

    // Handler for `/IAPValidationStage/lambdastart_*`
    json HandleExternalIapValidation(const json& req_json) noexcept {
        std::lock_guard<std::mutex> lk(mtx_);
        EnsureStateReadyLocked();
        prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
            prd_state_["Prf"]["Cur"].value("Cr", kFullCoinsTarget) + 500000LL, kFullCoinsTarget);
        prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
            prd_state_["Prf"]["Cur"].value("Gm", kFullGemsTarget) + 10000LL, kFullGemsTarget);
        EnforceFullResourcesLocked(prd_state_);
        SavePrdStateToDiskLocked();

        std::string pid = req_json.value("productID", "dls7_3_credits_iap");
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
                    snap.club_name = prf["DrT"].value("TNL", "DLS27 FC");
                    if (prf["DrT"].contains("Man") && prf["DrT"]["Man"].contains("LU") &&
                        prf["DrT"]["Man"]["LU"].is_array()) {
                        snap.squad_size = prf["DrT"]["Man"]["LU"].size();
                    }
                }
                if (prf.contains("Cur") && prf["Cur"].is_object()) {
                    snap.coins = prf["Cur"].value("Cr", kFullCoinsTarget);
                    snap.gems  = prf["Cur"].value("Gm", kFullGemsTarget);
                }
                if (prf.contains("SPa") && prf["SPa"].is_object()) {
                    snap.season_pass_premium = prf["SPa"].value("PrU", true);
                    snap.season_pass_tier    = std::clamp(prf["SPa"].value("CuT", 1), 1, 21);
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
        prd_state_["Prf"]["SPa"]["SXP"] = std::max<int32_t>(prd_state_["Prf"]["SPa"].value("SXP", 0), 8800);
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
                // `TrMPI` and `ScPl` represent active market/scout lists and must replace directly
                if (k == "TrMPI" || k == "ScPl" || !dst.contains(k) || !dst[k].is_array()) {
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
                    if (dst_arr.size() < v.size()) {
                        while (dst_arr.size() < v.size()) {
                            dst_arr.push_back(json::object());
                        }
                    }
                    for (size_t i = 0; i < v.size(); ++i) {
                        if (!v[i].is_object() || v[i].empty()) {
                            continue;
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
            prf["Car"]["Mai"].value("Ini", false)) {
            return true;
        }
        if (prf.contains("Onb") && prf["Onb"].is_object() &&
            prf["Onb"].value("PkC", false) && prf["Onb"].value("PkM", false)) {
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
            int32_t pid = slot.value("PID", -1);
            if (squad_pids.count(pid) == 0) continue;
            int32_t pfp = slot.value("PfP", 11);
            if (pfp == 0) {
                slot["PSt"] = json::array({880, 880, 880, 880, 880, 920, 650, 850, 1000, 1000});
            } else {
                slot["PSt"] = json::array({1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 250, 250});
            }
            slot["En"]  = 1000;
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
        int64_t cr = prf["Cur"].value("Cr", 0LL);
        int64_t gm = prf["Cur"].value("Gm", 0LL);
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
        int32_t cur_pla = gms0.value("Pla", 0);
        int32_t cur_win = gms0.value("Win", 0);
        int32_t cur_los = std::max<int32_t>(0, gms0.value("Los", 0));
        if (cur_win < kUnlockedCareerMatchesFloor) {
            cur_win = kUnlockedCareerMatchesFloor;
            gms0["Win"] = cur_win;
        }
        const int32_t min_pla = std::max<int32_t>(kUnlockedCareerMatchesFloor, cur_win + cur_los);
        if (cur_pla < min_pla) {
            gms0["Pla"] = min_pla;
        }
    }

    int32_t ResolveLatestConfigSeasonIdLocked(int32_t fallback_sid = 225) const {
        if (cached_sp_latest_sid_ > 0) {
            return cached_sp_latest_sid_;
        }
        return (fallback_sid > 0) ? fallback_sid : 225;
    }

    // Parses cached `Config` (`b&z`) once to cache active Season Pass `SID` (`t4fwd3de`)
    // and any tier special-player PID (`l3mvbdjt`) rewards across seasons.
    void ParseSeasonPassMetadataFromCachedConfigLocked() {
        if (!has_cached_config_) return;
        json cfg_inner;
        if (!TryDecodeBzPayload(cached_config_block_, cfg_inner)) return;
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
        if (last_s.is_object() && last_s.value("t4fwd3de", 0) > 0) {
            cached_sp_latest_sid_ = last_s.value("t4fwd3de", 225);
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
                if (!s.is_object() || s.value("t4fwd3de", -1) != sid) continue;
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

        int32_t cur_sid = spa.value("SID", 0);
        if (cur_sid <= 0) {
            cur_sid = ResolveLatestConfigSeasonIdLocked(225);
        }
        spa["SID"] = cur_sid;
        spa["Unl"] = true;
        spa["PrU"] = true;
        spa["BoU"] = true;

        int32_t cut = std::clamp(spa.value("CuT", 1), 1, 21);
        spa["CuT"] = cut;
        spa["SXP"] = std::max<int32_t>(spa.value("SXP", 0), (cut - 1) * 400);
        if (!spa.contains("PTW") || !spa["PTW"].is_boolean()) spa["PTW"] = false;
        if (!spa.contains("PoT") || !spa["PoT"].is_number_integer()) spa["PoT"] = 0;
        spa["StP"] = std::clamp(spa.value("StP", 0), 0, 21);
        spa["PrP"] = std::clamp(spa.value("PrP", 0), 0, 21);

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

    static json BuildPrPlEntryFromCatalog(const AuthenticPlayerEntry& star, bool signed_to_club) {
        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        json pst = json::array();
        for (int k = 0; k < 10; ++k) pst.push_back(star.pst[k]);

        json entry = {
            {"PID", star.pid},
            {"IRa", star.ira},
            {"IRAd", star.irad},
            {"PSt", std::move(pst)},
            {"PfP", star.pfp},
            {"ShN", star.shn},
            {"Bts", star.bts},
            {"En", 1000},
            {"RSe", static_cast<int32_t>((star.pid * 2654435761u) & 0x7fffffffu)}
        };
        if (signed_to_club) {
            entry["Sig"]  = true;
            entry["AqT"]  = now_sec;
            entry["AqDB"] = 270100;
            entry["PPt"]  = json::array({4, 1});
        }
        return entry;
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
        if (prd_state_.contains("Prf") && prd_state_["Prf"].contains("DrT") &&
            prd_state_["Prf"]["DrT"].contains("Man") && prd_state_["Prf"]["DrT"]["Man"].contains("LU") &&
            prd_state_["Prf"]["DrT"]["Man"]["LU"].is_array()) {
            for (const auto& v : prd_state_["Prf"]["DrT"]["Man"]["LU"]) {
                if (v.is_number_integer()) s.insert(v.get<int32_t>());
            }
        }
        return s;
    }

    int FindOrUpsertPrPlSlotLocked(int32_t pid, bool mark_signed) {
        auto& prpl = EnsurePrPlArrayLocked();
        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));

        for (size_t i = 0; i < prpl.size(); ++i) {
            if (prpl[i].is_object() && prpl[i].value("PID", -1) == pid) {
                if (mark_signed) {
                    prpl[i]["Sig"]  = true;
                    prpl[i]["AqT"]  = now_sec;
                    prpl[i]["AqDB"] = 270100;
                    prpl[i]["En"]   = 1000;
                    prpl[i]["PPt"]  = json::array({4, 1});
                }
                return static_cast<int>(i);
            }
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

        // Preserve indices 0..15 for initial squad slots; reuse empty `{}` slots at index >= 16 if available
        for (size_t i = 16; i < prpl.size(); ++i) {
            if (!prpl[i].is_object() || prpl[i].empty()) {
                prpl[i] = std::move(entry);
                return static_cast<int>(i);
            }
        }
        prpl.push_back(std::move(entry));
        return static_cast<int>(prpl.size() - 1);
    }

    std::vector<const AuthenticPlayerEntry*> PickUnownedCatalogStarsLocked(size_t count, int32_t min_ira) {
        std::set<int32_t> excluded = GetSquadPidSetLocked();
        std::vector<const AuthenticPlayerEntry*> pool;
        pool.reserve(kAuthenticStarCatalogCount);
        for (size_t i = 0; i < kAuthenticStarCatalogCount; ++i) {
            const auto& st = kAuthenticStarCatalog[i];
            if (st.ira >= min_ira && excluded.count(st.pid) == 0) {
                pool.push_back(&st);
            }
        }
        if (pool.size() < count) {
            for (size_t i = 0; i < kAuthenticStarCatalogCount; ++i) {
                const auto& st = kAuthenticStarCatalog[i];
                if (excluded.count(st.pid) == 0) pool.push_back(&st);
            }
        }
        std::shuffle(pool.begin(), pool.end(), rng_);
        if (pool.size() > count) pool.resize(count);
        return pool;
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
        if (!force_refresh && trmpi.size() >= 6) return;

        const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
        json next_market = json::array();
        std::set<int32_t> used_pids = GetSquadPidSetLocked();

        // Keep locked market players (`"Lkd": true`)
        for (const auto& item : trmpi) {
            if (item.is_object() && item.value("Lkd", false) && item.contains("PID")) {
                int32_t lpid = item.value("PID", -1);
                if (lpid > 0 && used_pids.count(lpid) == 0) {
                    next_market.push_back(item);
                    used_pids.insert(lpid);
                }
            }
        }

        auto picks = PickUnownedCatalogStarsLocked(12, 8150);
        for (const auto* st : picks) {
            if (next_market.size() >= 9) break;
            if (used_pids.count(st->pid) > 0) continue;
            used_pids.insert(st->pid);
            FindOrUpsertPrPlSlotLocked(st->pid, false);
            next_market.push_back({
                {"PID", st->pid},
                {"RTi", now_sec}
            });
        }
        trmpi = std::move(next_market);
        prf["TrMP"]["RTi"] = now_sec;
    }

    void RegisterPlayerInSquadTrackingLocked(int32_t pid) {
        auto& prf = prd_state_["Prf"];
        if (!prf["DrT"].contains("Man") || !prf["DrT"]["Man"].is_object()) {
            prf["DrT"]["Man"] = {{"LU", json::array()}, {"Ro", json::array({pid, pid, pid, pid, pid})}};
        }
        auto& lu = prf["DrT"]["Man"]["LU"];
        if (!lu.is_array()) lu = json::array();
        bool in_lu = false;
        for (const auto& v : lu) {
            if (v.is_number_integer() && v.get<int32_t>() == pid) {
                in_lu = true;
                break;
            }
        }
        if (!in_lu && lu.size() < 64) {
            lu.push_back(pid);
        }

        // Register in DSPls.DSPl and Career all-time/tournament PSt arrays if not present
        if (!prf.contains("DSPls") || !prf["DSPls"].is_object() || !prf["DSPls"].contains("DSPl") ||
            !prf["DSPls"]["DSPl"].is_array()) {
            prf["DSPls"] = {{"DSPl", json::array()}};
        }
        auto& dspl = prf["DSPls"]["DSPl"];
        bool in_dspl = false;
        for (const auto& x : dspl) {
            if (x.is_object() && x.value("PID", -1) == pid) { in_dspl = true; break; }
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
                    if (x.is_object() && x.value("PID", -1) == pid) { found = true; break; }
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
                            if (x.is_object() && x.value("PID", -1) == pid) { found = true; break; }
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
            car["TIn"]["Tou"][0]["Tab"].value("NT", 0) >= 2;

        // Build current 16-player squad `PSt` tracking array for `Tou[*].Sta.PSt` and `ATS.OvS.PSt`
        json squad_pst = json::array();
        if (prf.contains("DrT") && prf["DrT"].is_object() &&
            prf["DrT"].contains("Man") && prf["DrT"]["Man"].is_object() &&
            prf["DrT"]["Man"].contains("LU") && prf["DrT"]["Man"]["LU"].is_array()) {
            for (const auto& v : prf["DrT"]["Man"]["LU"]) {
                if (v.is_number_integer() && v.get<int32_t>() > 0) {
                    squad_pst.push_back({{"PID", v.get<int32_t>()}});
                }
            }
        }

        if (has_valid_tournaments) {
            car["Mai"]["Ini"] = true;
            if (car["Mai"].value("Msk", 0) == 0 && car["Mai"].value("Sea", 0) == 0) {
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
        const int32_t cap_pid = values.value("PID", 18169);
        const int32_t mgs     = values.value("MgS", 1);
        const int32_t hsu     = values.value("HSU", -1);
        const int32_t mfh     = values.value("MFH", -1);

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
            cap_pfp = prpl[static_cast<size_t>(cap_slot)].value("PfP", 11);
        }

        // 2. Place captain into `DrT.Man.LU` while keeping initial squad at 16 players (matching official `TC3 R0->R1`)
        if (!drt.contains("Man") || !drt["Man"].is_object()) {
            drt["Man"] = {{"LU", json::array()}, {"Ro", json::array()}};
        }
        auto& lu = drt["Man"]["LU"];
        if (!lu.is_array()) lu = json::array();

        bool cap_in_lu = false;
        for (const auto& v : lu) {
            if (v.is_number_integer() && v.get<int32_t>() == cap_pid) {
                cap_in_lu = true;
                break;
            }
        }
        if (!cap_in_lu) {
            if (lu.size() >= 16) {
                // Replace second GK slot if captain is GK (`PfP == 0`), otherwise replace outfield slot `9`
                size_t replace_idx = 9;
                if (cap_pfp == 0) {
                    for (size_t i = lu.size(); i > 0; --i) {
                        int32_t cand_pid = lu[i - 1].is_number_integer() ? lu[i - 1].get<int32_t>() : -1;
                        bool is_gk = false;
                        for (const auto& sl : prpl) {
                            if (sl.is_object() && sl.value("PID", -1) == cand_pid && sl.value("PfP", 11) == 0) {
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
                lu[replace_idx] = cap_pid;
            } else {
                lu.push_back(cap_pid);
            }
        }
        drt["Man"]["Ro"] = json::array({cap_pid, cap_pid, cap_pid, cap_pid, cap_pid});

        // 3. Clear `"Sig": true` on unselected `NEWUSER` captain candidates and sync `DSPls.DSPl` to active 16-man `LU`
        std::set<int32_t> active_squad = GetSquadPidSetLocked();
        for (auto& sl : prpl) {
            if (!sl.is_object() || !sl.contains("PID")) continue;
            int32_t pid = sl.value("PID", -1);
            sl["Sig"] = (active_squad.count(pid) > 0);
        }
        json dspl = json::array();
        for (const auto& v : lu) {
            if (v.is_number_integer() && v.get<int32_t>() > 0) {
                dspl.push_back({{"PID", v.get<int32_t>()}});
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
        int32_t pid     = values.value("PID", 0);
        int32_t cost_cr = values.value("Cr", values.value("Cos", 0));
        int32_t cost_gm = values.value("Gm", 0);
        int32_t pl_lo   = values.value("PlLo", 0);
        bool sp_p       = values.value("SpP", false);

        if (tx_type == "BUYDEVELOPEDPLAYER" && pid <= 0) {
            int32_t dps = values.value("DPS", 0);
            if (prd_state_["Prf"].contains("DvPl") && prd_state_["Prf"]["DvPl"].contains("DPl") &&
                prd_state_["Prf"]["DvPl"]["DPl"].is_array()) {
                const auto& dpl = prd_state_["Prf"]["DvPl"]["DPl"];
                if (dps >= 0 && static_cast<size_t>(dps) < dpl.size() && dpl[static_cast<size_t>(dps)].is_object()) {
                    pid = dpl[static_cast<size_t>(dps)].value("PID", 0);
                }
            }
        }
        if (pid <= 0) {
            auto picks = PickUnownedCatalogStarsLocked(1, 8400);
            pid = picks.empty() ? 14756 : picks[0]->pid;
        }

        FindOrUpsertPrPlSlotLocked(pid, true);
        RegisterPlayerInSquadTrackingLocked(pid);

        // Remove bought player from TrMPI / ScPl and backfill market with a fresh star
        if (prd_state_["Prf"].contains("TrMP") && prd_state_["Prf"]["TrMP"].contains("TrMPI") &&
            prd_state_["Prf"]["TrMP"]["TrMPI"].is_array()) {
            auto& trmpi = prd_state_["Prf"]["TrMP"]["TrMPI"];
            json filtered = json::array();
            for (const auto& item : trmpi) {
                if (item.is_object() && item.value("PID", -1) != pid) {
                    filtered.push_back(item);
                }
            }
            trmpi = std::move(filtered);
            if (trmpi.size() < 9) {
                auto replacement = PickUnownedCatalogStarsLocked(4, 8250);
                const int64_t now_sec = static_cast<int64_t>(std::time(nullptr));
                for (const auto* st : replacement) {
                    if (trmpi.size() >= 9) break;
                    bool already_in_mkt = false;
                    for (const auto& m : trmpi) {
                        if (m.value("PID", -1) == st->pid) { already_in_mkt = true; break; }
                    }
                    if (!already_in_mkt) {
                        FindOrUpsertPrPlSlotLocked(st->pid, false);
                        trmpi.push_back({{"PID", st->pid}, {"RTi", now_sec}});
                    }
                }
            }
        }

        if (prd_state_["Prf"].contains("ScPl") && prd_state_["Prf"]["ScPl"].is_array()) {
            auto& scpl = prd_state_["Prf"]["ScPl"];
            json next_sc = json::array();
            for (const auto& s : scpl) {
                if (s.is_object() && s.value("PID", -1) != pid) next_sc.push_back(s);
            }
            scpl = std::move(next_sc);
            prd_delta["Prf"]["ScPl"] = prd_state_["Prf"]["ScPl"];
        }

        prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
        prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
        prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];
        prd_delta["Prf"]["TrMP"]       = prd_state_["Prf"]["TrMP"];

        extra = {
            {"CNw", 1},
            {"PlayerID", pid},
            {"TeamID", 1},
            {"SecretPlayer", false},
            {"PercentDiscount", 0},
            {"PlayerCostCoins", cost_cr},
            {"PlayerCostGems", cost_gm},
            {"ScoutedPlayer", (pl_lo == 2)},
            {"SpP", sp_p ? 1 : 0},
            {"BiggestSigning", cost_cr}
        };
    }

    void HandleSellPlayerLocked(const json& values, json& prd_delta, json& extra) {
        int32_t pid  = values.value("PID", -1);
        int32_t co_t = values.value("CoT", 1);
        int32_t co_l = values.value("CoL", 2);

        if (pid > 0 && prd_state_["Prf"]["DrT"].contains("Man") &&
            prd_state_["Prf"]["DrT"]["Man"].contains("LU") &&
            prd_state_["Prf"]["DrT"]["Man"]["LU"].is_array()) {
            auto& lu = prd_state_["Prf"]["DrT"]["Man"]["LU"];
            if (lu.size() > 16) {
                json next_lu = json::array();
                for (const auto& v : lu) {
                    if (v.is_number_integer() && v.get<int32_t>() == pid) continue;
                    next_lu.push_back(v);
                }
                lu = std::move(next_lu);
            }
        }
        auto& prpl = EnsurePrPlArrayLocked();
        for (auto& slot : prpl) {
            if (slot.is_object() && slot.value("PID", -1) == pid) {
                slot["Sig"] = false;
                break;
            }
        }

        prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
        prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];

        extra = {
            {"ReleasePlayerID", pid},
            {"Reward", 1},
            {"RewardType", co_t},
            {"RewardLevel", co_l}
        };
    }

    // Verified from 0x1004766e0 & 0x100719bb0:
    //   CoT: 0 = Goalkeeping (PSt[8..9]), 1 = Technical (PSt[4..7]), 2 = Fitness (PSt[0..3]), 3 = Classic
    void HandlePermanentBoostLocked(const std::string& tx_type,
                                    const json& values,
                                    json& prd_delta,
                                    json& extra) {
        const int32_t np         = std::clamp(values.value("NP", 1), 1, 4);
        const int32_t target_pid = values.value("PID", -1);
        const int32_t co_t       = values.value("CoT", (tx_type == "USE_CLASSIC_COACH") ? 3 : 1);
        const int32_t lev        = std::clamp(values.value("Lev", values.value("CoL", 2)), 0, 2);
        const int32_t base_inc   = (lev == 0) ? 15 : ((lev == 1) ? 25 : 40);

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
            int32_t pid = prpl[i].value("PID", -1);
            if (target_pid > 0) {
                if (pid == target_pid) {
                    candidate_slots.push_back(i);
                    break;
                }
                continue;
            }
            if (squad_set.count(pid) == 0) continue;
            int32_t pfp = prpl[i].value("PfP", 11);
            if (co_t == 0 && pfp != 0) continue;
            if ((co_t == 1 || co_t == 2) && pfp == 0) continue;

            bool has_room = false;
            for (int idx : stat_indices) {
                if (prpl[i]["PSt"][static_cast<size_t>(idx)].get<int32_t>() < 1000) {
                    has_room = true;
                    break;
                }
            }
            if (has_room) candidate_slots.push_back(i);
        }

        if (candidate_slots.empty()) {
            for (size_t i = 0; i < prpl.size(); ++i) {
                if (prpl[i].is_object() && squad_set.count(prpl[i].value("PID", -1)) > 0 &&
                    prpl[i].contains("PSt") && prpl[i]["PSt"].is_array() && prpl[i]["PSt"].size() >= 10) {
                    candidate_slots.push_back(i);
                }
            }
        }

        std::shuffle(candidate_slots.begin(), candidate_slots.end(), rng_);
        if (candidate_slots.size() > static_cast<size_t>(np)) {
            candidate_slots.resize(static_cast<size_t>(np));
        }

        json boosted_pids = json::array();
        for (size_t slot_idx : candidate_slots) {
            auto& pst = prpl[slot_idx]["PSt"];
            int stats_to_hit = (lev == 2) ? 3 : 2;
            std::vector<int> pool = stat_indices;
            std::shuffle(pool.begin(), pool.end(), rng_);
            int hit = 0;
            for (int sidx : pool) {
                int32_t cur = pst[static_cast<size_t>(sidx)].get<int32_t>();
                if (cur < 1000) {
                    pst[static_cast<size_t>(sidx)] = std::min<int32_t>(1000, cur + base_inc);
                    if (++hit >= stats_to_hit) break;
                }
            }
            boosted_pids.push_back(prpl[slot_idx].value("PID", 0));
        }

        prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];
        extra = {
            {"NumPlayers", static_cast<int32_t>(boosted_pids.size())},
            {"PlayerIDs", boosted_pids},
            {"Breakthrough", (lev >= 1)},
            {"CoachLevel", lev}
        };
    }

    // Verified from 0x100719a3c..0x100719bf8 (`sub w8, w8, #7; cmp w8, #1`):
    //   `8: FORMBOOST` shares the `0x100719bac` block with `7: PERMANENTBOOST` and dereferences
    //   `Extra.NumPlayers` (int32), `Extra.PlayerIDs` (int32[]), and `Extra.Breakthrough` (bool)
    //   WITHOUT null checks! All three MUST be present alongside `PlayerID`, `BoostCost`, `BoostLevel`, `BoostMatches`.
    void HandleFormBoostLocked(const json& values, json& prd_delta, json& extra) {
        int32_t pid = values.value("PID", -1);
        int32_t lev = std::clamp(values.value("Lev", 2), 0, 2);
        int32_t nga = std::max(1, values.value("NGa", 3));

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
            slot["En"]   = 1000;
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
            int32_t cur_tier  = std::clamp(spa.value("CuT", 1), 1, 21);
            int32_t next_tier = std::min<int32_t>(21, cur_tier + 1);
            spa["CuT"] = next_tier;
            spa["PoT"] = 0;
            spa["PTW"] = (next_tier >= 21);
            spa["SXP"] = std::max<int32_t>(spa.value("SXP", 0), next_tier * 400);
        } else if (tx_type == "SEASONPASS_COLLECTPRIZE") {
            const bool is_prem = values.value("Pr", false);
            const bool sprp    = values.value("SPrP", false);
            const int32_t sid  = spa.value("SID", 225);
            int32_t reward_pid = 0;

            if (is_prem) {
                int32_t idx = std::clamp(spa.value("PrP", 0), 0, 20);
                if (spa["SPC"].is_array() && static_cast<size_t>(idx) < spa["SPC"].size()) {
                    spa["SPC"][static_cast<size_t>(idx)] = sprp;
                }
                reward_pid = ResolveSeasonPassTierPlayerRewardLocked(sid, true, idx, sprp);
                spa["PrP"] = std::min<int32_t>(21, idx + 1);
            } else {
                int32_t idx = std::clamp(spa.value("StP", 0), 0, 20);
                reward_pid = ResolveSeasonPassTierPlayerRewardLocked(sid, false, idx, false);
                spa["StP"] = std::min<int32_t>(21, idx + 1);
            }

            if (reward_pid > 0) {
                FindOrUpsertPrPlSlotLocked(reward_pid, true);
                RegisterPlayerInSquadTrackingLocked(reward_pid);
                prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
                prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
                prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];
                extra["SecretPlayerInfo"]      = json::array({{{"PID", reward_pid}, {"TID", 1}}});
                extra["CNw"]                   = 1;
            }
        } else if (tx_type == "SEASONPASS_COLLECTBANK") {
            spa["PBC"] = true;
            prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
                prd_state_["Prf"]["Cur"].value("Cr", kFullCoinsTarget) + 100000LL, kFullCoinsTarget);
            prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
                prd_state_["Prf"]["Cur"].value("Gm", kFullGemsTarget) + 500LL, kFullGemsTarget);
        } else if (tx_type == "SEASONPASS_STARTSEASON") {
            spa["SID"] = ResolveLatestConfigSeasonIdLocked(spa.value("SID", 225));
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
            int32_t sid = spa.value("SID", 225);
            int32_t sxp = spa.value("SXP", 8400);
            extra = {
                {"CollectBank", true},
                {"XP", sxp},
                {"Gems", 250},
                {"Coins", 50000},
                {"SeasonID", sid}
            };
            if (values.value("St", false)) {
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

    // Verified from CASE 63 `DAILYOBJECTIVESCOLLECTREWARDS` @ 0x10071e904..0x10071eae8:
    //   Client dereferences `Extra.{Reward, RewardType, RewardLevel, Reward2, RewardType2, RewardLevel2}`
    //   without null checks!
    void HandleDailyObjectivesCollectLocked(const json& values, json& prd_delta, json& extra) {
        EnsureSeasonPassActivatedLocked(prd_state_);
        auto& spa = prd_state_["Prf"]["SPa"];
        int32_t cur_tier = std::clamp(spa.value("CuT", 1), 1, 21);
        int32_t next_sxp = spa.value("SXP", 0) + 200;
        spa["SXP"] = next_sxp;
        if (cur_tier < 21 && next_sxp >= cur_tier * 400) {
            spa["CuT"] = std::min<int32_t>(21, cur_tier + 1);
            spa["PoT"] = 0;
        }
        prd_delta["Prf"]["SPa"] = spa;

        extra = {
            {"Reward", values.value("Rew", 50)},
            {"RewardType", values.value("RTy", 0)},
            {"RewardLevel", values.value("RLe", 0)},
            {"Reward2", values.value("Re2", 0)},
            {"RewardType2", values.value("RT2", 0)},
            {"RewardLevel2", values.value("RL2", 0)}
        };
    }

    void HandleAgentOrScoutLocked(const std::string& tx_type,
                                  const json& values,
                                  json& prd_delta,
                                  json& extra) {
        bool is_agent = values.value("Age", false) ||
                        values.value("SAg", false) ||
                        (tx_type == "USE_DREAM_STAR_AGENT") ||
                        (tx_type == "USE_DYNAMIC_AGENT");
        int32_t lev = std::clamp(values.value("Lev", 2), 0, 2);
        int32_t min_ira = (lev >= 2) ? 8350 : ((lev == 1) ? 7900 : 7500);

        if (is_agent) {
            auto picks = PickUnownedCatalogStarsLocked(1, min_ira);
            int32_t picked_pid = picks.empty() ? 14756 : picks[0]->pid;
            FindOrUpsertPrPlSlotLocked(picked_pid, true);
            RegisterPlayerInSquadTrackingLocked(picked_pid);

            prd_delta["Prf"]["DrT"]["Man"] = prd_state_["Prf"]["DrT"]["Man"];
            prd_delta["Prf"]["PrPs"]       = prd_state_["Prf"]["PrPs"];
            prd_delta["Prf"]["DSPls"]      = prd_state_["Prf"]["DSPls"];

            extra = {
                {"Agent", true},
                {"NumPlayers", 1},
                {"PlayerIDs", json::array({picked_pid})},
                {"TeamIDs", json::array({1})},
                {"CNw", 1},
                {"PityApplied", false}
            };
        } else {
            int32_t num_scout = std::clamp(values.value("NP", 2), 1, 3);
            int32_t num_games = std::max(3, values.value("NGa", 5));
            auto picks = PickUnownedCatalogStarsLocked(static_cast<size_t>(num_scout), min_ira);

            json sc_arr   = json::array();
            json pids_arr = json::array();
            json tids_arr = json::array();
            int32_t tid_seq = 1;
            for (const auto* st : picks) {
                FindOrUpsertPrPlSlotLocked(st->pid, false);
                sc_arr.push_back({
                    {"PID", st->pid},
                    {"TID", tid_seq},
                    {"NGa", num_games},
                    {"PDi", (lev == 2) ? 20 : 10}
                });
                pids_arr.push_back(st->pid);
                tids_arr.push_back(tid_seq++);
            }
            prd_state_["Prf"]["ScPl"] = sc_arr;
            prd_delta["Prf"]["ScPl"]  = sc_arr;
            prd_delta["Prf"]["PrPs"]  = prd_state_["Prf"]["PrPs"];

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
        int32_t pid = values.value("PID", -1);
        int32_t ind = values.value("Ind", -1);
        if (prd_state_["Prf"].contains("TrMP") && prd_state_["Prf"]["TrMP"].contains("TrMPI") &&
            prd_state_["Prf"]["TrMP"]["TrMPI"].is_array()) {
            auto& trmpi = prd_state_["Prf"]["TrMP"]["TrMPI"];
            for (size_t i = 0; i < trmpi.size(); ++i) {
                if (trmpi[i].is_object() &&
                    (trmpi[i].value("PID", -2) == pid || static_cast<int32_t>(i) == ind)) {
                    trmpi[i]["Lkd"] = !trmpi[i].value("Lkd", false);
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
            slot["En"]  = 1000;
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

        if (values.contains("FCIndex") && values["FCIndex"].is_number_integer()) {
            const int32_t fc_idx = values.value("FCIndex", -1);
            if (fc_idx >= 0 && fc_idx < 6) {
                const int32_t max_fac_lvl = (fc_idx == 2) ? 10 : 5;
                const int32_t cur_lvl = sta["Fac"][static_cast<size_t>(fc_idx)].is_number_integer()
                                            ? sta["Fac"][static_cast<size_t>(fc_idx)].get<int32_t>()
                                            : 0;
                const int32_t req_lvl = values.value("FCLevel", cur_lvl);
                const int32_t next_lvl = std::clamp(std::max(cur_lvl, req_lvl) + 1, 1, max_fac_lvl);
                sta["Fac"][static_cast<size_t>(fc_idx)] = next_lvl;

                if (fc_idx == 0) {
                    uint32_t cur_frm = sta.contains("Frm") && sta["Frm"].is_number_integer()
                                           ? static_cast<uint32_t>(sta["Frm"].get<int64_t>() & 0xFFFFFFFFLL)
                                           : 134217729u;
                    if (values.contains("FCFormationGroup") && values["FCFormationGroup"].is_number_integer()) {
                        int32_t fg = values.value("FCFormationGroup", -1);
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
        } else if (values.contains("FCFormationGroup") && values["FCFormationGroup"].is_number_integer()) {
            int32_t fg = values.value("FCFormationGroup", -1);
            if (fg >= 0 && fg < 5) {
                uint32_t cur_frm = sta.contains("Frm") && sta["Frm"].is_number_integer()
                                       ? static_cast<uint32_t>(sta["Frm"].get<int64_t>() & 0xFFFFFFFFLL)
                                       : 134217729u;
                sta["Frm"] = cur_frm | FormationGroupBitmask(fg);
            }
        }

        if (values.contains("PTIndex") && values["PTIndex"].is_number_integer()) {
            const int32_t pt_idx = values.value("PTIndex", 0);
            if (pt_idx >= 0) {
                sta["PtP"] = pt_idx;
            }
        }

        for (int i = 0; i < 10; ++i) {
            std::string sc_key = "SC" + std::to_string(i);
            if (values.contains(sc_key) && values[sc_key].is_number_integer()) {
                if (!sta.contains("ScM") || !sta["ScM"].is_array() || sta["ScM"].size() < 10) {
                    json scm = json::array({78, 8, 106, 10, 104, 8, 106, 10, -1, -1});
                    if (sta.contains("ScM") && sta["ScM"].is_array()) {
                        for (size_t k = 0; k < std::min<size_t>(10, sta["ScM"].size()); ++k) {
                            scm[k] = sta["ScM"][k];
                        }
                    }
                    sta["ScM"] = std::move(scm);
                }
                const int32_t sc_val = values[sc_key].get<int32_t>();
                sta["ScM"][static_cast<size_t>(i)] = sc_val;
                if (i < 8 && sc_val >= 0) {
                    SetDynamicBitmaskArrayBit(sta["UScB"], sc_val);
                }
            }
        }

        if (values.contains("USui") && values["USui"].is_number_integer()) {
            const int32_t usui = values["USui"].get<int32_t>();
            extra["USu"] = usui;
            if (usui >= 0) {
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
        int32_t hid = values.value("HID", 35);
        int32_t aid = values.value("AID", 258);
        int32_t hsc = std::max(0, values.value("HSc", 2));
        int32_t asc = std::max(0, values.value("ASc", 0));

        auto& car = prd_state_["Prf"]["Car"];
        int32_t active_tid = 7;
        if (car.contains("Mai") && car["Mai"].contains("NFx") && car["Mai"]["NFx"].is_object()) {
            active_tid = car["Mai"]["NFx"].value("TID", 7);
            hid = car["Mai"]["NFx"].value("HID", hid);
            aid = car["Mai"]["NFx"].value("AID", aid);
        }

        int32_t mat_done = car["Mai"].value("Mat", 0) + 1;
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
                if (car["TIn"]["Tou"][i].is_object() && car["TIn"]["Tou"][i].value("Lea", false)) {
                    league_idx = i;
                    break;
                }
            }
            auto& league = car["TIn"]["Tou"][league_idx];
            const int32_t league_tid = league.value("TID", active_tid);
            const int32_t nro        = std::max(1, league.value("NRo", 15));
            auto& sta_arr            = league["Tab"]["Sta"];
            const int32_t nt         = std::clamp(league["Tab"].value("NT", 16), 2, 16);
            settled_league_tid       = league_tid;
            settled_nt               = nt;

            // `Fix` indices reference `SIn.Tea[0..nt-1]` (Seed Info team table), NOT `Tab.Sta`!
            auto resolve_seed_tid = [&](int32_t seed_idx) -> int32_t {
                if (seed_idx < 0 || seed_idx >= nt) return -1;
                if (league.contains("SIn") && league["SIn"].is_object() &&
                    league["SIn"].contains("Tea") && league["SIn"]["Tea"].is_array() &&
                    static_cast<size_t>(seed_idx) < league["SIn"]["Tea"].size()) {
                    int32_t t = league["SIn"]["Tea"][static_cast<size_t>(seed_idx)].get<int32_t>();
                    if (t > 0) return t;
                }
                if (static_cast<size_t>(seed_idx) < sta_arr.size() &&
                    sta_arr[static_cast<size_t>(seed_idx)].is_object()) {
                    return sta_arr[static_cast<size_t>(seed_idx)].value("TID", -1);
                }
                return -1;
            };

            auto update_team_row = [&](int32_t team_id, int32_t gf, int32_t ga) {
                for (int32_t i = 0; i < nt && static_cast<size_t>(i) < sta_arr.size(); ++i) {
                    auto& row = sta_arr[static_cast<size_t>(i)];
                    if (row.is_object() && row.value("TID", -999) == team_id) {
                        row["Pla"] = row.value("Pla", 0) + 1;
                        if (gf > ga) row["Win"] = row.value("Win", 0) + 1;
                        else if (gf < ga) row["Los"] = row.value("Los", 0) + 1;
                        row["GoF"] = row.value("GoF", 0) + gf;
                        row["GoA"] = row.value("GoA", 0) + ga;
                        break;
                    }
                }
            };

            // Determine current round from `league["Rou"]` or user's team (`258`) played count
            const int32_t user_team_id = 258;
            int32_t cur_round = league.value("Rou", -1);
            if (cur_round < 0) {
                cur_round = 0;
                for (int32_t i = 0; i < nt && static_cast<size_t>(i) < sta_arr.size(); ++i) {
                    if (sta_arr[static_cast<size_t>(i)].value("TID", -1) == user_team_id) {
                        cur_round = sta_arr[static_cast<size_t>(i)].value("Pla", 0);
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
                    int32_t idx_h = fix[round_base + m].get<int32_t>();
                    int32_t idx_a = fix[round_base + m + 1].get<int32_t>();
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
                        ai_h = league["CRo"]["Sco"][m].get<int32_t>();
                        ai_a = league["CRo"]["Sco"][m + 1].get<int32_t>();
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
                        int32_t pla = r.value("Pla", 0);
                        int32_t win = r.value("Win", 0);
                        int32_t los = r.value("Los", 0);
                        int32_t drw = std::max(0, pla - win - los);
                        return win * 3 + drw;
                    };
                    int32_t pa = pts_of(a), pb = pts_of(b);
                    if (pa != pb) return pa > pb;
                    int32_t gda = a.value("GoF", 0) - a.value("GoA", 0);
                    int32_t gdb = b.value("GoF", 0) - b.value("GoA", 0);
                    if (gda != gdb) return gda > gdb;
                    return a.value("GoF", 0) > b.value("GoF", 0);
                });
                for (size_t i = 0; i < active_rows.size(); ++i) {
                    tbl_tids.push_back(active_rows[i].value("TID", 0));
                    tbl_pla.push_back(active_rows[i].value("Pla", 0));
                    tbl_win.push_back(active_rows[i].value("Win", 0));
                    tbl_los.push_back(active_rows[i].value("Los", 0));
                    tbl_gof.push_back(active_rows[i].value("GoF", 0));
                    tbl_goa.push_back(active_rows[i].value("GoA", 0));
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
                        int32_t idx_h = fix[next_base + m].get<int32_t>();
                        int32_t idx_a = fix[next_base + m + 1].get<int32_t>();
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
            int32_t old_cut = std::clamp(spa.value("CuT", 1), 1, 21);
            int32_t new_cut = std::min<int32_t>(21, old_cut + 1);
            spa["CuT"] = new_cut;
            spa["SXP"] = std::max<int32_t>(spa.value("SXP", 0) + 400, new_cut * 400);
            spa["PoT"] = 0;
        }

        // Refresh transfer market after every match with fresh top stars
        EnsureStarMarketPopulatedLocked(true);

        prd_delta["Prf"]["Car"]  = car;
        prd_delta["Prf"]["SPa"]  = prd_state_["Prf"]["SPa"];
        prd_delta["Prf"]["TrMP"] = prd_state_["Prf"]["TrMP"];
        prd_delta["Prf"]["PrPs"] = prd_state_["Prf"]["PrPs"];

        const int32_t user_league_in_tree =
            (car.contains("Mai") && car["Mai"].is_object()) ? car["Mai"].value("Msk", 21) : 21;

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
        int32_t sea = car["Mai"].value("Sea", 0) + 1;
        int32_t msk = car["Mai"].value("Msk", 21);
        if (msk > 0) --msk; // Promote up the division pyramid!
        car["Mai"]["Sea"] = sea;
        car["Mai"]["Msk"] = msk;
        car["Mai"]["MsC"] = msk;
        car["Mai"]["Rou"] = 0;

        if (car.contains("TIn") && car["TIn"].contains("Tou") && car["TIn"]["Tou"].is_array() &&
            !car["TIn"]["Tou"].empty()) {
            size_t league_idx = 0;
            for (size_t i = 0; i < car["TIn"]["Tou"].size(); ++i) {
                if (car["TIn"]["Tou"][i].is_object() && car["TIn"]["Tou"][i].value("Lea", false)) {
                    league_idx = i;
                    break;
                }
            }
            auto& league = car["TIn"]["Tou"][league_idx];
            int32_t ltid = league.value("TID", 7);
            int32_t nt   = std::clamp(league["Tab"].value("NT", 16), 2, 16);
            league["Rou"] = 0;
            league["PRo"] = {{"NT", nt}, {"NG", 1}};

            auto& sta_arr = league["Tab"]["Sta"];
            int32_t fallback_opp = 35;
            for (auto& row : sta_arr) {
                if (row.is_object() && row.contains("TID")) {
                    int32_t t = row.value("TID", -1);
                    if (t != 258 && t > 0) fallback_opp = t;
                    row = {{"TID", t}};
                }
            }

            // Pick Round 0 fixture for user team 258 from `Fix[0..nt-1]` + `SIn.Tea`
            bool found_r0 = false;
            if (league.contains("Fix") && league["Fix"].is_array()) {
                const auto& fix = league["Fix"];
                for (size_t m = 0; m + 1 < static_cast<size_t>(nt) && (m + 1) < fix.size(); m += 2) {
                    int32_t ih = fix[m].get<int32_t>();
                    int32_t ia = fix[m + 1].get<int32_t>();
                    int32_t th = -1, ta = -1;
                    if (league.contains("SIn") && league["SIn"].contains("Tea") && league["SIn"]["Tea"].is_array()) {
                        if (ih >= 0 && static_cast<size_t>(ih) < league["SIn"]["Tea"].size())
                            th = league["SIn"]["Tea"][static_cast<size_t>(ih)].get<int32_t>();
                        if (ia >= 0 && static_cast<size_t>(ia) < league["SIn"]["Tea"].size())
                            ta = league["SIn"]["Tea"][static_cast<size_t>(ia)].get<int32_t>();
                    } else {
                        if (ih >= 0 && static_cast<size_t>(ih) < sta_arr.size() && sta_arr[static_cast<size_t>(ih)].is_object())
                            th = sta_arr[static_cast<size_t>(ih)].value("TID", -1);
                        if (ia >= 0 && static_cast<size_t>(ia) < sta_arr.size() && sta_arr[static_cast<size_t>(ia)].is_object())
                            ta = sta_arr[static_cast<size_t>(ia)].value("TID", -1);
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

    void HandleStoreIapLocked(const std::string& tx_type, const json& values, json& extra) {
        if (tx_type == "IAP_VERIFY" || tx_type == "BUY_PROMO_GEMS" || tx_type == "CURRENCY_CONVERT") {
            prd_state_["Prf"]["Cur"]["Cr"] = std::max<int64_t>(
                prd_state_["Prf"]["Cur"].value("Cr", kFullCoinsTarget) + 250000LL, kFullCoinsTarget);
            prd_state_["Prf"]["Cur"]["Gm"] = std::max<int64_t>(
                prd_state_["Prf"]["Cur"].value("Gm", kFullGemsTarget) + 5000LL, kFullGemsTarget);
            extra["RtR"] = true;
        }
        (void)values;
    }

    // ==================== Disk Persistence & Fallback Seed ====================

    void EnsureStateReadyLocked() {
        if (has_prd_state_ && prd_state_.is_object() && prd_state_.contains("Prf")) {
            return;
        }
        if (LoadPrdStateFromDiskLocked()) return;
        if (TryImportHostRemoteProfileDatLocked()) {
            if (IsCareerInitializedLocked()) {
                EnforceFullResourcesLocked(prd_state_);
                EnsureSeasonPassActivatedLocked(prd_state_);
                EnsureAllFeaturesUnlockedLocked(prd_state_);
                EnsureStarMarketPopulatedLocked(false);
            }
            SavePrdStateToDiskLocked();
            return;
        }
        prd_state_     = BuildFallbackBasePrD();
        has_prd_state_ = true;
        EnforceFullResourcesLocked(prd_state_);
        EnsureAllFeaturesUnlockedLocked(prd_state_);
        EnsureStarMarketPopulatedLocked(true);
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

    // Validates whether a cached `Config` block retains official iOS `AssetDelivery` onboarding keys
    // (discarding any legacy v4.3 cache that stripped `JITWaitUnveil` / `PreCaptainPopup`).
    static bool IsCachedConfigBlockClean(const json& cfg_block) {
        if (!cfg_block.is_object() || !cfg_block.contains("b&z") || !cfg_block.contains("el")) {
            return false;
        }
        json cfg_inner;
        if (!TryDecodeBzPayload(cfg_block, cfg_inner) || !cfg_inner.is_object()) {
            return false;
        }
        if (cfg_inner.contains("iOS") && cfg_inner["iOS"].is_object() &&
            cfg_inner["iOS"].contains("AssetDelivery") && cfg_inner["iOS"]["AssetDelivery"].is_object()) {
            const auto& ad = cfg_inner["iOS"]["AssetDelivery"];
            if (!ad.contains("JITWaitUnveil") && !ad.contains("PreCaptainPopup")) {
                return false;
            }
        }
        return true;
    }

    void LoadCachedConfigLocked() {
        if (config_cache_path_.empty()) return;
        std::ifstream ifs(config_cache_path_, std::ios::in | std::ios::binary);
        if (!ifs.is_open()) return;
        std::ostringstream oss;
        oss << ifs.rdbuf();
        json parsed = json::parse(oss.str(), nullptr, false);
        if (!parsed.is_discarded() && IsCachedConfigBlockClean(parsed)) {
            cached_config_block_ = std::move(parsed);
            has_cached_config_   = true;
            ParseSeasonPassMetadataFromCachedConfigLocked();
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

        json base = {
            {"UId", 1432490595},
            {"PrDBv", 270100},
            {"Tok", {{"TkS", "100669dc-b209-a2e6-b49e-33cc03d9920d"}}},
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

    mutable std::mutex mtx_;
    std::mt19937 rng_;
    std::string sandbox_dir_;
    std::string host_docs_dir_;
    std::string host_app_support_dir_;
    std::string prd_state_path_;
    std::string config_cache_path_;

    bool has_prd_state_{false};
    json prd_state_;

    bool has_cached_config_{false};
    json cached_config_block_;
    int32_t cached_sp_latest_sid_{225};
    json cached_sp_seasons_;

    bool pending_full_prd_sync_{false};
    bool pending_qa_max_squad_{false};
    bool pending_qa_star_market_{false};
    bool pending_qa_max_season_pass_{false};
    bool pending_qa_max_facilities_{false};

    uint64_t tx_counter_{0};
    std::string last_tx_type_{"NONE"};
};

} // namespace dls27
} // namespace sandbox
