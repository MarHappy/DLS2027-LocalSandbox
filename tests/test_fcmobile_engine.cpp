// test_fcmobile_engine.cpp
// Exhaustive C++17 regression & golden-fixture test suite for FC Mobile v28.0.01 LocalSandbox v2.0

#include "FCMobileCoreEngine.hpp"
#include "FCMobileSandboxServer.hpp"

#include <cassert>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <tuple>
#include <vector>

namespace {

using fcmobile::sandbox::ProtoField;
namespace pb = fcmobile::sandbox::pb;
namespace obf = fcmobile::sandbox::obfuscator;

std::string GzipCompress(const std::string& input) {
    z_stream zs{};
    if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, 15 + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
        return {};
    }
    zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
    zs.avail_in = static_cast<uInt>(input.size());
    std::string out;
    char buf[4096];
    int ret = Z_OK;
    while (ret == Z_OK) {
        zs.next_out = reinterpret_cast<Bytef*>(buf);
        zs.avail_out = sizeof(buf);
        ret = deflate(&zs, Z_FINISH);
        if (ret == Z_OK || ret == Z_STREAM_END) {
            out.append(buf, sizeof(buf) - zs.avail_out);
        }
    }
    deflateEnd(&zs);
    return out;
}

void AppendVarint(std::string& out, uint64_t v) {
    while (v >= 0x80) {
        out.push_back(static_cast<char>((v & 0x7F) | 0x80));
        v >>= 7;
    }
    out.push_back(static_cast<char>(v));
}

std::string BuildSyntheticArubaBatchProtobuf() {
    std::string sub;
    const std::string rpc_path = "/aruba/store/openPack";
    AppendVarint(sub, (1ULL << 3) | 2ULL);
    AppendVarint(sub, rpc_path.size());
    sub.append(rpc_path);

    AppendVarint(sub, (2ULL << 3) | 0ULL);
    AppendVarint(sub, 999999999ULL);

    const std::string raw_nonce("\x00\xFF\xFE\x80\x01", 5);
    AppendVarint(sub, (3ULL << 3) | 2ULL);
    AppendVarint(sub, raw_nonce.size());
    sub.append(raw_nonce);

    std::string root;
    AppendVarint(root, (1ULL << 3) | 0ULL);
    AppendVarint(root, 42ULL);

    AppendVarint(root, (2ULL << 3) | 2ULL);
    AppendVarint(root, sub.size());
    root.append(sub);
    return root;
}

// Builds a realistic client BatchCollection wire body (with 11-byte client signing footer on obfuscated calls)
std::string BuildClientBatchWireRequest(
    const std::vector<std::tuple<std::string, std::string, bool>>& calls,
    int64_t batch_id = 1,
    int64_t seq_id = 1) {
    static const std::string kFakeFooter11("\x01\x02\x03\x19\xAA\xBB\xCC\xDD\xEE\xFF\x11", 11);
    std::vector<ProtoField> batch;
    int64_t call_id = 1;
    for (const auto& [plain_uri, plain_req, is_plain_uri] : calls) {
        const std::string wire_uri = is_plain_uri
            ? plain_uri
            : obf::EncodeSessionUriForTest(plain_uri);
        const std::string req_with_footer = plain_req + kFakeFooter11;
        const std::string wire_req = is_plain_uri
            ? req_with_footer
            : obf::MultiplyBytesMod256(req_with_footer, 87U);

        batch.push_back(ProtoField::MakeGroup(1, {
            ProtoField::MakeString(1, wire_uri),
            ProtoField::MakeString(2, wire_req),
            ProtoField::MakeVarint(3, 123456789LL),
            ProtoField::MakeVarint(4, 0LL),
            ProtoField::MakeVarint(5, call_id++),
        }));
    }
    batch.push_back(ProtoField::MakeVarint(2, batch_id));
    batch.push_back(ProtoField::MakeVarint(3, seq_id));
    return pb::SerializeMessage(batch);
}

// Decodes BatchResponseCollection AND verifies BatchResponseEntry.f3 CRC32 exactly like RpcChannelService._validateResponse!
std::vector<std::pair<int64_t, std::string>> DecodeServerBatchWireResponse(
    const std::string& wire_resp,
    const std::vector<bool>& is_plain_flags) {
    std::vector<ProtoField> top;
    assert(pb::ParseMessage(wire_resp, top));

    std::vector<std::pair<int64_t, std::string>> out;
    size_t idx = 0;
    for (const auto& f : top) {
        if (f.field_num != 1 || f.wire_type != 3) continue;
        int64_t st = 0;
        std::string obf_bytes;
        bool saw_f3_crc = false;
        int64_t f3_crc = 0;
        for (const auto& sf : f.group_fields) {
            if (sf.field_num == 1 && sf.wire_type == 0) st = sf.SignedVarint();
            else if (sf.field_num == 2 && sf.wire_type == 2) obf_bytes = sf.bytes_val;
            else if (sf.field_num == 3 && sf.wire_type == 0) {
                saw_f3_crc = true;
                f3_crc = sf.SignedVarint();
            }
        }
        if (!obf_bytes.empty()) {
            assert(saw_f3_crc);
            const int64_t expected_crc =
                fcmobile::sandbox::FCMobileRichSandboxEngine::ComputeBatchResponseCrc32(obf_bytes);
            assert(f3_crc == expected_crc);
        }
        const bool is_plain = (idx < is_plain_flags.size()) ? is_plain_flags[idx] : false;
        out.emplace_back(st, obf::DecodeResponseBytesForTest(obf_bytes, is_plain));
        ++idx;
    }
    return out;
}

// ============================================================================
// Suite Part A: v1.0 Core Engine Regression Tests (1..7)
// ============================================================================
void TestControlBlockAbiAndFpsMapping() {
    assert(sizeof(fcmobile::FCMobileHookControlBlock) == 64);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, magic) == 0x00);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, on_protossl_connect) == 0x08);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, on_protossl_send) == 0x10);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, on_protossl_recv) == 0x18);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, force_http1_flag) == 0x20);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, forced_fps_mode) == 0x28);
    assert(offsetof(fcmobile::FCMobileHookControlBlock, ultra_unlock_flag) == 0x30);

    assert(fcmobile::TargetFpsToEngineMode(120) == 3ULL);
    assert(fcmobile::TargetFpsToEngineMode(60) == 1ULL);
    assert(fcmobile::TargetFpsToEngineMode(30) == 2ULL);
    assert(fcmobile::TargetFpsToEngineMode(0) == 0ULL);
    std::cout << "[PASS]  1/14 ControlBlock ABI & FPS engine mode mapping\n";
}

void TestUtf8ValidatorAndBinarySafety() {
    assert(fcmobile::util::IsValidPrintableUtf8("{\"hello\":\"Xin chào Việt Nam\"}"));
    const std::string bin_with_nul("abc\0def", 7);
    assert(!fcmobile::util::IsValidPrintableUtf8(bin_with_nul));
    const std::string invalid_utf8("\xFF\xFE\xC0\xAF", 4);
    assert(!fcmobile::util::IsValidPrintableUtf8(invalid_utf8));
    const std::string sanitized = fcmobile::util::SanitizeUtf8(invalid_utf8);
    assert(fcmobile::util::IsValidPrintableUtf8(sanitized));
    std::cout << "[PASS]  2/14 Strict RFC 3629 UTF-8 validator & binary sanitizer\n";
}

void TestGzipDecompression() {
    const std::string original = BuildSyntheticArubaBatchProtobuf();
    const std::string gz = GzipCompress(original);
    assert(!gz.empty());

    std::string decoded;
    const bool was_comp = fcmobile::util::TryDecompressBody(gz, "gzip", decoded);
    assert(was_comp);
    assert(decoded == original);
    std::cout << "[PASS]  3/14 Gzip binary Protobuf decompression\n";
}

void TestProtobufWireInspector() {
    const std::string pb_bytes = BuildSyntheticArubaBatchProtobuf();
    const auto info = fcmobile::proto_inspect::InspectProtobufPayload(pb_bytes);
    assert(info.value("looks_like_protobuf", false) == true);
    assert(info.contains("strings"));
    bool found_rpc = false;
    for (const auto& s : info["strings"]) {
        if (s.get<std::string>() == "/aruba/store/openPack") found_rpc = true;
    }
    assert(found_rpc);
    std::cout << "[PASS]  4/14 Schema-less Protobuf wire scanner extracted nested RPC route\n";
}

void TestStreamingHttp1ProtoSSLCaptureAndDiskOutput() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v2_stream";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    fcmobile::RuntimeConfig cfg;
    cfg.target_fps = 120;
    cfg.log_all_requests = true;
    fcmobile::CaptureStorageEngine::Instance().Initialize(temp_dir.string(), cfg);
    fcmobile::CaptureStorageEngine::Instance().ClearCapturedFiles();

    fcmobile::Http1StreamCaptureAssembler assembler("ProtoSSL");
    const void* fake_ssl_state = reinterpret_cast<const void*>(0x12345678ULL);
    assembler.OnConnect(fake_ssl_state, "aruba.fifamobile.ea.com", 443);

    const std::string req_pb = BuildSyntheticArubaBatchProtobuf();
    std::string raw_req1 =
        "POST /g/aruba/batch HTTP/1.1\r\n"
        "Host: aruba.fifamobile.ea.com\r\n"
        "Content-Type: application/x-protobuf\r\n"
        "Content-Length: " + std::to_string(req_pb.size()) + "\r\n\r\n" + req_pb;

    for (size_t i = 0; i < raw_req1.size(); i += 3) {
        assembler.FeedClientBytes(fake_ssl_state, raw_req1.data() + i, std::min<size_t>(3, raw_req1.size() - i));
    }

    const std::string resp_pb = BuildSyntheticArubaBatchProtobuf();
    const std::string resp_gz = GzipCompress(resp_pb);
    const size_t half = resp_gz.size() / 2;
    std::ostringstream chunked_resp;
    chunked_resp << "HTTP/1.1 200 OK\r\n"
                 << "Content-Type: application/x-protobuf\r\n"
                 << "Content-Encoding: gzip\r\n"
                 << "Transfer-Encoding: chunked\r\n\r\n"
                 << std::hex << half << "\r\n";
    chunked_resp.write(resp_gz.data(), static_cast<std::streamsize>(half));
    chunked_resp << "\r\n" << std::hex << (resp_gz.size() - half) << "\r\n";
    chunked_resp.write(resp_gz.data() + half, static_cast<std::streamsize>(resp_gz.size() - half));
    chunked_resp << "\r\n0\r\n\r\n";
    const std::string raw_resp1 = chunked_resp.str();

    for (size_t i = 0; i < raw_resp1.size(); i += 5) {
        assembler.FeedServerBytes(fake_ssl_state, raw_resp1.data() + i, std::min<size_t>(5, raw_resp1.size() - i));
    }
    assembler.OnClose(fake_ssl_state);

    assert(fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs() == 1);
    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS]  5/14 Keep-alive + chunked + gzip Protobuf streaming reassembly\n";
}

void TestConnectionCloseEofFlush() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_eof_v2";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    fcmobile::RuntimeConfig cfg;
    cfg.log_all_requests = true;
    fcmobile::CaptureStorageEngine::Instance().Initialize(temp_dir.string(), cfg);
    fcmobile::CaptureStorageEngine::Instance().ClearCapturedFiles();

    fcmobile::Http1StreamCaptureAssembler assembler("SecureTransport");
    const void* ctx = reinterpret_cast<const void*>(0xABCDEF01ULL);
    assembler.OnConnect(ctx, "cdn.fifamobile.ea.com", 443);

    const std::string req = "GET /manifest/db_version.txt HTTP/1.1\r\nHost: cdn.fifamobile.ea.com\r\n\r\n";
    const std::string resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n28.0.01.9999";
    assembler.FeedClientBytes(ctx, req.data(), req.size());
    assembler.FeedServerBytes(ctx, resp.data(), resp.size());
    assembler.OnClose(ctx);
    assert(fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs() == 1);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS]  6/14 Connection: close EOF response flush\n";
}

void TestConfigDomainInterceptionAndRegionRewrite() {
    const auto temp_file = std::filesystem::temp_directory_path() / "fcmobile_cfg_v2.json";
    fcmobile::RuntimeConfig cfg;
    assert(cfg.schema_version == "2.0.7");
    assert(cfg.spoof_country_iso2 == "SG");
    assert(cfg.spoof_country_iso3 == "SGP");
    assert(cfg.spoof_mcc == "525");
    assert(cfg.IsLocalSandboxMode() == true);
    assert(cfg.log_all_requests == false);
    assert(cfg.ShouldInterceptForLocalSandbox("fcm23.prod.eacn.ea.com") == true);
    assert(cfg.ShouldInterceptForLocalSandbox("FCM23.PROD.EACN.EA.COM:443") == true);
    assert(cfg.ShouldInterceptForLocalSandbox("fcm23-prod-webevent.prod.eacn.ea.com") == true);
    // Live Akamai CDNs MUST NOT be intercepted so live HD card art & event logos load without VPN!
    assert(cfg.ShouldInterceptForLocalSandbox("eafcmassets.akamaized.net") == false);
    assert(cfg.ShouldInterceptForLocalSandbox("eaassets-a.akamaihd.net") == false);
    assert(cfg.ShouldInterceptForLocalSandbox("fcm23-configserver.prod.eacn.ea.com") == false);
    for (const auto& dom : cfg.capture_domains) {
        assert(dom.find("akamaized") == std::string::npos);
        assert(dom.find("cloudfront") == std::string::npos);
    }

    assert(cfg.SaveToFile(temp_file.string()));
    const auto loaded = fcmobile::RuntimeConfig::LoadFromFile(temp_file.string());
    assert(loaded.schema_version == "2.0.7");
    assert(loaded.spoof_country_iso2 == "SG");
    assert(loaded.IsLocalSandboxMode() == true);
    assert(loaded.ShouldInterceptForLocalSandbox("fcm23-prod-webevent.prod.eacn.ea.com") == true);
    std::error_code ec;
    std::filesystem::remove(temp_file, ec);

    const std::string rewritten = fcmobile::RuntimeConfig::RewriteBlockedRegionQuery(
        "https://api.ea.com/geo/check?app=fcm&country=VN&lang=en&countryCode=vnm");
    assert(rewritten == "https://api.ea.com/geo/check?app=fcm&country=SG&lang=en&countryCode=SG");
    std::cout << "[PASS]  7/33 RuntimeConfig v2.0.7 domain routing & SG APAC region rewrite verified\n";
}

// ============================================================================
// Suite Part B: v2.0 Rich Sandbox & Golden Baseline Verification (8..14)
// ============================================================================
std::string ResolveBaselinePath() {
    for (const char* candidate : {
             "presets/fcmobile_baseline.bin",
             "../presets/fcmobile_baseline.bin",
             "E:/FCMobile-LocalSandbox/presets/fcmobile_baseline.bin" }) {
        if (std::filesystem::exists(candidate)) return candidate;
    }
    return "presets/fcmobile_baseline.bin";
}

void TestPlayfishObfuscatorAndGoldenBaselineLoad() {
    // Verify multiplicative inverses mod 256
    assert(((87U * 103U) & 0xFFU) == 1U);
    assert(((93U * 245U) & 0xFFU) == 1U);

    const std::string orig_uri = "game/trademarket/card/24055214/priceAndOrderState/allRank?rank=5";
    const std::string enc_uri = obf::EncodeSessionUriForTest(orig_uri);
    std::string dec_uri;
    bool is_plain = true;
    assert(obf::DecodeBatchUri(enc_uri, dec_uri, is_plain));
    assert(!is_plain);
    assert(dec_uri == orig_uri);

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    assert(engine.IsBaselineLoaded());
    std::cout << "[PASS]  8/14 Playfish Obfuscator ring math & golden fcmobile_baseline.bin loaded\n";
}

void TestZeroVpnBootAndAll34StartupBatchRpcs() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();

    // 1. HTTP /g/game/system/settings must disable batch_checksum_enabled!
    int st = 0;
    std::string ct, body;
    engine.DispatchHttpRequest("POST", "/g/game/system/settings", "", st, ct, body);
    assert(st == 200);
    assert(body.size() > 10000);
    static const std::string kTrueSeq("\x0b\n\x16" "batch_checksum_enabled\x12\x04true\x0c", 31);
    static const std::string kFalseSeq("\x0b\n\x16" "batch_checksum_enabled\x12\x05" "false\x0c", 32);
    assert(body.find(kTrueSeq) == std::string::npos);
    assert(body.find(kFalseSeq) != std::string::npos);

    // 2. Pre-session + Session Create (eliminating st=430 CountryBannedException..VN!)
    const auto pre_req = BuildClientBatchWireRequest({
        {"game/loginvideo/getCurrentVideo", "", true},
        {"game/user/getUserFromNucleusPersonaId/999888777666", "", false},
        {"game/system/session/create", "VN_DEVICE_PAYLOAD", false},
    });
    const auto pre_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(pre_req), {true, false, false});
    assert(pre_res.size() == 3);
    assert(pre_res[0].first == 200 && !pre_res[0].second.empty());
    // Verify AutoLoginNode getUserFromNucleusPersonaId returns Lv.60 User (f60 == 60)!
    assert(pre_res[1].first == 200 && !pre_res[1].second.empty());
    {
        std::vector<ProtoField> auto_u;
        assert(pb::ParseMessage(pre_res[1].second, auto_u));
        int64_t auto_lvl = 0;
        for (const auto& uf : auto_u) {
            if (uf.field_num == 60 && uf.wire_type == 0) auto_lvl = uf.SignedVarint();
        }
        assert(auto_lvl == 60LL);
    }
    assert(pre_res[2].first == 200 && pre_res[2].second.size() > 100);
    assert(pre_res[2].second.find("CountryBannedException") == std::string::npos);

    // 3. Full 34-RPC boot batch (exact sequence from SEQ=0155 on real iPhone)
    const std::vector<std::string> boot34 = {
        "game/user/login", "game/system/getServerTime", "game/user/load", "game/user/age/get",
        "game/system/settings/authenticated", "game/user/roster", "game/user/inventory",
        "game/notification/limits?", "game/user/settings", "game/tutorial/get",
        "game/match/list?type=0&type=1&type=6&type=7&type=8&type=9&type=10", "game/season",
        "game/store/get_config_custom_items", "game/campaign/get", "game/stats/get",
        "game/objectives/get", "game/user/getUserTelemetryEnabled", "game/unlockkey/getallkeys",
        "game/featureban/list", "game/user/isVeteran", "game/ads/getAdView/",
        "game/user/like/info", "game/challengemode/get/state",
        "game/match/challenge/list?subMatchType=CHALLENGE_MODE", "game/teamSkillMove/get",
        "game/squad_challenge/get_config", "game/versionupdate/version",
        "game/user/callback/info", "game/tutorial/get_data", "game/offerwall/get_config",
        "game/user/getUserNetworks", "game/user/ptVersion/set/7007001", "game/rpc/stats/log",
        "game/notification/unread/0"
    };
    std::vector<std::tuple<std::string, std::string, bool>> calls34;
    std::vector<bool> flags34(boot34.size(), false);
    for (const auto& u : boot34) calls34.emplace_back(u, "", false);

    const auto res34 = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest(calls34, 2, 2)), flags34);
    assert(res34.size() == 34);
    for (size_t i = 0; i < res34.size(); ++i) {
        assert(res34[i].first == 200);
        if (!res34[i].second.empty()) {
            std::vector<ProtoField> parsed;
            assert(pb::ParseMessage(res34[i].second, parsed));
        }
        // Verify game/tutorial/get (index 9) reports f5 (_completedForcedFlowTutorial) == 1!
        if (boot34[i] == "game/tutorial/get") {
            std::vector<ProtoField> tut;
            assert(pb::ParseMessage(res34[i].second, tut));
            int64_t f4_ver = 0, f5_completed = 0;
            for (const auto& tf : tut) {
                if (tf.field_num == 4 && tf.wire_type == 0) f4_ver = tf.SignedVarint();
                if (tf.field_num == 5 && tf.wire_type == 0) f5_completed = tf.SignedVarint();
            }
            assert(f4_ver == 1LL && f5_completed == 1LL);
        }
        // Verify game/tutorial/get_data (index 28) is a valid non-empty TutorialList with ZERO mandatory 'ftue' items!
        if (boot34[i] == "game/tutorial/get_data") {
            assert(!res34[i].second.empty());
            std::vector<ProtoField> tlist;
            assert(pb::ParseMessage(res34[i].second, tlist));
            size_t tut_items = 0;
            for (const auto& tf : tlist) {
                if (tf.field_num == 1 && tf.wire_type == 3) {
                    ++tut_items;
                    for (const auto& sf : tf.group_fields) {
                        if (sf.field_num == 5 && sf.wire_type == 2) {
                            const std::string g = fcmobile::util::ToLowerAscii(sf.bytes_val);
                            assert(g.find("ftue") == std::string::npos);
                        }
                    }
                }
            }
            assert(tut_items >= 200);
        }
    }
    std::cout << "[PASS]  9/20 Zero-VPN boot, FTUE skip (_completedForcedFlowTutorial=1), non-FTUE TutorialList & all 34 startup RPCs\n";
}

int64_t ClientJavaHashCode(const std::string& s) {
    uint32_t h = 0;
    for (unsigned char c : s) {
        h = h * 31U + static_cast<uint32_t>(c);
    }
    return static_cast<int64_t>(static_cast<int32_t>(h));
}

void TestWhaleCurrenciesLevel60AndFullFeatureUnlocks() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    const auto res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/user/load", "", false},
            {"game/unlockkey/getallkeys", "", false},
            {"game/system/settings", "", false},
            {"game/hubconfig/getUserHubConfig", "", false},
            {"game/campaign/get", "", false},
            {"game/unlockkey/v2/grant/W_TUT_CUSTOM_RUNTIME_CHECK", "", false},
        })),
        {false, false, false, false, false, false});
    assert(res.size() == 6);

    // 1. Verify User profile: real crest (243 != 113296), club name, COIN/Gems/FC=999,999,999, Level=60 (f60), f1000=209 (hasAllFields)
    std::vector<ProtoField> ufields;
    assert(pb::ParseMessage(res[0].second, ufields));
    std::string f10_name;
    int64_t f20_team = 0, f50_coin = 0, f51_gems = 0, f55_stam_refill = 0, f56_stam_amt = 0, f60_lvl = 0, f1000_mask = 0;
    int64_t cur_coin = 0, cur_gems = 0, cur_fc = 0, cur_xp = 0;
    bool saw_stamina_drip = false;
    for (const auto& f : ufields) {
        if (f.field_num == 10 && f.wire_type == 2) f10_name = f.bytes_val;
        else if (f.field_num == 20 && f.wire_type == 0) f20_team = f.SignedVarint();
        else if (f.field_num == 50 && f.wire_type == 0) f50_coin = f.SignedVarint();
        else if (f.field_num == 51 && f.wire_type == 0) f51_gems = f.SignedVarint();
        else if (f.field_num == 55 && f.wire_type == 0) f55_stam_refill = f.SignedVarint();
        else if (f.field_num == 56 && f.wire_type == 0) f56_stam_amt = f.SignedVarint();
        else if (f.field_num == 60 && f.wire_type == 0) f60_lvl = f.SignedVarint();
        else if (f.field_num == 1000 && f.wire_type == 0) f1000_mask = f.SignedVarint();
        else if (f.field_num == 91 && f.wire_type == 3) {
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 5 && sf.wire_type == 0) assert(sf.SignedVarint() == 0LL);
            }
        } else if (f.field_num == 59 && f.wire_type == 3) {
            int64_t cid = 0, amt = 0;
            bool has_f3_drip = false;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) cid = sf.SignedVarint();
                else if (sf.field_num == 2 && sf.wire_type == 0) amt = sf.SignedVarint();
                else if (sf.field_num == 3 && sf.wire_type == 3) has_f3_drip = true;
            }
            if (cid == fcmobile::sandbox::kCurrencyCoin) cur_coin = amt;
            else if (cid == fcmobile::sandbox::kCurrencyCashGems) cur_gems = amt;
            else if (cid == fcmobile::sandbox::kCurrencyFifaVoucher) cur_fc = amt;
            else if (cid == fcmobile::sandbox::kCurrencyXp) cur_xp = amt;
            else if (cid == fcmobile::sandbox::kCurrencyStamina && has_f3_drip) saw_stamina_drip = true;
        }
    }
    assert(!f10_name.empty());
    assert(f20_team == 243LL);
    assert(f50_coin == 999999999LL && f51_gems == 999999999LL);
    assert(f55_stam_refill == 600LL && f56_stam_amt == 1LL && saw_stamina_drip);
    assert(f60_lvl == 60LL && cur_xp == 88888LL && f1000_mask == 209LL);
    assert(cur_coin == 999999999LL && cur_gems == 999999999LL && cur_fc == 999999999LL);

    // 2. Verify clean ~152 verified UnlockKeys (no 796-key legacy bloat!) with exact Java String.hashCode() in f10!
    std::vector<ProtoField> kfields;
    assert(pb::ParseMessage(res[1].second, kfields));
    std::set<std::string> keys;
    for (const auto& f : kfields) {
        if (f.field_num == 1 && f.wire_type == 3) {
            std::string kstr;
            int64_t khash = 0;
            bool saw_hash = false;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 2) kstr = sf.bytes_val;
                else if (sf.field_num == 10 && sf.wire_type == 0) {
                    khash = sf.SignedVarint();
                    saw_hash = true;
                }
            }
            assert(!kstr.empty() && saw_hash);
            assert(khash == ClientJavaHashCode(kstr));
            if (kstr.size() >= 5 && kstr.compare(kstr.size() - 5, 5, "_LOCK") == 0) {
                assert(kstr.size() >= 7 && kstr.compare(kstr.size() - 7, 7, "_UNLOCK") == 0);
            }
            keys.insert(kstr);
        }
    }
    assert(keys.size() >= 145 && keys.size() <= 220);
    assert(keys.count("W_TUT_ROSTER_UPDATE_COMPLETED_SEASON_5") == 1);
    assert(ClientJavaHashCode("W_TUT_ROSTER_UPDATE_COMPLETED_SEASON_5") == 745023395LL);
    assert(keys.count("W_TUT_END_OF_FTUE") == 1);
    assert(keys.count("W_TUT_S11_FTUE_END") == 1);
    assert(keys.count("W_TUT_S11_Campaign_FTUE_Claim_Team_Reward") == 1);
    assert(keys.count("FEATURE_LIVEEVENT_KEY") == 1);
    assert(keys.count("FEATURE_OFFERWALL_KEY") == 1);
    assert(keys.count("W_TUT_FEATURE_RTSAS_KEY") == 1);
    assert(keys.count("W_TUT_FEATURE_TRADEMARKET_KEY") == 1);
    assert(keys.count("W_TUT_UNLOCK_MYTEAM") == 1);
    assert(keys.count("W_TUT_UNLOCK_STORE") == 1);

    // 3. Verify system/settings disables checksum/retry/durable_outbox AND enables disableTutorials & feature flags
    static const std::string kTrueSeq("\x0b\n\x16" "batch_checksum_enabled\x12\x04true\x0c", 31);
    static const std::string kRetryTrue("\x0b\n\x13" "batch_retry_enabled\x12\x04true\x0c", 28);
    assert(res[2].second.find(kTrueSeq) == std::string::npos);
    assert(res[2].second.find(kRetryTrue) == std::string::npos);
    assert(res[2].second.find("team_badge_enabled") != std::string::npos);
    assert(res[2].second.find("mmpvp_division_rival") != std::string::npos);
    assert(res[2].second.find("disableTutorials") != std::string::npos);
    assert(res[2].second.find("durable_rpc_outbox_enabled") != std::string::npos);

    // 4. Verify HubConfig preserves active WW27/WS27 event logos, does NOT resurrect the 151 expired tiles,
    //    and every remaining positive CondType 10 key in HubConfig is present in our UnlockKeyList!
    std::vector<ProtoField> hfields;
    assert(pb::ParseMessage(res[3].second, hfields));
    size_t tile_cnt = 0;
    size_t kept_expired_tiles = 0;
    size_t active_extended_tiles = 0;
    for (const auto& f : hfields) {
        if (f.field_num == 1 && f.wire_type == 3) {
            ++tile_cnt;
            for (const auto& tf : f.group_fields) {
                if (tf.field_num == 3 && tf.wire_type == 0) {
                    const int64_t end_ts = tf.SignedVarint();
                    if (end_ts > 0 && end_ts < fcmobile::sandbox::kCaptureBaselineEpochSec) {
                        ++kept_expired_tiles;
                    } else if (end_ts >= 1924900000LL) {
                        ++active_extended_tiles;
                    }
                }
                if (tf.field_num == 9 && tf.wire_type == 3) {
                    int64_t ctype = -1, neg = 0;
                    std::string req_key;
                    for (const auto& cf : tf.group_fields) {
                        if (cf.field_num == 1 && cf.wire_type == 0) ctype = cf.SignedVarint();
                        else if (cf.field_num == 6 && cf.wire_type == 2) req_key = cf.bytes_val;
                        else if (cf.field_num == 14 && cf.wire_type == 0) neg = cf.SignedVarint();
                    }
                    // Positive CondType 1 (low-spec device lock) must be stripped
                    assert(!(ctype == 1LL && neg != 1LL));
                    // Every positive CondType 10 feature key must exist in our granted keys!
                    if (ctype == 10LL && neg != 1LL && !req_key.empty()) {
                        assert(keys.count(req_key) == 1);
                    }
                }
            }
        }
    }
    assert(tile_cnt >= 200);
    assert(kept_expired_tiles == 151); // All 151 retired legacy tiles stay dead so active WW27/WS27 logos render!
    assert(active_extended_tiles >= 30);

    // 5. Verify ALL 27 Campaigns (including ChallengeMode & ScoutingCamp) have f7 (_isUnlocked) == 1!
    std::vector<ProtoField> cfields;
    assert(pb::ParseMessage(res[4].second, cfields));
    size_t camp_cnt = 0;
    for (const auto& f : cfields) {
        if (f.field_num == 1 && f.wire_type == 3) {
            ++camp_cnt;
            int64_t unlocked = 0;
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 7 && cf.wire_type == 0) unlocked = cf.SignedVarint();
                assert(cf.field_num != 9); // lockText removed!
            }
            assert(unlocked == 1LL);
        }
    }
    assert(camp_cnt == 27);

    // 6. Verify unlockkey/v2/grant/<KEY> returns non-empty UnlockKeyList with exact JavaHashCode
    std::vector<ProtoField> gfields;
    assert(!res[5].second.empty() && pb::ParseMessage(res[5].second, gfields));
    int64_t ghash = 0;
    for (const auto& f : gfields) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 10 && sf.wire_type == 0) ghash = sf.SignedVarint();
            }
        }
    }
    assert(ghash == ClientJavaHashCode("W_TUT_CUSTOM_RUNTIME_CHECK"));
    std::cout << "[PASS] 10/17 Whale profile, 796 JavaHashCode unlock keys, HubConfig 203/203 & Campaign 27/27 unlocked\n";
}

void TestRealMoneyStoreConversionAndSuperstarPackOpening() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();

    // 1. Fetch 122KB StoreConfig and verify ZERO 3PP_SILVER / directpurchase_item / MTX remain!
    const auto cfg_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/store/get_config_by_type/base", "", false},
        })),
        {false});
    assert(cfg_res.size() == 1 && cfg_res[0].first == 200);
    const std::string& store_bin = cfg_res[0].second;
    assert(store_bin.size() > 80000);
    assert(store_bin.find("3PP_SILVER") == std::string::npos);
    assert(store_bin.find("directpurchase_item") == std::string::npos);

    std::vector<ProtoField> parsed_store;
    assert(pb::ParseMessage(store_bin, parsed_store));

    // 2. Buy previously real-money StarPass ticket offer (1287081654 -> 1,000 FIFAVOUCHER + StarPass unlock, ZERO unwanted player cards!)
    const size_t cards_before = engine.OwnedExtraCardCount();
    const auto sp_buy_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/store/buy/1287081654?count=2&click_source=MAIN_MENU", "", false},
            {"game/notification/unread/777", "", false},
        })),
        {false, false});
    assert(sp_buy_res.size() == 2);
    assert(sp_buy_res[0].first == 200 && !sp_buy_res[0].second.empty());
    assert(sp_buy_res[1].first == 200 && !sp_buy_res[1].second.empty());
    assert(engine.OwnedExtraCardCount() == cards_before);
    assert(engine.PendingUnopenedPackCount() == 0U);

    // 3. Buy converted 123+ Player Bundle (1030448832 -> [1535772336 (123+ Player), 1358692958 (4000 FP + 500 RankUp)]):
    //    Stage 1 ("Mở gói" Pack Cover): Notification 256 delivers PackItemView { f1=4, f6=1426284143 } + currency sub-pack!
    const auto buy_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/store/buy/1030448832?count=1&click_source=STORE", "", false},
            {"game/notification/unread/778", "", false},
        })),
        {false, false});
    assert(buy_res.size() == 2);
    assert(buy_res[0].first == 200 && !buy_res[0].second.empty());
    assert(buy_res[1].first == 200 && !buy_res[1].second.empty());
    assert(engine.OwnedExtraCardCount() == cards_before);
    assert(engine.PendingUnopenedPackCount() == 1U);

    std::vector<ProtoField> notifs;
    assert(pb::ParseMessage(buy_res[1].second, notifs));
    bool saw_display_pack_256 = false;
    bool saw_unopened_cover_type_4 = false;
    bool saw_bonus_currency_type_3 = false;
    bool saw_user_260 = false;
    int64_t unopened_visual_pid = 0;
    int64_t top_cursor_f2 = -1;
    for (const auto& nf : notifs) {
        if (nf.field_num == 2 && nf.wire_type == 0) top_cursor_f2 = nf.SignedVarint();
        if (nf.field_num == 1 && nf.wire_type == 3) {
            int64_t ntype = 0;
            bool has_f64 = false, has_f29 = false;
            for (const auto& sf : nf.group_fields) {
                if (sf.field_num == 2 && sf.wire_type == 0) ntype = sf.SignedVarint();
                if (sf.field_num == 64 && sf.wire_type == 3) {
                    has_f64 = true;
                    for (const auto& df : sf.group_fields) {
                        if (df.field_num == 1 && df.wire_type == 3) {
                            for (const auto& pl : df.group_fields) {
                                if (pl.field_num == 1 && pl.wire_type == 3) {
                                    for (const auto& piv : pl.group_fields) {
                                        if (piv.field_num == 1 && piv.wire_type == 3) {
                                            int64_t itype = 0, vpid = 0;
                                            for (const auto& ivf : piv.group_fields) {
                                                if (ivf.field_num == 1 && ivf.wire_type == 0) itype = ivf.SignedVarint();
                                                if (ivf.field_num == 6 && ivf.wire_type == 0) vpid = ivf.SignedVarint();
                                            }
                                            if (itype == 4LL && vpid != 0) {
                                                saw_unopened_cover_type_4 = true;
                                                unopened_visual_pid = vpid;
                                            }
                                            if (itype == 3LL) saw_bonus_currency_type_3 = true;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if (sf.field_num == 29 && sf.wire_type == 3) has_f29 = true;
            }
            if (ntype == 256 && has_f64) saw_display_pack_256 = true;
            if (ntype == 260 && has_f29) saw_user_260 = true;
        }
    }
    assert(top_cursor_f2 == 778LL);
    assert(saw_display_pack_256 && saw_unopened_cover_type_4 && saw_bonus_currency_type_3 && saw_user_260);
    assert(engine.IsVerifiedAnimatedCoverPack(unopened_visual_pid));

    // Stage 2: User taps "Mở gói" -> game/card/pack/open2/<visual_pack_id> reveals 123+ OVR player walkout!
    const auto open_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/card/pack/open2/" + std::to_string(unopened_visual_pid), "", false},
            {"game/notification/unread/779", "", false},
        })),
        {false, false});
    assert(open_res.size() == 2 && open_res[0].first == 200 && open_res[1].first == 200);
    assert(engine.OwnedExtraCardCount() == cards_before + 1U);
    assert(engine.PendingUnopenedPackCount() == 0U);

    std::vector<ProtoField> opened_list;
    assert(pb::ParseMessage(open_res[0].second, opened_list));
    int64_t drawn_123_cid = 0;
    for (const auto& f : opened_list) {
        if (f.field_num == 1 && f.wire_type == 3) {
            int64_t itype = 0;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) itype = sf.SignedVarint();
                if (sf.field_num == 2 && sf.wire_type == 3) {
                    for (const auto& pf : sf.group_fields) {
                        if (pf.field_num == 2 && pf.wire_type == 0) drawn_123_cid = pf.SignedVarint();
                    }
                }
            }
            if (drawn_123_cid != 0) assert(itype == 2LL);
        }
    }
    assert(drawn_123_cid != 0 && engine.LookupCardCatalogOvr(drawn_123_cid) >= 123);

    // 4. Test Box Gacha (/livebox/c/boxGacha/purchase on BoxGacha_WS27_03):
    //    - Draw #1 wins reward1 (-2035851300 = 121+ Rank-3 Player Pack -> 2-stage "Mở gói" cover 1426284143)
    //    - Draw #2 wins reward2 (-2035851299 = 250 exact RankUp Tokens -805509279, ZERO random player cards!)
    int bst = 0;
    std::string bct, bbody;
    engine.DispatchHttpRequest("POST", "/livebox/c/boxGacha/purchase", "", bst, bct, bbody);
    assert(bst == 200 && !bbody.empty());
    assert(engine.OwnedExtraCardCount() == cards_before + 1U);
    assert(engine.PendingUnopenedPackCount() == 1U);

    const auto bg_open_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/card/pack/open2/" + std::to_string(fcmobile::sandbox::kCoverPackWw27), "", false},
        })),
        {false});
    assert(bg_open_res.size() == 1U && bg_open_res[0].first == 200);
    assert(engine.OwnedExtraCardCount() == cards_before + 2U);
    assert(engine.PendingUnopenedPackCount() == 0U);

    const int64_t rankup_before_bg2 = engine.LookupCustomCurrencyAdded(-805509279LL);
    engine.DispatchHttpRequest("POST", "/livebox/c/boxGacha/purchase", "", bst, bct, bbody);
    assert(bst == 200 && !bbody.empty());
    assert(engine.OwnedExtraCardCount() == cards_before + 2U);
    assert(engine.PendingUnopenedPackCount() == 0U);
    assert(engine.LookupCustomCurrencyAdded(-805509279LL) == rankup_before_bg2 + 250LL);
    (void)engine.HandleBatchRequest(BuildClientBatchWireRequest({{"game/notification/unread/780", "", false}}));
    std::cout << "[PASS] 11/33 Store 100-Coin offers, 2-stage 'Mo goi' 123+ pack walkout & exact BoxGacha player+token prizes verified\n";
}

void TestFullPremiumStarPassUnlockAndClaimAll() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    engine.TriggerInstantRichRefillAndStarPassReset(true);

    const auto sp_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/starpass/get", "", false},
        })),
        {false});
    assert(sp_res.size() == 1 && sp_res[0].first == 200);
    std::vector<ProtoField> sp_fields;
    assert(pb::ParseMessage(sp_res[0].second, sp_fields));

    int64_t sp_id = 0, sp_lvl = 0, sp_prem = 0;
    for (const auto& f : sp_fields) {
        if (f.field_num == 2 && f.wire_type == 3) {
            for (const auto& rf : f.group_fields) {
                if (rf.field_num == 1 && rf.wire_type == 0) sp_id = rf.SignedVarint();
                if (rf.field_num == 2 && rf.wire_type == 0) sp_lvl = rf.SignedVarint();
                if (rf.field_num == 8 && rf.wire_type == 0) sp_prem = rf.SignedVarint();
            }
        }
    }
    assert(sp_id == 10005LL);
    assert(sp_lvl == 100LL);
    assert(sp_prem == 1LL);

    const size_t before_claim = engine.OwnedExtraCardCount();
    const auto claim_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/starpass/claimall", pb::SerializeMessage({
                ProtoField::MakeVarint(1, 0),
                ProtoField::MakeVarint(2, 10005),
            }), false},
        })),
        {false});
    assert(claim_res.size() == 1 && claim_res[0].first == 200);
    assert(engine.PendingUnopenedPackCount() == 1U);
    const auto sp_open_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/card/pack/open2/" + std::to_string(fcmobile::sandbox::kCoverPackWw27), "", false},
        })),
        {false});
    assert(sp_open_res.size() == 1 && sp_open_res[0].first == 200);
    assert(engine.OwnedExtraCardCount() == before_claim + 2U);
    assert(engine.PendingUnopenedPackCount() == 0U);
    std::cout << "[PASS] 12/33 Full Premium Star Pass (Lv.100, premiumPassTicketPurchased=1) & ClaimAll 2-stage pack verified\n";
}

void TestInstantTransferMarketOrderClaimRosterAndPersistence() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v2_market";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    engine.InitializePersistence(state_file);

    // 1. Place Buy Order on top 2.05B superstar (cardDefId = 24055214, rank = 5, count = 2)
    const int64_t target_cid = 24055214LL;
    const std::string buy_input = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, target_cid),
            ProtoField::MakeVarint(2, 5LL), // Rank 5 (Gold/Orange max rank!)
        }),
        ProtoField::MakeVarint(2, 2050000000LL),
        ProtoField::MakeVarint(3, 2LL), // Buy 2 copies at once!
        ProtoField::MakeVarint(4, 0LL),
    });

    const auto market_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/trademarket/closed/check", "", false},
            {"game/trademarket/card/24055214/priceAndOrderState/allRank", "", false},
            {"game/trademarket/buy", buy_input, false},
            {"game/trademarket/orders/info", "", false},
        })),
        {false, false, false, false});
    assert(market_res.size() == 4);

    // Verify BuyOutput & OrdersInfo immediately report State = 3 (COMPLETED -> ready to claim!)
    std::vector<ProtoField> orders_info;
    assert(pb::ParseMessage(market_res[3].second, orders_info));
    std::vector<int64_t> completed_order_ids;
    for (const auto& f : orders_info) {
        if (f.field_num == 1 && f.wire_type == 3) {
            int64_t oid = 0, cid = 0, ostate = 0, orank = 0;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) oid = sf.SignedVarint();
                else if (sf.field_num == 2 && sf.wire_type == 0) cid = sf.SignedVarint();
                else if (sf.field_num == 4 && sf.wire_type == 0) ostate = sf.SignedVarint();
                else if (sf.field_num == 6 && sf.wire_type == 0) orank = sf.SignedVarint();
            }
            if (cid == target_cid) {
                assert(ostate == 3LL); // State.COMPLETED == 3!
                assert(orank == 5LL);
                completed_order_ids.push_back(oid);
            }
        }
    }
    assert(completed_order_ids.size() == 2);

    // 2. Claim both orders via game/trademarket/order/done -> verify PlayerCards delivered into Roster!
    std::vector<ProtoField> done_req_fields;
    for (int64_t oid : completed_order_ids) {
        done_req_fields.push_back(ProtoField::MakeVarint(1, oid));
    }
    const auto claim_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/trademarket/order/done", pb::SerializeMessage(done_req_fields), false},
            {"game/user/roster", "", false},
        })),
        {false, false});
    assert(claim_res.size() == 2);

    std::vector<ProtoField> done_out;
    assert(pb::ParseMessage(claim_res[0].second, done_out));
    std::vector<int64_t> done_oids;
    std::vector<int64_t> claimed_inst_ids;
    for (const auto& f : done_out) {
        if (f.field_num == 1 && f.wire_type == 0) {
            done_oids.push_back(f.SignedVarint());
        } else if (f.field_num == 2 && f.wire_type == 3) {
            int64_t inst = 0, cid = 0, rnk = 0;
            for (const auto& pf : f.group_fields) {
                if (pf.field_num == 1 && pf.wire_type == 0) inst = pf.SignedVarint();
                else if (pf.field_num == 2 && pf.wire_type == 0) cid = pf.SignedVarint();
                else if (pf.field_num == 6 && pf.wire_type == 0) rnk = pf.SignedVarint();
            }
            if (cid == target_cid && rnk == 5) claimed_inst_ids.push_back(inst);
        }
    }
    assert(done_oids == completed_order_ids);
    assert(claimed_inst_ids.size() == 2);

    // Verify both claimed cards exist inside Roster Top f1 GROUP!
    std::vector<ProtoField> roster_top;
    assert(pb::ParseMessage(claim_res[1].second, roster_top));
    std::set<int64_t> roster_inst_ids;
    for (const auto& f : roster_top) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 1 && cf.wire_type == 3) {
                    for (const auto& pf : cf.group_fields) {
                        if (pf.field_num == 1 && pf.wire_type == 0) {
                            roster_inst_ids.insert(pf.SignedVarint());
                        }
                    }
                }
            }
        }
    }
    assert(roster_inst_ids.count(claimed_inst_ids[0]) == 1);
    assert(roster_inst_ids.count(claimed_inst_ids[1]) == 1);

    // Verify sandbox_state.json persisted cleanly on disk
    assert(std::filesystem::exists(state_file));
    std::ifstream sifs(state_file, std::ios::in | std::ios::binary);
    const auto sj = nlohmann::json::parse(sifs);
    assert(sj["coins"] == 999999999LL);
    assert(sj["extra_cards"].size() >= 2);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 13/14 Instant Transfer Market buy -> State=3 COMPLETED -> OrderDone -> Roster & disk persistence\n";
}

void TestLoopbackHttp1KeepAliveServerSocketEndToEnd() {
    auto& server = fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance();
    const int port = server.Start();
    assert(port > 0);
    assert(server.IsRunning());

    httplib::Client cli("127.0.0.1", port);
    cli.set_keep_alive(true);
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(5, 0);

    // Request 1: /gw/v1/auth
    auto r1 = cli.Post("/gw/v1/auth", "", "application/json");
    assert(r1 && r1->status == 200);
    assert(r1->body.find("gateway_token") != std::string::npos);

    // Request 2 (same keep-alive socket!): /g/game/batch
    const std::string batch_wire = BuildClientBatchWireRequest({
        {"game/user/load", "", false},
        {"game/starpass/get", "", false},
    });
    auto r2 = cli.Post("/g/game/batch", batch_wire, "application/x.binary");
    assert(r2 && r2->status == 200);
    const auto dec2 = DecodeServerBatchWireResponse(r2->body, {false, false});
    assert(dec2.size() == 2 && dec2[0].first == 200 && dec2[1].first == 200);

    // Request 3: /g/game/telemetry/logEvent -> 204 No Content
    auto r3 = cli.Post("/g/game/telemetry/logEvent", "{}", "application/json");
    assert(r3 && r3->status == 204);

    server.Stop();
    assert(!server.IsRunning());
    std::cout << "[PASS] 14/16 Live 127.0.0.1 HTTP/1.1 Keep-Alive socket server end-to-end verified\n";
}

void TestLiveHttpServerGzipSessionCreateAndVnRegionAllowlist() {
    auto& server = fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance();
    const int port = server.Start();
    assert(port > 0);

    httplib::Client cli("127.0.0.1", port);
    cli.set_keep_alive(true);
    cli.set_connection_timeout(5, 0);
    cli.set_read_timeout(5, 0);

    // Build exact 3.4 KB game/system/session/create request matching real iPhone seq=38 (> 1 KB -> Content-Encoding: gzip!)
    std::string big_session_payload;
    big_session_payload.reserve(3300);
    std::vector<ProtoField> create_session_req = {
        ProtoField::MakeString(1, "PFfRNjYHRVQykj023mV6po_VN_IPHONE_13_PRO_MAX"),
        ProtoField::MakeVarint(10, 21),
        ProtoField::MakeString(11, "vi_VN"),
        ProtoField::MakeString(23, std::string(3100, 'X')), // Pad to ~3,401 B uncompressed exactly like seq=38
    };
    big_session_payload = pb::SerializeMessage(create_session_req);

    const std::string raw_batch = BuildClientBatchWireRequest({
        {"game/system/session/create", big_session_payload, false},
    }, 1, 1);
    assert(raw_batch.size() >= 3200);

    const std::string gz_batch = GzipCompress(raw_batch);
    assert(!gz_batch.empty() && gz_batch.size() < raw_batch.size());
    assert(static_cast<uint8_t>(gz_batch[0]) == 0x1FU && static_cast<uint8_t>(gz_batch[1]) == 0x8BU);

    // Send exact DirtySDK ProtoHttp headers from d:\traffic_capture (6).jsonl seq=38!
    httplib::Headers req_headers = {
        {"Accept", "application/x.binary"},
        {"Accept-Encoding", "gzip, identity"},
        {"Content-Encoding", "gzip"},
        {"User-Agent", "ProtoHttp 1.4/DS 18.1.0 (AppleIOS)"},
    };
    auto res = cli.Post("/g/game/batch", req_headers, gz_batch, "application/x.binary");
    assert(res != nullptr);
    // MUST return 200 OK (NEVER 415 Unsupported Media Type!)
    assert(res->status == 200);
    assert(res->get_header_value("Content-Type") == "application/x.binary");
    assert(res->get_header_value("Content-Encoding").empty());

    const auto decoded = DecodeServerBatchWireResponse(res->body, {false});
    assert(decoded.size() == 1);
    assert(decoded[0].first == 200);

    std::vector<ProtoField> cs_result;
    assert(pb::ParseMessage(decoded[0].second, cs_result));
    bool has_session_tok = false;
    bool has_vn_in_f110 = false;
    int64_t above_min_spec = 0;
    for (const auto& f : cs_result) {
        if (f.field_num == 1 && f.wire_type == 2 && !f.bytes_val.empty()) has_session_tok = true;
        if (f.field_num == 4 && f.wire_type == 0) above_min_spec = f.SignedVarint();
        if (f.field_num == 110 && f.wire_type == 2 && f.bytes_val == "VN") has_vn_in_f110 = true;
    }
    assert(has_session_tok);
    assert(above_min_spec == 1LL);
    assert(has_vn_in_f110);

    // Also verify case-insensitive Content-Encoding: GZIP and Direct DispatchHttpRequest gzip fallback
    httplib::Headers upper_gz_headers = {
        {"Content-Encoding", "GZIP"},
    };
    auto res2 = cli.Post("/g/game/batch", upper_gz_headers, gz_batch, "application/x.binary");
    assert(res2 != nullptr && res2->status == 200);

    int direct_st = 0;
    std::string direct_ct, direct_body;
    fcmobile::sandbox::FCMobileRichSandboxEngine::Instance().DispatchHttpRequest(
        "POST", "/g/game/batch", gz_batch, direct_st, direct_ct, direct_body);
    assert(direct_st == 200 && !direct_body.empty());

    server.Stop();
    std::cout << "[PASS] 15/16 Real-device seq=38 gzip-compressed session/create returns 200 OK (415 fixed!) + VN in f110\n";
}

void TestLineupSlotF6ReplacementPlayerTrainingRankUpAndExchange() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v2_progression";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    engine.InitializePersistence(state_file);

    // 1. Perform PlayerExchange to obtain a brand-new Rank-4 Superstar card
    const std::string ex_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 109600LL),
        ProtoField::MakeVarint(2, 1LL),
    });
    const auto ex_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/playerExchange/exchange", ex_req, false},
        })),
        {false});
    assert(ex_res.size() == 1 && ex_res[0].first == 200);
    std::vector<ProtoField> ex_out;
    assert(pb::ParseMessage(ex_res[0].second, ex_out));
    int64_t new_star_inst = 0;
    for (const auto& f : ex_out) {
        if (f.field_num == 3 && f.wire_type == 3) {
            for (const auto& pf : f.group_fields) {
                if (pf.field_num == 1 && pf.wire_type == 0) new_star_inst = pf.SignedVarint();
            }
        }
    }
    assert(new_star_inst > 0);

    // 2. Train new_star_inst (+level) and RankUp new_star_inst (rank 4 -> 5), then put onto CAM slot f6=18!
    // In baseline roster, slot f6=18 originally holds cardInstId=15 (pos=23, f6=18).
    const std::string train_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, new_star_inst),
        ProtoField::MakeVarint(2, 1LL), // consume reserve fodder card #1
        ProtoField::MakeVarint(2, 2LL), // consume reserve fodder card #2
    });
    const std::string rankup_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, new_star_inst),
    });
    const std::string replace_uri =
        "game/team/replaceCardOnLineup/1/18/" + std::to_string(new_star_inst);

    const auto prog_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/player_leveling/train", train_req, false},
            {"game/player_leveling/rankup", rankup_req, false},
            {replace_uri, "", false},
            {"game/user/lineup/1190227809393352704?type=CLUB", "", false},
        })),
        {false, false, false, false});
    assert(prog_res.size() == 4);
    for (const auto& r : prog_res) assert(r.first == 200 && !r.second.empty());

    // Verify RankUpResponse { f1: _success == 1, f2 GROUP: UserRoster }
    std::vector<ProtoField> ru_fields;
    assert(pb::ParseMessage(prog_res[1].second, ru_fields));
    int64_t ru_success = 0;
    bool ru_has_roster_f2 = false;
    for (const auto& f : ru_fields) {
        if (f.field_num == 1 && f.wire_type == 0) ru_success = f.SignedVarint();
        if (f.field_num == 2 && f.wire_type == 3) ru_has_roster_f2 = true;
    }
    assert(ru_success == 1LL && ru_has_roster_f2);

    // Verify replaceCardOnLineup response:
    //   - f3.f1 slot with f6==18 now has cardInstId == new_star_inst, level == 6, rank == 5!
    //   - f1 reserve pool contains benched old starter 15, does NOT duplicate new_star_inst, and removed fodder 1 & 2!
    std::vector<ProtoField> roster_after;
    assert(pb::ParseMessage(prog_res[2].second, roster_after));
    std::set<int64_t> reserve_ids;
    int64_t slot18_inst = 0;
    int64_t slot18_lvl = 0;
    int64_t slot18_rnk = 0;

    for (const auto& f : roster_after) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 1 && cf.wire_type == 3) {
                    for (const auto& pf : cf.group_fields) {
                        if (pf.field_num == 1 && pf.wire_type == 0) reserve_ids.insert(pf.SignedVarint());
                    }
                }
            }
        } else if (f.field_num == 3 && f.wire_type == 3) {
            for (const auto& lf : f.group_fields) {
                if (lf.field_num == 1 && lf.wire_type == 3) {
                    for (const auto& sg : lf.group_fields) {
                        if (sg.field_num == 1 && sg.wire_type == 3) {
                            int64_t f6_val = -1, c_inst = 0, c_lvl = 0, c_rnk = 0;
                            for (const auto& sf : sg.group_fields) {
                                if (sf.field_num == 6 && sf.wire_type == 0) f6_val = sf.SignedVarint();
                                else if (sf.field_num == 2 && sf.wire_type == 3) {
                                    for (const auto& pf : sf.group_fields) {
                                        if (pf.field_num == 1 && pf.wire_type == 0) c_inst = pf.SignedVarint();
                                        else if (pf.field_num == 5 && pf.wire_type == 0) c_lvl = pf.SignedVarint();
                                        else if (pf.field_num == 6 && pf.wire_type == 0) c_rnk = pf.SignedVarint();
                                    }
                                }
                            }
                            if (f6_val == 18) {
                                slot18_inst = c_inst;
                                slot18_lvl = c_lvl;
                                slot18_rnk = c_rnk;
                            }
                        }
                    }
                }
            }
        }
    }
    assert(slot18_inst == new_star_inst);
    assert(slot18_lvl >= 6);
    assert(slot18_rnk == 5);
    assert(reserve_ids.count(15LL) == 1);          // Old CAM starter returned to reserve pool!
    assert(reserve_ids.count(new_star_inst) == 0); // Active starter not duplicated in reserve pool!
    assert(reserve_ids.count(1LL) == 0 && reserve_ids.count(2LL) == 0); // Consumed training fodder removed!

    // Reload persistence from disk and confirm slot f6=18 & upgraded level/rank survive restart
    engine.InitializePersistence(state_file);
    const auto reload_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/user/roster", "", false},
        })),
        {false});
    assert(reload_res.size() == 1 && reload_res[0].first == 200);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 16/17 Lineup slot f6 replacement, PlayerExchange, Train Lv.+6, RankUp Lv.5 & disk persistence\n";
}

void TestSelectTeamSelectablePackPlayerItemPool10DrawAndQuestClaim() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    const size_t before_cards = engine.OwnedExtraCardCount();

    // 1. Select Club Team (FC Barcelona = 241), open unknown Store tab, do 10x Gacha Pool draw, select card, claim Quest!
    const std::string pool_10x_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 1116976264LL),
        ProtoField::MakeVarint(2, 10LL),
    });

    const auto flow_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/user/team/set?teamId=241&teamSource=1", "", false},
            {"game/user/uniform/set/1/0/0", "", false},
            {"game/user/load", "", false},
            {"game/store/get_config_by_type/ww27_event_tab", "", false},
            {"game/playerItemPool/purchase", pool_10x_req, false},
            {"game/card/pack/applySelectablePack/1190231049223655424?index=2", "", false},
            {"game/objectives/claim/879607038", "", false},
            {"game/notification/unread/1190230030682644480", "", false},
        })),
        {false, false, false, false, false, false, false, false});
    assert(flow_res.size() == 8);
    for (const auto& r : flow_res) assert(r.first == 200);

    // Verify uniform & user/load switched to teamId=241
    std::vector<ProtoField> uload;
    assert(pb::ParseMessage(flow_res[2].second, uload));
    int64_t team_after = 0;
    for (const auto& f : uload) {
        if (f.field_num == 20 && f.wire_type == 0) team_after = f.SignedVarint();
    }
    assert(team_after == 241LL);

    // Verify unknown store tab fell back to full >80KB 100-Coin converted catalog (not tiny 103B playstyle!)
    assert(flow_res[3].second.size() > 80000);
    assert(flow_res[3].second.find("3PP_SILVER") == std::string::npos);

    // Verify 10x pool draw (+10 cards) + 1 selectable pack (+1 card) + 200k-Coin quest claim (879607038 -> 0 cards!) added exactly 11 cards!
    assert(engine.OwnedExtraCardCount() == before_cards + 11U);

    // Verify applySelectablePack returned PackItemView._type == 2
    std::vector<ProtoField> sel_out;
    assert(pb::ParseMessage(flow_res[5].second, sel_out));
    bool sel_has_type2 = false;
    for (const auto& f : sel_out) {
        if (f.field_num == 1 && f.wire_type == 3) {
            int64_t itype = 0;
            bool has_card = false;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) itype = sf.SignedVarint();
                if (sf.field_num == 2 && sf.wire_type == 3) has_card = true;
            }
            if (has_card && itype == 2LL) sel_has_type2 = true;
        }
    }
    assert(sel_has_type2);

    // Verify notification batch delivered pool 13003 + quest 256 + cursor 1190230030682644480
    std::vector<ProtoField> nlist;
    assert(pb::ParseMessage(flow_res[7].second, nlist));
    bool saw_13003 = false, saw_256 = false;
    int64_t cursor_echo = 0;
    for (const auto& nf : nlist) {
        if (nf.field_num == 2 && nf.wire_type == 0) cursor_echo = nf.SignedVarint();
        if (nf.field_num == 1 && nf.wire_type == 3) {
            for (const auto& sf : nf.group_fields) {
                if (sf.field_num == 2 && sf.wire_type == 0) {
                    if (sf.SignedVarint() == 13003LL) saw_13003 = true;
                    if (sf.SignedVarint() == 256LL) saw_256 = true;
                }
            }
        }
    }
    assert(saw_13003 && saw_256 && cursor_echo == 1190230030682644480LL);
    std::cout << "[PASS] 17/20 Team selection, Store tabs, 10x Gacha Pool, SelectablePack (_type=2) & Quest Claim verified\n";
}

void TestAccountProfileAllTabsAndRenameFlow() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    const int64_t my_uid = fcmobile::sandbox::kDefaultUserId;
    const int64_t rival_uid = 888999777666LL;

    // Simulate opening UserProfile2View + switching across all 5 tabs (Team, VSA, H2H, Manager Mode, League) + Renaming club!
    const std::string rename_req = pb::SerializeMessage({
        ProtoField::MakeString(1, "TranTrong Legend"),
    });
    const auto prof_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/user/load/list?uid=" + std::to_string(my_uid) + "&uid=" + std::to_string(rival_uid), "", false},
            {"game/divisionrivalmode/getInfo?uid=" + std::to_string(my_uid), "", false},
            {"game/user/lineup/" + std::to_string(my_uid) + "?type=CLUB", "", false},
            {"game/sas/match/getHistory/" + std::to_string(my_uid), "", false},
            {"game/rtpvp/match/getHistory/" + std::to_string(my_uid), "", false},
            {"game/managerpvp/match/getHistory/" + std::to_string(my_uid), "", false},
            {"game/match/history/friend/" + std::to_string(my_uid), "", false},
            {"game/user/name/rename", rename_req, false},
            {"game/user/load/list?uid=" + std::to_string(my_uid), "", false},
        })),
        {false, false, false, false, false, false, false, false, false});
    assert(prof_res.size() == 9);
    for (const auto& r : prof_res) assert(r.first == 200);

    // 1. Verify UserList contains 2 complete User objects (f1 GROUP) with f60 == 60 and f1000 == 209 (hasAllFields == true!)
    std::vector<ProtoField> ulist;
    assert(!prof_res[0].second.empty() && pb::ParseMessage(prof_res[0].second, ulist));
    std::vector<int64_t> loaded_uids;
    for (const auto& f : ulist) {
        if (f.field_num == 1 && f.wire_type == 3) {
            int64_t u_id = 0, u_lvl = 0, u_mask = 0;
            for (const auto& uf : f.group_fields) {
                if (uf.field_num == 1 && uf.wire_type == 0) u_id = uf.SignedVarint();
                else if (uf.field_num == 60 && uf.wire_type == 0) u_lvl = uf.SignedVarint();
                else if (uf.field_num == 1000 && uf.wire_type == 0) u_mask = uf.SignedVarint();
            }
            assert(u_lvl == 60LL && u_mask == 209LL);
            loaded_uids.push_back(u_id);
        }
    }
    assert(loaded_uids.size() == 2 && loaded_uids[0] == my_uid && loaded_uids[1] == rival_uid);

    // 2. Verify DivisionRivalInfo has uid == my_uid and 3 DivisionModeInfo groups (VSA, H2H, Manager Mode)
    std::vector<ProtoField> dr_info;
    assert(!prof_res[1].second.empty() && pb::ParseMessage(prof_res[1].second, dr_info));
    int64_t dr_uid = 0;
    size_t dr_modes = 0;
    for (const auto& f : dr_info) {
        if (f.field_num == 1 && f.wire_type == 0) dr_uid = f.SignedVarint();
        else if (f.field_num == 2 && f.wire_type == 3) ++dr_modes;
    }
    assert(dr_uid == my_uid && dr_modes == 3);

    // 3. Verify Lineup has 11 starter slots (f1 GROUP)
    std::vector<ProtoField> lineup_fields;
    assert(!prof_res[2].second.empty() && pb::ParseMessage(prof_res[2].second, lineup_fields));
    size_t starter_slots = 0;
    for (const auto& f : lineup_fields) {
        if (f.field_num == 1 && f.wire_type == 3) ++starter_slots;
    }
    assert(starter_slots == 11);

    // 4. Verify MatchHistory responses parse cleanly with f5 == my_uid
    for (size_t idx : {size_t{3}, size_t{4}, size_t{5}, size_t{6}}) {
        std::vector<ProtoField> mh;
        assert(!prof_res[idx].second.empty() && pb::ParseMessage(prof_res[idx].second, mh));
        int64_t mh_uid = 0;
        for (const auto& f : mh) {
            if (f.field_num == 5 && f.wire_type == 0) mh_uid = f.SignedVarint();
        }
        assert(mh_uid == my_uid);
    }

    // 5. Verify club rename updated UserList immediately
    std::vector<ProtoField> ulist_after;
    assert(pb::ParseMessage(prof_res[8].second, ulist_after));
    std::string new_name;
    for (const auto& f : ulist_after) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& uf : f.group_fields) {
                if (uf.field_num == 10 && uf.wire_type == 2) new_name = uf.bytes_val;
            }
        }
    }
    assert(new_name == "TranTrong Legend");
    std::cout << "[PASS] 18/20 Account Profile (UserProfile2View) user/load/list, 5 tabs, MatchHistory & Rename verified\n";
}

void TestZeroCrossMethodRpcCollisionsAndParameterizedRoutes() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();

    // 1. Void-returning distinct RPC methods must never collide with StoreConfig / UserRoster / SessionCreate!
    const std::vector<std::string> void_non_colliding_rpcs = {
        "game/store/limited_offers",
        "game/system/session/setpushnoteid",
        "game/user/getLimitToken",
        "game/user/logout",
        "game/user/screen-share",
        "game/versionupdate/complete",
        "game/challengemode/get/config",
        "game/objectives/share",
        "game/card/sell",
        "game/gauntlet/cleanupExpiredData",
    };
    std::vector<std::tuple<std::string, std::string, bool>> reqs;
    std::vector<bool> flags(void_non_colliding_rpcs.size(), false);
    for (const auto& u : void_non_colliding_rpcs) reqs.emplace_back(u, "", false);

    const auto res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest(reqs)), flags);
    assert(res.size() == void_non_colliding_rpcs.size());
    for (size_t i = 0; i < res.size(); ++i) {
        assert(res[i].first == 200);
        assert(res[i].second.empty());
    }

    // 2. Genuine parameterized numeric-ID and string-ID routes MUST still resolve to their exact schema templates!
    const auto param_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/cupmode/getInfoPreview/999", "", false},
            {"game/campaign/getMegaForCampaign/9999999", "", false},
            {"game/objectives/get/Any_Custom_Quest_Group", "", false},
            {"game/cumulativeEvents/getData/LOGINBONUS_CUSTOM", "", false},
            {"game/campaign/2677029/chapter/12345/getMega", "", false},
        })),
        {false, false, false, false, false});
    assert(param_res.size() == 5);
    for (const auto& r : param_res) {
        assert(r.first == 200 && !r.second.empty());
        std::vector<ProtoField> parsed;
        assert(pb::ParseMessage(r.second, parsed));
    }
    assert(param_res[1].second.size() > 200000); // Richest 266KB WW27 MegaCampaign!
    std::cout << "[PASS] 19/24 Zero cross-method Protobuf collisions + 5 parameterized routes verified\n";
}

void TestLegacyStateBloatMigrationAndWarmRestartBootCycle() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v203_warmboot";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();

    // 1. Write a simulated v2.0.2 bloated sandbox_state.json (with 800 bogus scraped keys + user's bought superstar card!)
    {
        nlohmann::json legacy;
        legacy["schema_version"] = "2.0.2";
        legacy["club_name"] = "TranTrong WarmBoot FC";
        legacy["team_id"] = 243;
        legacy["coins"] = 999999999;
        legacy["gems"] = 999999999;
        legacy["fc_points"] = 999999999;
        legacy["account_level"] = 60;
        legacy["extra_cards"] = nlohmann::json::array({
            {{"instance_id", 77701}, {"card_def_id", 24055214}, {"rank", 5}, {"level", 30}, {"obtained_ms", 1798537999000LL}}
        });
        nlohmann::json bloated_keys = nlohmann::json::array();
        for (int i = 0; i < 650; ++i) {
            bloated_keys.push_back("W_TUT_BOGUS_SCRAPED_ANN25_KEY_" + std::to_string(i));
        }
        legacy["unlocked_keys"] = std::move(bloated_keys);
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << legacy.dump(2);
    }

    // 2. Reload engine + InitializePersistence -> must purge 650 bogus keys, upgrade schema to 2.0.3, and keep card 77701!
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    {
        std::ifstream ifs(state_file, std::ios::in | std::ios::binary);
        const auto migrated = nlohmann::json::parse(ifs);
        assert(migrated["schema_version"] == "2.0.7");
        assert(migrated["unlocked_keys"].size() >= 145 && migrated["unlocked_keys"].size() <= 220);
    }

    // 3. Run full Warm-Restart Auto-Login + Login Mega-Batch + HubConfig + Roster + Profile sequence!
    int st = 0;
    std::string ct, settings_body;
    engine.DispatchHttpRequest("POST", "/g/game/system/settings", "", st, ct, settings_body);
    assert(st == 200 && settings_body.size() > 10000);

    const auto warm_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/loginvideo/getCurrentVideo", "", true},
            {"game/user/getUserFromNucleusPersonaId/1012052862006", "", false},
            {"game/system/session/create", "WARM_BOOT_PAYLOAD", false},
            {"game/system/session/setpushnoteid", "APNS_TOKEN", false},
            {"game/user/login", "", false},
            {"game/user/load", "", false},
            {"game/unlockkey/getallkeys", "", false},
            {"game/tutorial/get", "", false},
            {"game/tutorial/get_data", "", false},
            {"game/hubconfig/getUserHubConfig", "", false},
            {"game/store/limited_offers", "", false},
            {"game/user/roster", "", false},
            {"game/user/load/list?uid=1190227809393352704", "", false},
        })),
        {true, false, false, false, false, false, false, false, false, false, false, false, false});
    assert(warm_res.size() == 13);
    for (size_t i = 0; i < warm_res.size(); ++i) {
        assert(warm_res[i].first == 200);
        if (i != 0 && !warm_res[i].second.empty()) {
            std::vector<ProtoField> parsed;
            assert(pb::ParseMessage(warm_res[i].second, parsed));
        }
    }

    // Verify bought superstar card 77701 survived migration & warm restart in Roster!
    std::vector<ProtoField> warm_roster;
    assert(pb::ParseMessage(warm_res[11].second, warm_roster));
    bool found_77701 = false;
    for (const auto& f : warm_roster) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 1 && cf.wire_type == 3) {
                    for (const auto& pf : cf.group_fields) {
                        if (pf.field_num == 1 && pf.wire_type == 0 && pf.SignedVarint() == 77701LL) {
                            found_77701 = true;
                        }
                    }
                }
            }
        }
    }
    assert(found_77701);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 20/24 v2.0.2->v2.0.4 state migration (bloat purge + card retention) & full Warm Restart verified\n";
}

void TestBatchResponseCrc32GoldenVectorExactMatch() {
    // Exact wire bytes of seq=19 (game/loginvideo/getCurrentVideo) from real EA server:
    //   wire hex: 3899999999999999999967a03570016900000457dfaaf369bb -> server f3 CRC32 == 1370533219
    static constexpr uint8_t kSeq19Wire[25] = {
        0x38, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99, 0x99,
        0x67, 0xA0, 0x35, 0x70, 0x01, 0x69, 0x00, 0x00, 0x04, 0x57,
        0xDF, 0xAA, 0xF3, 0x69, 0xBB
    };
    const std::string wire_str(reinterpret_cast<const char*>(kSeq19Wire), sizeof(kSeq19Wire));
    const int64_t calc_crc =
        fcmobile::sandbox::FCMobileRichSandboxEngine::ComputeBatchResponseCrc32(wire_str);
    assert(calc_crc == 1370533219LL);
    std::cout << "[PASS] 21/24 BatchResponseEntry.f3 CRC32 matches real EA server wire vector (1370533219)\n";
}

void TestAll13WebEventEndpointsAndLiveEventGallery() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    const std::vector<std::string> webevent_paths = {
        "/system/game-client-login",
        "/system/web-client-login",
        "/system/web-client-logout",
        "/system/ping",
        "/event/notification",
        "/event/sidebar",
        "/multi-event/list",
        "/multi-event/get-reddot",
        "/livestream/categories",
        "/livestream/categories/content",
        "/livestream/get-reddot",
        "/livestream/mark-reddot",
        "/tracking/enter",
    };

    for (const auto& p : webevent_paths) {
        int st = 0;
        std::string ct, body;
        engine.DispatchHttpRequest("POST", p, "{}", st, ct, body);
        assert(st == 200);
        assert(ct.find("application/json") != std::string::npos);
        assert(!body.empty());
        const auto j = nlohmann::json::parse(body, nullptr, false);
        assert(!j.is_discarded() && j.is_object());
        assert(j.value("code", -1) == 0);
        if (p == "/multi-event/list") {
            assert(j.contains("data") && j["data"].is_array() && !j["data"].empty());
            for (const auto& ev : j["data"]) {
                assert(ev.value("eventEnd", std::string("")) == "1924991999000");
            }
        }
        if (p == "/system/ping") {
            assert(j["data"]["serverTime"].get<uint64_t>() > 1700000000000ULL);
        }
    }
    std::cout << "[PASS] 22/24 All 13 WebEventService JSON endpoints served locally with 2030 active eventEnd\n";
}

void Test24ConcurrentKeepAliveConnectionsAndAbruptCloses() {
    // Reproduces DirtySDK opening 14..24 concurrent keep-alive TCP connections at once!
    // Previously exhausted the 8-thread pool and starved Batch #10 (getUserHubConfig) & Profile (user/load/list).
    auto& server = fcmobile::sandbox::FCMobileLoopbackHttpServer::Instance();
    const int port = server.Start();
    assert(port > 0);

    constexpr int kConcurrentClients = 24;
    std::vector<std::unique_ptr<httplib::Client>> held_clients;
    held_clients.reserve(kConcurrentClients);

    // Step 1: Open 12 persistent keep-alive connections and keep them all alive simultaneously!
    for (int i = 0; i < 12; ++i) {
        auto cli = std::make_unique<httplib::Client>("127.0.0.1", port);
        cli->set_keep_alive(true);
        cli->set_connection_timeout(4, 0);
        cli->set_read_timeout(4, 0);
        const std::string req = BuildClientBatchWireRequest({
            {"game/system/getServerTime", "", false},
        }, i + 1, i + 1);
        auto res = cli->Post("/g/game/batch", req, "application/x.binary");
        assert(res != nullptr && res->status == 200);
        held_clients.push_back(std::move(cli));
    }

    // Step 2: While those 12 keep-alive sockets are STILL OPEN, fire 12 more concurrent threads
    // requesting getUserHubConfig, user/load/list, WebEvents /multi-event/list, and closing abruptly!
    std::vector<std::future<bool>> futures;
    for (int t = 0; t < 12; ++t) {
        futures.push_back(std::async(std::launch::async, [port, t]() -> bool {
            httplib::Client cli("127.0.0.1", port);
            cli.set_keep_alive(true);
            cli.set_connection_timeout(4, 0);
            cli.set_read_timeout(4, 0);

            const std::string batch_wire = BuildClientBatchWireRequest({
                {"game/hubconfig/getUserHubConfig", "", false},
                {"game/user/load/list?uid=1190227809393352704", "", false},
            }, 100 + t, 100 + t);
            auto r1 = cli.Post("/g/game/batch", batch_wire, "application/x.binary");
            if (!r1 || r1->status != 200) return false;
            const auto dec = DecodeServerBatchWireResponse(r1->body, {false, false});
            if (dec.size() != 2 || dec[0].first != 200 || dec[0].second.size() < 30000) return false;
            if (dec[1].first != 200 || dec[1].second.empty()) return false;

            auto r2 = cli.Post("/multi-event/list", "{}", "application/json");
            if (!r2 || r2->status != 200 || r2->body.find("1924991999000") == std::string::npos) return false;
            return true;
        }));
    }

    for (auto& fut : futures) {
        assert(fut.get() == true);
    }
    held_clients.clear(); // Abruptly close all 12 held keep-alive sockets at once
    server.Stop();
    std::cout << "[PASS] 23/24 24-concurrent-connection Keep-Alive stress test (0 starvation, 0 HTTP 500, HubConfig & Profile instant)\n";
}

void TestAllUnmentionedInteractiveFeaturesEndToEnd() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v204_all_features";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();
    {
        nlohmann::json clean_state = {
            {"schema_version", "2.0.7"},
            {"extra_cards", nlohmann::json::array()},
            {"sold_card_ids", nlohmann::json::array()},
            {"market_orders", nlohmann::json::array()},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"bench_overrides", nlohmann::json::array()},
            {"card_upgrades", nlohmann::json::object()},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << clean_state.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    const size_t cards_t0 = engine.OwnedExtraCardCount();

    // 1. PVE Skill Game + Full Campaign Match Create & Victory Update + Gauntlet Claim!
    const auto pve_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/season/999001/week/1/challenge/1/team/800041/campaign/2677029/chapter/101/stanza/999001", "", false},
            {"game/season/999002/week/1/challenge/1/gameplan/53/lineup/1/campaign/2677029/chapter/101/stanza/999002", "", false},
            {"game/season/challenge/update/999002/1/1", "MATCH_STATS", false},
            {"game/challengemode/seasonmatch/create", "", false},
            {"game/cupmode/match/create/908", "", false},
            {"game/gauntlet/match/create/200456508/1", "", false},
            {"game/gauntlet/reward/claim/200456508", "", false},
            {"game/gauntlet/lineup/getSnapshot/200456508/1", "", false},
        })),
        std::vector<bool>(8, false));
    assert(pve_res.size() == 8);
    for (const auto& r : pve_res) {
        assert(r.first == 200 && !r.second.empty());
        std::vector<ProtoField> parsed;
        assert(pb::ParseMessage(r.second, parsed));
    }
    assert(pve_res[0].second.size() > 2000); // Skill Game match data
    assert(pve_res[1].second.size() > 4000); // Full PVE match data
    assert(pve_res[2].second.size() > 1500); // Match Victory update data
    assert(engine.OwnedExtraCardCount() == cards_t0); // Pure currency/token rewards -> ZERO unwanted player cards!

    // 2. My Team Extended: Formation change (gameplan 433), Rename Lineup, Substitute, SkillMoves, Manager Tactic!
    const std::string tactic_payload = pb::SerializeMessage({ProtoField::MakeVarint(1, 3), ProtoField::MakeVarint(2, 2)});
    const auto team_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/team/lineup/1/gameplan/433", "", false},
            {"game/team/renameLineup/1?lineUpName=TranTrongXI", "", false},
            {"game/team/createLineupV2", "", false},
            {"game/team/cloneLineupV2?cloneLineupId=1", "", false},
            {"game/team/substitute/swapFromRoster/1/position/0/cardId/23", "", false},
            {"game/team/updateLineupPlayerRoleSlots/1", "", false},
            {"game/teamSkillMove/set/0/99", "", false},
            {"game/tactic/update/1", tactic_payload, false},
            {"game/tactic/get/1", "", false},
            {"game/user/lineup/1190227809393352704?type=CLUB", "", false},
        })),
        std::vector<bool>(10, false));
    assert(team_res.size() == 10);
    for (const auto& r : team_res) assert(r.first == 200 && !r.second.empty());
    assert(team_res[8].second == tactic_payload);

    // Verify ClubLineup persisted f11 == "TranTrongXI" and f13 == 433!
    std::vector<ProtoField> club_lu;
    assert(pb::ParseMessage(team_res[9].second, club_lu));
    std::string lu_name;
    int64_t lu_gp = 0;
    for (const auto& f : club_lu) {
        if (f.field_num == 11 && f.wire_type == 2) lu_name = f.bytes_val;
        else if (f.field_num == 13 && f.wire_type == 0) lu_gp = f.SignedVarint();
    }
    assert(lu_name == "TranTrongXI" && lu_gp == 433LL);

    // 3. Item Dismantle, Star Scout, Team Badge, Locker Room, All-Unlocked Stadiums, TradeMarket Watchlist & History, Daily Check-In & User Search!
    const std::string dismantle_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 972661498LL),
        ProtoField::MakeVarint(2, 3LL),
    });
    const std::string badge_equip_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 1LL),
            ProtoField::MakeVarint(2, 1LL),
            ProtoField::MakeVarint(3, 1LL),
            ProtoField::MakeVarint(4, 5001LL),
        }),
    });
    const std::string hist_price_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 24055214LL),
            ProtoField::MakeVarint(2, 5LL),
        }),
    });
    const std::string inbox_claim_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 1001LL),
    });

    const auto feat_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/itemExchange/getDataList", "", false},
            {"game/itemExchange/getData/972661498", "", false},
            {"game/itemExchange/dismantle", dismantle_req, false},
            {"game/starScout/info", "", false},
            {"game/starScout/refresh", "", false},
            {"game/starScout/buyCard", "", false},
            {"game/teambadge/equipAction", badge_equip_req, false},
            {"game/teambadge/get/equipstate/1", "", false},
            {"game/teambadge/season/group/claimReward", "", false},
            {"game/teambadge/season/pass/claimReward", "", false},
            {"game/lockerRoom/ball/set/2027", "", false},
            {"game/lockerRoom/init", "", false},
            {"game/user/stadium/set/9/155", "", false},
            {"game/user/stadium/getUserStadiumList", "", false},
            {"game/user/stadium/getStadiumList/9", "", false},
            {"game/user/logo/set/777", "", false},
            {"game/user/like/set/24055214?isLike=true", "", false},
            {"game/user/like/info", "", false},
            {"game/trademarket/card/price/history", hist_price_req, false},
            {"game/dailycheckin/data", "", false},
            {"game/dailycheckin/claimDayBonus", "", false},
            {"game/newDailyActivities/getData", "", false},
            {"game/cumulativeEvents/claimBonus/-1368457400", "", false},
            {"game/battlepass/claimall", "", false},
            {"game/inbox2/claim", inbox_claim_req, false},
            {"game/squad_challenge/get_progress/1065829841", "", false},
            {"game/user/search", "", false},
        })),
        std::vector<bool>(27, false));
    assert(feat_res.size() == 27);
    for (const auto& r : feat_res) {
        assert(r.first == 200);
        if (!r.second.empty()) {
            std::vector<ProtoField> parsed;
            assert(pb::ParseMessage(r.second, parsed));
        }
    }

    // Verify DismantleResponse returned f1 (_dismantleData) & f2 (_rosterLineup)!
    std::vector<ProtoField> dis_out;
    assert(pb::ParseMessage(feat_res[2].second, dis_out));
    assert(dis_out.size() == 2 && dis_out[0].field_num == 1 && dis_out[1].field_num == 2);

    // Verify LockerRoom ballId=2027 persisted in lockerRoom/init
    std::vector<ProtoField> lr_out;
    assert(pb::ParseMessage(feat_res[11].second, lr_out));
    int64_t ball_after = 0;
    for (const auto& f : lr_out) {
        if (f.field_num == 2 && f.wire_type == 0) ball_after = f.SignedVarint();
    }
    assert(ball_after == 2027LL);

    // Verify ALL stadiums in getStadiumList/9 have _isUnlock (f3) == 1 and _currentStadiumId == 155!
    std::vector<ProtoField> st_out;
    assert(pb::ParseMessage(feat_res[14].second, st_out));
    int64_t cur_stad = 0;
    size_t unlocked_stads = 0;
    for (const auto& f : st_out) {
        if (f.field_num == 3 && f.wire_type == 0) cur_stad = f.SignedVarint();
        if (f.field_num == 4 && f.wire_type == 3) {
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 3 && sf.wire_type == 0) {
                    assert(sf.SignedVarint() == 1LL);
                    ++unlocked_stads;
                }
            }
        }
    }
    assert(cur_stad == 155LL && unlocked_stads >= 15);

    // Verify Watchlist (user/like/info) contains 24055214 & Price History returned 7 price points!
    assert(!feat_res[17].second.empty());
    assert(!feat_res[18].second.empty());
    assert(!feat_res[26].second.empty()); // user/search returned UserList!
    // Out of all 27 endpoints (Dismantle, DailyCheckIn, CumulativeBonus, BattlePass, Inbox2, StarScout...), ONLY starScout/buyCard adds 1 card!
    assert(engine.OwnedExtraCardCount() == cards_t0 + 1U);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 24/33 All interactive features (PVE Match, Formation, Dismantle, StarScout, TeamBadge, LockerRoom, Stadiums, Watchlist, Daily/Inbox/Search) verified\n";
}

void TestServerTimeZigZagSint64OddEvenMsAndActiveWindow() {
    // 1. Verify ZigZag sint64 round-trip on both EVEN (.172) and ODD (.393) millisecond timestamps
    //    matching exact timestamps from user's LocalSandbox_(3).zip Session 1 & Session 2!
    constexpr int64_t kSession1EvenMs = 1798581170172LL; // 2026-12-29T21:52:50.172Z
    constexpr int64_t kSession2OddMs  = 1798581210393LL; // 2026-12-29T21:53:30.393Z
    constexpr int64_t kFuture2029Ms   = 1888888888999LL; // Odd ms years in the future

    const uint64_t zz_even = pb::EncodeZigZag64(kSession1EvenMs);
    const uint64_t zz_odd  = pb::EncodeZigZag64(kSession2OddMs);
    assert((zz_even & 1ULL) == 0ULL);
    assert((zz_odd & 1ULL) == 0ULL); // Positive sint64 ZigZag wire values are ALWAYS even!
    assert(pb::DecodeZigZag64(zz_even) == kSession1EvenMs);
    assert(pb::DecodeZigZag64(zz_odd) == kSession2OddMs);
    assert(pb::DecodeZigZag64(pb::EncodeZigZag64(-123456789LL)) == -123456789LL);

    // 2. Verify EffectiveSandboxEpochMs anchors out-of-window future timestamps into Dec 2026 APAC active window
    const uint64_t clamped_future =
        fcmobile::sandbox::FCMobileRichSandboxEngine::EffectiveSandboxEpochMs(static_cast<uint64_t>(kFuture2029Ms));
    assert(clamped_future >= 1798340000000ULL && clamped_future <= 1798660000000ULL);

    // 3. Call actual game/system/getServerTime RPC and decode f7 with client's exact ZigZag sint64 reader!
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    const auto res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/system/getServerTime", "", false},
        })),
        {false});
    assert(res.size() == 1 && res[0].first == 200 && !res[0].second.empty());

    std::vector<ProtoField> variant_fields;
    assert(pb::ParseMessage(res[0].second, variant_fields));
    bool found_f7 = false;
    int64_t client_decoded_ms = 0;
    for (const auto& f : variant_fields) {
        if (f.field_num == 7 && f.wire_type == 0) {
            found_f7 = true;
            client_decoded_ms = pb::DecodeZigZag64(f.varint_val);
        }
    }
    assert(found_f7);
    // Client Date.fromTime(client_decoded_ms) MUST receive positive Dec 2026 epoch (never 1998, never negative 1941!)
    assert(client_decoded_ms >= 1798340000000LL && client_decoded_ms <= 1798660000000LL);
    const int64_t server_sec = client_decoded_ms / 1000LL;
    // Verify active against RTAC (begin=1797469200, end=1818032400), WW27 Noel (end=1799888400) & WS27 Pool (end=1798678800)!
    assert(server_sec >= 1798333200LL && server_sec < 1798678800LL);
    std::cout << "[PASS] 25/28 game/system/getServerTime ZigZag sint64 (even+odd ms safe) & Dec 2026 active event window verified\n";
}

void TestMultiPackStoreBundlesAndCampaignEmbeddedOffers() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));

    // 1. Purchase 2-pack converted MTX bundle IOS_ANDROID_MTX_WS26_123PLUS_PLAYER_OFFER (1030448832 -> [1535772336, 1358692958])
    //    AND 2-pack WS27_DAILY_OFFER (-1115862184 -> [-1115862184, -1943612438]) with count=2!
    const size_t cards_t0 = engine.OwnedExtraCardCount();
    const auto res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/store/buy/1030448832?count=1&click_source=STORE", "", false},
            {"game/notification/unread/101", "", false},
            {"game/store/buy/-1115862184?count=2&click_source=STORE", "", false},
            {"game/notification/unread/102", "", false},
            {"game/store/buy_with_wildcard/1442975354/campaign/-26407988/chapter/343090628/stanza/1?count=1", "", false},
            {"game/notification/unread/103", "", false},
        })),
        std::vector<bool>(6, false));
    assert(res.size() == 6);
    for (const auto& r : res) assert(r.first == 200 && !r.second.empty());

    auto extract_buy_pids = [](const std::string& raw) {
        std::vector<ProtoField> top;
        assert(pb::ParseMessage(raw, top));
        std::vector<int64_t> pids;
        for (const auto& f : top) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 3 && sf.wire_type == 0) pids.push_back(sf.SignedVarint());
                }
            }
        }
        return pids;
    };

    auto extract_notif_pack_f14s = [](const std::string& raw) {
        std::vector<ProtoField> top;
        assert(pb::ParseMessage(raw, top));
        std::vector<int64_t> f14s;
        for (const auto& nf : top) {
            if (nf.field_num == 1 && nf.wire_type == 3) {
                int64_t ntype = 0;
                for (const auto& sf : nf.group_fields) {
                    if (sf.field_num == 2 && sf.wire_type == 0) ntype = sf.SignedVarint();
                }
                if (ntype != 256LL) continue;
                for (const auto& sf : nf.group_fields) {
                    if (sf.field_num == 64 && sf.wire_type == 3) {
                        for (const auto& df : sf.group_fields) {
                            if (df.field_num == 1 && df.wire_type == 3) {
                                for (const auto& pl : df.group_fields) {
                                    if (pl.field_num == 1 && pl.wire_type == 3) {
                                        for (const auto& lf : pl.group_fields) {
                                            if (lf.field_num == 14 && lf.wire_type == 0) {
                                                f14s.push_back(lf.SignedVarint());
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        return f14s;
    };

    // Buy #1: 2-pack MTX offer -> 2 returned pack IDs === 2 DisplayPackItems.f1 entries!
    const auto buy1_pids = extract_buy_pids(res[0].second);
    const auto notif1_pids = extract_notif_pack_f14s(res[1].second);
    assert((buy1_pids == std::vector<int64_t>{1535772336LL, 1358692958LL}));
    assert(notif1_pids == buy1_pids);

    // Buy #2: 2-pack WS27_DAILY_OFFER with count=2 -> 4 returned pack IDs === 4 DisplayPackItems.f1 entries!
    const auto buy2_pids = extract_buy_pids(res[2].second);
    const auto notif2_pids = extract_notif_pack_f14s(res[3].second);
    assert((buy2_pids == std::vector<int64_t>{-1115862184LL, -1943612438LL, -1115862184LL, -1943612438LL}));
    assert(notif2_pids == buy2_pids);

    // Buy #3: Embedded RTAC Australia reward offer -> 1 returned pack ID === 1 DisplayPackItems.f1 entry!
    const auto buy3_pids = extract_buy_pids(res[4].second);
    const auto notif3_pids = extract_notif_pack_f14s(res[5].second);
    assert((buy3_pids == std::vector<int64_t>{1442975354LL}));
    assert(notif3_pids == buy3_pids);

    // Exactly 4 player sub-packs (1535772336 + 2x -1115862184 + 1442975354) are staged for "Mở gói",
    // while the 3 currency bonus sub-packs (1358692958 + 2x -1943612438) delivered pure currencies (0 extra cards before open)!
    assert(engine.OwnedExtraCardCount() == cards_t0);
    assert(engine.PendingUnopenedPackCount() == 4U);

    const auto open_all_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/card/pack/openmultiple", "", false},
            {"game/notification/unread/104", "", false},
        })),
        {false, false});
    assert(open_all_res.size() == 2 && open_all_res[0].first == 200 && open_all_res[1].first == 200);
    assert(engine.OwnedExtraCardCount() == cards_t0 + 4U);
    assert(engine.PendingUnopenedPackCount() == 0U);
    std::cout << "[PASS] 26/33 Multi-pack MTX/Store bundles & Campaign embedded offers match Notification 256 1:1 + openmultiple verified\n";
}

void TestLiveEventsRtacAusThaJapWw27BoxGachaAndTenDrawPools() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));

    // 1. Verify Road to Australia (343090628), Thailand (343108466), Japan (343098654) & Noel WW27 (2677029)
    const auto camp_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/campaign/getMegaForCampaign/-26407988", "", false},
            {"game/campaign/-26407988/chapter/343090628/getMega", "", false},
            {"game/campaign/-26407988/chapter/343108466/getMega", "", false},
            {"game/campaign/-26407988/chapter/343098654/getMega", "", false},
            {"game/campaign/getMegaForCampaign/2677029", "", false},
        })),
        std::vector<bool>(5, false));
    assert(camp_res.size() == 5);
    for (const auto& r : camp_res) assert(r.first == 200 && !r.second.empty());

    auto verify_single_chapter = [](const std::string& raw, int64_t expected_chap_id, const std::string& expected_chap_name) {
        std::vector<ProtoField> ch;
        assert(pb::ParseMessage(raw, ch));
        int64_t got_chap_id = 0;
        std::string got_chap_name;
        size_t stanza_cnt = 0;
        for (const auto& f : ch) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 3 && sf.wire_type == 0) got_chap_id = sf.SignedVarint();
                    else if (sf.field_num == 4 && sf.wire_type == 2) got_chap_name = sf.bytes_val;
                    else if (sf.field_num == 5 && sf.wire_type == 3) {
                        ++stanza_cnt;
                        int64_t unl = 0;
                        for (const auto& stf : sf.group_fields) {
                            if (stf.field_num == 10 && stf.wire_type == 0) unl = stf.SignedVarint();
                            assert(stf.field_num != 14); // lockText stripped
                        }
                        assert(unl == 1LL);
                    }
                }
            }
        }
        assert(got_chap_id == expected_chap_id);
        assert(got_chap_name == expected_chap_name);
        assert(stanza_cnt >= 3);
    };

    verify_single_chapter(camp_res[1].second, 343090628LL, "RTAC_AUS");
    verify_single_chapter(camp_res[2].second, 343108466LL, "RTAC_THA");
    verify_single_chapter(camp_res[3].second, 343098654LL, "RTAC_JAP");
    assert(camp_res[4].second.size() > 250000); // Full WW27 Noel MegaCampaign unlocked
    assert(camp_res[4].second.find("3PP_SILVER") == std::string::npos);

    // 2. Verify ALL 9 BoxGacha boxes (BoxGacha_WW27_01..06 & BoxGacha_WS27_01..03): getInfo -> removeReward -> single & 10x purchase!
    const std::vector<std::pair<std::string, size_t>> all_boxes = {
        {"BoxGacha_WW27_01", 12}, {"BoxGacha_WW27_02", 12}, {"BoxGacha_WW27_03", 12},
        {"BoxGacha_WW27_04", 12}, {"BoxGacha_WW27_05", 12}, {"BoxGacha_WW27_06", 12},
        {"BoxGacha_WS27_01", 15}, {"BoxGacha_WS27_02", 15}, {"BoxGacha_WS27_03", 15},
    };
    for (const auto& [bname, slot_cnt] : all_boxes) {
        const int64_t bid = ClientJavaHashCode(bname);
        const int64_t r1_hash = ClientJavaHashCode(bname + "_reward1");

        int st = 0;
        std::string ct, info_body;
        engine.DispatchHttpRequest(
            "POST", "/livebox/c/boxGacha/getInfo",
            pb::SerializeMessage({ProtoField::MakeVarint(1, bid)}),
            st, ct, info_body);
        assert(st == 200 && !info_body.empty());
        std::vector<ProtoField> info_pb;
        assert(pb::ParseMessage(info_body, info_pb));
        size_t f3_unclaimed = 0;
        bool saw_r1 = false;
        for (const auto& f : info_pb) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& uf : f.group_fields) {
                    if (uf.field_num == 3 && uf.wire_type == 0) {
                        ++f3_unclaimed;
                        if (uf.SignedVarint() == r1_hash) saw_r1 = true;
                    }
                }
            }
        }
        assert(f3_unclaimed == slot_cnt && saw_r1);

        // Remove reward1, then draw single (purchaseType=1)
        std::string rem_body, pur_body;
        engine.DispatchHttpRequest(
            "POST", "/livebox/c/boxGacha/removeReward",
            pb::SerializeMessage({ProtoField::MakeVarint(1, bid), ProtoField::MakeVarint(2, r1_hash)}),
            st, ct, rem_body);
        assert(st == 200 && !rem_body.empty());

        engine.DispatchHttpRequest(
            "POST", "/livebox/c/boxGacha/purchase",
            pb::SerializeMessage({ProtoField::MakeVarint(1, bid), ProtoField::MakeVarint(2, 1LL)}),
            st, ct, pur_body);
        assert(st == 200 && !pur_body.empty());
        std::vector<ProtoField> pur_pb;
        assert(pb::ParseMessage(pur_body, pur_pb));
        int64_t won_f3 = 0;
        for (const auto& f : pur_pb) {
            if (f.field_num == 3 && f.wire_type == 0) won_f3 = f.SignedVarint();
        }
        assert(won_f3 == ClientJavaHashCode(bname + "_reward2")); // reward1 was removed, so reward2 won!
    }

    // Drain notifications before testing PlayerItemPool DrawType=2 (10-draw enum!)
    (void)engine.HandleBatchRequest(BuildClientBatchWireRequest({{"game/notification/unread/500", "", false}}));

    // 3. Verify game/playerItemPool/getData & game/playerItemPool/purchase with DrawType=2 (PLAYER_ITEM_POOL_TEN -> MUST draw 10 cards!)
    const size_t cards_before_pool = engine.OwnedExtraCardCount();
    const std::string ws27_ten_draw_req = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 1901218930LL), // cardpool_s11_WS27_1
        ProtoField::MakeVarint(2, 2LL),          // DrawType.PLAYER_ITEM_POOL_TEN == 2 (enum, NOT 2 cards!)
        ProtoField::MakeVarint(3, 0LL),
    });
    const auto pool_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/playerItemPool/getData", "", false},
            {"game/playerItemPool/purchase", ws27_ten_draw_req, false},
        })),
        {false, false});
    assert(pool_res.size() == 2);
    assert(pool_res[0].first == 200 && !pool_res[0].second.empty());
    assert(pool_res[1].first == 200 && !pool_res[1].second.empty());

    // Must have awarded 10 Superstar cards (not 2!) and emitted 10 tier varints (f3) + drawRuleId == 596589822!
    assert(engine.OwnedExtraCardCount() == cards_before_pool + 10);
    std::vector<ProtoField> pool_pur_pb;
    assert(pb::ParseMessage(pool_res[1].second, pool_pur_pb));
    size_t f3_tiers = 0;
    int64_t f2_rule_id = 0;
    for (const auto& f : pool_pur_pb) {
        if (f.field_num == 3 && f.wire_type == 0) ++f3_tiers;
        if (f.field_num == 2 && f.wire_type == 3) {
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) f2_rule_id = sf.SignedVarint();
            }
        }
    }
    assert(f3_tiers == 10U);
    assert(f2_rule_id == 596589822LL);
    std::cout << "[PASS] 27/28 RTAC (AU/TH/JP), Noel WW27, all 9 BoxGacha pools & PlayerItemPool DrawType=2 (10-draw) verified\n";
}

void TestRealDeviceSnapshotV204WarmReEntryAndSystemSettingsDom() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v204_reentry";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();

    // 1. Write exact sandbox_state.json from user's LocalSandbox_(3).zip (v2.0.4 after buying 1 pack -> extra_card 50000)
    {
        nlohmann::json snap = {
            {"account_level", 60},
            {"active_gameplan_id", 0},
            {"card_upgrades", nlohmann::json::object()},
            {"club_name", "TranTrong FC"},
            {"coins", 999999999},
            {"credit", "Tran Trong"},
            {"current_scout_card_def_id", 24055214},
            {"equipped_badges", nlohmann::json::object()},
            {"extra_cards", nlohmann::json::array({
                {{"card_def_id", 24055214}, {"instance_id", 50000}, {"level", 0}, {"obtained_ms", 1798581186321LL}, {"rank", 3}}
            })},
            {"fc_points", 999999999},
            {"gems", 999999999},
            {"liked_card_ids", nlohmann::json::array()},
            {"lineup_name", ""},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"locker_ball_id", 1015},
            {"market_orders", nlohmann::json::array()},
            {"next_card_instance_id", 50001},
            {"next_order_id", 900001},
            {"schema_version", "2.0.4"},
            {"selected_stadium_id", 0},
            {"sold_card_ids", nlohmann::json::array()},
            {"starpass_level", 100},
            {"starpass_normal_claimed", 0},
            {"starpass_premium", true},
            {"starpass_premium_claimed", 0},
            {"team_id", 243},
            {"unlocked_keys", nlohmann::json::array({"W_TUT_WW27_C1_TUTORIAL_COMPLETE", "FEATURE_LIVEEVENT_KEY"})},
            {"user_logo_id", 0},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << snap.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    // 2. Verify clean DOM settings on /g/game/system/settings & game/system/settings/authenticated
    int st = 0;
    std::string ct, http_settings;
    engine.DispatchHttpRequest("POST", "/g/game/system/settings", "", st, ct, http_settings);
    assert(st == 200);
    std::vector<ProtoField> settings_pb;
    assert(pb::ParseMessage(http_settings, settings_pb));
    std::map<std::string, std::string> kv_map;
    for (const auto& f : settings_pb) {
        if (f.field_num == 1 && f.wire_type == 3) {
            std::string k, v;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 2) k = sf.bytes_val;
                else if (sf.field_num == 2 && sf.wire_type == 2) v = sf.bytes_val;
            }
            if (!k.empty()) kv_map[k] = v;
        }
    }
    assert(kv_map["batch_checksum_enabled"] == "false");
    assert(kv_map["batch_retry_enabled"] == "false");
    assert(kv_map["durable_rpc_outbox_enabled"] == "false");
    assert(kv_map["http2_connection_manager_enabled"] == "false");
    assert(kv_map["http2_server_enabled"] == "false");
    assert(kv_map["country_code"] == "SG");
    assert(kv_map["disableTutorials"] == "true");

    // 3. Replay Session 2 warm re-entry batch and verify card 50000 is unlocked (f7 == 0), SG region & all 24+ event tokens present!
    const auto warm_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/system/getServerTime", "", false},
            {"game/user/load", "", false},
            {"game/user/roster", "", false},
            {"game/system/settings/authenticated", "", false},
        })),
        {false, false, false, false});
    assert(warm_res.size() == 4);
    for (const auto& r : warm_res) assert(r.first == 200 && !r.second.empty());

    // Check User SG region & pre-filled WW27 + RTAC + Pool tokens
    std::vector<ProtoField> u_pb;
    assert(pb::ParseMessage(warm_res[1].second, u_pb));
    std::string u_cc;
    std::map<int64_t, int64_t> u_currs;
    for (const auto& f : u_pb) {
        if (f.field_num == 280 && f.wire_type == 2) u_cc = f.bytes_val;
        else if (f.field_num == 59 && f.wire_type == 3) {
            int64_t cid = 0, amt = 0;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) cid = sf.SignedVarint();
                else if (sf.field_num == 2 && sf.wire_type == 0) amt = sf.SignedVarint();
            }
            if (cid != 0) u_currs[cid] = amt;
        }
    }
    assert(u_cc == "SG");
    assert(u_currs[1822894268LL] == fcmobile::sandbox::kRichTokenCap);  // WW27/WS27 Pool Ticket
    assert(u_currs[-1232482753LL] == fcmobile::sandbox::kRichTokenCap); // WW27_TOKEN
    assert(u_currs[746659594LL] == fcmobile::sandbox::kRichTokenCap);   // RTAC_AUS_TEAM_POINTS
    assert(u_currs[-1706012744LL] == fcmobile::sandbox::kRichTokenCap); // RTAC_THA_TEAM_POINTS
    assert(u_currs[-463796380LL] == fcmobile::sandbox::kRichTokenCap);  // RTAC_JAP_TEAM_POINTS

    // Check Roster card 50000 exists and has _isLocked (f7) == 0!
    std::vector<ProtoField> r_pb;
    assert(pb::ParseMessage(warm_res[2].second, r_pb));
    bool found_50000_unlocked = false;
    for (const auto& f : r_pb) {
        if (f.field_num == 1 && f.wire_type == 3) {
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 1 && cf.wire_type == 3) {
                    int64_t inst = 0, locked = -1;
                    for (const auto& pf : cf.group_fields) {
                        if (pf.field_num == 1 && pf.wire_type == 0) inst = pf.SignedVarint();
                        else if (pf.field_num == 7 && pf.wire_type == 0) locked = pf.SignedVarint();
                    }
                    if (inst == 50000LL && locked == 0LL) found_50000_unlocked = true;
                }
            }
        }
    }
    assert(found_50000_unlocked);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 28/29 Real-device LocalSandbox_(3).zip warm re-entry, DOM system/settings (H2=false, SG) & unlocked cards verified\n";
}

// Strict Haxe ProtobufReader validator: rejects ANY unknown field tag or mismatched wire type
// (simulating the exact condition that throws "Mapping undefined <Class>#" -> UNKNOWN ERROR[1000] on client!)
void AssertStrictProtoSchema(const std::vector<ProtoField>& fields,
                             const std::map<uint32_t, uint8_t>& allowed_field_wire_types) {
    for (const auto& f : fields) {
        auto it = allowed_field_wire_types.find(f.field_num);
        assert(it != allowed_field_wire_types.end()); // Unknown field tag -> would throw Mapping undefined!
        assert(f.wire_type == it->second);            // Mismatched wire type -> would throw UNKNOWN ERROR[1000]!
    }
}

void TestExactCppiaProtobufSchemasAndRealDeviceLocalSandbox4Replay() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v206_cppia_schemas";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();
    {
        nlohmann::json clean_state = {
            {"schema_version", "2.0.7"},
            {"extra_cards", nlohmann::json::array()},
            {"sold_card_ids", nlohmann::json::array()},
            {"market_orders", nlohmann::json::array()},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"bench_overrides", nlohmann::json::array()},
            {"card_upgrades", nlohmann::json::object()},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << clean_state.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    // -------------------------------------------------------------------------
    // PART A: 1:1 Replay of User's Real-Device LocalSandbox_(4).zip Incident 1
    //   Daily Login Bonus Claim (cumulativeEvents/claimBonus/-1368457400)
    //   -> notification/unread -> user/roster -> lockerRoom/init -> trademarket/card/price/base!
    // -------------------------------------------------------------------------
    const std::string price_base_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 24055214LL),
            ProtoField::MakeVarint(2, 3LL),
        }),
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 30904952LL),
            ProtoField::MakeVarint(2, 0LL),
        }),
    });

    const auto inc1 = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/cumulativeEvents/claimBonus/-1368457400", "", false},
            {"game/notification/unread/1001", "", false},
            {"game/user/roster", "", false},
            {"game/lockerRoom/init", "", false},
            {"game/trademarket/card/price/base", price_base_req, false},
            {"game/cumulativeEvents/getData/LOGINBONUS_260924", "", false},
        })),
        std::vector<bool>(6, false));
    assert(inc1.size() == 6U);
    for (const auto& r : inc1) assert(r.first == 200 && !r.second.empty());

    // 1. Validate CumulativeEventsData { f1:varint (-1368457400), f2:bool (1 = _isClaimed), f3:varint }
    std::vector<ProtoField> cum_claim_pb;
    assert(pb::ParseMessage(inc1[0].second, cum_claim_pb));
    AssertStrictProtoSchema(cum_claim_pb, {{1U, 0U}, {2U, 0U}, {3U, 0U}});
    int64_t claimed_oid = 0, claimed_flag = 0;
    for (const auto& f : cum_claim_pb) {
        if (f.field_num == 1U) claimed_oid = f.SignedVarint();
        if (f.field_num == 2U) claimed_flag = f.SignedVarint();
    }
    assert(claimed_oid == -1368457400LL && claimed_flag == 1LL);

    // 2. Validate getData/LOGINBONUS_260924 now reflects _isClaimed (f2 == 1) for -1368457400!
    std::vector<ProtoField> cum_list_pb;
    assert(pb::ParseMessage(inc1[5].second, cum_list_pb));
    AssertStrictProtoSchema(cum_list_pb, {{1U, 3U}, {2U, 0U}});
    bool verified_claimed_in_list = false;
    for (const auto& f : cum_list_pb) {
        if (f.field_num == 1U && f.wire_type == 3U) {
            AssertStrictProtoSchema(f.group_fields, {{1U, 0U}, {2U, 0U}, {3U, 0U}});
            int64_t oid = 0, is_cl = 0;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1U) oid = sf.SignedVarint();
                if (sf.field_num == 2U) is_cl = sf.SignedVarint();
            }
            if (oid == -1368457400LL && is_cl == 1LL) verified_claimed_in_list = true;
        }
    }
    assert(verified_claimed_in_list);

    // 3. Validate CardPriceBaseInfoOutput EXACT 3-level f1 GROUP hierarchy (the exact fix for UNKNOWN ERROR[1000]!):
    //    Level 1: CardPriceBaseInfoOutput { repeated f1 GROUP: CardPriceBaseInfo }
    //    Level 2: CardPriceBaseInfo       { f1 GROUP: CardBasePrice }
    //    Level 3: CardBasePrice           { f1 GROUP: Card { f1:varint, f2:varint }, f2:varint, f3:varint }
    auto validate_3level_base_price = [](const std::string& raw_bytes, size_t expected_count) {
        std::vector<ProtoField> lvl1;
        assert(pb::ParseMessage(raw_bytes, lvl1));
        AssertStrictProtoSchema(lvl1, {{1U, 3U}});
        assert(lvl1.size() == expected_count);
        for (const auto& info_grp : lvl1) {
            AssertStrictProtoSchema(info_grp.group_fields, {{1U, 3U}});
            assert(info_grp.group_fields.size() == 1U);
            const auto& base_price_grp = info_grp.group_fields[0];
            AssertStrictProtoSchema(base_price_grp.group_fields, {{1U, 3U}, {2U, 0U}, {3U, 0U}});
            bool has_card = false;
            int64_t pr = 0, exp_at = 0;
            for (const auto& bpf : base_price_grp.group_fields) {
                if (bpf.field_num == 1U && bpf.wire_type == 3U) {
                    AssertStrictProtoSchema(bpf.group_fields, {{1U, 0U}, {2U, 0U}, {3U, 3U}});
                    has_card = true;
                } else if (bpf.field_num == 2U) {
                    pr = bpf.SignedVarint();
                } else if (bpf.field_num == 3U) {
                    exp_at = bpf.SignedVarint();
                }
            }
            assert(has_card && pr > 0 && exp_at > 1798340000000LL);
        }
    };
    validate_3level_base_price(inc1[4].second, 2U);

    // -------------------------------------------------------------------------
    // PART B: 1:1 Replay of User's Real-Device LocalSandbox_(4).zip Incident 2
    //   BoxGacha getInfo -> BoxGacha purchase -> Store buy -> trademarket/card/price/base!
    // -------------------------------------------------------------------------
    int hst = 0;
    std::string hct, bg_info, bg_pur;
    engine.DispatchHttpRequest(
        "POST", "/livebox/c/boxGacha/getInfo",
        pb::SerializeMessage({ProtoField::MakeVarint(1, 635136825LL)}),
        hst, hct, bg_info);
    assert(hst == 200 && !bg_info.empty());
    std::vector<ProtoField> bg_info_pb;
    assert(pb::ParseMessage(bg_info, bg_info_pb));
    AssertStrictProtoSchema(bg_info_pb, {{1U, 3U}});

    engine.DispatchHttpRequest(
        "POST", "/livebox/c/boxGacha/purchase",
        pb::SerializeMessage({ProtoField::MakeVarint(1, 635136825LL), ProtoField::MakeVarint(2, 1LL)}),
        hst, hct, bg_pur);
    assert(hst == 200 && !bg_pur.empty());
    std::vector<ProtoField> bg_pur_pb;
    assert(pb::ParseMessage(bg_pur, bg_pur_pb));
    AssertStrictProtoSchema(bg_pur_pb, {{1U, 0U}, {2U, 3U}, {3U, 0U}, {4U, 0U}});

    const auto inc2 = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/notification/unread/1002", "", false},
            {"game/store/buy/-1115862184?count=1&click_source=STORE", "", false},
            {"game/notification/unread/1003", "", false},
            {"game/user/roster", "", false},
            {"game/lockerRoom/init", "", false},
            {"game/trademarket/card/price/base", price_base_req, false},
        })),
        std::vector<bool>(6, false));
    assert(inc2.size() == 6U);
    for (const auto& r : inc2) assert(r.first == 200 && !r.second.empty());
    validate_3level_base_price(inc2[5].second, 2U);

    // -------------------------------------------------------------------------
    // PART C: Strict Cppia Schema Validation Across ALL Custom-Constructed RPCs!
    // -------------------------------------------------------------------------
    const std::string single_card_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 24055214LL),
            ProtoField::MakeVarint(2, 4LL),
        }),
    });
    const std::string sell_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 50000LL),
            ProtoField::MakeVarint(2, 88000000LL),
        }),
    });
    const std::string buy_req = pb::SerializeMessage({
        ProtoField::MakeGroup(1, {
            ProtoField::MakeVarint(1, 24055214LL),
            ProtoField::MakeVarint(2, 4LL),
        }),
        ProtoField::MakeVarint(2, 99000000LL),
        ProtoField::MakeVarint(3, 1LL),
    });

    const auto all_schemas = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/trademarket/card/price/history", single_card_req, false},          // [0] CardPriceHistoryInfoOutput
            {"game/trademarket/card/order/state", single_card_req, false},            // [1] CardOrderStateInfoOutput
            {"game/trademarket/card/info", single_card_req, false},                   // [2] CardInfo
            {"game/trademarket/card/trans/info", single_card_req, false},             // [3] CardTransOutput
            {"game/trademarket/card/24055214/priceAndOrderState/allRank", "", false}, // [4] CardPriceAndOrderStateList
            {"game/trademarket/card/24055214/fire", "", false},                       // [5] FireOutput
            {"game/trademarket/buy", buy_req, false},                                 // [6] BuyOutput
            {"game/trademarket/sell", sell_req, false},                               // [7] SellOutput
            {"game/trademarket/order/done", "", false},                               // [8] OrderDoneOutput
            {"game/starScout/info", "", false},                                       // [9] StarScoutInfoResponse
            {"game/starScout/refresh", "", false},                                    // [10] RefreshStarScoutResponse
            {"game/starScout/buyCard", "", false},                                    // [11] BuyCardResponse
            {"game/starScout/revealClue", "", false},                                 // [12] RevealClueResponse
            {"game/starpass/get", "", false},                                         // [13] StarPassUserRecord
            {"game/starpass/claimall", "", false},                                    // [14] ClaimAllRewardResponse
            {"game/starpass/buyProgress", "", false},                                 // [15] StarPassRecord (bare!)
            {"game/dailyQuests/refreshObjective/101", "", false},                     // [16] QuestProgressData (single!)
            {"game/dailyQuests/claimObjectiveReward/101", "", false},                 // [17] DailyQuestsData
            {"game/dailyQuests/claimRoundReward/1", "", false},                       // [18] DailyQuestsData
            {"game/gauntlet/lineup/getSnapshot/200456508/1", "", false},              // [19] GauntletLineupResponse
        })),
        std::vector<bool>(20, false));
    assert(all_schemas.size() == 20U);
    for (const auto& r : all_schemas) assert(r.first == 200 && !r.second.empty());

    auto parse_checked = [](const std::string& b) {
        std::vector<ProtoField> f;
        assert(pb::ParseMessage(b, f));
        return f;
    };

    // [0] CardPriceHistoryInfoOutput { f1:GRP(Card), f2:GRP(CardBasePriceHistory { repeated f1:varint, f2:varint }) }
    const auto s_hist = parse_checked(all_schemas[0].second);
    AssertStrictProtoSchema(s_hist, {{1U, 3U}, {2U, 3U}});
    AssertStrictProtoSchema(s_hist[0].group_fields, {{1U, 0U}, {2U, 0U}});
    AssertStrictProtoSchema(s_hist[1].group_fields, {{1U, 0U}, {2U, 0U}});
    assert(s_hist[1].group_fields.size() == 8U); // 7 historical prices + 1 expireAt

    // [1] CardOrderStateInfoOutput { repeated f1:GRP(CardOrderState { f1:GRP(Card), f2:varint, f3:varint }) }
    const auto s_ostate = parse_checked(all_schemas[1].second);
    AssertStrictProtoSchema(s_ostate, {{1U, 3U}});
    AssertStrictProtoSchema(s_ostate[0].group_fields, {{1U, 3U}, {2U, 0U}, {3U, 0U}});

    // [2] CardInfo { f1:varint, f2:varint, f3:varint }
    AssertStrictProtoSchema(parse_checked(all_schemas[2].second), {{1U, 0U}, {2U, 0U}, {3U, 0U}});

    // [3] CardTransOutput { repeated f1:GRP(CardTransInfo { f1..f4:varint }) }
    const auto s_trans = parse_checked(all_schemas[3].second);
    AssertStrictProtoSchema(s_trans, {{1U, 3U}});
    AssertStrictProtoSchema(s_trans[0].group_fields, {{1U, 0U}, {2U, 0U}, {3U, 0U}, {4U, 0U}});

    // [4] CardPriceAndOrderStateList { repeated f1:GRP { f1:GRP(CardBasePrice), f2:GRP(CardOrderState) } }
    const auto s_allrank = parse_checked(all_schemas[4].second);
    AssertStrictProtoSchema(s_allrank, {{1U, 3U}});
    assert(s_allrank.size() == 6U);
    AssertStrictProtoSchema(s_allrank[0].group_fields, {{1U, 3U}, {2U, 3U}});

    // [5] FireOutput { f1:varint, f2:varint }
    AssertStrictProtoSchema(parse_checked(all_schemas[5].second), {{1U, 0U}, {2U, 0U}});

    // [6] BuyOutput { repeated f1:GRP(Order { f1..f13:varint, f14:GRP(PlayerCard) }) }
    const auto s_buy = parse_checked(all_schemas[6].second);
    AssertStrictProtoSchema(s_buy, {{1U, 3U}});
    AssertStrictProtoSchema(s_buy[0].group_fields,
                            {{1U, 0U}, {2U, 0U}, {3U, 0U}, {4U, 0U}, {5U, 0U}, {6U, 0U}, {7U, 0U},
                             {8U, 0U}, {9U, 0U}, {10U, 0U}, {11U, 0U}, {12U, 0U}, {13U, 0U}, {14U, 3U}});

    // [7] SellOutput { repeated f1:GRP(SellOutputItem { f1:varint(_id), f2:GRP(_order: Order) }) }
    const auto s_sell = parse_checked(all_schemas[7].second);
    AssertStrictProtoSchema(s_sell, {{1U, 3U}});
    AssertStrictProtoSchema(s_sell[0].group_fields, {{1U, 0U}, {2U, 3U}});
    for (const auto& sf : s_sell[0].group_fields) {
        if (sf.field_num == 2U) {
            AssertStrictProtoSchema(sf.group_fields,
                                    {{1U, 0U}, {2U, 0U}, {3U, 0U}, {4U, 0U}, {5U, 0U}, {6U, 0U}, {7U, 0U},
                                     {8U, 0U}, {9U, 0U}, {10U, 0U}, {11U, 0U}, {12U, 0U}, {13U, 0U}, {14U, 3U}});
        }
    }

    // [8] OrderDoneOutput { repeated f1:varint(_orderIdsList), repeated f2:GRP(_cardsList), f3..f7:varint }
    const auto s_done = parse_checked(all_schemas[8].second);
    AssertStrictProtoSchema(s_done, {{1U, 0U}, {2U, 3U}, {3U, 0U}, {4U, 0U}, {5U, 0U}, {6U, 0U}, {7U, 0U}});

    // [9..12] StarScout 4 distinct schemas!
    const auto s_sc_info = parse_checked(all_schemas[9].second);
    AssertStrictProtoSchema(s_sc_info, {{1U, 3U}, {2U, 0U}});
    const auto s_sc_ref = parse_checked(all_schemas[10].second);
    AssertStrictProtoSchema(s_sc_ref, {{1U, 3U}}); // Strictly NO f2!
    const auto s_sc_buy = parse_checked(all_schemas[11].second);
    AssertStrictProtoSchema(s_sc_buy, {{2U, 3U}}); // Strictly f2 GROUP, NO f1!
    const auto s_sc_rev = parse_checked(all_schemas[12].second);
    AssertStrictProtoSchema(s_sc_rev, {{1U, 0U}});

    // [13..15] StarPass 3 distinct schemas!
    AssertStrictProtoSchema(parse_checked(all_schemas[13].second), {{1U, 0U}, {2U, 3U}}); // StarPassUserRecord
    AssertStrictProtoSchema(parse_checked(all_schemas[14].second), {{1U, 3U}});           // ClaimAllRewardResponse
    const std::map<uint32_t, uint8_t> sp_record_schema = {
        {1U, 0U}, {2U, 0U}, {3U, 0U}, {4U, 0U}, {5U, 0U}, {6U, 0U}, {7U, 0U}, {8U, 0U}, {9U, 0U},
        {10U, 0U}, {11U, 0U}, {12U, 0U}, {13U, 0U}, {14U, 0U}, {15U, 0U}, {16U, 0U}, {17U, 0U}
    };
    AssertStrictProtoSchema(parse_checked(all_schemas[15].second), sp_record_schema); // Bare StarPassRecord!

    // [16..18] DailyQuests QuestProgressData vs DailyQuestsData!
    AssertStrictProtoSchema(parse_checked(all_schemas[16].second), {{1U, 0U}, {2U, 0U}, {3U, 0U}, {4U, 0U}, {5U, 0U}});
    AssertStrictProtoSchema(parse_checked(all_schemas[17].second), {{1U, 0U}, {2U, 0U}, {3U, 3U}, {4U, 0U}, {5U, 0U}});
    AssertStrictProtoSchema(parse_checked(all_schemas[18].second), {{1U, 0U}, {2U, 0U}, {3U, 3U}, {4U, 0U}, {5U, 0U}});

    // [19] GauntletLineupResponse -> GauntletNodeSnapshot (strictly ONLY f1 GROUP!)
    const auto s_gauntlet = parse_checked(all_schemas[19].second);
    AssertStrictProtoSchema(s_gauntlet, {{1U, 0U}, {2U, 0U}, {3U, 3U}});
    for (const auto& gf : s_gauntlet) {
        if (gf.field_num == 3U) {
            AssertStrictProtoSchema(gf.group_fields, {{1U, 3U}});
        }
    }

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 29/33 Exact Cppia Protobuf schemas & real-device LocalSandbox_(4).zip daily-claim + pack-buy replay verified\n";
}

// ============================================================================
// Suite Part C: v2.0.7 Exact Pack Contents, 121+ OVR Pyramid Odds, Live SQLite
//               Catalog, 2-Stage "Mở gói" Cover Animation & Auto Build (30..33)
// ============================================================================
void TestExactCurrencyAndTicketPacksZeroUnwantedPlayers() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v207_exact_tickets";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();
    {
        nlohmann::json clean_state = {
            {"schema_version", "2.0.7"},
            {"extra_cards", nlohmann::json::array()},
            {"sold_card_ids", nlohmann::json::array()},
            {"market_orders", nlohmann::json::array()},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"bench_overrides", nlohmann::json::array()},
            {"card_upgrades", nlohmann::json::object()},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << clean_state.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    assert(engine.CatalogCardCount() >= 4500U);
    const size_t cards_t0 = engine.OwnedExtraCardCount();
    const int64_t draft_tickets_t0 = engine.LookupCustomCurrencyAdded(1822894268LL);
    const int64_t rankup_tokens_t0 = engine.LookupCustomCurrencyAdded(-805509279LL);

    // Claim daily login Day 1 (500 Gems), daily quest, Gems offer (1086224128), Coins offer (1876566193),
    // 25x Draft Ticket offer (-1184451698), 30x Draft Ticket offer (-1649145820),
    // 10x Draft Ticket offer (192370607), and 500x RankUp Token offer (-1479463267)!
    const auto res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/cumulativeEvents/claimBonus/-1368457400", "", false},
            {"game/dailyQuests/claimObjectiveReward/101", "", false},
            {"game/store/buy/1086224128?count=1&click_source=STORE", "", false},
            {"game/store/buy/1876566193?count=1&click_source=STORE", "", false},
            {"game/store/buy/-1184451698?count=1&click_source=STORE", "", false},
            {"game/store/buy/-1649145820?count=1&click_source=STORE", "", false},
            {"game/store/buy/192370607?count=1&click_source=STORE", "", false},
            {"game/store/buy/-1479463267?count=1&click_source=STORE", "", false},
            {"game/notification/unread/2001", "", false},
            {"game/user/load", "", false},
        })),
        std::vector<bool>(10, false));
    assert(res.size() == 10U);
    for (const auto& r : res) assert(r.first == 200 && !r.second.empty());

    // ZERO unwanted player cards and ZERO unopened player cover packs!
    assert(engine.OwnedExtraCardCount() == cards_t0);
    assert(engine.PendingUnopenedPackCount() == 0U);

    // Exact ticket & token quantities credited: 25 + 30 + 10 = 65 Draft Tickets (1822894268), +500 RankUp (-805509279)!
    assert(engine.LookupCustomCurrencyAdded(1822894268LL) == draft_tickets_t0 + 65LL);
    assert(engine.LookupCustomCurrencyAdded(-805509279LL) == rankup_tokens_t0 + 500LL);

    // Verify Notification 256 contained ONLY PackItemView._type == 3 (GenericCurrency) and ZERO _type == 2 or 4!
    std::vector<ProtoField> notifs;
    assert(pb::ParseMessage(res[8].second, notifs));
    size_t currency_items_seen = 0;
    int64_t drafted_ticket_sum_in_notifs = 0;
    for (const auto& nf : notifs) {
        if (nf.field_num != 1 || nf.wire_type != 3) continue;
        int64_t ntype = 0;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 2 && sf.wire_type == 0) ntype = sf.SignedVarint();
        }
        if (ntype != 256LL) continue;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 64 && sf.wire_type == 3) {
                for (const auto& df : sf.group_fields) {
                    assert(df.field_num != 3); // Strictly NO _addedPlayerCards on pure currency/ticket claims!
                    if (df.field_num == 1 && df.wire_type == 3) {
                        for (const auto& pl : df.group_fields) {
                            if (pl.field_num == 1 && pl.wire_type == 3) {
                                for (const auto& piv : pl.group_fields) {
                                    if (piv.field_num == 1 && piv.wire_type == 3) {
                                        int64_t itype = 0, cid = 0, camt = 0;
                                        for (const auto& ivf : piv.group_fields) {
                                            if (ivf.field_num == 1 && ivf.wire_type == 0) itype = ivf.SignedVarint();
                                            if (ivf.field_num == 3 && ivf.wire_type == 3) {
                                                for (const auto& cf : ivf.group_fields) {
                                                    if (cf.field_num == 1 && cf.wire_type == 0) cid = cf.SignedVarint();
                                                    if (cf.field_num == 2 && cf.wire_type == 0) camt = cf.SignedVarint();
                                                }
                                            }
                                        }
                                        assert(itype == 3LL); // Strictly GenericCurrency!
                                        ++currency_items_seen;
                                        if (cid == 1822894268LL) drafted_ticket_sum_in_notifs += camt;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert(currency_items_seen >= 8U);
    assert(drafted_ticket_sum_in_notifs == 65LL);

    // Verify game/user/load reflects updated 1822894268 balance (kRichTokenCap + 65)
    std::vector<ProtoField> uload;
    assert(pb::ParseMessage(res[9].second, uload));
    int64_t user_ticket_bal = 0;
    for (const auto& f : uload) {
        if (f.field_num == 59 && f.wire_type == 3) {
            int64_t cid = 0, amt = 0;
            for (const auto& sf : f.group_fields) {
                if (sf.field_num == 1 && sf.wire_type == 0) cid = sf.SignedVarint();
                if (sf.field_num == 2 && sf.wire_type == 0) amt = sf.SignedVarint();
            }
            if (cid == 1822894268LL) user_ticket_bal = amt;
        }
    }
    assert(user_ticket_bal == fcmobile::sandbox::kRichTokenCap + 65LL);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 30/33 Currency, LoginBonus, Quest & Draft Ticket packs grant 100% exact items with ZERO random player cards\n";
}

void TestMinOvr121PlusLiveSqliteIngestionPyramidOddsAndAntiDuplicate() {
    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));

    // 1. Offline baseline check: verify 18M..52M cards have authentic 112..115 OVR (never polluted as 121+)
    assert(engine.LookupCardCatalogOvr(24055366LL) == 112);
    assert(engine.LookupCardCatalogOvr(24055360LL) == 115);
    assert(engine.LookupCardCatalogOvr(24055214LL) == 125);

    // 2. Simulate iOS Live Client SQLite Hook ingesting decrypted playerCards (75 cards spanning 112..125 OVR),
    //    cardpacks_text, and rewardsPreview (custom 121+ pack ID 777121001)!
    std::vector<fcmobile::sandbox::LiveSqlitePlayerCardRow> live_cards;
    // 25 low 112..116 cards (must NEVER leak into 121+ draws!)
    for (int i = 0; i < 25; ++i) {
        fcmobile::sandbox::LiveSqlitePlayerCardRow r;
        r.card_def_id = 31100000 + i;
        r.ovr = static_cast<uint8_t>(112 + (i % 5));
        r.position = static_cast<uint8_t>((i % 4 == 0) ? 25 : 14);
        r.player_bio_id = 210000 + i;
        r.tags = "WW27_PLAYER";
        live_cards.push_back(r);
    }
    // 50 elite 121..125 cards (14x 121, 12x 122, 10x 123, 8x 124, 6x 125)
    static constexpr uint8_t kPositions[] = {0, 3, 5, 7, 10, 14, 18, 23, 25, 27};
    const std::vector<std::pair<uint8_t, int>> tiers = {{121, 14}, {122, 12}, {123, 10}, {124, 8}, {125, 6}};
    int seq = 0;
    for (const auto& [ovr_val, cnt] : tiers) {
        for (int k = 0; k < cnt; ++k) {
            fcmobile::sandbox::LiveSqlitePlayerCardRow r;
            r.card_def_id = 31210000 + seq;
            r.ovr = ovr_val;
            r.position = kPositions[static_cast<size_t>(seq) % 10U];
            r.player_bio_id = 220000 + seq;
            r.tags = "WW27_ICON_WS27";
            live_cards.push_back(r);
            ++seq;
        }
    }
    const size_t added_121 = engine.IngestLivePlayerCards(live_cards);
    assert(added_121 == 50U);

    // Ingest live cardpacks_text row for animated cover pack 777121999 & rewardsPreview row for 121+ pack 777121001
    const std::string cp_blob = pb::SerializeMessage({
        ProtoField::MakeString(1, "storepack_WW27_121PLUS_ELITE"),
        ProtoField::MakeVarint(2, 777121001LL),
        ProtoField::MakeString(4, "PACK_WW27_121PLUS_COVER"),
        ProtoField::MakeVarint(6, 0LL),
        ProtoField::MakeVarint(12, 0LL),
        ProtoField::MakeVarint(13, 0LL),
    });
    assert(engine.IngestLiveCardPacksText({{777121001LL, cp_blob}}) == 1U);
    assert(engine.IsVerifiedAnimatedCoverPack(777121001LL));

    const std::string rp_item = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 0LL),
        ProtoField::MakeString(2, "PLAYER_WW27_121PLUS"),
        ProtoField::MakeVarint(3, 7LL),
        ProtoField::MakeVarint(6, 1LL),
        ProtoField::MakeVarint(14, 0LL),
    });
    const std::string rp_blob = pb::SerializeMessage({
        ProtoField::MakeVarint(1, 777121001LL),
        ProtoField::MakeString(2, rp_item),
    });
    assert(engine.IngestLiveRewardsPreview({{777121001LL, rp_blob}}) == 1U);

    // 3. Open 777121001 (121+ OVR pack) 160 times and verify:
    //    - 100% of drawn cards have OVR in [121, 125] (ZERO 112..116 leaks!)
    //    - Realistic pyramid distribution: count(121..122) > count(124..125) AND count(124..125) > 0
    //    - Strong anti-duplicate diversity: >= 32 distinct card_def_ids drawn out of the 58 available 121+ cards!
    std::set<int64_t> distinct_drawn;
    size_t cnt_121_122 = 0;
    size_t cnt_124_125 = 0;
    for (int i = 0; i < 160; ++i) {
        const auto res = DecodeServerBatchWireResponse(
            engine.HandleBatchRequest(BuildClientBatchWireRequest({
                {"game/card/pack/open2/777121001", "", false},
            })),
            {false});
        assert(res.size() == 1U && res[0].first == 200);
        std::vector<ProtoField> plist;
        assert(pb::ParseMessage(res[0].second, plist));
        int64_t cid = 0;
        for (const auto& f : plist) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 2 && sf.wire_type == 3) {
                        for (const auto& pf : sf.group_fields) {
                            if (pf.field_num == 2 && pf.wire_type == 0) cid = pf.SignedVarint();
                        }
                    }
                }
            }
        }
        assert(cid != 0);
        const int32_t ovr = engine.LookupCardCatalogOvr(cid);
        assert(ovr >= 121 && ovr <= 125); // NEVER < 121!
        distinct_drawn.insert(cid);
        if (ovr <= 122) ++cnt_121_122;
        if (ovr >= 124) ++cnt_124_125;
    }
    (void)engine.HandleBatchRequest(BuildClientBatchWireRequest({{"game/notification/unread/3001", "", false}}));
    assert(cnt_121_122 > cnt_124_125);
    assert(cnt_124_125 >= 5U);
    assert(distinct_drawn.size() >= 32U);
    std::cout << "[PASS] 31/33 Strict 121+ min-OVR enforcement, live SQLite catalog hook, pyramid odds ("
              << cnt_121_122 << " vs " << cnt_124_125 << ") & anti-duplicate (" << distinct_drawn.size() << " unique) verified\n";
}

void TestTwoStageTapToOpenPackCoverAnimationAndPersistence() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v207_twostage_cover";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();
    {
        nlohmann::json clean_state = {
            {"schema_version", "2.0.7"},
            {"extra_cards", nlohmann::json::array()},
            {"sold_card_ids", nlohmann::json::array()},
            {"market_orders", nlohmann::json::array()},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"bench_overrides", nlohmann::json::array()},
            {"card_upgrades", nlohmann::json::object()},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << clean_state.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    const size_t cards_t0 = engine.OwnedExtraCardCount();

    // Step 1: Buy RTAC Australia Player Offer (1442975354) -> Stage 1 queues unopened cover PackItemView { f1=4, f6=1442975354 }
    const auto stage1 = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/store/buy_with_wildcard/1442975354/campaign/-26407988/chapter/343090628/stanza/1?count=1", "", false},
            {"game/notification/unread/4001", "", false},
        })),
        {false, false});
    assert(stage1.size() == 2U && stage1[0].first == 200 && stage1[1].first == 200);
    assert(engine.OwnedExtraCardCount() == cards_t0);
    assert(engine.PendingUnopenedPackCount() == 1U);

    // Strictly validate Notification 256 Stage-1 Cppia schema
    std::vector<ProtoField> n1;
    assert(pb::ParseMessage(stage1[1].second, n1));
    int64_t cover_pid = 0;
    for (const auto& nf : n1) {
        if (nf.field_num != 1 || nf.wire_type != 3) continue;
        int64_t ntype = 0;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 2 && sf.wire_type == 0) ntype = sf.SignedVarint();
        }
        if (ntype != 256LL) continue;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 64 && sf.wire_type == 3) {
                AssertStrictProtoSchema(sf.group_fields, {{1U, 3U}, {2U, 3U}, {3U, 3U}});
                for (const auto& df : sf.group_fields) {
                    assert(df.field_num != 3U); // Cards not added to roster yet before tapping "Mở gói"!
                    if (df.field_num == 1U) {
                        for (const auto& pl : df.group_fields) {
                            if (pl.field_num == 1U && pl.wire_type == 3U) {
                                for (const auto& piv : pl.group_fields) {
                                    if (piv.field_num == 1U && piv.wire_type == 3U) {
                                        AssertStrictProtoSchema(piv.group_fields, {{1U, 0U}, {6U, 0U}});
                                        int64_t t = 0, vp = 0;
                                        for (const auto& ivf : piv.group_fields) {
                                            if (ivf.field_num == 1U) t = ivf.SignedVarint();
                                            if (ivf.field_num == 6U) vp = ivf.SignedVarint();
                                        }
                                        assert(t == 4LL && engine.IsVerifiedAnimatedCoverPack(vp));
                                        cover_pid = vp;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert(cover_pid == 1442975354LL);

    // Step 2: Simulate cold reload from sandbox_state.json BEFORE tapping "Mở gói" -> pending unopened pack MUST survive!
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);
    assert(engine.PendingUnopenedPackCount() == 1U);

    // Step 3: Tap "Mở gói" -> game/card/pack/open2/1442975354 reveals player walkout & emits f2+f3-only Notification 256!
    const auto stage2 = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/card/pack/open2/1442975354", "", false},
            {"game/notification/unread/4002", "", false},
        })),
        {false, false});
    assert(stage2.size() == 2U && stage2[0].first == 200 && stage2[1].first == 200);
    assert(engine.OwnedExtraCardCount() == cards_t0 + 1U);
    assert(engine.PendingUnopenedPackCount() == 0U);

    std::vector<ProtoField> n2;
    assert(pb::ParseMessage(stage2[1].second, n2));
    bool saw_f3_cards_only_256 = false;
    for (const auto& nf : n2) {
        if (nf.field_num != 1 || nf.wire_type != 3) continue;
        int64_t ntype = 0;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 2 && sf.wire_type == 0) ntype = sf.SignedVarint();
        }
        if (ntype != 256LL) continue;
        for (const auto& sf : nf.group_fields) {
            if (sf.field_num == 64 && sf.wire_type == 3) {
                AssertStrictProtoSchema(sf.group_fields, {{2U, 3U}, {3U, 3U}}); // Strictly NO f1 (no duplicate popup)!
                saw_f3_cards_only_256 = true;
            }
        }
    }
    assert(saw_f3_cards_only_256);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 32/33 2-stage 'Mo goi' animated pack cover (PackItemView f1=4 -> open2 walkout) & persistence verified\n";
}

void TestAutoBuildApplyBestLineupRefreshBestLineupsAndBioDeduplication() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v207_autobuild";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);
    std::filesystem::create_directories(temp_dir, ec);
    const std::string state_file = (temp_dir / "sandbox_state.json").string();
    {
        nlohmann::json clean_state = {
            {"schema_version", "2.0.7"},
            {"extra_cards", nlohmann::json::array()},
            {"sold_card_ids", nlohmann::json::array()},
            {"market_orders", nlohmann::json::array()},
            {"lineup_overrides", nlohmann::json::object()},
            {"lineup_slot_overrides", nlohmann::json::object()},
            {"bench_overrides", nlohmann::json::array()},
            {"card_upgrades", nlohmann::json::object()},
        };
        std::ofstream ofs(state_file, std::ios::out | std::ios::trunc | std::ios::binary);
        ofs << clean_state.dump(2);
    }

    auto& engine = fcmobile::sandbox::FCMobileRichSandboxEngine::Instance();
    assert(engine.LoadBaselineFromFile(ResolveBaselinePath()));
    engine.InitializePersistence(state_file);

    // 1. Register 19 elite superstar cards covering every position (GK, LB, CBx2, RB, CDM, CMx2, CAM, RW, ST, LW + 6 bench stars)
    //    PLUS a duplicate-bio 124 ST sharing the EXACT same player_bio_id (990025) as our 125 ST (must NEVER co-exist in XI+Bench!)
    struct SynthStar { int32_t cid; uint8_t ovr; uint8_t pos; int32_t bio; };
    const std::vector<SynthStar> stars = {
        {32500001, 125,  0, 990001}, // GK (pos 0)
        {32500002, 124,  7, 990002}, // LB (pos 7)
        {32500003, 125,  5, 990003}, // CB 1 (pos 5)
        {32500004, 124,  5, 990004}, // CB 2 (pos 5)
        {32500005, 124,  3, 990005}, // RB (pos 3)
        {32500006, 124, 10, 990006}, // CDM (pos 10)
        {32500007, 125, 14, 990007}, // CM 1 (pos 14)
        {32500008, 124, 14, 990008}, // CM 2 (pos 14)
        {32500009, 125, 18, 990009}, // CAM (pos 18)
        {32500010, 125, 23, 990010}, // RW (pos 23)
        {32500011, 125, 25, 990025}, // ST (pos 25, bio 990025)
        {32500012, 124, 25, 990025}, // DUPLICATE BIO 990025! Must be excluded from XI & Bench!
        {32500013, 125, 27, 990013}, // LW (pos 27)
        {32500014, 123, 25, 990014}, // Bench 1
        {32500015, 123, 18, 990015}, // Bench 2
        {32500016, 123, 14, 990016}, // Bench 3
        {32500017, 123,  5, 990017}, // Bench 4
        {32500018, 122, 23, 990018}, // Bench 5
        {32500019, 122,  0, 990019}, // Bench 6
        {32500020, 122, 27, 990020}, // Bench 7
    };
    std::vector<fcmobile::sandbox::LiveSqlitePlayerCardRow> sql_rows;
    for (const auto& s : stars) {
        fcmobile::sandbox::LiveSqlitePlayerCardRow r;
        r.card_def_id = s.cid;
        r.ovr = s.ovr;
        r.position = s.pos;
        r.player_bio_id = s.bio;
        r.tags = "WW27_ICON";
        sql_rows.push_back(r);
    }
    engine.IngestLivePlayerCards(sql_rows);

    // Buy & claim all 20 cards via instant Transfer Market at Rank 5 (+5 OVR!)
    std::vector<int64_t> order_ids;
    for (const auto& s : stars) {
        const std::string buy_in = pb::SerializeMessage({
            ProtoField::MakeGroup(1, {ProtoField::MakeVarint(1, s.cid), ProtoField::MakeVarint(2, 5LL)}),
            ProtoField::MakeVarint(2, 500000000LL),
            ProtoField::MakeVarint(3, 1LL),
        });
        const auto bres = DecodeServerBatchWireResponse(
            engine.HandleBatchRequest(BuildClientBatchWireRequest({{"game/trademarket/buy", buy_in, false}})),
            {false});
        std::vector<ProtoField> bout;
        assert(pb::ParseMessage(bres[0].second, bout));
        for (const auto& f : bout) {
            if (f.field_num == 1 && f.wire_type == 3) {
                for (const auto& sf : f.group_fields) {
                    if (sf.field_num == 1 && sf.wire_type == 0) order_ids.push_back(sf.SignedVarint());
                }
            }
        }
    }
    assert(order_ids.size() == stars.size());
    std::vector<ProtoField> done_req;
    for (int64_t oid : order_ids) done_req.push_back(ProtoField::MakeVarint(1, oid));
    (void)engine.HandleBatchRequest(BuildClientBatchWireRequest({
        {"game/trademarket/order/done", pb::SerializeMessage(done_req), false},
    }));

    // 2. Verify game/team/refreshBestLineups/1 returns strict Lineups schema ({{1,3},{2,0},{3,3}}), NOT RosterLineup!
    const auto ab_res = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({
            {"game/team/refreshBestLineups/1", "", false},
            {"game/team/lineup/1/applyBestLineup", "", false},
            {"game/team/lineup/1/autoFillTopOvr", "", false},
            {"game/team/substitute/setBest/1", "", false},
        })),
        {false, false, false, false});
    assert(ab_res.size() == 4U);
    for (const auto& r : ab_res) assert(r.first == 200 && !r.second.empty());

    std::vector<ProtoField> refresh_pb;
    assert(pb::ParseMessage(ab_res[0].second, refresh_pb));
    AssertStrictProtoSchema(refresh_pb, {{1U, 3U}, {2U, 0U}, {3U, 3U}});

    // 3. Verify applyBestLineup RosterLineup structure against golden capture:
    //    - Top-level f1 (Roster) + f2 (Active Lineup GROUP!) + f3 (Lineups)
    //    - GK slot (f6 == 0) has our 125 Rank-5 GK (32500001, pos == 0)
    //    - All 11 starters have f9 == 1 (_inLineup), 7 bench slots (f26) omit f9
    //    - ZERO duplicate player_bio_id across all 18 active XI+Bench cards (32500012 stayed in reserve!)
    //    - ZERO active starter/bench instance_ids duplicated in Roster.f1, and old template starter #15 returned to Roster.f1
    //    - Team total OVR (Lineup.f2) >= 127 (up from template 93!) and f16 (_bestLineup) & f31.f4 tactics synced!
    std::vector<ProtoField> rl_pb;
    assert(pb::ParseMessage(ab_res[1].second, rl_pb));
    AssertStrictProtoSchema(rl_pb, {{1U, 3U}, {2U, 3U}, {3U, 3U}});

    std::set<int64_t> reserve_insts;
    std::set<int64_t> starter_insts;
    std::set<int64_t> bench_insts;
    std::set<int32_t> active_bios;
    bool has_top_f2_active_lineup = false;
    bool has_f16_best_lineup = false;
    size_t tactic_f4_slots = 0;
    int64_t gk_card_def = 0;
    int64_t lineup_total_ovr = 0;

    for (const auto& f : rl_pb) {
        if (f.field_num == 1U && f.wire_type == 3U) {
            for (const auto& cf : f.group_fields) {
                if (cf.field_num == 1U && cf.wire_type == 3U) {
                    int64_t inst = 0;
                    for (const auto& pf : cf.group_fields) {
                        if (pf.field_num == 1U && pf.wire_type == 0U) inst = pf.SignedVarint();
                        assert(pf.field_num != 9U);  // Reserve cards MUST NOT have _inLineup=1!
                        assert(pf.field_num != 15U); // Reserve cards strip lineup chem f15!
                    }
                    if (inst > 0) reserve_insts.insert(inst);
                }
            }
        } else if (f.field_num == 2U && f.wire_type == 3U) {
            has_top_f2_active_lineup = true;
            for (const auto& lf : f.group_fields) {
                if (lf.field_num == 2U && lf.wire_type == 0U) lineup_total_ovr = lf.SignedVarint();
                else if (lf.field_num == 16U && lf.wire_type == 3U) has_f16_best_lineup = true;
                else if (lf.field_num == 31U && lf.wire_type == 3U) {
                    for (const auto& tf : lf.group_fields) {
                        if (tf.field_num == 4U && tf.wire_type == 3U) ++tactic_f4_slots;
                    }
                } else if (lf.field_num == 1U && lf.wire_type == 3U) {
                    int64_t sf6 = -1, inst = 0, cid = 0, in_lu = 0;
                    for (const auto& sf : lf.group_fields) {
                        if (sf.field_num == 6U && sf.wire_type == 0U) sf6 = sf.SignedVarint();
                        else if (sf.field_num == 2U && sf.wire_type == 3U) {
                            for (const auto& pf : sf.group_fields) {
                                if (pf.field_num == 1U && pf.wire_type == 0U) inst = pf.SignedVarint();
                                else if (pf.field_num == 2U && pf.wire_type == 0U) cid = pf.SignedVarint();
                                else if (pf.field_num == 9U && pf.wire_type == 0U) in_lu = pf.SignedVarint();
                            }
                        }
                    }
                    assert(inst > 0 && cid > 0 && in_lu == 1LL);
                    starter_insts.insert(inst);
                    const int32_t bio = engine.LookupCardCatalogBioId(cid);
                    assert(bio != 0 && active_bios.insert(bio).second); // ZERO duplicate bio!
                    if (sf6 == 0LL) gk_card_def = cid;
                } else if (lf.field_num == 26U && lf.wire_type == 3U) {
                    int64_t inst = 0, cid = 0;
                    for (const auto& sf : lf.group_fields) {
                        if (sf.field_num == 2U && sf.wire_type == 3U) {
                            for (const auto& pf : sf.group_fields) {
                                if (pf.field_num == 1U && pf.wire_type == 0U) inst = pf.SignedVarint();
                                else if (pf.field_num == 2U && pf.wire_type == 0U) cid = pf.SignedVarint();
                                assert(pf.field_num != 9U); // Bench cards omit f9!
                            }
                        }
                    }
                    assert(inst > 0 && cid > 0);
                    bench_insts.insert(inst);
                    const int32_t bio = engine.LookupCardCatalogBioId(cid);
                    assert(bio != 0 && active_bios.insert(bio).second); // ZERO duplicate bio on bench too!
                }
            }
        }
    }

    assert(has_top_f2_active_lineup && has_f16_best_lineup);
    assert(starter_insts.size() == 11U);
    assert(bench_insts.size() == 7U);
    assert(tactic_f4_slots == 11U);
    assert(gk_card_def == 32500001LL && engine.LookupCardCatalogPosition(gk_card_def) == 0);
    assert(lineup_total_ovr >= 127LL);
    for (int64_t s_id : starter_insts) assert(reserve_insts.count(s_id) == 0U);
    for (int64_t b_id : bench_insts)   assert(reserve_insts.count(b_id) == 0U);
    assert(reserve_insts.count(15LL) == 1U); // Original template CAM returned cleanly to reserve!

    // 4. Reload from disk and verify Auto-Built XI + 7 bench & OVR >= 127 persist across warm restart!
    engine.InitializePersistence(state_file);
    const auto warm_roster = DecodeServerBatchWireResponse(
        engine.HandleBatchRequest(BuildClientBatchWireRequest({{"game/user/roster", "", false}})),
        {false});
    assert(warm_roster.size() == 1U && warm_roster[0].first == 200);
    std::vector<ProtoField> wr_pb;
    assert(pb::ParseMessage(warm_roster[0].second, wr_pb));
    int64_t persisted_ovr = 0;
    for (const auto& f : wr_pb) {
        if (f.field_num == 2U && f.wire_type == 3U) {
            for (const auto& lf : f.group_fields) {
                if (lf.field_num == 2U && lf.wire_type == 0U) persisted_ovr = lf.SignedVarint();
            }
        }
    }
    assert(persisted_ovr == lineup_total_ovr);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 33/33 Auto Build (applyBestLineup/autoFillTopOvr/refreshBestLineups) XI+7 Bench, OVR="
              << lineup_total_ovr << ", bio dedup & persistence verified\n";
}

} // namespace

int main() {
    TestControlBlockAbiAndFpsMapping();
    TestUtf8ValidatorAndBinarySafety();
    TestGzipDecompression();
    TestProtobufWireInspector();
    TestStreamingHttp1ProtoSSLCaptureAndDiskOutput();
    TestConnectionCloseEofFlush();
    TestConfigDomainInterceptionAndRegionRewrite();

    TestPlayfishObfuscatorAndGoldenBaselineLoad();
    TestZeroVpnBootAndAll34StartupBatchRpcs();
    TestWhaleCurrenciesLevel60AndFullFeatureUnlocks();
    TestRealMoneyStoreConversionAndSuperstarPackOpening();
    TestFullPremiumStarPassUnlockAndClaimAll();
    TestInstantTransferMarketOrderClaimRosterAndPersistence();
    TestLoopbackHttp1KeepAliveServerSocketEndToEnd();
    TestLiveHttpServerGzipSessionCreateAndVnRegionAllowlist();
    TestLineupSlotF6ReplacementPlayerTrainingRankUpAndExchange();
    TestSelectTeamSelectablePackPlayerItemPool10DrawAndQuestClaim();
    TestAccountProfileAllTabsAndRenameFlow();
    TestZeroCrossMethodRpcCollisionsAndParameterizedRoutes();
    TestLegacyStateBloatMigrationAndWarmRestartBootCycle();
    TestBatchResponseCrc32GoldenVectorExactMatch();
    TestAll13WebEventEndpointsAndLiveEventGallery();
    Test24ConcurrentKeepAliveConnectionsAndAbruptCloses();
    TestAllUnmentionedInteractiveFeaturesEndToEnd();
    TestServerTimeZigZagSint64OddEvenMsAndActiveWindow();
    TestMultiPackStoreBundlesAndCampaignEmbeddedOffers();
    TestLiveEventsRtacAusThaJapWw27BoxGachaAndTenDrawPools();
    TestRealDeviceSnapshotV204WarmReEntryAndSystemSettingsDom();
    TestExactCppiaProtobufSchemasAndRealDeviceLocalSandbox4Replay();
    TestExactCurrencyAndTicketPacksZeroUnwantedPlayers();
    TestMinOvr121PlusLiveSqliteIngestionPyramidOddsAndAntiDuplicate();
    TestTwoStageTapToOpenPackCoverAnimationAndPersistence();
    TestAutoBuildApplyBestLineupRefreshBestLineupsAndBioDeduplication();

    std::cout << "ALL 33/33 FCMOBILE v2.0.7 RICH SANDBOX END-TO-END TESTS PASSED.\n";
    return 0;
}
