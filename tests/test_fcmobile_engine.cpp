// test_fcmobile_engine.cpp
// Automated C++17 regression suite for FCMobileCoreEngine.hpp

#include "FCMobileCoreEngine.hpp"

#include <cassert>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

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

// Synthetic EA Aruba Protobuf Batch request:
//   field 1 (varint): batch_seq = 42
//   field 2 (length-delimited submessage):
//       field 1 (string): "/aruba/store/openPack"
//       field 2 (varint): 999999999
//       field 3 (bytes): raw binary nonce \x00\xFF\xFE\x80\x01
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
    std::cout << "[PASS] 1/7 ControlBlock ABI & FPS engine mode mapping\n";
}

void TestUtf8ValidatorAndBinarySafety() {
    assert(fcmobile::util::IsValidPrintableUtf8("{\"hello\":\"Xin chào Việt Nam\"}"));
    const std::string bin_with_nul("abc\0def", 7);
    assert(!fcmobile::util::IsValidPrintableUtf8(bin_with_nul));
    const std::string invalid_utf8("\xFF\xFE\xC0\xAF", 4);
    assert(!fcmobile::util::IsValidPrintableUtf8(invalid_utf8));
    const std::string sanitized = fcmobile::util::SanitizeUtf8(invalid_utf8);
    assert(fcmobile::util::IsValidPrintableUtf8(sanitized));
    std::cout << "[PASS] 2/7 Strict RFC 3629 UTF-8 validator & binary sanitizer\n";
}

void TestGzipDecompression() {
    const std::string original = BuildSyntheticArubaBatchProtobuf();
    const std::string gz = GzipCompress(original);
    assert(!gz.empty());

    std::string decoded;
    const bool was_comp = fcmobile::util::TryDecompressBody(gz, "gzip", decoded);
    assert(was_comp);
    assert(decoded == original);
    std::cout << "[PASS] 3/7 Gzip binary Protobuf decompression\n";
}

void TestProtobufWireInspector() {
    const std::string pb = BuildSyntheticArubaBatchProtobuf();
    const auto info = fcmobile::proto_inspect::InspectProtobufPayload(pb);
    assert(info.value("looks_like_protobuf", false) == true);
    assert(info.contains("strings"));
    bool found_rpc = false;
    for (const auto& s : info["strings"]) {
        if (s.get<std::string>() == "/aruba/store/openPack") found_rpc = true;
    }
    assert(found_rpc);
    std::cout << "[PASS] 4/7 Schema-less Protobuf wire scanner extracted nested RPC route\n";
}

void TestStreamingHttp1ProtoSSLCaptureAndDiskOutput() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_v1";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    fcmobile::RuntimeConfig cfg;
    cfg.target_fps = 120;
    cfg.force_http1_for_capture = true;
    fcmobile::CaptureStorageEngine::Instance().Initialize(temp_dir.string(), cfg);
    fcmobile::CaptureStorageEngine::Instance().ClearCapturedFiles();

    fcmobile::Http1StreamCaptureAssembler assembler("ProtoSSL");
    const void* fake_ssl_state = reinterpret_cast<const void*>(0x12345678ULL);
    assembler.OnConnect(fake_ssl_state, "aruba.fifamobile.ea.com", 443);

    // Exchange 1: Binary Protobuf POST (fed 3 bytes at a time to stress streaming reassembly) + Gzipped Chunked Protobuf Response
    const std::string req_pb = BuildSyntheticArubaBatchProtobuf();
    std::string raw_req1 =
        "POST /g/aruba/batch HTTP/1.1\r\n"
        "Host: aruba.fifamobile.ea.com\r\n"
        "Content-Type: application/x-protobuf\r\n"
        "X-EA-Signature: deadbeef01234567\r\n"
        "Content-Length: " + std::to_string(req_pb.size()) + "\r\n\r\n" + req_pb;

    for (size_t i = 0; i < raw_req1.size(); i += 3) {
        assembler.FeedClientBytes(fake_ssl_state, raw_req1.data() + i, std::min<size_t>(3, raw_req1.size() - i));
    }

    const std::string resp_pb = BuildSyntheticArubaBatchProtobuf();
    const std::string resp_gz = GzipCompress(resp_pb);
    // Split compressed response into 2 HTTP/1.1 chunks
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

    // Exchange 2 on the SAME keep-alive connection: JSON HostNameConfig GET
    const std::string raw_req2 =
        "GET /config/HostNameConfig.json HTTP/1.1\r\n"
        "Host: aruba.fifamobile.ea.com\r\n\r\n";
    const std::string json_body = "{\"aruba_url\":\"https://aruba.fifamobile.ea.com/g\"}";
    const std::string raw_resp2 =
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: application/json\r\n"
        "Content-Length: " + std::to_string(json_body.size()) + "\r\n\r\n" + json_body;

    assembler.FeedClientBytes(fake_ssl_state, raw_req2.data(), raw_req2.size());
    assembler.FeedServerBytes(fake_ssl_state, raw_resp2.data(), raw_resp2.size());
    assembler.OnClose(fake_ssl_state);

    assert(fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs() == 2);
    assert(fcmobile::CaptureStorageEngine::Instance().ProtoSSLPairs() == 2);

    // Verify JSONL lines parse cleanly and .req.bin / .resp.bin match exact uncompressed Protobuf bytes
    const auto jsonl_path = temp_dir / "logs" / "traffic_capture.jsonl";
    assert(std::filesystem::exists(jsonl_path));
    std::ifstream jifs(jsonl_path, std::ios::in | std::ios::binary);
    std::string line1, line2;
    assert(static_cast<bool>(std::getline(jifs, line1)));
    assert(static_cast<bool>(std::getline(jifs, line2)));

    auto j1 = nlohmann::json::parse(line1);
    auto j2 = nlohmann::json::parse(line2);
    assert(j1["uri"] == "/g/aruba/batch");
    assert(j1["response_was_compressed"] == true);
    assert(j1["response_decoded_bytes"] == resp_pb.size());
    assert(j1["response_protobuf"]["looks_like_protobuf"] == true);

    const auto resp_bin_path = temp_dir / "captures" / j1["response_file"].get<std::string>();
    assert(std::filesystem::exists(resp_bin_path));
    std::ifstream bifs(resp_bin_path, std::ios::in | std::ios::binary);
    std::string disk_bytes((std::istreambuf_iterator<char>(bifs)), std::istreambuf_iterator<char>());
    assert(disk_bytes == resp_pb);

    assert(j2["uri"] == "/config/HostNameConfig.json");
    assert(j2["response_text"] == json_body);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 5/7 Keep-alive + chunked + gzip Protobuf streaming reassembly & disk persistence\n";
}

void TestConnectionCloseEofFlush() {
    const auto temp_dir = std::filesystem::temp_directory_path() / "fcmobile_sandbox_test_eof";
    std::error_code ec;
    std::filesystem::remove_all(temp_dir, ec);

    fcmobile::RuntimeConfig cfg;
    fcmobile::CaptureStorageEngine::Instance().Initialize(temp_dir.string(), cfg);
    fcmobile::CaptureStorageEngine::Instance().ClearCapturedFiles();

    fcmobile::Http1StreamCaptureAssembler assembler("SecureTransport");
    const void* ctx = reinterpret_cast<const void*>(0xABCDEF01ULL);
    assembler.OnConnect(ctx, "cdn.fifamobile.ea.com", 443);

    const std::string req = "GET /manifest/db_version.txt HTTP/1.1\r\nHost: cdn.fifamobile.ea.com\r\n\r\n";
    const std::string resp = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n28.0.01.9999";
    assembler.FeedClientBytes(ctx, req.data(), req.size());
    assembler.FeedServerBytes(ctx, resp.data(), resp.size());
    assert(fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs() == 0);
    assembler.OnClose(ctx);
    assert(fcmobile::CaptureStorageEngine::Instance().TotalCapturedPairs() == 1);
    assert(fcmobile::CaptureStorageEngine::Instance().SecureTransportPairs() == 1);

    std::filesystem::remove_all(temp_dir, ec);
    std::cout << "[PASS] 6/7 Connection: close EOF response flush\n";
}

void TestConfigRoundTripAndStaticFilter() {
    const auto temp_file = std::filesystem::temp_directory_path() / "fcmobile_cfg_roundtrip.json";
    fcmobile::RuntimeConfig cfg;
    cfg.target_fps = 60;
    cfg.force_http1_for_capture = false;
    assert(cfg.SaveToFile(temp_file.string()));

    const auto loaded = fcmobile::RuntimeConfig::LoadFromFile(temp_file.string());
    assert(loaded.target_fps == 60);
    assert(loaded.force_http1_for_capture == false);
    assert(loaded.ShouldSkipPath("/assets/cards/icon_123.webp?v=1") == true);
    assert(loaded.ShouldSkipPath("/g/aruba/batch") == false);

    std::error_code ec;
    std::filesystem::remove(temp_file, ec);

    // Region-lock query rewrite verification (VN/VNM/452 -> US)
    assert(fcmobile::RuntimeConfig::IsBlockedRegionToken("VN") == true);
    assert(fcmobile::RuntimeConfig::IsBlockedRegionToken("vnm") == true);
    assert(fcmobile::RuntimeConfig::IsBlockedRegionToken("452") == true);
    assert(fcmobile::RuntimeConfig::IsBlockedRegionToken("US") == false);
    const std::string rewritten = fcmobile::RuntimeConfig::RewriteBlockedRegionQuery(
        "https://api.ea.com/geo/check?app=fcm&country=VN&lang=en&countryCode=vnm", "US");
    assert(rewritten == "https://api.ea.com/geo/check?app=fcm&country=US&lang=en&countryCode=US");

    std::cout << "[PASS] 7/7 RuntimeConfig JSON persistence, static filter & VN region-lock bypass\n";
}

} // namespace

int main() {
    TestControlBlockAbiAndFpsMapping();
    TestUtf8ValidatorAndBinarySafety();
    TestGzipDecompression();
    TestProtobufWireInspector();
    TestStreamingHttp1ProtoSSLCaptureAndDiskOutput();
    TestConnectionCloseEofFlush();
    TestConfigRoundTripAndStaticFilter();
    std::cout << "ALL 7/7 FCMOBILE CORE ENGINE TESTS PASSED.\n";
    return 0;
}
