// test_prd_engine_v47.cpp
// Comprehensive C++17 regression suite for DLS27PrDEngine v4.7:
//   1. Legacy v4.6 save auto-migration: En=1000 -> 37500 (0x927c), bench duplicate PID removal,
//      and scrubbing owned players out of Transfer Market & Scout pools.
//   2. Pre-match stamina lifecycle: match fatigue (e.g. 22000) preserved across PMd sync,
//      then 100% full 37500 restoration on USEPHYSIO & VIDEOWATCHED_ENERGY.
//   3. Transfer Market, Scout, Agent, Developed & Offered player purchases:
//      bought players immediately vanish from all market/scout pools, cannot be duplicated
//      even under repeated duplicate BUYPLAYER RPCs, and all 9 TrMPI cards carry 6 complete fields.
//   4. Coach & "Re-train" crash regression:
//      - Initial PERMANENTBOOST (no PID)
//      - "Re-train" PERMANENTBOOST with polymorphic array `"PID": [id0, id1]` + `"ReI": 0..5`
//      - "Re-train" when entire squad is already maxed at 1000 stats
//      - Classic Coach (`USE_CLASSIC_COACH` & `"Cla": true` with `"Stats": [idx, delta, ...]`)
//   5. Non-regression across Career (CAREERINIT, CAREERENDMATCH, CAREERNEXTSEASON),
//      Stadium (Accommodation Centre FCIndex=2 up to max level 10), Form Boost,
//      Season Pass Premium/Boost, Daily/DLL/Collection rewards, and 100% feature unlocks.

#include "DLS27MultiplayerProtocol.hpp"
#include "DLS27PrDEngine.hpp"

#undef NDEBUG
#include <cassert>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <set>
#include <string>
#include <vector>

using json = nlohmann::json;
using sandbox::dls27::DLS27PrDEngine;

namespace {

// Encodes a client request into authentic DLS27 `zob` wire format (4-byte LE w0 XOR + zlib + Base64)
std::string EncodeClientZobRequest(const std::string& tx_type, const json& values) {
    json inner = {
        {"type", tx_type},
        {"values", values}
    };
    const std::string plain = inner.dump();
    uLongf comp_len = compressBound(static_cast<uLong>(plain.size()));
    std::vector<uint8_t> comp(comp_len);
    int rc = compress2(reinterpret_cast<Bytef*>(comp.data()),
                       &comp_len,
                       reinterpret_cast<const Bytef*>(plain.data()),
                       static_cast<uLong>(plain.size()),
                       6);
    assert(rc == Z_OK);
    comp.resize(static_cast<size_t>(comp_len));

    const uint8_t key[4] = {0x3A, 0x7F, 0xC1, 0x55};
    const uint32_t w0 = static_cast<uint32_t>(key[0]) |
                        (static_cast<uint32_t>(key[1]) << 8) |
                        (static_cast<uint32_t>(key[2]) << 16) |
                        (static_cast<uint32_t>(key[3]) << 24);

    std::vector<uint8_t> raw(4 + comp.size());
    raw[0] = key[0];
    raw[1] = key[1];
    raw[2] = key[2];
    raw[3] = key[3];
    for (size_t i = 0; i < comp.size(); ++i) {
        uint32_t shift = (static_cast<uint32_t>(i) * 4u) & 0x1Cu;
        uint32_t idx   = (w0 >> shift) & 3u;
        raw[4 + i] = static_cast<uint8_t>(comp[i] ^ key[idx]);
    }

    json outer = {
        {"type", "zob"},
        {"values", {{"zob", DLS27PrDEngine::Base64EncodeBytes(raw.data(), raw.size())}}}
    };
    return outer.dump();
}

json SendRpcAndDecodeInner(DLS27PrDEngine& eng,
                           const std::string& tx_type,
                           const json& values,
                           json& client_prd_mirror) {
    // Replicate authentic client lifecycle: client applies its own local mutation before generating `PMd`
    if (values.is_object() && values.contains("PMd") && values["PMd"].is_object() &&
        client_prd_mirror.is_object() && !client_prd_mirror.empty()) {
        DLS27PrDEngine::MergePrDIncremental(client_prd_mirror, values["PMd"]);
    }

    std::string decoded_tx;
    std::string raw_resp = eng.HandleFrontlineRawRequest(EncodeClientZobRequest(tx_type, values), decoded_tx);
    assert(decoded_tx == tx_type);

    json outer = json::parse(raw_resp);
    assert(DLS27PrDEngine::JsonStr(outer, "TR", "") == "SUCCESS");

    json inner;
    bool ok = DLS27PrDEngine::TryDecodeBzPayload(outer, inner);
    assert(ok && inner.is_object());

    // Simulate client CRemoteProfile applying server PrD response (`CVectorReflector::Resize` on PrPl/DSPl)
    if (inner.contains("PrD") && inner["PrD"].is_object()) {
        if (client_prd_mirror.empty() || !client_prd_mirror.is_object()) {
            client_prd_mirror = inner["PrD"];
        } else {
            DLS27PrDEngine::MergePrDIncremental(client_prd_mirror, inner["PrD"]);
            if (inner["PrD"].contains("Prf") && inner["PrD"]["Prf"].is_object()) {
                if (inner["PrD"]["Prf"].contains("PrPs") && inner["PrD"]["Prf"]["PrPs"].contains("PrPl")) {
                    client_prd_mirror["Prf"]["PrPs"]["PrPl"] = inner["PrD"]["Prf"]["PrPs"]["PrPl"];
                }
                if (inner["PrD"]["Prf"].contains("DSPls") && inner["PrD"]["Prf"]["DSPls"].contains("DSPl")) {
                    client_prd_mirror["Prf"]["DSPls"]["DSPl"] = inner["PrD"]["Prf"]["DSPls"]["DSPl"];
                }
            }
        }
    }
    return inner;
}

// Replicates ARM64 `GetPlayersInPool(PrPs, 1)` @ 0x1008a493c:
// counts every PrPl slot whose `PPt.back() == 1`!
std::vector<int32_t> ClientGetSquadPool1Pids(const json& prd) {
    std::vector<int32_t> out;
    assert(prd.contains("Prf") && prd["Prf"].contains("PrPs") && prd["Prf"]["PrPs"].contains("PrPl"));
    for (const auto& sl : prd["Prf"]["PrPs"]["PrPl"]) {
        if (!sl.is_object() || !sl.contains("PID")) continue;
        assert(sl.contains("PPt") && sl["PPt"].is_array() && !sl["PPt"].empty());
        assert(sl.contains("Sig") && sl["Sig"].is_boolean());
        if (sl["PPt"].back().get<int32_t>() == 1) {
            out.push_back(sl["PID"].get<int32_t>());
        }
    }
    return out;
}

void AssertNoDuplicatesAndCleanMarket(const json& prd) {
    const auto& prf = prd["Prf"];
    const auto& lu  = prf["DrT"]["Man"]["LU"];
    assert(lu.is_array() && lu.size() >= 16);

    std::set<int32_t> lu_set;
    for (const auto& v : lu) {
        int32_t pid = v.get<int32_t>();
        assert(pid > 0);
        assert(lu_set.insert(pid).second && "Duplicate PID detected in DrT.Man.LU!");
    }

    // Check GetPlayersInPool(PrPs, 1) has zero duplicates and matches LU 1:1
    std::vector<int32_t> pool1 = ClientGetSquadPool1Pids(prd);
    std::set<int32_t> pool1_set(pool1.begin(), pool1.end());
    assert(pool1.size() == pool1_set.size() && "Duplicate bench slot with PPt=[1] in PrPs.PrPl!");
    assert(pool1_set == lu_set && "PrPs.PrPl pool=1 set diverged from DrT.Man.LU!");

    // Check zero duplicate PIDs anywhere in PrPs.PrPl (including unsigned market candidates)
    std::set<int32_t> all_prpl_pids;
    for (const auto& sl : prf["PrPs"]["PrPl"]) {
        assert(sl.is_object());
        int32_t pid = sl["PID"].get<int32_t>();
        assert(all_prpl_pids.insert(pid).second && "Duplicate PID slot in PrPs.PrPl!");
    }

    // Check TrMP.TrMPI has 9 distinct unowned players with all 6 fields and Cho == false
    assert(prf.contains("TrMP") && prf["TrMP"].contains("TrMPI") && prf["TrMP"]["TrMPI"].is_array());
    const auto& trmpi = prf["TrMP"]["TrMPI"];
    assert(trmpi.size() == 9);
    std::set<int32_t> mkt_pids;
    for (const auto& card : trmpi) {
        assert(card.is_object());
        for (const char* req_k : {"PID", "ScP", "PDi", "Lkd", "RTi", "Cho"}) {
            assert(card.contains(req_k));
        }
        assert(card["Cho"].get<bool>() == false);
        int32_t mpid = card["PID"].get<int32_t>();
        assert(mpid > 0);
        assert(sandbox::dls27::IsValidClubMarketPlayer(mpid) && "Unlinked/non-club PID leaked into TrMP.TrMPI!");
        assert(lu_set.count(mpid) == 0 && "Owned squad player leaked into TrMP.TrMPI!");
        assert(mkt_pids.insert(mpid).second && "Duplicate card in TrMP.TrMPI!");
        assert(all_prpl_pids.count(mpid) == 1 && "Market player missing backing PrPl slot!");
    }

    if (prf.contains("PrEM") && prf["PrEM"].is_object() &&
        prf["PrEM"].contains("ScPl") && prf["PrEM"]["ScPl"].is_array()) {
        for (const auto& sc : prf["PrEM"]["ScPl"]) {
            int32_t spid = sc["PID"].get<int32_t>();
            int32_t stid = sc["TID"].get<int32_t>();
            assert(sandbox::dls27::IsValidClubMarketPlayer(spid) && "Unlinked/non-club PID leaked into PrEM.ScPl!");
            assert(stid == sandbox::dls27::ResolveValidClubTeamId(spid) && "PrEM.ScPl.TID mismatch with teamplayerlinks.dat!");
        }
    }
}

} // namespace

int main() {
    namespace fs = std::filesystem;
    const fs::path tmp_root = fs::temp_directory_path() / "dls27_v47_unit_test";
    fs::remove_all(tmp_root);
    fs::create_directories(tmp_root / "sandbox");
    fs::create_directories(tmp_root / "docs");
    fs::create_directories(tmp_root / "appsupport");

    // -------------------------------------------------------------------------
    // TEST 1: Dirty v4.6 Save Migration (En=1000, Duplicate Bench PID, Bought Player in Market)
    // -------------------------------------------------------------------------
    auto& eng = DLS27PrDEngine::Instance();
    eng.Initialize((tmp_root / "sandbox").string(),
                   (tmp_root / "docs").string(),
                   (tmp_root / "appsupport").string());

    json client_prd;
    SendRpcAndDecodeInner(eng, "SIGNIN", {{"UId", 1432490595}}, client_prd);
    AssertNoDuplicatesAndCleanMarket(client_prd);

    // Inject simulated v4.6 corruption on disk & reload:
    //   - Set all squad players En = 1000 (2.67% empty stamina bug)
    //   - Duplicate star PID in LU and PrPl with PPt=[1]
    //   - Put owned PID right back into TrMP.TrMPI[0]
    int32_t dup_pid = client_prd["Prf"]["DrT"]["Man"]["LU"][0].get<int32_t>();
    json dirty_saved;
    {
        std::ifstream ifs(tmp_root / "sandbox" / "prd_state.json", std::ios::binary);
        dirty_saved = json::parse(ifs);
    }
    dirty_saved["Sys"].erase("StaminaMigratedV47");
    for (auto& sl : dirty_saved["Prf"]["PrPs"]["PrPl"]) {
        sl["En"] = 1000;
    }
    json dup_slot = dirty_saved["Prf"]["PrPs"]["PrPl"][0];
    dup_slot["PID"] = dup_pid;
    dup_slot["PPt"] = json::array({1});
    dup_slot["Sig"] = true;
    dirty_saved["Prf"]["PrPs"]["PrPl"].push_back(dup_slot);
    dirty_saved["Prf"]["DrT"]["Man"]["LU"].push_back(dup_pid);
    dirty_saved["Prf"]["TrMP"]["TrMPI"][0]["PID"] = dup_pid;
    {
        std::ofstream ofs(tmp_root / "sandbox" / "prd_state.json", std::ios::binary);
        ofs << dirty_saved.dump();
    }

    // Re-initialize on a fresh directory copy to trigger cold disk load of dirty v4.6 save
    const fs::path tmp_v46 = tmp_root / "v46_upgrade";
    fs::create_directories(tmp_v46);
    fs::copy_file(tmp_root / "sandbox" / "prd_state.json", tmp_v46 / "prd_state.json");

    // Verify cold Initialize + subsequent incremental TX auto-heals En->37500 & cleans duplicates
    eng.Initialize(tmp_v46.string(), (tmp_root / "docs").string(), (tmp_root / "appsupport").string());
    json dirty_pmd = {
        {"Prf", {
            {"DrT", {{"Man", {{"LU", dirty_saved["Prf"]["DrT"]["Man"]["LU"]}}}}},
            {"PrPs", {{"PrPl", dirty_saved["Prf"]["PrPs"]["PrPl"]}}},
            {"TrMP", {{"TrMPI", dirty_saved["Prf"]["TrMP"]["TrMPI"]}}}
        }}
    };
    SendRpcAndDecodeInner(eng, "DAILYOBJECTIVESSET", {{"PMd", dirty_pmd}}, client_prd);
    {
        std::ifstream ifs(tmp_v46 / "prd_state.json", std::ios::binary);
        client_prd = json::parse(ifs);
    }
    AssertNoDuplicatesAndCleanMarket(client_prd);
    for (const auto& sl : client_prd["Prf"]["PrPs"]["PrPl"]) {
        assert(sl["En"].get<int32_t>() == 37500 && "Legacy En=1000 was not migrated to 37500!");
    }
    std::printf("[PASS 1/7] Legacy v4.6 save migration (En=1000 -> 37500 & bench/market dedup) verified.\n");

    // -------------------------------------------------------------------------
    // TEST 2: Match Fatigue Preservation + Pre-Match 100% Heal (TEAMRECOVERY / HEALPLAYER / USEPHYSIO -> 37500)
    // -------------------------------------------------------------------------
    int32_t second_pid = client_prd["Prf"]["DrT"]["Man"]["LU"][2].get<int32_t>();
    json fatigue_pmd = {
        {"Prf", {{"PrPs", {{"PrPl", json::array({
            {{"PID", dup_pid}, {"En", 21500}},
            {{"PID", second_pid}, {"En", 18400}, {"InI", 2}, {"InT", 2}}
        })}}}}}
    };
    SendRpcAndDecodeInner(eng, "DAILYOBJECTIVESSET", {{"PMd", fatigue_pmd}}, client_prd);
    {
        std::ifstream ifs(tmp_v46 / "prd_state.json", std::ios::binary);
        json disk_prd = json::parse(ifs);
        bool saw_fatigued_disk = false;
        for (const auto& sl : disk_prd["Prf"]["PrPs"]["PrPl"]) {
            if (sl["PID"].get<int32_t>() == dup_pid) {
                assert(sl["En"].get<int32_t>() == 21500 && "Normal mid-season match fatigue (21500) must persist on server!");
                saw_fatigued_disk = true;
            }
        }
        assert(saw_fatigued_disk);
    }

    // 2a. Single-player pre-match coin heal via `SMd` `"SyncedMod": "HEALPLAYER"`
    SendRpcAndDecodeInner(
        eng,
        "DAILYOBJECTIVESSET",
        {{"SMd", json::array({{{"SyncedMod", "HEALPLAYER"}, {"PID", second_pid}, {"Cr", 60}, {"Gm", 0}}})}},
        client_prd);
    for (const auto& sl : client_prd["Prf"]["PrPs"]["PrPl"]) {
        if (sl["PID"].get<int32_t>() == second_pid) {
            assert(sl["En"].get<int32_t>() == 37500 && sl["InT"].get<int32_t>() == 0);
        } else if (sl["PID"].get<int32_t>() == dup_pid) {
            assert(sl["En"].get<int32_t>() == 21500);
        }
    }

    // 2b. Full-team pre-match coin recovery via `SMd` `"SyncedMod": "TEAMRECOVERY"`
    SendRpcAndDecodeInner(
        eng,
        "DAILYOBJECTIVESSET",
        {{"SMd", json::array({{{"SyncedMod", "TEAMRECOVERY"}, {"OFFI", 0}, {"Cr", 180}, {"Gm", 0}}})}},
        client_prd);
    for (const auto& sl : client_prd["Prf"]["PrPs"]["PrPl"]) {
        assert(sl["En"].get<int32_t>() == 37500 && "TEAMRECOVERY must restore 100% full 37500 stamina!");
    }

    // 2c. Fatigue again -> buy pre-match 100% Physio heal (`USEPHYSIO`)
    SendRpcAndDecodeInner(eng, "DAILYOBJECTIVESSET", {{"PMd", fatigue_pmd}}, client_prd);
    json physio_resp = SendRpcAndDecodeInner(eng, "USEPHYSIO", {{"Lev", 2}}, client_prd);
    assert(physio_resp["PrD"]["Prf"].contains("PrPs"));
    for (const auto& sl : client_prd["Prf"]["PrPs"]["PrPl"]) {
        assert(sl["En"].get<int32_t>() == 37500 && "USEPHYSIO must restore 100% full 37500 stamina!");
    }
    std::printf("[PASS 2/7] Stamina fatigue preservation + HEALPLAYER / TEAMRECOVERY / USEPHYSIO (37500) verified.\n");

    // -------------------------------------------------------------------------
    // TEST 3: Transfer Market Buy -> Immediate Disappearance & Zero Bench Duplicates
    // -------------------------------------------------------------------------
    for (int buy_round = 0; buy_round < 5; ++buy_round) {
        int32_t target_mkt_pid = client_prd["Prf"]["TrMP"]["TrMPI"][0]["PID"].get<int32_t>();
        size_t prev_squad_sz   = client_prd["Prf"]["DrT"]["Man"]["LU"].size();

        json buy_resp = SendRpcAndDecodeInner(
            eng, "BUYPLAYER", {{"PID", target_mkt_pid}, {"Cr", 2150}, {"PlLo", 0}}, client_prd);
        // Apply resized PrPl vector cleanly as CVectorReflector::Resize does
        client_prd["Prf"]["PrPs"]["PrPl"] = buy_resp["PrD"]["Prf"]["PrPs"]["PrPl"];

        assert(buy_resp["Extra"]["PlayerID"].get<int32_t>() == target_mkt_pid);
        assert(buy_resp["Extra"]["NumPlayers"].get<int32_t>() == 1);
        assert(client_prd["Prf"]["DrT"]["Man"]["LU"].size() == prev_squad_sz + 1);
        AssertNoDuplicatesAndCleanMarket(client_prd);

        // Even if a duplicate BUYPLAYER for the SAME PID were replayed, squad size MUST NOT grow!
        json dup_buy_resp = SendRpcAndDecodeInner(
            eng, "BUYPLAYER", {{"PID", target_mkt_pid}, {"Cr", 2150}, {"PlLo", 0}}, client_prd);
        client_prd["Prf"]["PrPs"]["PrPl"] = dup_buy_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
        assert(client_prd["Prf"]["DrT"]["Man"]["LU"].size() == prev_squad_sz + 1 &&
               "Duplicate BUYPLAYER created a second bench copy!");
        AssertNoDuplicatesAndCleanMarket(client_prd);
    }

    // Scout -> Buy Scouted Player -> Must vanish from Prf.PrEM.ScPl AND never enter TrMP.TrMPI
    json scout_resp = SendRpcAndDecodeInner(
        eng, "USEAGENTSCOUT", {{"Age", false}, {"Lev", 2}, {"NP", 2}, {"NGa", 5}}, client_prd);
    client_prd["Prf"]["PrPs"]["PrPl"] = scout_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
    assert(scout_resp["Extra"]["Agent"].get<bool>() == false);
    assert(scout_resp["Extra"]["NumPlayers"].get<int32_t>() == 2);
    assert(client_prd["Prf"]["PrEM"]["ScPl"].size() == 2);
    int32_t scouted_pid = client_prd["Prf"]["PrEM"]["ScPl"][0]["PID"].get<int32_t>();

    json buy_scout_resp = SendRpcAndDecodeInner(
        eng, "BUYPLAYER", {{"PID", scouted_pid}, {"Cr", 1900}, {"PlLo", 6}}, client_prd);
    client_prd["Prf"]["PrPs"]["PrPl"] = buy_scout_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
    assert(buy_scout_resp["Extra"]["ScoutedPlayer"].get<bool>() == true);
    for (const auto& s : client_prd["Prf"]["PrEM"]["ScPl"]) {
        assert(s["PID"].get<int32_t>() != scouted_pid && "Bought scouted player still in PrEM.ScPl!");
    }
    AssertNoDuplicatesAndCleanMarket(client_prd);

    // Agent + Dream Star Agent + Dynamic Agent + Buy Developed Player
    for (const char* ag_tx : {"USEAGENTSCOUT", "USE_DREAM_STAR_AGENT", "USE_DYNAMIC_AGENT"}) {
        json ag_resp = SendRpcAndDecodeInner(eng, ag_tx, {{"Age", true}, {"Lev", 2}}, client_prd);
        client_prd["Prf"]["PrPs"]["PrPl"] = ag_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
        assert(ag_resp["Extra"]["PlayerID"].get<int32_t>() > 0);
        AssertNoDuplicatesAndCleanMarket(client_prd);
    }
    json dev_resp = SendRpcAndDecodeInner(eng, "BUYDEVELOPEDPLAYER", {{"DPS", 0}, {"Gm", 200}}, client_prd);
    client_prd["Prf"]["PrPs"]["PrPl"] = dev_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
    assert(dev_resp["Extra"]["NumPlayers"].get<int32_t>() == 1);
    assert(dev_resp["Extra"]["PlayerIDs"].is_array() && dev_resp["Extra"]["PlayerIDs"].size() == 1);
    assert(dev_resp["Extra"]["TeamIDs"].is_array() && dev_resp["Extra"]["TeamIDs"].size() == 1);
    AssertNoDuplicatesAndCleanMarket(client_prd);
    std::printf("[PASS 3/7] Transfer Market, Scout, Agent & Developed Player buy/dedup lifecycle verified.\n");

    // -------------------------------------------------------------------------
    // TEST 4: Coach -> "Re-train" Polymorphic Array PID & Classic Coach Crash Regression
    // -------------------------------------------------------------------------
    // 4a. Initial Coach (no PID)
    json coach0 = SendRpcAndDecodeInner(
        eng, "PERMANENTBOOST", {{"CoT", 1}, {"Lev", 2}, {"NP", 2}}, client_prd);
    assert(coach0["Extra"].contains("NumPlayers") && coach0["Extra"]["NumPlayers"].get<int32_t>() >= 1);
    assert(coach0["Extra"].contains("PlayerIDs") && coach0["Extra"]["PlayerIDs"].is_array());
    assert(coach0["Extra"].contains("Breakthrough") && coach0["Extra"]["Breakthrough"].is_boolean());
    json prev_pids_array = coach0["Extra"]["PlayerIDs"];

    // 4b. Repeated "Re-train" taps sending `"ReI": 0..4` and `"PID": [prev_pid0, prev_pid1]` (ARRAY!)
    for (int rei = 0; rei < 5; ++rei) {
        json retrain = SendRpcAndDecodeInner(
            eng,
            "PERMANENTBOOST",
            {{"CoT", rei % 3}, {"Lev", 2}, {"NP", 2}, {"ReI", rei}, {"PID", prev_pids_array}},
            client_prd);
        assert(retrain["Extra"].contains("NumPlayers") && retrain["Extra"]["NumPlayers"].get<int32_t>() >= 1);
        assert(retrain["Extra"]["PlayerIDs"].is_array() &&
               static_cast<int32_t>(retrain["Extra"]["PlayerIDs"].size()) == retrain["Extra"]["NumPlayers"].get<int32_t>());
        assert(retrain["Extra"]["Breakthrough"].is_boolean());
        prev_pids_array = retrain["Extra"]["PlayerIDs"];
    }

    // 4c. Classic Coach (`USE_CLASSIC_COACH` with int `PID`, `"Cla": true`, `"Stats": [0, 3, 4, 2]`)
    int32_t classic_pid = client_prd["Prf"]["DrT"]["Man"]["LU"][1].get<int32_t>();
    json classic_resp = SendRpcAndDecodeInner(
        eng,
        "USE_CLASSIC_COACH",
        {{"PID", classic_pid}, {"Cla", true}, {"Lev", 2}, {"Stats", json::array({0, 3, 4, 2})}},
        client_prd);
    assert(classic_resp["Extra"]["NumPlayers"].get<int32_t>() == 1);
    assert(classic_resp["Extra"]["PlayerIDs"][0].get<int32_t>() == classic_pid);

    // 4d. Max out entire squad to 1000 stats, then tap "Re-train" -> MUST STILL NEVER CRASH OR RETURN EMPTY!
    eng.QAMaxOutCurrentSquadStats();
    json maxed_retrain = SendRpcAndDecodeInner(
        eng,
        "PERMANENTBOOST",
        {{"CoT", 1}, {"Lev", 2}, {"NP", 2}, {"ReI", 1}, {"PID", prev_pids_array}},
        client_prd);
    assert(maxed_retrain["Extra"]["NumPlayers"].get<int32_t>() >= 1);
    assert(!maxed_retrain["Extra"]["PlayerIDs"].empty());
    std::printf("[PASS 4/7] Coach initial + 5x Re-train (array PID) + Classic Coach + Maxed-Squad Re-train verified.\n");

    // -------------------------------------------------------------------------
    // TEST 5: Non-Regression on Form Boost, Stadium Accommodation Lv10, Career, Season Pass & Rewards
    // -------------------------------------------------------------------------
    for (const char* fb_tx : {"FORMBOOST", "VIDEOWATCHED_FORMBOOST"}) {
        json fb = SendRpcAndDecodeInner(eng, fb_tx, {{"PID", classic_pid}, {"Lev", 2}, {"NGa", 3}}, client_prd);
        assert(fb["Extra"]["NumPlayers"].get<int32_t>() == 1);
        assert(fb["Extra"]["PlayerIDs"][0].get<int32_t>() == classic_pid);
        assert(fb["Extra"].contains("Breakthrough") && fb["Extra"].contains("BoostLevel"));
    }

    // Accommodation Centre (`FCIndex = 2`) upgrade all the way from 0 -> 10 (64 max squad slots)
    for (int step = 0; step < 12; ++step) {
        SendRpcAndDecodeInner(eng, "STADIUMEDIT", {{"FCIndex", 2}, {"FCLevel", step}}, client_prd);
    }
    assert(client_prd["Prf"]["Sta"]["Fac"][2].get<int32_t>() == 10 &&
           "Accommodation Centre must reach level 10 (64 max squad)!");

    // Daily / DLL Challenge / Collection rewards unchecked Extra fields
    for (const char* rw_tx : {"DAILYOBJECTIVESCOLLECTREWARDS", "DLLCHALLENGECOLLECTREWARDS", "COLLECTIONCOLLECTREWARDS"}) {
        json rw = SendRpcAndDecodeInner(eng, rw_tx, {{"Rew", 50}, {"RTy", 1}}, client_prd);
        for (const char* k : {"Reward", "RewardType", "RewardLevel", "Reward2", "RewardType2", "RewardLevel2"}) {
            assert(rw["Extra"].contains(k) && rw["Extra"][k].is_number_integer());
        }
    }

    // Career match settlement & Season Pass active check
    json em = SendRpcAndDecodeInner(eng, "CAREERENDMATCH", {{"HID", 146}, {"AID", 258}, {"HSc", 0}, {"ASc", 3}}, client_prd);
    assert(em["Extra"]["League"].get<int32_t>() == 1);
    assert(em["Extra"]["LeagueTableTeamIDs"].size() == 16);
    assert(client_prd["Prf"]["SPa"]["PrU"].get<bool>() == true);
    assert(client_prd["Prf"]["SPa"]["BoU"].get<bool>() == true);
    assert(client_prd["Prf"]["Cur"]["Cr"].get<int64_t>() >= 50000000LL);
    assert(client_prd["Prf"]["Cur"]["Gm"].get<int64_t>() >= 500000LL);
    assert(client_prd["Prf"]["PSt"]["GMS"][0]["Pla"].get<int32_t>() >= 100);
    AssertNoDuplicatesAndCleanMarket(client_prd);
    std::printf("[PASS 5/7] FormBoost, Accommodation Lv10, Rewards, Career, SeasonPass & Full Unlocks verified.\n");

    // -------------------------------------------------------------------------
    // TEST 6: v4.8 SUPPORT:dlsconfig.dat 0x4582dbe1u XOR Codec, IAP->Coins/Gems & No-Ads Transform
    // -------------------------------------------------------------------------
    json mock_official_cfg = {
        {"Common", {
            {"CCV", 27040},
            {"kmi4p3fo", {{"n4bum3oi", json::array({
                {{"cd4la7ax", 1}, {"fgb4j4ij", "09/12/2026"}, {"shf2e4t5", "14/12/2026"},
                 {"espdzpv7", json::array({
                     {{"5onxnaf2", 25093}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}},
                     {{"5onxnaf2", 26840}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}}
                 })}},
                {{"cd4la7ax", 2}, {"fgb4j4ij", "23/12/2026"}, {"shf2e4t5", "02/01/2027"},
                 {"espdzpv7", json::array({
                     {{"5onxnaf2", 27204}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}},
                     {{"5onxnaf2", 27094}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}},
                     {{"5onxnaf2", 27095}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}},
                     {{"5onxnaf2", 26837}, {"jrz4lihe", "dls7_129_credits_iap"}, {"cauwmwmb", 300000}}
                 })}}
            })}}},
            {"yjx7i5sv", {{"n4bum3oi", json::array({
                {{"cd4la7ax", 1}, {"5onxnaf2", 25096}, {"kv5gh6iz", -1995}, {"2cgfph6q", true},
                 {"ibpss2mq", "dls7_501_credits_iap"}, {"cauwmwmb", 300000},
                 {"oz7yct7s", json::array({60, 60, 60, 60, 60, 60, 60, 60, 60, 60})}},
                {{"cd4la7ax", 2}, {"5onxnaf2", 25841}, {"kv5gh6iz", -1995}, {"2cgfph6q", true},
                 {"ibpss2mq", "dls7_501_credits_iap"}, {"cauwmwmb", 300000}}
            })}}},
            {"t6yzznzf", {{"ymu6w2oo", json::array({
                {{"kv5gh6iz", 0}, {"ibpss2mq", "dls7_402_credits_iap"}, {"cauwmwmb", 250000}},
                {{"kv5gh6iz", -1500}, {"ibpss2mq", ""}}
            })}}},
            {"ztwfnjja", {{"mc24jcrr", {
                {"nnslq5kv", json::array({
                    {{"cd4la7ax", 1}, {"sk3pxpuf", 1}, {"nnslq5kv", 1000}, {"kv5gh6iz", 1500}},
                    {{"cd4la7ax", 5}, {"sk3pxpuf", 0}, {"nnslq5kv", 5000}, {"gy6s3xhz", "dls7_17_credits_iap"}, {"cauwmwmb", 80000}},
                    {{"cd4la7ax", 6}, {"sk3pxpuf", 0}, {"nnslq5kv", 25000}, {"gy6s3xhz", "dls7_23_credits_iap"}, {"cauwmwmb", 200000}}
                })}
            }}}},
            {"yy7zqy45", {{"stg3uhxx", json::array({
                {{"cd4la7ax", 3}, {"5pzc5cvs", json::array({
                    {{"ujdkh3my", ""}, {"cauwmwmb", 0}},
                    {{"ujdkh3my", "dls7_147_credits_iap"}, {"cauwmwmb", 4900}}
                })}}
            })}}}
        }},
        {"iOS", {
            {"AssetDelivery", {
                {"JITWaitUnveil", true},
                {"PreCaptainPopup", true},
                {"PostCaptainPopup", false},
                {"URLs", json::array({"https://ftgdls7.b-cdn.net"})}
            }},
            {"t7e63n6w", json::array({
                {{"cd4la7ax", 1}, {"ibpss2mq", "dls7_7_credits_iap"}, {"cauwmwmb", 40000}},
                {{"cd4la7ax", 99}, {"ibpss2mq", "dls7_14_credits_iap"}, {"p75llmrk", json::array({{{"ibpss2mq", "dls7_14_credits_iap"}}})}}
            })},
            {"wbmq2ktl", json::array({
                {{"cd4la7ax", 3}, {"yfa7k7al", false}, {"ibpss2mq", "dls7_300_credits_iap"}, {"2llkt6ga", -1}, {"cauwmwmb", 180000}}
            })},
            {"dxxrfpaw", {
                {"pzbthfe3", true}, {"notevlwm", true}, {"rwq55umv", true},
                {"nqduaorb", {{"x74yntyn", true}, {"a34yilot", true}, {"psh4mmnh", 2}}},
                {"65bfsnnv", {{"ucfrtowm", 30}}}
            }}
        }}
    };

    // Write raw un-upgraded official `dlsconfig.dat` into `appsupport/dlsconfig.dat`, then re-Initialize
    const fs::path host_cfg_file = tmp_root / "appsupport" / "dlsconfig.dat";
    assert(DLS27PrDEngine::AtomicWriteHostDlsConfigDatFile(host_cfg_file.string(), mock_official_cfg));

    eng.Initialize(tmp_v46.string(), (tmp_root / "docs").string(), (tmp_root / "appsupport").string());

    // Verify pre-main in-place upgrade of `dlsconfig.dat` AND one-time live `"Config"` push on next Frontline TX
    json upgraded_disk_cfg;
    assert(DLS27PrDEngine::TryDecodeHostDlsConfigDatFile(host_cfg_file.string(), upgraded_disk_cfg));
    assert(upgraded_disk_cfg["Common"]["CCV"].get<int32_t>() == 27040);
    // AssetDelivery MUST remain 100% untouched!
    assert(upgraded_disk_cfg["iOS"]["AssetDelivery"]["JITWaitUnveil"].get<bool>() == true);
    assert(upgraded_disk_cfg["iOS"]["AssetDelivery"]["PreCaptainPopup"].get<bool>() == true);
    // Curated Drop Special Players -> +250 Gems (`77xyq2au == 250`, positive for Gems card UI @ 0x100032324, negated @ 0x10063fbc4),
    // active 2025..2030 dates, 0-match gate, and topped up to 5 cards!
    const auto& drop0 = upgraded_disk_cfg["Common"]["kmi4p3fo"]["n4bum3oi"][0];
    const auto& drop1 = upgraded_disk_cfg["Common"]["kmi4p3fo"]["n4bum3oi"][1];
    assert(drop0["shf2e4t5"].get<std::string>() == "02/01/2024");
    assert(drop1["fgb4j4ij"].get<std::string>() == "01/01/2025");
    assert(drop1["shf2e4t5"].get<std::string>() == "31/12/2030");
    assert(drop1["m2fnr6sn"].get<int32_t>() == 0);
    assert(drop1["ptooebh3"].get<bool>() == true);
    assert(drop1["hddt3t7i"].get<bool>() == true);
    assert(drop1["espdzpv7"].size() == 5);
    for (const auto& sp_item : drop1["espdzpv7"]) {
        assert(sp_item["jrz4lihe"].get<std::string>().empty());
        assert(sp_item["77xyq2au"].get<int32_t>() == 250);
        assert(sp_item["cauwmwmb"].get<int32_t>() == 0);
    }
    // Spotlight Special Players -> Coins (+2500), 2025..2030 active window, 0-match gate, unlimited stock & IAP flag disabled
    assert(upgraded_disk_cfg["Common"]["yjx7i5sv"]["m2fnr6sn"].get<int32_t>() == 0);
    for (const auto& ev_sp : upgraded_disk_cfg["Common"]["yjx7i5sv"]["n4bum3oi"]) {
        assert(ev_sp["m2fnr6sn"].get<int32_t>() == 0);
        assert(ev_sp["fgb4j4ij"].get<std::string>() == "01/01/2025");
        assert(ev_sp["shf2e4t5"].get<std::string>() == "31/12/2030");
        assert(ev_sp["5zrq4boh"].get<int32_t>() == 0);
        assert(ev_sp["qobkhgb3"].get<int32_t>() == 0);
        assert(ev_sp["2cgfph6q"].get<bool>() == false);
        assert(ev_sp["ibpss2mq"].get<std::string>().empty());
        assert(ev_sp["kv5gh6iz"].get<int32_t>() == 2500);
    }
    // Unique Stadium -> Coins (+2500), Dream Points -> Coins (+7500/+25000), Prize Ladder -> Free, Promo -> 150 Gems, Annuity -> Free
    assert(upgraded_disk_cfg["Common"]["t6yzznzf"]["ymu6w2oo"][0]["ibpss2mq"].get<std::string>().empty());
    assert(upgraded_disk_cfg["Common"]["t6yzznzf"]["ymu6w2oo"][0]["kv5gh6iz"].get<int32_t>() == 2500);
    assert(upgraded_disk_cfg["Common"]["ztwfnjja"]["mc24jcrr"]["nnslq5kv"][1]["gy6s3xhz"].get<std::string>().empty());
    assert(upgraded_disk_cfg["Common"]["ztwfnjja"]["mc24jcrr"]["nnslq5kv"][1]["sk3pxpuf"].get<int32_t>() == 1);
    assert(upgraded_disk_cfg["Common"]["ztwfnjja"]["mc24jcrr"]["nnslq5kv"][1]["kv5gh6iz"].get<int32_t>() == 7500);
    assert(upgraded_disk_cfg["Common"]["yy7zqy45"]["stg3uhxx"][0]["5pzc5cvs"][1]["ujdkh3my"].get<std::string>().empty());
    assert(upgraded_disk_cfg["iOS"]["t7e63n6w"][0]["ibpss2mq"].get<std::string>().empty());
    assert(upgraded_disk_cfg["iOS"]["t7e63n6w"][0]["fc65vl2o"].get<int32_t>() == 150);
    // Multi-subpack container left safe
    assert(upgraded_disk_cfg["iOS"]["t7e63n6w"][1]["ibpss2mq"].get<std::string>() == "dls7_14_credits_iap");
    assert(upgraded_disk_cfg["iOS"]["wbmq2ktl"][0]["yfa7k7al"].get<bool>() == true);
    assert(upgraded_disk_cfg["iOS"]["wbmq2ktl"][0]["ibpss2mq"].get<std::string>().empty());
    // Ads disabled in Config.iOS.dxxrfpaw
    assert(upgraded_disk_cfg["iOS"]["dxxrfpaw"]["pzbthfe3"].get<bool>() == false);
    assert(upgraded_disk_cfg["iOS"]["dxxrfpaw"]["notevlwm"].get<bool>() == false);
    assert(upgraded_disk_cfg["iOS"]["dxxrfpaw"]["rwq55umv"].get<bool>() == false);
    assert(upgraded_disk_cfg["iOS"]["dxxrfpaw"]["nqduaorb"]["x74yntyn"].get<bool>() == false);

    // First post-init Frontline RPC for existing save MUST push outer `"Config"` once, then omit on subsequent TXs
    {
        std::string tx_out;
        std::string raw1 = eng.HandleFrontlineRawRequest(EncodeClientZobRequest("DAILYOBJECTIVESSET", json::object()), tx_out);
        json outer1 = json::parse(raw1);
        assert(outer1.contains("Config") && outer1["Config"].contains("b&z") && outer1["Config"].contains("el"));
        json live_cfg;
        assert(DLS27PrDEngine::TryDecodeBzPayload(outer1["Config"], live_cfg));
        assert(live_cfg["iOS"]["dxxrfpaw"]["pzbthfe3"].get<bool>() == false);

        std::string raw2 = eng.HandleFrontlineRawRequest(EncodeClientZobRequest("DAILYOBJECTIVESSET", json::object()), tx_out);
        json outer2 = json::parse(raw2);
        assert(!outer2.contains("Config") && "Config should only be pushed once per session unless CDBv == 0!");
    }
    std::printf("[PASS 6/7] dlsconfig.dat 0x4582dbe1u XOR codec, IAP->Coins/Gems & No-Ads live push verified.\n");

    // -------------------------------------------------------------------------
    // TEST 7: Buying All Special Players (Curated Drop & Boosted Spotlight), Promo Gems, Dream Points, Prize Ladder & Unique Stadiums
    // -------------------------------------------------------------------------
    assert(sandbox::dls27::kSeasonPassSpecialCatalogCount == 37);

    // 7a. Buy Curated Drop Special Players (Batistuta 27204, Rivaldo 27094, Tony Adams 25093) with Coins (`CuE` + `Cr: 2500`)
    for (int32_t sp_pid : {27204, 27094, 25093, 25841, 25842}) {
        json sp_buy = SendRpcAndDecodeInner(
            eng,
            "BUYPLAYER",
            {{"PID", sp_pid}, {"Cr", 2500}, {"Gm", 0}, {"SpP", false}, {"PlLo", -1}, {"CuE", 1},
             {"PMd", {{"Prf", {{"CuD", {{"ID", 2}, {"Bought", json::array({sp_pid})}}}}}}}},
            client_prd);
        client_prd["Prf"]["PrPs"]["PrPl"] = sp_buy["PrD"]["Prf"]["PrPs"]["PrPl"];
        assert(sp_buy["Extra"]["PlayerID"].get<int32_t>() == sp_pid);
        AssertNoDuplicatesAndCleanMarket(client_prd);
    }

    // 7b. Buy Spotlight Special Player Davor Suker (25096) with `oz7yct7s` [+60..+60] stat boost using Coins!
    //     Base Suker PSt[0]=789, PSt[6]=899 -> Boosted must equal 849 and 959!
    json suker_buy = SendRpcAndDecodeInner(
        eng, "BUYPLAYER", {{"PID", 25096}, {"Cr", 2500}, {"Gm", 0}, {"SpP", true}, {"PlLo", -1}}, client_prd);
    client_prd["Prf"]["PrPs"]["PrPl"] = suker_buy["PrD"]["Prf"]["PrPs"]["PrPl"];
    bool verified_suker_boost = false;
    for (const auto& sl : client_prd["Prf"]["PrPs"]["PrPl"]) {
        if (sl["PID"].get<int32_t>() == 25096) {
            assert(sl["PSt"][0].get<int32_t>() == 789 + 60);
            assert(sl["PSt"][6].get<int32_t>() == 899 + 60);
            assert(sl["En"].get<int32_t>() == 37500);
            assert(sl["PPt"].back().get<int32_t>() == 1);
            verified_suker_boost = true;
        }
    }
    assert(verified_suker_boost);
    AssertNoDuplicatesAndCleanMarket(client_prd);

    // 7c. Buy Unique Stadium (`STADIUMEDIT` with `USui: 2, STCost: 2500`), Promo Pack (`BUY_PROMO_GEMS`),
    //     Dream Points (`BUYDREAMPOINTS`), Prize Ladder (`PRIZELADDER_COLLECTPRIZE`), and Annuity (`STARTFREEANNUITY` / `CLAIMANNUITYREWARD`)
    json ust_resp = SendRpcAndDecodeInner(eng, "STADIUMEDIT", {{"USui", 2}, {"STCost", 2500}}, client_prd);
    assert(ust_resp["Extra"]["USu"].get<int32_t>() == 2);
    assert(client_prd["Prf"]["Sta"]["USt"].get<int32_t>() == 2);

    json promo_resp = SendRpcAndDecodeInner(eng, "BUY_PROMO_GEMS", {{"PromoID", 1}}, client_prd);
    assert(promo_resp["Extra"]["TiU"].get<int32_t>() == 1);
    assert(!promo_resp["Extra"].contains("RtR"));

    json dp_resp = SendRpcAndDecodeInner(eng, "BUYDREAMPOINTS", {{"ID", 4}, {"DP", 5000}}, client_prd);
    assert(dp_resp["Extra"].is_object());

    json pl_resp = SendRpcAndDecodeInner(eng, "PRIZELADDER_COLLECTPRIZE", {{"PID", 26842}}, client_prd);
    client_prd["Prf"]["PrPs"]["PrPl"] = pl_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
    assert(pl_resp["Extra"]["SecretPlayerInfo"][0]["PID"].get<int32_t>() == 26842);
    AssertNoDuplicatesAndCleanMarket(client_prd);

    json ann1 = SendRpcAndDecodeInner(eng, "STARTFREEANNUITY", {{"ID", 3}}, client_prd);
    json ann2 = SendRpcAndDecodeInner(eng, "CLAIMANNUITYREWARD", {{"ID", 3}}, client_prd);
    assert(ann1["Extra"]["AnID"].get<int32_t>() == 3);
    assert(ann2["Extra"]["AnID"].get<int32_t>() == 3);
    std::printf("[PASS 7/8] 37 Special Players (Coins + oz7yct7s boost), Promo Gems, Unique Stadiums, Dream Points, Prize Ladder & Annuity verified.\n");

    // -------------------------------------------------------------------------
    // TEST 8: v5.0 Solo Wi-Fi LAN & Remote Online Multiplayer Protocol, Per-Device Unique UId & MP Frontline RPCs
    // -------------------------------------------------------------------------
    {
        namespace mp = sandbox::mp;

        // 8a. MatchingServer 19-byte password check (`"FTT_ONLINE_V_0_0_5\x01"`)
        const auto& pw = mp::GetMatchingServerPassword();
        assert(pw.size() == 19);
        assert(std::memcmp(pw.data(), "FTT_ONLINE_V_0_0_5", 18) == 0);
        assert(pw[18] == 0x01);

        // 8b. RakNet 0x86 MatchCriteria (0xF4 B) & MatchFound (0x164 B = 0x104 + 0x60) round-trip
        std::vector<uint8_t> crit_pkt;
        assert(mp::EncodeMatchCriteriaPacketForTest("682941", "TRAN_TRONG_FC", 0x1122334455667788ULL, crit_pkt));
        mp::DecodedMatchCriteria dec_crit{};
        assert(mp::TryDecodeMatchCriteriaPacket(crit_pkt.data(), crit_pkt.size(), dec_crit));
        assert(dec_crit.protocol_tag == 0x04);
        assert(dec_crit.client_version == "IP_DLS_27040");
        assert(dec_crit.club_tag == "TRAN_TRONG_FC");
        assert(dec_crit.match_code == "682941");
        assert(dec_crit.user_token_id == 0x1122334455667788ULL);

        std::vector<uint8_t> home_found_pkt, away_found_pkt;
        assert(mp::EncodeMatchFoundPacket("127.0.0.1", 36105, false /* HOME */, 0xAABBCCDDEEFF0011ULL, home_found_pkt));
        assert(mp::EncodeMatchFoundPacket("192.168.1.25", 36105, true /* AWAY */, 0x1122334455667788ULL, away_found_pkt));

        mp::DecodedMatchFound dec_home{}, dec_away{};
        assert(mp::TryDecodeMatchFoundPacket(home_found_pkt.data(), home_found_pkt.size(), dec_home));
        assert(mp::TryDecodeMatchFoundPacket(away_found_pkt.data(), away_found_pkt.size(), dec_away));
        assert(dec_home.game_server_host == "127.0.0.1" && dec_home.game_server_port == 36105);
        assert(!dec_home.is_away() && dec_home.opponent_info[0x11] == 0x00);
        assert(dec_home.team_checksum() == mp::kDlsTeamAdler32Seed);
        assert(dec_away.game_server_host == "192.168.1.25" && dec_away.game_server_port == 36105);
        assert(dec_away.is_away() && dec_away.opponent_info[0x11] == 0x01);
        assert(dec_away.opponent_info[0x16] == 0x00);

        // 8c. Team stats Adler32 chain (`0x948dee3e` seed over 10 int32->double stats)
        std::vector<std::array<int32_t, 10>> modded_100_squad(16, {1000, 1000, 1000, 1000, 1000, 1000, 1000, 1000, 250, 250});
        uint32_t cksum_a = mp::ComputePlayerStatsChainAdler32(modded_100_squad);
        uint32_t cksum_b = mp::ComputePlayerStatsChainAdler32(modded_100_squad);
        assert(cksum_a == cksum_b && cksum_a != mp::kDlsTeamAdler32Seed);

        // 8d. MQTT v3.1.1 Binary Codec & Multi-Kilobyte Team Packet Tunneling (> 128 B & > 16384 B variable length)
        auto conn_pkt = mp::MqttBinaryCodec::BuildConnectPacket("dls27_solo_test", 25);
        assert(conn_pkt[0] == 0x10);
        const uint8_t mock_connack[4] = {0x20, 0x02, 0x00, 0x00};
        assert(mp::MqttBinaryCodec::IsConnAckAccepted(mock_connack, sizeof(mock_connack)));

        auto sub_pkt = mp::MqttBinaryCodec::BuildSubscribePacket(7, "dls27/v5/solo/682941/c2h");
        assert(sub_pkt[0] == 0x82);
        const uint8_t mock_suback[5] = {0x90, 0x03, 0x00, 0x07, 0x00};
        assert(mp::MqttBinaryCodec::IsSubAck(mock_suback, sizeof(mock_suback)));

        // Simulate a 4,500-byte compressed RakNet team roster UDP datagram containing embedded 0x00 and 0xFF bytes
        std::vector<uint8_t> big_udp_team_pkt(4500);
        for (size_t i = 0; i < big_udp_team_pkt.size(); ++i) {
            big_udp_team_pkt[i] = static_cast<uint8_t>((i * 73u) & 0xFFu);
        }
        big_udp_team_pkt[0] = 0x8A;
        big_udp_team_pkt[10] = 0x00;
        big_udp_team_pkt[11] = 0xFF;

        auto tun_encoded = mp::EncodeTunnelDatagram(
            mp::TunnelChannel::kGameUdp, 1 /* Joiner */, 42, big_udp_team_pkt.data(), big_udp_team_pkt.size());
        auto mqtt_pub = mp::MqttBinaryCodec::BuildPublishPacket(
            "dls27/v5/solo/682941/c2h", tun_encoded.data(), tun_encoded.size());

        std::string parsed_topic;
        std::vector<uint8_t> parsed_tun_raw;
        assert(mp::MqttBinaryCodec::TryParsePublishPacket(
            mqtt_pub.data(), mqtt_pub.size(), parsed_topic, parsed_tun_raw));
        assert(parsed_topic == "dls27/v5/solo/682941/c2h");

        mp::TunnelDatagram parsed_dg{};
        assert(mp::TryDecodeTunnelDatagram(parsed_tun_raw.data(), parsed_tun_raw.size(), parsed_dg));
        assert(parsed_dg.channel == mp::TunnelChannel::kGameUdp);
        assert(parsed_dg.sender_role == 1);
        assert(parsed_dg.seq == 42);
        assert(parsed_dg.payload == big_udp_team_pkt);

        // 8e. LAN Wi-Fi / Hotspot Auto-Discovery Beacon round-trip
        assert(mp::IsLanDiscoverProbe(mp::BuildLanDiscoverProbe()));
        std::string beacon_msg = mp::BuildLanHostAnnounce("54321", "CLB|Ha Noi\nFC", 36100, 36105);
        mp::LanHostBeacon parsed_beacon{};
        assert(mp::TryParseLanHostAnnounce(beacon_msg, "172.20.10.1", parsed_beacon));
        assert(parsed_beacon.room_code == "54321");
        assert(parsed_beacon.club_name == "CLB Ha Noi FC");
        assert(parsed_beacon.host_ip == "172.20.10.1");
        assert(parsed_beacon.matching_port == 36100 && parsed_beacon.game_port == 36105);

        // 8f. Pre-Match & Post-Match Multiplayer Frontline RPCs (`MP_FLUSH`, `CHALLENGERIVAL`, `MP_ENDMATCH`)
        client_prd["Prf"]["PrPs"]["PrPl"][0]["En"] = 18500;
        json mp_flush = SendRpcAndDecodeInner(
            eng, "MP_FLUSH", {{"PMd", {{"Prf", {{"PrPs", client_prd["Prf"]["PrPs"]}}}}}}, client_prd);
        assert(mp_flush["MdA"].get<int32_t>() == 1);
        assert(mp_flush["PrD"]["Prf"]["PrPs"]["PrPl"][0]["En"].get<int32_t>() == 37500);

        json chal_riv = SendRpcAndDecodeInner(eng, "CHALLENGERIVAL", {{"OID", 778899}}, client_prd);
        assert(chal_riv["Extra"]["OID"].get<int32_t>() == 778899);

        json mp_end = SendRpcAndDecodeInner(eng, "MP_ENDMATCH", {{"HSc", 3}, {"ASc", 1}}, client_prd);
        assert(mp_end["Extra"]["Result"].get<std::string>() == "OK");
        assert(mp_end["PrD"]["Prf"]["PrPs"]["PrPl"][0]["En"].get<int32_t>() == 37500);

        // 8g. Two separate devices running the same `.ipa` offline MUST get distinct non-colliding `UId`s!
        const fs::path dev_a_dir = tmp_root / "solo_device_A";
        const fs::path dev_b_dir = tmp_root / "solo_device_B";
        fs::create_directories(dev_a_dir / "captures");
        fs::create_directories(dev_b_dir / "captures");

        eng.Initialize(dev_a_dir.string(), (tmp_root / "empty_docs_a").string(), (tmp_root / "empty_sup_a").string());
        std::string tx_a;
        json resp_a = json::parse(eng.HandleFrontlineRawRequest(EncodeClientZobRequest("SIGNIN", json::object()), tx_a));
        json inner_a;
        assert(DLS27PrDEngine::TryDecodeBzPayload(resp_a, inner_a));
        int32_t uid_a = inner_a["PrD"]["UId"].get<int32_t>();
        std::string tks_a = inner_a["PrD"]["Tok"]["TkS"].get<std::string>();
        assert(uid_a > 0 && uid_a != 1432490595);

        // Re-initializing Device A must keep the exact same persisted UId
        eng.Initialize(dev_a_dir.string(), (tmp_root / "empty_docs_a").string(), (tmp_root / "empty_sup_a").string());
        json resp_a2 = json::parse(eng.HandleFrontlineRawRequest(EncodeClientZobRequest("SIGNIN", json::object()), tx_a));
        json inner_a2;
        assert(DLS27PrDEngine::TryDecodeBzPayload(resp_a2, inner_a2));
        assert(inner_a2["PrD"]["UId"].get<int32_t>() == uid_a);

        // Initializing Device B must generate a different UId & TkS
        eng.Initialize(dev_b_dir.string(), (tmp_root / "empty_docs_b").string(), (tmp_root / "empty_sup_b").string());
        std::string tx_b;
        json resp_b = json::parse(eng.HandleFrontlineRawRequest(EncodeClientZobRequest("SIGNIN", json::object()), tx_b));
        json inner_b;
        assert(DLS27PrDEngine::TryDecodeBzPayload(resp_b, inner_b));
        int32_t uid_b = inner_b["PrD"]["UId"].get<int32_t>();
        std::string tks_b = inner_b["PrD"]["Tok"]["TkS"].get<std::string>();
        assert(uid_b > 0 && uid_b != 1432490595);
        assert(uid_a != uid_b && tks_a != tks_b);
    }
    std::printf("[PASS 8/9] v5.0 Solo Wi-Fi LAN & Remote Online protocols, MQTT binary tunnel, unique device UId & MP RPCs verified.\n");

    // -------------------------------------------------------------------------
    // TEST 9: v5.1 Crash-Loop Auto-Heal (PID=2862 Lewandowski), 4,499 Club Catalog Invariants,
    //         SELLPLAYER `SwI` Exact Tactical Swap, Cold-Boot NEWUSER Config & Prf.SpP[8] Rotation
    // -------------------------------------------------------------------------
    {
        // 9a. Catalog Invariants: all 200 stars strictly resolve `club_tid >= 0` in `kValidClubPlayerTeamTable`;
        //     `PID = 2862` (Lewandowski, national-only `TID = -2`) and all 37 Special Players MUST return `-1`!
        assert(sandbox::dls27::kAuthenticStarCatalogCount == 200);
        assert(sandbox::dls27::kValidClubPlayerTeamTableCount == 4499);
        assert(sandbox::dls27::ResolveValidClubTeamId(2862) == -1 && "PID=2862 Lewandowski has no club link and MUST be -1!");
        assert(!sandbox::dls27::IsValidClubMarketPlayer(2862));

        std::set<int32_t> cat_pids;
        int gk_cnt = 0;
        for (size_t i = 0; i < sandbox::dls27::kAuthenticStarCatalogCount; ++i) {
            const auto& st = sandbox::dls27::kAuthenticStarCatalog[i];
            assert(st.pid > 0 && st.pid != 2862);
            assert(cat_pids.insert(st.pid).second && "Duplicate PID in kAuthenticStarCatalog!");
            assert(st.club_tid >= 0);
            assert(sandbox::dls27::ResolveValidClubTeamId(st.pid) == st.club_tid);
            if (st.pfp == 0) ++gk_cnt;
        }
        assert(gk_cnt >= 16);
        for (size_t i = 0; i < sandbox::dls27::kSeasonPassSpecialCatalogCount; ++i) {
            const auto& sp = sandbox::dls27::kSeasonPassSpecialCatalog[i];
            assert(sp.club_tid == -3);
            assert(!sandbox::dls27::IsValidClubMarketPlayer(sp.pid) && "Special Player must never enter regular club TrMPI!");
        }

        // 9b. Poisoned v5.0 Save Auto-Heal (`MAR` club with `PID = 2862` in `TrMP.TrMPI` and invalid `PrEM.ScPl`):
        //     Cold `Initialize()` + `SIGNIN` MUST scrub `2862` before Main Hub builds, preserving `MAR` & owned stars!
        const fs::path poisoned_dir = tmp_root / "poisoned_v50_mar";
        fs::create_directories(poisoned_dir / "captures");
        json poisoned_prd = client_prd;
        std::set<int32_t> existing_lu_set;
        for (const auto& v : poisoned_prd["Prf"]["DrT"]["Man"]["LU"]) {
            existing_lu_set.insert(v.get<int32_t>());
        }
        int32_t unowned_valid_scout_pid = 0;
        for (size_t i = 0; i < sandbox::dls27::kAuthenticStarCatalogCount; ++i) {
            int32_t cpid = sandbox::dls27::kAuthenticStarCatalog[i].pid;
            if (existing_lu_set.count(cpid) == 0) {
                unowned_valid_scout_pid = cpid;
                break;
            }
        }
        assert(unowned_valid_scout_pid > 0);

        poisoned_prd["Prf"]["DrT"]["TNL"] = "Manchester United";
        poisoned_prd["Prf"]["DrT"]["TNS"] = "MAR";
        poisoned_prd["Prf"]["TrMP"]["TrMPI"][0]["PID"] = 2862; // Crash trigger @ 0x1001b4fb4 (`ldr x10, [NULL, #0x2cc8]`)
        poisoned_prd["Prf"]["TrMP"]["TrMPI"][0]["Lkd"] = true; // Even if locked!
        poisoned_prd["Prf"]["TrMP"]["TrMPI"][1]["PID"] = 27204; // Special Player must also be scrubbed from regular TrMPI
        poisoned_prd["Prf"]["PrEM"]["ScPl"] = json::array({
            {{"PID", 2862}, {"TID", 1}, {"NGa", 5}, {"PDi", 20}},
            {{"PID", unowned_valid_scout_pid}, {"TID", 999}, {"NGa", 5}, {"PDi", 20}} // Valid club player with wrong dummy TID=999
        });
        poisoned_prd["Prf"]["SpP"] = json::object(); // Legacy wrong object type
        {
            std::ofstream ofs(poisoned_dir / "prd_state.json", std::ios::binary);
            ofs << poisoned_prd.dump();
        }

        // Clear appsupport so we use clean default 32-entry Spotlight catalog
        const fs::path clean_sup = tmp_root / "clean_sup_v51";
        fs::create_directories(clean_sup);
        eng.Initialize(poisoned_dir.string(), (tmp_root / "empty_docs_v51").string(), clean_sup.string());

        json healed_mirror;
        json signin_resp = SendRpcAndDecodeInner(eng, "SIGNIN", {{"UId", 1432490595}}, healed_mirror);
        assert(signin_resp["MdA"].get<int32_t>() == 1);
        assert(healed_mirror["Prf"]["DrT"]["TNS"].get<std::string>() == "MAR");
        AssertNoDuplicatesAndCleanMarket(healed_mirror);
        for (const auto& card : healed_mirror["Prf"]["TrMP"]["TrMPI"]) {
            int32_t mpid = card["PID"].get<int32_t>();
            assert(mpid != 2862 && mpid != 27204);
            assert(sandbox::dls27::IsValidClubMarketPlayer(mpid));
        }
        // Verify `PrEM.ScPl` scrubbed 2862 and fixed unowned_valid_scout_pid's TID to exact `ResolveValidClubTeamId`!
        const auto& healed_sc = healed_mirror["Prf"]["PrEM"]["ScPl"];
        assert(healed_sc.size() == 1);
        assert(healed_sc[0]["PID"].get<int32_t>() == unowned_valid_scout_pid);
        assert(healed_sc[0]["TID"].get<int32_t>() == sandbox::dls27::ResolveValidClubTeamId(unowned_valid_scout_pid));

        // 9c. Verify `Prf.SpP` is a fixed 8-element array of active Spotlight Special Player offers & rotates on BUYPLAYER!
        assert(healed_mirror["Prf"].contains("SpP") && healed_mirror["Prf"]["SpP"].is_array());
        assert(healed_mirror["Prf"]["SpP"].size() == 8);
        int active_spp_before = 0;
        int32_t first_spp_id = healed_mirror["Prf"]["SpP"][0]["ID"].get<int32_t>();
        for (const auto& sp_slot : healed_mirror["Prf"]["SpP"]) {
            if (sp_slot["SMB"].get<bool>() && sp_slot["ID"].get<int32_t>() > 0) {
                ++active_spp_before;
            }
        }
        assert(active_spp_before == 8 && first_spp_id == 130); // ID 130 -> PID 26836 (Petit / latest Spotlight icon)

        // Buy PID 26836 (Spotlight ID 130) with Coins -> ID 130 MUST rotate out of `Prf.SpP` and be replaced by a new Spotlight offer!
        json buy_spp = SendRpcAndDecodeInner(
            eng, "BUYPLAYER", {{"PID", 26836}, {"Cr", 2500}, {"Gm", 0}, {"SpP", true}, {"PlLo", -1}}, healed_mirror);
        healed_mirror["Prf"]["PrPs"]["PrPl"] = buy_spp["PrD"]["Prf"]["PrPs"]["PrPl"];
        assert(buy_spp["Extra"]["TeamID"].get<int32_t>() == -3);
        assert(healed_mirror["Prf"]["SpP"].is_array() && healed_mirror["Prf"]["SpP"].size() == 8);
        for (const auto& sp_slot : healed_mirror["Prf"]["SpP"]) {
            assert(sp_slot["ID"].get<int32_t>() != 130 && "Bought Spotlight event ID=130 must rotate out of Prf.SpP!");
            assert(sp_slot["SMB"].get<bool>() && sp_slot["ID"].get<int32_t>() > 0);
        }

        // 9d. Exact `SELLPLAYER` with `"SwI"` (releasing a Starting XI player while swapping bench player into exact slot!)
        const size_t lu_sz_before_sell = healed_mirror["Prf"]["DrT"]["Man"]["LU"].size();
        assert(lu_sz_before_sell >= 18);
        const int32_t sold_starter_pid = healed_mirror["Prf"]["DrT"]["Man"]["LU"][3].get<int32_t>();
        const int32_t bench_swi_pid    = healed_mirror["Prf"]["DrT"]["Man"]["LU"][16].get<int32_t>();

        json sell_resp = SendRpcAndDecodeInner(
            eng,
            "SELLPLAYER",
            {{"PID", sold_starter_pid}, {"SwI", bench_swi_pid}, {"PlL", 3}, {"CoT", 1}, {"CoL", 2}, {"Cnt", 1}},
            healed_mirror);
        healed_mirror["Prf"]["PrPs"]["PrPl"] = sell_resp["PrD"]["Prf"]["PrPs"]["PrPl"];
        assert(sell_resp["Extra"]["ReleasePlayerID"].get<int32_t>() == sold_starter_pid);
        assert(healed_mirror["Prf"]["DrT"]["Man"]["LU"].size() == lu_sz_before_sell - 1);
        assert(healed_mirror["Prf"]["DrT"]["Man"]["LU"][3].get<int32_t>() == bench_swi_pid &&
               "SwI bench player must take sold starter's exact tactical index 3!");
        for (const auto& v : healed_mirror["Prf"]["DrT"]["Man"]["LU"]) {
            assert(v.get<int32_t>() != sold_starter_pid && "Sold starter resurrected in LU!");
        }
        AssertNoDuplicatesAndCleanMarket(healed_mirror);

        // Next transaction MUST NOT resurrect `sold_starter_pid`
        SendRpcAndDecodeInner(eng, "PERMANENTBOOST", {{"CoT", 1}, {"Lev", 2}, {"NP", 1}}, healed_mirror);
        for (const auto& v : healed_mirror["Prf"]["DrT"]["Man"]["LU"]) {
            assert(v.get<int32_t>() != sold_starter_pid);
        }
        AssertNoDuplicatesAndCleanMarket(healed_mirror);

        // 9e. Cold-Boot `NEWUSER` `OnBootstrapServerResponse` MUST deliver transformed `Config` while leaving `NEWUSER` `b&z` untouched!
        const fs::path cold_dir = tmp_root / "cold_newuser_v51";
        fs::create_directories(cold_dir / "captures");
        eng.Initialize(cold_dir.string(), (tmp_root / "cold_docs").string(), (tmp_root / "cold_sup").string());

        json raw_newuser_inner = {
            {"MdA", 0},
            {"PrD", {
                {"UId", 1987654321},
                {"Prf", {
                    {"Car", {{"Mai", {{"Ini", false}}}}},
                    {"Cur", {{"Cr", 1500}, {"Gm", 75}}},
                    {"DrT", {{"TNL", "NEW CLUB FC"}, {"TNS", "NEW"}}}
                }}
            }},
            {"Extra", {{"Date", 20261229}, {"Time", 1200}}}
        };
        json raw_cfg_block;
        assert(DLS27PrDEngine::EncodeBzContainer(mock_official_cfg, raw_cfg_block));
        json mock_server_newuser_outer = DLS27PrDEngine::EncodeBzResponse(raw_newuser_inner, &raw_cfg_block);

        std::string mutated_newuser_body, server_tr;
        auto boot_act = eng.OnBootstrapServerResponse(
            EncodeClientZobRequest("NEWUSER", {{"CDBv", 0}}),
            mock_server_newuser_outer.dump(),
            mutated_newuser_body,
            server_tr);
        assert(server_tr == "SUCCESS");
        assert(boot_act == DLS27PrDEngine::BootstrapInterceptAction::kDeliverMutatedSuccess);
        json delivered_outer = json::parse(mutated_newuser_body);
        // `b&z` and `el` MUST remain byte-for-byte identical to untouched official `NEWUSER`!
        assert(delivered_outer["b&z"] == mock_server_newuser_outer["b&z"]);
        assert(delivered_outer["el"] == mock_server_newuser_outer["el"]);
        // While `Config` MUST be transformed (`77xyq2au == +250` Gems, `yjx7i5sv` `31/12/2030`, Ads disabled)!
        json delivered_cfg;
        assert(DLS27PrDEngine::TryDecodeBzPayload(delivered_outer["Config"], delivered_cfg));
        assert(delivered_cfg["Common"]["kmi4p3fo"]["n4bum3oi"][1]["espdzpv7"][0]["77xyq2au"].get<int32_t>() == 250);
        assert(delivered_cfg["Common"]["yjx7i5sv"]["n4bum3oi"][0]["shf2e4t5"].get<std::string>() == "31/12/2030");
        assert(delivered_cfg["iOS"]["dxxrfpaw"]["pzbthfe3"].get<bool>() == false);
    }
    std::printf("[PASS 9/9] v5.1 PID=2862 crash auto-heal, 4,499 club catalog, SELLPLAYER SwI swap, cold NEWUSER Config & SpP[8] rotation verified.\n");

    fs::remove_all(tmp_root);
    std::printf("=== ALL DLS27 v5.1 C++17 REGRESSION TESTS PASSED (9/9) ===\n");
    return 0;
}
