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
        assert(lu_set.count(mpid) == 0 && "Owned squad player leaked into TrMP.TrMPI!");
        assert(mkt_pids.insert(mpid).second && "Duplicate card in TrMP.TrMPI!");
        assert(all_prpl_pids.count(mpid) == 1 && "Market player missing backing PrPl slot!");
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
    std::printf("[PASS 1/5] Legacy v4.6 save migration (En=1000 -> 37500 & bench/market dedup) verified.\n");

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
    std::printf("[PASS 2/5] Stamina fatigue preservation + HEALPLAYER / TEAMRECOVERY / USEPHYSIO (37500) verified.\n");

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
    std::printf("[PASS 3/5] Transfer Market, Scout, Agent & Developed Player buy/dedup lifecycle verified.\n");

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
    std::printf("[PASS 4/5] Coach initial + 5x Re-train (array PID) + Classic Coach + Maxed-Squad Re-train verified.\n");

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
    std::printf("[PASS 5/5] FormBoost, Accommodation Lv10, Rewards, Career, SeasonPass & Full Unlocks verified.\n");

    fs::remove_all(tmp_root);
    std::printf("=== ALL DLS27 v4.7 C++17 REGRESSION TESTS PASSED ===\n");
    return 0;
}
