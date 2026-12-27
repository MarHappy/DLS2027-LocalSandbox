#pragma once
// SandboxDatabase.hpp
// Embedded SQLite3 WAL Stateful Backend, Transaction Ledger, Native Parity
// State Machines, and Custom Career Preset Importer for DLS2027 iOS QA Sandbox.

#include <sqlite3.h>
#include <nlohmann/json.hpp>
#include <cstdint>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <vector>

namespace sandbox::db {

struct WalletLimits {
    static constexpr int64_t kInitCoins        = 50000000;
    static constexpr int64_t kCapCoins         = 999999999;
    static constexpr int64_t kInitGems         = 500000;
    static constexpr int64_t kCapGems          = 9999999;
    static constexpr int64_t kInitItems        = 9999;
    static constexpr int64_t kCapItems         = 99999;
    static constexpr int64_t kInitScoutTickets = 999;
    static constexpr int64_t kCapScoutTickets  = 9999;
};

class SandboxDatabase {
public:
    static SandboxDatabase& Instance();

    bool Initialize(const std::string& sandbox_dir);
    std::string GetSandboxDir() const;
    int64_t CurrentRevision();

    // Snapshot & Preset Operations (Invoked by UIKit QA Overlay & API)
    bool ExportSnapshot(const std::string& dest_db_path, std::string& out_msg);
    bool HotSwapImport(const std::string& src_db_path, std::string& out_msg);
    bool ImportCustomCareerPreset(const std::string& preset_json_path, nlohmann::json& out_result);

    nlohmann::json QARefillResources();
    nlohmann::json QAHealSquadAndRefreshMarket();

    // Core Gameplay State Machine Handlers
    nlohmann::json HandleBootHandshake(const nlohmann::json& req);
    nlohmann::json HandleGetFullProfile();
    nlohmann::json HandleSquadSync(const nlohmann::json& req);

    // 1. Live Transfer Market
    nlohmann::json HandleGetTransferMarket(bool force_refresh);
    nlohmann::json HandleScoutDraw(const nlohmann::json& req);
    nlohmann::json HandleTransferSign(const nlohmann::json& req);
    nlohmann::json HandleTransferRelease(const nlohmann::json& req);

    // 2. Coaching, Attribute Upgrade & Consumables
    nlohmann::json HandleCoachingUpgrade(const nlohmann::json& req);
    nlohmann::json HandleItemConsume(const nlohmann::json& req);

    // 3. Stadium & Club Facilities
    nlohmann::json HandleFacilityUpgrade(const nlohmann::json& req);

    // 4. Career League & Cup Progression
    nlohmann::json HandleGetSeasonState();
    nlohmann::json HandleMatchStart(const nlohmann::json& req);
    nlohmann::json HandleMatchSettle(const nlohmann::json& req);

    // 5. Live Multiplayer Graceful Offline Fallback
    nlohmann::json HandleLiveMatchmakeFallback(const nlohmann::json& req);

    // 6. DLS27 v27.040 Real Endpoint Bridges (/DLS_Frontline_*, /IAPValidationStage/lambdastart_*)
    nlohmann::json BuildDlsExtraCluster(const nlohmann::json& reward_obj = nlohmann::json::object(),
                                        const nlohmann::json& scouted_player = nullptr,
                                        bool pity_applied = false,
                                        const nlohmann::json& new_injuries = nlohmann::json::array(),
                                        const nlohmann::json& new_suspensions = nlohmann::json::array());
    nlohmann::json HandleDLSFrontlineAction(const std::string& raw_path,
                                            const std::string& query,
                                            const nlohmann::json& req_body);
    nlohmann::json HandleIAPValidation(const std::string& raw_path,
                                       const nlohmann::json& req_body);

private:
    SandboxDatabase();
    ~SandboxDatabase();
    SandboxDatabase(const SandboxDatabase&) = delete;
    SandboxDatabase& operator=(const SandboxDatabase&) = delete;

    bool OpenAndBootstrapLocked();
    void CreateTablesLocked();
    void SeedMasterAthletesLocked();
    void SeedInitialFullResourceProfileLocked();

    bool ApplyLedgerLocked(const std::string& reason,
                           int64_t coin_delta,
                           int64_t gem_delta,
                           const std::map<std::string, int64_t>& item_deltas,
                           nlohmann::json& out_delta_packet,
                           std::string& out_err);

    void GenerateTransferMarketLocked(bool clear_normal);
    void GenerateLeagueAndCupScheduleLocked(int division_tier);
    void SimulatePeerLeagueFixturesLocked(int round_no);
    void SimulateFullRoundIncludingUserLocked(int round_no, const std::vector<std::string>& user_starters);
    void AdvanceCupBracketLocked(int round_no, int user_match_winner_id);
    void UpdateStandingsRowLocked(int team_id, int gf, int ga);
    nlohmann::json FinalizeAndRollNewSeasonLocked(int64_t& add_coins, int64_t& add_gems);

    std::string InsertAthleteFromTemplateLocked(int template_id);
    static int ComputeAthleteOvr(const std::string& pos, const double s[6]);
    double ComputeClubRatingLocked();

    nlohmann::json BuildAITeamMatchSquadLocked(int ai_team_id);
    nlohmann::json GetTransferMarketLocked();
    nlohmann::json GetStandingsTableLocked();
    nlohmann::json BuildSeasonStateLocked();
    nlohmann::json GetSingleRosterAthleteLocked(const std::string& inst_id);
    static nlohmann::json RowToAthleteJson(sqlite3_stmt* st);
    nlohmann::json BuildFullProfileLocked();

    int64_t BumpRevisionLocked();
    void ExecSQL(const std::string& sql);
    void ExecParamId(const char* sql, const std::string& id);
    int64_t QueryInt64(const std::string& sql);
    int64_t QueryInt64Param(const char* sql, const std::string& param);
    std::string QueryText(const std::string& sql);
    static int64_t CurrentTimeMs();
    static nlohmann::json DefaultItemsBag();

    mutable std::mutex mtx_;
    std::string sandbox_dir_;
    std::string db_path_;
    sqlite3* db_{nullptr};
    std::mt19937 rng_;
    uint64_t inst_seq_{1000};
};

} // namespace sandbox::db
