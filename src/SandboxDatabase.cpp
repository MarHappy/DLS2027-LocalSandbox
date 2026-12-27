// SandboxDatabase.cpp
// Complete Implementation of Embedded SQLite3 WAL Stateful Mock Backend for DLS2027.

#include "SandboxDatabase.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <sstream>

namespace sandbox::db {

using json = nlohmann::json;

SandboxDatabase& SandboxDatabase::Instance() {
    static SandboxDatabase s_instance;
    return s_instance;
}

SandboxDatabase::SandboxDatabase()
    : rng_(static_cast<unsigned int>(std::time(nullptr)) ^ 0x2027CAFEU) {}

SandboxDatabase::~SandboxDatabase() {
    std::lock_guard<std::mutex> lk(mtx_);
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
}

bool SandboxDatabase::Initialize(const std::string& sandbox_dir) {
    std::lock_guard<std::mutex> lk(mtx_);
    sandbox_dir_ = sandbox_dir;
    db_path_ = sandbox_dir + "/sandbox.db";
    return OpenAndBootstrapLocked();
}

std::string SandboxDatabase::GetSandboxDir() const {
    std::lock_guard<std::mutex> lk(mtx_);
    return sandbox_dir_;
}

int64_t SandboxDatabase::CurrentRevision() {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!db_) return 1;
    return QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
}

json SandboxDatabase::DefaultItemsBag() {
    return {
        {"coach_tech_common", WalletLimits::kInitItems},
        {"coach_tech_rare", WalletLimits::kInitItems},
        {"coach_tech_legendary", WalletLimits::kInitItems},
        {"coach_fit_common", WalletLimits::kInitItems},
        {"coach_fit_rare", WalletLimits::kInitItems},
        {"coach_fit_legendary", WalletLimits::kInitItems},
        {"coach_gk_common", WalletLimits::kInitItems},
        {"coach_gk_rare", WalletLimits::kInitItems},
        {"coach_gk_legendary", WalletLimits::kInitItems},
        {"physio_heal_pack", WalletLimits::kInitItems},
        {"energy_drink_pack", WalletLimits::kInitItems},
        {"facility_speedup_ticket", WalletLimits::kInitItems},
        {"scout_ticket_legendary", WalletLimits::kInitScoutTickets}
    };
}

bool SandboxDatabase::ExportSnapshot(const std::string& dest_db_path, std::string& out_msg) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!db_) {
        out_msg = "Database is not initialized";
        return false;
    }
    sqlite3* dest_db = nullptr;
    if (sqlite3_open(dest_db_path.c_str(), &dest_db) != SQLITE_OK) {
        if (dest_db) sqlite3_close(dest_db);
        out_msg = "Failed to open export destination path";
        return false;
    }
    sqlite3_backup* backup = sqlite3_backup_init(dest_db, "main", db_, "main");
    if (!backup) {
        sqlite3_close(dest_db);
        out_msg = "Failed to initialize sqlite3_backup";
        return false;
    }
    sqlite3_backup_step(backup, -1);
    sqlite3_backup_finish(backup);
    int rc = sqlite3_errcode(dest_db);
    sqlite3_close(dest_db);
    if (rc != SQLITE_OK) {
        out_msg = "SQLite backup finished with error code " + std::to_string(rc);
        return false;
    }
    out_msg = "Snapshot exported successfully";
    return true;
}

bool SandboxDatabase::HotSwapImport(const std::string& src_db_path, std::string& out_msg) {
    std::lock_guard<std::mutex> lk(mtx_);
    sqlite3* check_db = nullptr;
    if (sqlite3_open_v2(src_db_path.c_str(), &check_db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        if (check_db) sqlite3_close(check_db);
        out_msg = "Cannot open candidate DB file";
        return false;
    }

    bool integrity_ok = false;
    bool schema_ok = false;
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(check_db, "PRAGMA integrity_check;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
            if (txt && std::string(txt) == "ok") integrity_ok = true;
        }
    }
    if (stmt) sqlite3_finalize(stmt);

    stmt = nullptr;
    if (sqlite3_prepare_v2(check_db, "SELECT revision FROM player_profile WHERE id=1;", -1, &stmt, nullptr) == SQLITE_OK) {
        if (sqlite3_step(stmt) == SQLITE_ROW) schema_ok = true;
    }
    if (stmt) sqlite3_finalize(stmt);
    sqlite3_close(check_db);

    if (!integrity_ok || !schema_ok) {
        out_msg = "Candidate DB failed integrity_check or player_profile verification";
        return false;
    }

    if (db_) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
    std::remove((db_path_ + "-wal").c_str());
    std::remove((db_path_ + "-shm").c_str());

    std::ifstream src(src_db_path, std::ios::binary);
    std::ofstream dst(db_path_, std::ios::binary | std::ios::trunc);
    if (!src.is_open() || !dst.is_open()) {
        OpenAndBootstrapLocked();
        out_msg = "File stream copy failed during hot-swap";
        return false;
    }
    dst << src.rdbuf();
    src.close();
    dst.close();

    if (!OpenAndBootstrapLocked()) {
        out_msg = "Failed to reopen database after hot-swap";
        return false;
    }
    int64_t new_rev = BumpRevisionLocked();
    out_msg = "Imported DB OK (Rev=" + std::to_string(new_rev) + ")";
    return true;
}

bool SandboxDatabase::ImportCustomCareerPreset(const std::string& preset_json_path, json& out_result) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!db_) {
        out_result = {{"code", 50001}, {"error", "DB_NOT_INITIALIZED"}};
        return false;
    }

    std::ifstream ifs(preset_json_path, std::ios::in | std::ios::binary);
    if (!ifs.is_open()) {
        out_result = {{"code", 40420}, {"error", "PRESET_FILE_NOT_FOUND"}, {"path", preset_json_path}};
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    json preset = json::parse(oss.str(), nullptr, false);
    if (preset.is_discarded() || !preset.is_object()) {
        out_result = {{"code", 40050}, {"error", "INVALID_PRESET_JSON_SYNTAX"}, {"path", preset_json_path}};
        return false;
    }

    std::string preset_name = preset.value("preset_name", "Custom Career Preset");
    json club       = preset.value("club", json::object());
    json career     = preset.value("career", json::object());
    json wallet     = preset.value("wallet", json::object());
    json facilities = preset.value("facilities", json::object());
    json c_roster   = preset.value("custom_roster", json::array());

    std::string club_name    = club.value("club_name", "Custom Sandbox FC");
    std::string manager_name = club.value("manager_name", "QA Preset Manager");
    std::string formation    = club.value("formation", "4-3-3");

    int division_tier   = std::clamp(career.value("division_tier", 1), 1, 5);
    int season_number   = std::clamp(career.value("season_number", 1), 1, 99);
    int sim_rounds      = std::clamp(career.value("simulate_rounds_completed", 0), 0, 14);

    int64_t coins = std::clamp<int64_t>(wallet.value("coins", WalletLimits::kInitCoins), 0, WalletLimits::kCapCoins);
    int64_t gems  = std::clamp<int64_t>(wallet.value("gems", WalletLimits::kInitGems), 0, WalletLimits::kCapGems);
    json items = DefaultItemsBag();
    if (wallet.contains("items") && wallet["items"].is_object()) {
        for (auto it = wallet["items"].begin(); it != wallet["items"].end(); ++it) {
            if (it.value().is_number_integer()) {
                int64_t cap = (it.key() == "scout_ticket_legendary") ? WalletLimits::kCapScoutTickets : WalletLimits::kCapItems;
                items[it.key()] = std::clamp<int64_t>(it.value().get<int64_t>(), 0, cap);
            }
        }
    }

    int stadium_tier  = std::clamp(facilities.value("stadium_tier", 5), 1, 5);
    int default_cap   = 15000 + stadium_tier * 14000;
    int stadium_cap   = std::clamp(facilities.value("stadium_capacity", default_cap), 15000, 95000);
    int comm_lvl      = std::clamp(facilities.value("commercial_level", 5), 1, 5);
    int train_lvl     = std::clamp(facilities.value("training_level", 5), 1, 5);
    int med_lvl       = std::clamp(facilities.value("medical_level", 5), 1, 5);
    int accom_lvl     = std::clamp(facilities.value("accommodation_level", 5), 1, 5);
    int recruit_lvl   = std::clamp(facilities.value("recruitment_level", 5), 1, 5);
    int max_squad_cap = 16 + accom_lvl * 4;

    int64_t prev_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t next_rev = prev_rev + 1;

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    ExecSQL("DELETE FROM user_roster;");
    ExecSQL("DELETE FROM transfer_market_slots;");

    std::vector<std::string> starters;
    std::vector<std::string> bench;

    for (const auto& entry : c_roster) {
        if (!entry.is_object()) continue;
        if (static_cast<int>(starters.size() + bench.size()) >= max_squad_cap) break;

        int tid = entry.value("template_id", static_cast<int>(9800 + (++inst_seq_ % 1000)));
        std::string role = entry.value("role", "BENCH");

        // Check if template exists in master_athletes
        sqlite3_stmt* ms = nullptr;
        sqlite3_prepare_v2(db_, "SELECT * FROM master_athletes WHERE template_id=?;", -1, &ms, nullptr);
        sqlite3_bind_int(ms, 1, tid);

        std::string name = "Custom Pro #" + std::to_string(tid);
        std::string pos  = "CM";
        std::string foot = "R";
        int height_cm    = 182;
        std::string rar  = "LEGENDARY";
        int base_ovr     = 84;
        int pot_max      = 95;
        double stats[6]  = {84.0, 82.0, 84.0, 78.0, 85.0, 12.0};
        bool found_master = false;

        if (sqlite3_step(ms) == SQLITE_ROW) {
            found_master = true;
            name      = reinterpret_cast<const char*>(sqlite3_column_text(ms, 1));
            pos       = reinterpret_cast<const char*>(sqlite3_column_text(ms, 2));
            foot      = reinterpret_cast<const char*>(sqlite3_column_text(ms, 3));
            height_cm = sqlite3_column_int(ms, 4);
            rar       = reinterpret_cast<const char*>(sqlite3_column_text(ms, 5));
            base_ovr  = sqlite3_column_int(ms, 6);
            pot_max   = sqlite3_column_int(ms, 7);
            for (int c = 0; c < 6; ++c) stats[c] = sqlite3_column_double(ms, 9 + c);
        }
        sqlite3_finalize(ms);

        name      = entry.value("name", name);
        pos       = entry.value("position", pos);
        foot      = entry.value("preferred_foot", foot);
        height_cm = std::clamp(entry.value("height_cm", height_cm), 155, 215);
        rar       = entry.value("rarity", rar);
        int target_ovr = std::clamp(entry.value("ovr_override", entry.value("ovr", base_ovr)), 55, 99);
        pot_max   = std::clamp(entry.value("pot_max", std::max(pot_max, target_ovr)), target_ovr, 100);

        if (entry.contains("attributes") && entry["attributes"].is_object()) {
            const auto& attr = entry["attributes"];
            stats[0] = std::clamp(attr.value("spd", stats[0]), 10.0, 100.0);
            stats[1] = std::clamp(attr.value("sho", stats[1]), 10.0, 100.0);
            stats[2] = std::clamp(attr.value("pas", stats[2]), 10.0, 100.0);
            stats[3] = std::clamp(attr.value("tac", stats[3]), 10.0, 100.0);
            stats[4] = std::clamp(attr.value("sta", stats[4]), 10.0, 100.0);
            stats[5] = std::clamp(attr.value("gk",  stats[5]), 10.0, 100.0);
        } else if (target_ovr != base_ovr) {
            double delta = static_cast<double>(target_ovr - base_ovr);
            if (pos == "GK") {
                stats[5] = std::clamp(stats[5] + delta, 40.0, 99.5);
                stats[4] = std::clamp(stats[4] + delta * 0.5, 40.0, 99.0);
            } else {
                for (int c = 0; c < 5; ++c) {
                    stats[c] = std::clamp(stats[c] + delta, 35.0, 99.5);
                }
            }
        }

        if (!found_master) {
            sqlite3_stmt* im = nullptr;
            sqlite3_prepare_v2(db_,
                "INSERT OR REPLACE INTO master_athletes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
                -1, &im, nullptr);
            sqlite3_bind_int(im, 1, tid);
            sqlite3_bind_text(im, 2, name.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(im, 3, pos.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(im, 4, foot.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(im, 5, height_cm);
            sqlite3_bind_text(im, 6, rar.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_int(im, 7, target_ovr);
            sqlite3_bind_int(im, 8, pot_max);
            sqlite3_bind_int(im, 9, target_ovr * 35);
            for (int c = 0; c < 6; ++c) sqlite3_bind_double(im, 10 + c, stats[c]);
            sqlite3_step(im);
            sqlite3_finalize(im);
        }

        std::string inst_id = "ath_inst_" + std::to_string(tid) + "_" + std::to_string(++inst_seq_);
        sqlite3_stmt* ir = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO user_roster(instance_id, template_id, name, position, foot, height_cm, "
            "rarity, ovr, pot_max, upgraded_steps, spd, sho, pas, tac, sta, gk) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);", -1, &ir, nullptr);
        sqlite3_bind_text(ir, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ir, 2, tid);
        sqlite3_bind_text(ir, 3, name.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ir, 4, pos.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ir, 5, foot.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ir, 6, height_cm);
        sqlite3_bind_text(ir, 7, rar.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ir, 8, target_ovr);
        sqlite3_bind_int(ir, 9, pot_max);
        sqlite3_bind_int(ir, 10, std::max(0, target_ovr - base_ovr));
        for (int c = 0; c < 6; ++c) sqlite3_bind_double(ir, 11 + c, stats[c]);
        sqlite3_step(ir);
        sqlite3_finalize(ir);

        if (role == "STARTER" && starters.size() < 11) {
            starters.push_back(inst_id);
        } else {
            bench.push_back(inst_id);
        }
    }

    // Guarantee at least 11 starters + 5 bench players even if user supplied a partial preset list
    while (starters.size() < 11 && !bench.empty()) {
        starters.push_back(bench.front());
        bench.erase(bench.begin());
    }
    if (starters.size() + bench.size() < 16) {
        sqlite3_stmt* fill_q = nullptr;
        sqlite3_prepare_v2(db_,
            "SELECT template_id FROM master_athletes "
            "WHERE template_id NOT IN (SELECT template_id FROM user_roster) "
            "ORDER BY ovr DESC LIMIT 18;", -1, &fill_q, nullptr);
        std::vector<int> fallback_tids;
        while (sqlite3_step(fill_q) == SQLITE_ROW) {
            fallback_tids.push_back(sqlite3_column_int(fill_q, 0));
        }
        sqlite3_finalize(fill_q);
        for (int ftid : fallback_tids) {
            if (starters.size() >= 11 && starters.size() + bench.size() >= 16) break;
            std::string iid = InsertAthleteFromTemplateLocked(ftid);
            if (starters.size() < 11) starters.push_back(iid);
            else bench.push_back(iid);
        }
    }

    json squad_j = {{"starters", starters}, {"bench", bench}};
    std::string items_s = items.dump();
    std::string squad_s = squad_j.dump();

    sqlite3_stmt* up = nullptr;
    sqlite3_prepare_v2(db_,
        "UPDATE player_profile SET "
        "club_name=?, manager_name=?, revision=?, coins=?, gems=?, items_json=?, "
        "stadium_capacity=?, stadium_tier=?, commercial_level=?, training_level=?, "
        "medical_level=?, accommodation_level=?, recruitment_level=?, "
        "division_tier=?, season_number=?, formation=?, squad_json=? "
        "WHERE id=1;", -1, &up, nullptr);
    sqlite3_bind_text(up, 1, club_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(up, 2, manager_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(up, 3, next_rev);
    sqlite3_bind_int64(up, 4, coins);
    sqlite3_bind_int64(up, 5, gems);
    sqlite3_bind_text(up, 6, items_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(up, 7, stadium_cap);
    sqlite3_bind_int(up, 8, stadium_tier);
    sqlite3_bind_int(up, 9, comm_lvl);
    sqlite3_bind_int(up, 10, train_lvl);
    sqlite3_bind_int(up, 11, med_lvl);
    sqlite3_bind_int(up, 12, accom_lvl);
    sqlite3_bind_int(up, 13, recruit_lvl);
    sqlite3_bind_int(up, 14, division_tier);
    sqlite3_bind_int(up, 15, season_number);
    sqlite3_bind_text(up, 16, formation.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(up, 17, squad_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(up);
    sqlite3_finalize(up);

    // Rebuild League & Cup schedule for target division_tier
    sqlite3_stmt* cname_up = nullptr;
    GenerateLeagueAndCupScheduleLocked(division_tier);
    sqlite3_prepare_v2(db_, "UPDATE league_teams SET team_name=?, base_rating=? WHERE team_id=1;", -1, &cname_up, nullptr);
    sqlite3_bind_text(cname_up, 1, club_name.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(cname_up, 2, static_cast<int>(std::round(ComputeClubRatingLocked())));
    sqlite3_step(cname_up);
    sqlite3_finalize(cname_up);

    // Fast-forward requested rounds so QA can immediately test mid-season / title-decider scenarios
    for (int r = 1; r <= sim_rounds; ++r) {
        SimulateFullRoundIncludingUserLocked(r, starters);
    }

    GenerateTransferMarketLocked(true);

    // Record audit ledger transaction
    sqlite3_stmt* lg = nullptr;
    std::string tx_reason = "IMPORT_PRESET:" + preset_name;
    sqlite3_prepare_v2(db_,
        "INSERT INTO ledger_transactions(tx_reason, coin_delta, gem_delta, items_delta_json, "
        "coins_after, gems_after, revision_after, created_at_ms) VALUES(?, 0, 0, '{}', ?, ?, ?, ?);",
        -1, &lg, nullptr);
    sqlite3_bind_text(lg, 1, tx_reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(lg, 2, coins);
    sqlite3_bind_int64(lg, 3, gems);
    sqlite3_bind_int64(lg, 4, next_rev);
    sqlite3_bind_int64(lg, 5, CurrentTimeMs());
    sqlite3_step(lg);
    sqlite3_finalize(lg);

    ExecSQL("COMMIT;");

    out_result = {
        {"code", 0},
        {"preset_name", preset_name},
        {"club_name", club_name},
        {"revision", next_rev},
        {"division_tier", division_tier},
        {"season_number", season_number},
        {"simulated_rounds", sim_rounds},
        {"roster_count", starters.size() + bench.size()}
    };
    return true;
}

json SandboxDatabase::QARefillResources() {
    std::lock_guard<std::mutex> lk(mtx_);
    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    int64_t cur_coins = QueryInt64("SELECT coins FROM player_profile WHERE id=1;");
    int64_t cur_gems  = QueryInt64("SELECT gems FROM player_profile WHERE id=1;");
    json items = json::parse(QueryText("SELECT items_json FROM player_profile WHERE id=1;"), nullptr, false);
    if (items.is_discarded()) items = DefaultItemsBag();

    std::map<std::string, int64_t> item_deltas;
    json target_bag = DefaultItemsBag();
    for (auto it = target_bag.begin(); it != target_bag.end(); ++it) {
        int64_t target = it.value().get<int64_t>();
        int64_t cur    = items.value(it.key(), 0LL);
        if (cur < target) item_deltas[it.key()] = target - cur;
    }

    int64_t coin_delta = (cur_coins < WalletLimits::kInitCoins) ? (WalletLimits::kInitCoins - cur_coins) : 0;
    int64_t gem_delta  = (cur_gems < WalletLimits::kInitGems) ? (WalletLimits::kInitGems - cur_gems) : 0;

    json ledger_res;
    std::string err;
    ApplyLedgerLocked("QA_CONSOLE_REFILL", coin_delta, gem_delta, item_deltas, ledger_res, err);
    ExecSQL("COMMIT;");
    return ledger_res;
}

json SandboxDatabase::QAHealSquadAndRefreshMarket() {
    std::lock_guard<std::mutex> lk(mtx_);
    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    ExecSQL("UPDATE user_roster SET energy=100, injury_matches=0, injury_type='NONE', suspension_matches=0, yellow_accum=0;");
    int64_t rev = BumpRevisionLocked();
    GenerateTransferMarketLocked(true);
    ExecSQL("COMMIT;");
    return {{"code", 0}, {"revision", rev}, {"market_count", GetTransferMarketLocked().size()}};
}

json SandboxDatabase::HandleBootHandshake(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    return {
        {"code", 0},
        {"status", "ok"},
        {"server_time_ms", CurrentTimeMs()},
        {"session_token", "sbx_tok_arm64_local_2027"},
        {"revision", QueryInt64("SELECT revision FROM player_profile WHERE id=1;")},
        {"config", {
            {"sandbox_active", true},
            {"transfer_refresh_cost_coins", 150},
            {"max_facility_level", 5},
            {"yellow_card_suspension_threshold", 3},
            {"live_pvp_mode", "LOCAL_AI_FALLBACK"}
        }},
        {"client_echo", req.value("client_build", "2027.1.0")}
    };
}

json SandboxDatabase::HandleGetFullProfile() {
    std::lock_guard<std::mutex> lk(mtx_);
    return BuildFullProfileLocked();
}

json SandboxDatabase::HandleSquadSync(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    auto starters = req.value("starters", std::vector<std::string>{});
    auto bench    = req.value("bench", std::vector<std::string>{});
    if (starters.size() != 11) {
        return {{"code", 40002}, {"error", "STARTERS_MUST_BE_11"}};
    }

    for (const auto& inst_id : starters) {
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db_, "SELECT injury_matches, suspension_matches FROM user_roster WHERE instance_id=?;", -1, &st, nullptr);
        sqlite3_bind_text(st, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
        bool unavailable = true;
        if (sqlite3_step(st) == SQLITE_ROW) {
            unavailable = (sqlite3_column_int(st, 0) > 0 || sqlite3_column_int(st, 1) > 0);
        }
        sqlite3_finalize(st);
        if (unavailable) {
            return {{"code", 40003}, {"error", "STARTER_INJURED_OR_SUSPENDED"}, {"instance_id", inst_id}};
        }
    }

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    std::string formation = req.value("formation", "4-3-3");
    json squad_j = {{"starters", starters}, {"bench", bench}};
    std::string sq_str = squad_j.dump();

    sqlite3_stmt* up = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE player_profile SET formation=?, squad_json=? WHERE id=1;", -1, &up, nullptr);
    sqlite3_bind_text(up, 1, formation.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(up, 2, sq_str.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(up);
    sqlite3_finalize(up);

    int64_t new_rev = BumpRevisionLocked();
    ExecSQL("COMMIT;");
    return {{"code", 0}, {"revision", new_rev}, {"formation", formation}, {"squad", squad_j}};
}

json SandboxDatabase::HandleGetTransferMarket(bool force_refresh) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t count = QueryInt64("SELECT COUNT(*) FROM transfer_market_slots;");
    if (count == 0 || force_refresh) {
        ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
        GenerateTransferMarketLocked(true);
        ExecSQL("COMMIT;");
    }
    return {
        {"code", 0},
        {"club_rating", ComputeClubRatingLocked()},
        {"revision", QueryInt64("SELECT revision FROM player_profile WHERE id=1;")},
        {"market", GetTransferMarketLocked()}
    };
}

json SandboxDatabase::HandleScoutDraw(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    std::string tier = req.value("scout_tier", "LEGENDARY");
    bool use_ticket  = req.value("use_ticket", true);
    int64_t coin_cost = (tier == "LEGENDARY") ? -500 : (tier == "RARE" ? -240 : -75);
    std::map<std::string, int64_t> item_delta;
    if (use_ticket && tier == "LEGENDARY") {
        json items = json::parse(QueryText("SELECT items_json FROM player_profile WHERE id=1;"), nullptr, false);
        if (!items.is_discarded() && items.value("scout_ticket_legendary", 0) > 0) {
            coin_cost = 0;
            item_delta["scout_ticket_legendary"] = -1;
        }
    }

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    json ledger_delta;
    std::string err;
    if (!ApplyLedgerLocked("SCOUT_DRAW_" + tier, coin_cost, 0, item_delta, ledger_delta, err)) {
        ExecSQL("ROLLBACK;");
        return {{"code", 40201}, {"error", err}};
    }

    int min_ovr = (tier == "LEGENDARY") ? 81 : (tier == "RARE" ? 73 : 60);
    ExecSQL("DELETE FROM transfer_market_slots WHERE is_scout_slot=1;");
    sqlite3_stmt* q = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT template_id, base_price FROM master_athletes "
        "WHERE ovr >= ? AND template_id NOT IN (SELECT template_id FROM user_roster) "
        "ORDER BY RANDOM() LIMIT 3;", -1, &q, nullptr);
    sqlite3_bind_int(q, 1, min_ovr);
    int64_t exp_ts = CurrentTimeMs() + 4 * 3600 * 1000LL;
    while (sqlite3_step(q) == SQLITE_ROW) {
        int tid   = sqlite3_column_int(q, 0);
        int price = static_cast<int>(std::round(sqlite3_column_int(q, 1) * 0.80));
        sqlite3_stmt* ins = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO transfer_market_slots(template_id, price_coins, discount_pct, is_scout_slot, expires_at_ms) "
            "VALUES(?, ?, 20, 1, ?);", -1, &ins, nullptr);
        sqlite3_bind_int(ins, 1, tid);
        sqlite3_bind_int(ins, 2, price);
        sqlite3_bind_int64(ins, 3, exp_ts);
        sqlite3_step(ins);
        sqlite3_finalize(ins);
    }
    sqlite3_finalize(q);
    ExecSQL("COMMIT;");

    return {{"code", 0}, {"ledger", ledger_delta}, {"market", GetTransferMarketLocked()}};
}

json SandboxDatabase::HandleTransferSign(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    int slot_id = req.value("slot_id", 0);
    int64_t roster_cnt = QueryInt64("SELECT COUNT(*) FROM user_roster;");
    int64_t max_cap = QueryInt64("SELECT 16 + accommodation_level * 4 FROM player_profile WHERE id=1;");
    if (roster_cnt >= max_cap) {
        return {{"code", 40010}, {"error", "SQUAD_CAPACITY_FULL"}, {"max_squad_size", max_cap}};
    }

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT template_id, price_coins FROM transfer_market_slots WHERE slot_id=?;", -1, &st, nullptr);
    sqlite3_bind_int(st, 1, slot_id);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return {{"code", 40401}, {"error", "MARKET_SLOT_NOT_FOUND"}};
    }
    int template_id = sqlite3_column_int(st, 0);
    int price_coins = sqlite3_column_int(st, 1);
    sqlite3_finalize(st);

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    json ledger_delta;
    std::string err;
    if (!ApplyLedgerLocked("TRANSFER_SIGN_T" + std::to_string(template_id), -price_coins, 0, {}, ledger_delta, err)) {
        ExecSQL("ROLLBACK;");
        return {{"code", 40201}, {"error", err}};
    }

    std::string new_inst_id = InsertAthleteFromTemplateLocked(template_id);
    json sq = json::parse(QueryText("SELECT squad_json FROM player_profile WHERE id=1;"), nullptr, false);
    if (!sq.is_discarded() && sq.contains("bench") && sq["bench"].is_array()) {
        sq["bench"].push_back(new_inst_id);
        std::string sq_s = sq.dump();
        sqlite3_stmt* uq = nullptr;
        sqlite3_prepare_v2(db_, "UPDATE player_profile SET squad_json=? WHERE id=1;", -1, &uq, nullptr);
        sqlite3_bind_text(uq, 1, sq_s.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(uq);
        sqlite3_finalize(uq);
    }

    sqlite3_stmt* del = nullptr;
    sqlite3_prepare_v2(db_, "DELETE FROM transfer_market_slots WHERE slot_id=?;", -1, &del, nullptr);
    sqlite3_bind_int(del, 1, slot_id);
    sqlite3_step(del);
    sqlite3_finalize(del);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"signed_athlete", GetSingleRosterAthleteLocked(new_inst_id)},
        {"ledger", ledger_delta}
    };
}

json SandboxDatabase::HandleTransferRelease(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    std::string inst_id    = req.value("instance_id", "");
    std::string coach_type = req.value("return_coach_category", "tech");
    if (coach_type != "tech" && coach_type != "fit" && coach_type != "gk") coach_type = "tech";

    int64_t roster_cnt = QueryInt64("SELECT COUNT(*) FROM user_roster;");
    if (roster_cnt <= 14) {
        return {{"code", 40011}, {"error", "MINIMUM_ROSTER_SIZE_14_REQUIRED"}};
    }

    json sq = json::parse(QueryText("SELECT squad_json FROM player_profile WHERE id=1;"), nullptr, false);
    for (const auto& s : sq["starters"]) {
        if (s.get<std::string>() == inst_id) {
            return {{"code", 40012}, {"error", "CANNOT_RELEASE_ACTIVE_STARTER"}};
        }
    }

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT rarity, ovr FROM user_roster WHERE instance_id=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return {{"code", 40402}, {"error", "ATHLETE_NOT_FOUND"}};
    }
    std::string rarity = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
    int ovr = sqlite3_column_int(st, 1);
    sqlite3_finalize(st);

    std::string item_key = "coach_" + coach_type + "_" +
        (rarity == "LEGENDARY" ? "rare" : (ovr >= 75 ? "rare" : "common"));
    int64_t item_cnt = (rarity == "LEGENDARY") ? 2 : 1;

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    ExecParamId("DELETE FROM user_roster WHERE instance_id=?;", inst_id);

    json new_bench = json::array();
    for (const auto& b : sq["bench"]) {
        if (b.get<std::string>() != inst_id) new_bench.push_back(b);
    }
    sq["bench"] = new_bench;
    std::string sq_s = sq.dump();
    sqlite3_stmt* uq = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE player_profile SET squad_json=? WHERE id=1;", -1, &uq, nullptr);
    sqlite3_bind_text(uq, 1, sq_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(uq);
    sqlite3_finalize(uq);

    json ledger_delta;
    std::string err;
    ApplyLedgerLocked("RELEASE_ATHLETE_" + inst_id, 0, 0, {{item_key, item_cnt}}, ledger_delta, err);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"released_instance_id", inst_id},
        {"returned_item", item_key},
        {"returned_count", item_cnt},
        {"ledger", ledger_delta}
    };
}

json SandboxDatabase::HandleCoachingUpgrade(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    std::string inst_id  = req.value("target_instance_id", "");
    std::string category = req.value("category", "tech");
    std::string tier     = req.value("tier", "legendary");
    if (category != "tech" && category != "fit" && category != "gk") category = "tech";
    if (tier != "common" && tier != "rare" && tier != "legendary") tier = "legendary";

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT position, ovr, pot_max, upgraded_steps, spd, sho, pas, tac, sta, gk "
        "FROM user_roster WHERE instance_id=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return {{"code", 40402}, {"error", "ATHLETE_NOT_FOUND"}};
    }
    std::string pos = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
    int ovr         = sqlite3_column_int(st, 1);
    int pot_max     = sqlite3_column_int(st, 2);
    int steps       = sqlite3_column_int(st, 3);
    double stats[6] = {
        sqlite3_column_double(st, 4),
        sqlite3_column_double(st, 5),
        sqlite3_column_double(st, 6),
        sqlite3_column_double(st, 7),
        sqlite3_column_double(st, 8),
        sqlite3_column_double(st, 9)
    };
    sqlite3_finalize(st);

    if (ovr >= pot_max) {
        return {{"code", 40020}, {"error", "ERR_ATHLETE_MAXED"}, {"ovr", ovr}, {"pot_max", pot_max}};
    }

    std::vector<int> pool;
    if (category == "gk") pool = {5};
    else if (category == "fit") pool = {0, 4};
    else pool = {1, 2, 3};

    std::vector<int> upgradable;
    for (int idx : pool) {
        if (stats[idx] < 99.9) upgradable.push_back(idx);
    }
    if (upgradable.empty()) {
        return {{"code", 40021}, {"error", "CATEGORY_STATS_CAPPED_AT_100"}};
    }

    std::string item_key = "coach_" + category + "_" + tier;
    double total_gain = (tier == "legendary") ? 4.8 : (tier == "rare" ? 2.4 : 1.0);
    int64_t train_lvl = QueryInt64("SELECT training_level FROM player_profile WHERE id=1;");
    std::uniform_real_distribution<double> u01(0.0, 1.0);
    bool breakthrough = (u01(rng_) < (0.05 + train_lvl * 0.04));
    if (breakthrough) total_gain *= 1.25;

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    json ledger_delta;
    std::string err;
    if (!ApplyLedgerLocked("COACH_UPGRADE_" + inst_id, 0, 0, {{item_key, -1}}, ledger_delta, err)) {
        ExecSQL("ROLLBACK;");
        return {{"code", 40201}, {"error", err}};
    }

    std::shuffle(upgradable.begin(), upgradable.end(), rng_);
    int pick_cnt = std::min<int>(static_cast<int>(upgradable.size()), (tier == "common" ? 1 : 2));
    double per_stat = total_gain / pick_cnt;
    const char* stat_names[6] = {"spd", "sho", "pas", "tac", "sta", "gk"};
    json stat_gains = json::object();

    for (int i = 0; i < pick_cnt; ++i) {
        int idx = upgradable[i];
        double old_v = stats[idx];
        stats[idx] = std::min(100.0, std::round((stats[idx] + per_stat) * 10.0) / 10.0);
        stat_gains[stat_names[idx]] = std::round((stats[idx] - old_v) * 10.0) / 10.0;
    }

    int new_ovr = ComputeAthleteOvr(pos, stats);
    if (new_ovr > pot_max) new_ovr = pot_max;
    if (new_ovr <= ovr && steps % 3 == 2) new_ovr = std::min(pot_max, ovr + 1);

    sqlite3_stmt* up = nullptr;
    sqlite3_prepare_v2(db_,
        "UPDATE user_roster SET ovr=?, upgraded_steps=?, spd=?, sho=?, pas=?, tac=?, sta=?, gk=? "
        "WHERE instance_id=?;", -1, &up, nullptr);
    sqlite3_bind_int(up, 1, new_ovr);
    sqlite3_bind_int(up, 2, steps + 1);
    for (int i = 0; i < 6; ++i) sqlite3_bind_double(up, 3 + i, stats[i]);
    sqlite3_bind_text(up, 9, inst_id.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(up);
    sqlite3_finalize(up);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"breakthrough", breakthrough},
        {"stat_gains", stat_gains},
        {"athlete", GetSingleRosterAthleteLocked(inst_id)},
        {"ledger", ledger_delta}
    };
}

json SandboxDatabase::HandleItemConsume(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    std::string item_type = req.value("item_type", "energy_drink_pack");
    std::string inst_id   = req.value("target_instance_id", "");

    if (item_type != "energy_drink_pack" && item_type != "physio_heal_pack") {
        return {{"code", 40025}, {"error", "UNSUPPORTED_CONSUMABLE_TYPE"}};
    }

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    json ledger_delta;
    std::string err;
    if (!ApplyLedgerLocked("CONSUME_" + item_type, 0, 0, {{item_type, -1}}, ledger_delta, err)) {
        ExecSQL("ROLLBACK;");
        return {{"code", 40201}, {"error", err}};
    }

    if (item_type == "energy_drink_pack") {
        if (inst_id.empty()) {
            ExecSQL("UPDATE user_roster SET energy=100;");
        } else {
            ExecParamId("UPDATE user_roster SET energy=100 WHERE instance_id=?;", inst_id);
        }
    } else {
        if (inst_id.empty()) {
            ExecSQL("UPDATE user_roster SET injury_matches=0, injury_type='NONE';");
        } else {
            ExecParamId("UPDATE user_roster SET injury_matches=0, injury_type='NONE' WHERE instance_id=?;", inst_id);
        }
    }
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"item_type", item_type},
        {"target_instance_id", inst_id},
        {"athlete", inst_id.empty() ? json(nullptr) : GetSingleRosterAthleteLocked(inst_id)},
        {"ledger", ledger_delta}
    };
}

json SandboxDatabase::HandleFacilityUpgrade(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int64_t cur_rev = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t base_rev = req.value("base_revision", cur_rev);
    if (base_rev != cur_rev) {
        return {{"code", 40901}, {"error", "REVISION_MISMATCH"}, {"server_revision", cur_rev}};
    }

    std::string ftype = req.value("facility_type", "stadium");
    static const std::map<std::string, std::string> kColMap = {
        {"stadium", "stadium_tier"},
        {"commercial", "commercial_level"},
        {"training", "training_level"},
        {"medical", "medical_level"},
        {"accommodation", "accommodation_level"},
        {"recruitment", "recruitment_level"}
    };
    auto it = kColMap.find(ftype);
    if (it == kColMap.end()) return {{"code", 40030}, {"error", "UNKNOWN_FACILITY_TYPE"}};

    int64_t cur_lvl = QueryInt64("SELECT " + it->second + " FROM player_profile WHERE id=1;");
    if (cur_lvl >= 5) return {{"code", 40031}, {"error", "FACILITY_ALREADY_MAX_LEVEL"}};

    int64_t next_lvl = cur_lvl + 1;
    int64_t coin_cost = (ftype == "stadium") ? -(next_lvl * 1200) : 0;
    int64_t gem_cost  = (ftype == "stadium") ? 0 : -(next_lvl * 150);

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    json ledger_delta;
    std::string err;
    if (!ApplyLedgerLocked("FACILITY_UP_" + ftype, coin_cost, gem_cost, {}, ledger_delta, err)) {
        ExecSQL("ROLLBACK;");
        return {{"code", 40201}, {"error", err}};
    }

    std::string sql = "UPDATE player_profile SET " + it->second + "=" + std::to_string(next_lvl);
    if (ftype == "stadium") {
        int64_t new_cap = 15000 + next_lvl * 14000;
        sql += ", stadium_capacity=" + std::to_string(new_cap);
    }
    sql += " WHERE id=1;";
    ExecSQL(sql);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"facility_type", ftype},
        {"new_level", next_lvl},
        {"facilities", BuildFullProfileLocked()["facilities"]},
        {"ledger", ledger_delta}
    };
}

json SandboxDatabase::HandleGetSeasonState() {
    std::lock_guard<std::mutex> lk(mtx_);
    return BuildSeasonStateLocked();
}

json SandboxDatabase::HandleMatchStart(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    int fixture_id = req.value("fixture_id", 0);
    sqlite3_stmt* st = nullptr;
    if (fixture_id > 0) {
        sqlite3_prepare_v2(db_,
            "SELECT fixture_id, comp_type, round_no, home_team_id, away_team_id, played "
            "FROM season_fixtures WHERE fixture_id=?;", -1, &st, nullptr);
        sqlite3_bind_int(st, 1, fixture_id);
    } else {
        sqlite3_prepare_v2(db_,
            "SELECT fixture_id, comp_type, round_no, home_team_id, away_team_id, played "
            "FROM season_fixtures WHERE played=0 AND (home_team_id=1 OR away_team_id=1) "
            "ORDER BY round_no ASC, fixture_id ASC LIMIT 1;", -1, &st, nullptr);
    }
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return {{"code", 40410}, {"error", "NO_PENDING_FIXTURE"}};
    }
    int fid          = sqlite3_column_int(st, 0);
    std::string comp = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
    int round_no     = sqlite3_column_int(st, 2);
    int home_id      = sqlite3_column_int(st, 3);
    int away_id      = sqlite3_column_int(st, 4);
    int played       = sqlite3_column_int(st, 5);
    sqlite3_finalize(st);

    if (played != 0) return {{"code", 40040}, {"error", "FIXTURE_ALREADY_PLAYED"}};

    int ai_team_id = (home_id == 1) ? away_id : home_id;
    std::string match_token = "mtk_" + std::to_string(fid) + "_" + std::to_string(CurrentTimeMs());

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
    sqlite3_stmt* tk = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE season_fixtures SET active_token=? WHERE fixture_id=?;", -1, &tk, nullptr);
    sqlite3_bind_text(tk, 1, match_token.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(tk, 2, fid);
    sqlite3_step(tk);
    sqlite3_finalize(tk);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"match_token", match_token},
        {"fixture_id", fid},
        {"competition_type", comp},
        {"round_no", round_no},
        {"is_user_home", home_id == 1},
        {"opponent", BuildAITeamMatchSquadLocked(ai_team_id)}
    };
}

json SandboxDatabase::HandleMatchSettle(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    std::string token = req.value("match_token", "");
    if (token.empty()) return {{"code", 40041}, {"error", "EMPTY_MATCH_TOKEN"}};

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT fixture_id, comp_type, round_no, home_team_id, away_team_id, played "
        "FROM season_fixtures WHERE active_token=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, token.c_str(), -1, SQLITE_TRANSIENT);
    if (sqlite3_step(st) != SQLITE_ROW) {
        sqlite3_finalize(st);
        return {{"code", 40310}, {"error", "INVALID_OR_CONSUMED_MATCH_TOKEN"}};
    }
    int fid          = sqlite3_column_int(st, 0);
    std::string comp = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
    int round_no     = sqlite3_column_int(st, 2);
    int home_id      = sqlite3_column_int(st, 3);
    int away_id      = sqlite3_column_int(st, 4);
    int played       = sqlite3_column_int(st, 5);
    sqlite3_finalize(st);

    if (played != 0) return {{"code", 40040}, {"error", "FIXTURE_ALREADY_SETTLED"}};

    int home_goals = std::clamp(req.value("home_goals", 0), 0, 30);
    int away_goals = std::clamp(req.value("away_goals", 0), 0, 30);
    bool user_home = (home_id == 1);
    int user_goals = user_home ? home_goals : away_goals;
    int opp_goals  = user_home ? away_goals : home_goals;

    int pen_winner_id = 0;
    if (comp == "CUP" && home_goals == away_goals) {
        bool user_won_pen = req.value("user_won_penalties", true);
        pen_winner_id = user_won_pen ? 1 : (user_home ? away_id : home_id);
    }

    ExecSQL("BEGIN IMMEDIATE TRANSACTION;");

    sqlite3_stmt* uf = nullptr;
    sqlite3_prepare_v2(db_,
        "UPDATE season_fixtures SET home_goals=?, away_goals=?, played=1, active_token='' WHERE fixture_id=?;",
        -1, &uf, nullptr);
    sqlite3_bind_int(uf, 1, home_goals);
    sqlite3_bind_int(uf, 2, away_goals);
    sqlite3_bind_int(uf, 3, fid);
    sqlite3_step(uf);
    sqlite3_finalize(uf);

    json sq = json::parse(QueryText("SELECT squad_json FROM player_profile WHERE id=1;"), nullptr, false);
    std::vector<std::string> played_ids;
    if (!sq.is_discarded() && sq.contains("starters")) {
        for (const auto& s : sq["starters"]) played_ids.push_back(s.get<std::string>());
    }
    if (req.contains("subbed_in_ids") && req["subbed_in_ids"].is_array()) {
        for (const auto& sub : req["subbed_in_ids"]) played_ids.push_back(sub.get<std::string>());
    }

    ExecSQL("UPDATE user_roster SET "
            "injury_matches = MAX(0, injury_matches - 1), "
            "injury_type = CASE WHEN injury_matches <= 1 THEN 'NONE' ELSE injury_type END, "
            "suspension_matches = MAX(0, suspension_matches - 1);");

    int64_t train_lvl   = QueryInt64("SELECT training_level FROM player_profile WHERE id=1;");
    int64_t medical_lvl = QueryInt64("SELECT medical_level FROM player_profile WHERE id=1;");
    double drain_discount  = 1.0 - train_lvl * 0.05;
    double injury_mitigate = 1.0 - medical_lvl * 0.12;
    std::uniform_real_distribution<double> u01(0.0, 1.0);

    json new_injuries = json::array();
    sqlite3_stmt* all_r = nullptr;
    sqlite3_prepare_v2(db_, "SELECT instance_id, sta, energy FROM user_roster;", -1, &all_r, nullptr);
    struct RosterMod { std::string id; int energy; int add_app; int inj_m; std::string inj_t; };
    std::vector<RosterMod> mods;
    while (sqlite3_step(all_r) == SQLITE_ROW) {
        std::string iid = reinterpret_cast<const char*>(sqlite3_column_text(all_r, 0));
        double sta      = sqlite3_column_double(all_r, 1);
        int cur_en      = sqlite3_column_int(all_r, 2);
        bool did_play   = std::find(played_ids.begin(), played_ids.end(), iid) != played_ids.end();
        if (did_play) {
            int drain   = static_cast<int>(std::round(22.0 * (1.0 - sta / 220.0) * drain_discount));
            int next_en = std::clamp(cur_en - std::max(6, drain), 5, 100);
            double inj_prob = ((next_en < 38) ? 0.14 : 0.03) * injury_mitigate;
            int inj_m = 0;
            std::string inj_t;
            if (u01(rng_) < inj_prob) {
                inj_m = (medical_lvl >= 4) ? 1 : 2;
                inj_t = "HAMSTRING_STRAIN";
                new_injuries.push_back({{"instance_id", iid}, {"matches", inj_m}, {"type", inj_t}});
            }
            mods.push_back({iid, next_en, 1, inj_m, inj_t});
        } else {
            mods.push_back({iid, std::clamp(cur_en + 18, 5, 100), 0, 0, ""});
        }
    }
    sqlite3_finalize(all_r);

    for (const auto& m : mods) {
        sqlite3_stmt* um = nullptr;
        if (m.inj_m > 0) {
            sqlite3_prepare_v2(db_,
                "UPDATE user_roster SET energy=?, appearances=appearances+?, injury_matches=?, injury_type=? "
                "WHERE instance_id=?;", -1, &um, nullptr);
            sqlite3_bind_int(um, 1, m.energy);
            sqlite3_bind_int(um, 2, m.add_app);
            sqlite3_bind_int(um, 3, m.inj_m);
            sqlite3_bind_text(um, 4, m.inj_t.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(um, 5, m.id.c_str(), -1, SQLITE_TRANSIENT);
        } else {
            sqlite3_prepare_v2(db_,
                "UPDATE user_roster SET energy=?, appearances=appearances+? WHERE instance_id=?;",
                -1, &um, nullptr);
            sqlite3_bind_int(um, 1, m.energy);
            sqlite3_bind_int(um, 2, m.add_app);
            sqlite3_bind_text(um, 3, m.id.c_str(), -1, SQLITE_TRANSIENT);
        }
        sqlite3_step(um);
        sqlite3_finalize(um);
    }

    json new_suspensions = json::array();
    if (req.contains("events") && req["events"].is_array()) {
        for (const auto& ev : req["events"]) {
            std::string etype = ev.value("type", "");
            std::string iid   = ev.value("instance_id", "");
            if (iid.empty()) continue;
            if (etype == "GOAL") {
                ExecParamId("UPDATE user_roster SET goals=goals+1 WHERE instance_id=?;", iid);
            } else if (etype == "ASSIST") {
                ExecParamId("UPDATE user_roster SET assists=assists+1 WHERE instance_id=?;", iid);
            } else if (etype == "YELLOW_CARD") {
                ExecParamId("UPDATE user_roster SET yellow_cards=yellow_cards+1, yellow_accum=yellow_accum+1 WHERE instance_id=?;", iid);
                int64_t accum = QueryInt64Param("SELECT yellow_accum FROM user_roster WHERE instance_id=?;", iid);
                if (accum >= 3) {
                    ExecParamId("UPDATE user_roster SET yellow_accum=0, suspension_matches=suspension_matches+1 WHERE instance_id=?;", iid);
                    new_suspensions.push_back({{"instance_id", iid}, {"reason", "3_YELLOW_CARDS"}, {"matches", 1}});
                }
            } else if (etype == "RED_CARD") {
                ExecParamId("UPDATE user_roster SET red_cards=red_cards+1, suspension_matches=suspension_matches+2 WHERE instance_id=?;", iid);
                new_suspensions.push_back({{"instance_id", iid}, {"reason", "DIRECT_RED_CARD"}, {"matches", 2}});
            }
        }
    }

    if (comp == "LEAGUE") {
        UpdateStandingsRowLocked(home_id, home_goals, away_goals);
        UpdateStandingsRowLocked(away_id, away_goals, home_goals);
        SimulatePeerLeagueFixturesLocked(round_no);
    } else if (comp == "CUP") {
        int winner_id = (home_goals > away_goals) ? home_id :
                        ((away_goals > home_goals) ? away_id : pen_winner_id);
        AdvanceCupBracketLocked(round_no, winner_id);
    }

    int64_t base_reward = (user_goals > opp_goals) ? 90 : (user_goals == opp_goals ? 45 : 22);
    int64_t goal_bonus  = user_goals * 12;
    int64_t stadium_cap = QueryInt64("SELECT stadium_capacity FROM player_profile WHERE id=1;");
    int64_t comm_lvl    = QueryInt64("SELECT commercial_level FROM player_profile WHERE id=1;");
    int64_t home_gate   = user_home ? (stadium_cap / 1000) : 0;
    double comm_mult    = 1.0 + comm_lvl * 0.08;
    int64_t total_coins = static_cast<int64_t>(std::round((base_reward + goal_bonus + home_gate) * comm_mult));

    json season_summary = nullptr;
    int64_t season_gem_bonus = 0;
    if (comp == "LEAGUE") {
        int64_t rem = QueryInt64("SELECT COUNT(*) FROM season_fixtures WHERE comp_type='LEAGUE' AND played=0;");
        if (rem == 0) {
            season_summary = FinalizeAndRollNewSeasonLocked(total_coins, season_gem_bonus);
        }
    }

    json ledger_delta;
    std::string err;
    ApplyLedgerLocked("MATCH_SETTLE_F" + std::to_string(fid), total_coins, season_gem_bonus, {}, ledger_delta, err);
    ExecSQL("COMMIT;");

    return {
        {"code", 0},
        {"fixture_id", fid},
        {"score", {{"home", home_goals}, {"away", away_goals}}},
        {"reward_breakdown", {
            {"base_result", base_reward},
            {"goal_bonus", goal_bonus},
            {"home_stadium_gate", home_gate},
            {"commercial_multiplier", comm_mult},
            {"total_coins_awarded", total_coins},
            {"season_gems_awarded", season_gem_bonus}
        }},
        {"new_injuries", new_injuries},
        {"new_suspensions", new_suspensions},
        {"season_roll_summary", season_summary},
        {"ledger", ledger_delta},
        {"standings", GetStandingsTableLocked()}
    };
}

json SandboxDatabase::HandleLiveMatchmakeFallback(const json& req) {
    std::lock_guard<std::mutex> lk(mtx_);
    double club_ovr = ComputeClubRatingLocked();
    return {
        {"code", 0},
        {"fallback_status", "OFFLINE_SANDBOX_BOT_MATCHED"},
        {"mode", "LOCAL_AI_FALLBACK"},
        {"ui_banner", "Offline QA Sandbox: Matched against parity tactical AI squad"},
        {"match_token", "mtk_live_fb_" + std::to_string(CurrentTimeMs())},
        {"opponent", {
            {"club_name", "Tier-1 Tactical Shadow AI"},
            {"formation", "4-2-3-1"},
            {"team_rating", std::round(club_ovr * 10.0) / 10.0},
            {"lineup", BuildAITeamMatchSquadLocked(2)["lineup"]}
        }},
        {"echo_tier", req.value("tier", 1)}
    };
}

json SandboxDatabase::BuildDlsExtraCluster(const json& reward_obj,
                                           const json& scouted_player,
                                           bool pity_applied,
                                           const json& new_injuries,
                                           const json& new_suspensions) {
    std::lock_guard<std::mutex> lk(mtx_);
    if (!db_) return json::object();

    int64_t coins    = QueryInt64("SELECT coins FROM player_profile WHERE id=1;");
    int64_t gems     = QueryInt64("SELECT gems FROM player_profile WHERE id=1;");
    int64_t rev      = QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
    int64_t div      = QueryInt64("SELECT division_tier FROM player_profile WHERE id=1;");
    int64_t sea      = QueryInt64("SELECT season_number FROM player_profile WHERE id=1;");
    int64_t coach_lv = QueryInt64("SELECT training_level FROM player_profile WHERE id=1;");
    int64_t stad_cap = QueryInt64("SELECT stadium_capacity FROM player_profile WHERE id=1;");
    int64_t apps_sum = QueryInt64("SELECT COALESCE(SUM(appearances), 0) FROM user_roster;");
    int64_t xp       = 5000 + rev * 120 + apps_sum * 25;

    std::string club_name = QueryText("SELECT club_name FROM player_profile WHERE id=1;");
    json items = json::parse(QueryText("SELECT items_json FROM player_profile WHERE id=1;"), nullptr, false);
    if (items.is_discarded()) items = DefaultItemsBag();

    json player_ids = json::array();
    sqlite3_stmt* ps = nullptr;
    sqlite3_prepare_v2(db_, "SELECT template_id FROM user_roster ORDER BY ovr DESC;", -1, &ps, nullptr);
    while (sqlite3_step(ps) == SQLITE_ROW) {
        player_ids.push_back(sqlite3_column_int(ps, 0));
    }
    sqlite3_finalize(ps);

    int64_t cur_round = QueryInt64(
        "SELECT COALESCE(MIN(round_no), 15) FROM season_fixtures "
        "WHERE comp_type='LEAGUE' AND played=0 AND (home_team_id=1 OR away_team_id=1);");

    json tbl_team_ids = json::array();
    json tbl_played   = json::array();
    json tbl_win      = json::array();
    json tbl_loss     = json::array();
    json tbl_gf       = json::array();
    json tbl_ga       = json::array();

    json standings = GetStandingsTableLocked();
    for (const auto& row : standings) {
        tbl_team_ids.push_back(row.value("team_id", 0));
        tbl_played.push_back(row.value("played", 0));
        tbl_win.push_back(row.value("won", 0));
        tbl_loss.push_back(row.value("lost", 0));
        tbl_gf.push_back(row.value("gf", 0));
        tbl_ga.push_back(row.value("ga", 0));
    }

    json inj_ids = json::array();
    if (new_injuries.is_array()) {
        for (const auto& inj : new_injuries) {
            if (inj.is_object() && inj.contains("instance_id")) {
                inj_ids.push_back(inj["instance_id"]);
            } else {
                inj_ids.push_back(inj);
            }
        }
    }

    json susp_ids = json::array();
    if (new_suspensions.is_array()) {
        for (const auto& sp : new_suspensions) {
            if (sp.is_object() && sp.contains("instance_id")) {
                susp_ids.push_back(sp["instance_id"]);
            } else {
                susp_ids.push_back(sp);
            }
        }
    }

    json norm_reward = reward_obj.is_object() ? reward_obj : json::object();
    if (!norm_reward.contains("Coins")) norm_reward["Coins"] = 0;
    if (!norm_reward.contains("Gems"))  norm_reward["Gems"] = 0;
    if (!norm_reward.contains("XP"))    norm_reward["XP"] = 0;

    return {
        {"SessionToken", "sbx_tok_arm64_local_2027"},
        {"Revision", rev},
        {"ServerTimeMs", CurrentTimeMs()},
        {"ClubName", club_name},
        {"Coins", coins},
        {"Gems", gems},
        {"XP", xp},
        {"NumPlayers", static_cast<int64_t>(player_ids.size())},
        {"PlayerIDs", player_ids},
        {"ScoutedPlayer", scouted_player},
        {"PityApplied", pity_applied},
        {"CoachLevel", coach_lv},
        {"League", div},
        {"Season", sea},
        {"Round", cur_round},
        {"StadiumCapacity", stad_cap},
        {"LeagueTableTeamIDs", tbl_team_ids},
        {"LeagueTablePlayed", tbl_played},
        {"LeagueTableWin", tbl_win},
        {"LeagueTableLoss", tbl_loss},
        {"LeagueTableGoalsFor", tbl_gf},
        {"LeagueTableGoalsAgainst", tbl_ga},
        {"NewInjuryPlayerIDs", inj_ids},
        {"NewSuspensionPlayerIDs", susp_ids},
        {"Reward", norm_reward},
        {"Items", items}
    };
}

json SandboxDatabase::HandleDLSFrontlineAction(const std::string& raw_path,
                                               const std::string& query,
                                               const json& req_body) {
    auto to_lower = [](std::string s) {
        std::transform(s.begin(), s.end(), s.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        return s;
    };

    std::string action_hint;
    if (req_body.is_object()) {
        for (const char* k : {"action", "Action", "cmd", "Cmd", "method", "Method", "op", "RequestType", "endpoint"}) {
            if (req_body.contains(k) && req_body[k].is_string()) {
                action_hint += " " + req_body[k].get<std::string>();
            }
        }
    }
    std::string combined = to_lower(raw_path + " " + query + " " + action_hint);

    json core_res;
    json reward_obj = {{"Coins", 0}, {"Gems", 0}, {"XP", 0}};
    json scouted_player = nullptr;
    bool pity_applied = false;
    json new_injuries = json::array();
    json new_suspensions = json::array();
    std::string dispatched_handler = "profile_full";

    if (combined.find("handshake") != std::string::npos ||
        combined.find("login") != std::string::npos ||
        combined.find("signin") != std::string::npos ||
        combined.find("auth") != std::string::npos ||
        combined.find("boot") != std::string::npos ||
        combined.find("session") != std::string::npos ||
        combined.find("version") != std::string::npos) {
        dispatched_handler = "boot_handshake";
        core_res = HandleBootHandshake(req_body);
        core_res["profile"] = HandleGetFullProfile();
    } else if (combined.find("squad") != std::string::npos ||
               combined.find("lineup") != std::string::npos ||
               combined.find("formation") != std::string::npos ||
               combined.find("tactic") != std::string::npos) {
        dispatched_handler = "squad_sync";
        if (req_body.contains("starters") && req_body["starters"].is_array() && req_body["starters"].size() == 11) {
            core_res = HandleSquadSync(req_body);
        } else {
            core_res = HandleGetFullProfile();
        }
    } else if (combined.find("scout") != std::string::npos ||
               combined.find("agent") != std::string::npos) {
        dispatched_handler = "transfer_scout";
        core_res = HandleScoutDraw(req_body);
        if (core_res.contains("market") && core_res["market"].is_array() && !core_res["market"].empty()) {
            scouted_player = core_res["market"][0];
            pity_applied = (scouted_player.value("rarity", "") == "LEGENDARY");
        }
    } else if (combined.find("sign") != std::string::npos ||
               combined.find("buy") != std::string::npos ||
               combined.find("recruit") != std::string::npos) {
        dispatched_handler = "transfer_sign";
        core_res = HandleTransferSign(req_body);
    } else if (combined.find("release") != std::string::npos ||
               combined.find("sell") != std::string::npos ||
               combined.find("dismiss") != std::string::npos) {
        dispatched_handler = "transfer_release";
        core_res = HandleTransferRelease(req_body);
    } else if (combined.find("market") != std::string::npos ||
               combined.find("transfer") != std::string::npos) {
        dispatched_handler = "transfer_market";
        bool force = (combined.find("refresh") != std::string::npos);
        core_res = HandleGetTransferMarket(force);
        if (core_res.contains("market") && core_res["market"].is_array() && !core_res["market"].empty()) {
            scouted_player = core_res["market"][0];
        }
    } else if (combined.find("coach") != std::string::npos ||
               combined.find("train") != std::string::npos ||
               combined.find("upgrade_player") != std::string::npos) {
        dispatched_handler = "coaching_upgrade";
        core_res = HandleCoachingUpgrade(req_body);
    } else if (combined.find("heal") != std::string::npos ||
               combined.find("physio") != std::string::npos ||
               combined.find("energy") != std::string::npos ||
               combined.find("consume") != std::string::npos) {
        dispatched_handler = "item_consume";
        core_res = HandleItemConsume(req_body);
    } else if (combined.find("facility") != std::string::npos ||
               combined.find("stadium") != std::string::npos) {
        dispatched_handler = "facility_upgrade";
        core_res = HandleFacilityUpgrade(req_body);
    } else if (combined.find("matchstart") != std::string::npos ||
               combined.find("match_start") != std::string::npos ||
               combined.find("kickoff") != std::string::npos ||
               combined.find("match/start") != std::string::npos) {
        dispatched_handler = "match_start";
        core_res = HandleMatchStart(req_body);
    } else if (combined.find("matchend") != std::string::npos ||
               combined.find("match_end") != std::string::npos ||
               combined.find("settle") != std::string::npos ||
               combined.find("match/result") != std::string::npos ||
               combined.find("matchreport") != std::string::npos) {
        dispatched_handler = "match_settle";
        core_res = HandleMatchSettle(req_body);
        if (core_res.contains("reward_breakdown") && core_res["reward_breakdown"].is_object()) {
            const auto& rb = core_res["reward_breakdown"];
            reward_obj = {
                {"Coins", rb.value("total_coins_awarded", 0LL)},
                {"Gems",  rb.value("season_gems_awarded", 0LL)},
                {"XP",    150}
            };
        }
        if (core_res.contains("new_injuries") && core_res["new_injuries"].is_array()) {
            new_injuries = core_res["new_injuries"];
        }
        if (core_res.contains("new_suspensions") && core_res["new_suspensions"].is_array()) {
            new_suspensions = core_res["new_suspensions"];
        }
    } else if (combined.find("season") != std::string::npos ||
               combined.find("league") != std::string::npos ||
               combined.find("career") != std::string::npos ||
               combined.find("cup") != std::string::npos ||
               combined.find("standings") != std::string::npos) {
        dispatched_handler = "season_state";
        core_res = HandleGetSeasonState();
    } else if (combined.find("live") != std::string::npos ||
               combined.find("pvp") != std::string::npos ||
               combined.find("multiplayer") != std::string::npos ||
               combined.find("matchmake") != std::string::npos) {
        dispatched_handler = "live_matchmake";
        core_res = HandleLiveMatchmakeFallback(req_body);
    } else {
        dispatched_handler = "profile_full";
        core_res = HandleGetFullProfile();
    }

    json extra = BuildDlsExtraCluster(
        reward_obj, scouted_player, pity_applied, new_injuries, new_suspensions);

    int code = core_res.value("code", 0);
    return {
        {"code", code},
        {"status", code == 0 ? "ok" : "error"},
        {"success", code == 0},
        {"frontline_handler", dispatched_handler},
        {"data", core_res},
        {"Extra", extra}
    };
}

json SandboxDatabase::HandleIAPValidation(const std::string& raw_path, const json& req_body) {
    std::string prod_id = req_body.value("product_id", req_body.value("productId", req_body.value("sku", "dls7_qa_pack")));
    std::string lower_p = prod_id + " " + raw_path;
    std::transform(lower_p.begin(), lower_p.end(), lower_p.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });

    int64_t grant_coins = 50000;
    int64_t grant_gems  = 2500;
    if (lower_p.find("gem") != std::string::npos && lower_p.find("coin") == std::string::npos) {
        grant_coins = 0;
        grant_gems  = 5000;
    } else if (lower_p.find("coin") != std::string::npos && lower_p.find("gem") == std::string::npos) {
        grant_coins = 100000;
        grant_gems  = 0;
    }

    json ledger_delta = json::object();
    {
        std::lock_guard<std::mutex> lk(mtx_);
        if (db_) {
            ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
            std::string err;
            ApplyLedgerLocked("IAP_SANDBOX_" + prod_id, grant_coins, grant_gems, {}, ledger_delta, err);
            ExecSQL("COMMIT;");
        }
    }

    json reward = {{"Coins", grant_coins}, {"Gems", grant_gems}, {"XP", 500}};
    json extra = BuildDlsExtraCluster(reward);
    return {
        {"code", 0},
        {"status", "ok"},
        {"success", true},
        {"valid", true},
        {"verified", true},
        {"receipt_valid", true},
        {"TransactionState", 1},
        {"product_id", prod_id},
        {"data", ledger_delta},
        {"Extra", extra}
    };
}

// ==================== Private SQLite Lifecycle & Algorithms ====================

bool SandboxDatabase::OpenAndBootstrapLocked() {
    if (sqlite3_open_v2(db_path_.c_str(), &db_,
                        SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                        nullptr) != SQLITE_OK) {
        return false;
    }
    ExecSQL("PRAGMA journal_mode=WAL;");
    ExecSQL("PRAGMA synchronous=NORMAL;");
    ExecSQL("PRAGMA foreign_keys=ON;");

    CreateTablesLocked();

    if (QueryInt64("SELECT COUNT(*) FROM master_athletes;") == 0) {
        ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
        SeedMasterAthletesLocked();
        ExecSQL("COMMIT;");
    }
    if (QueryInt64("SELECT COUNT(*) FROM player_profile;") == 0) {
        ExecSQL("BEGIN IMMEDIATE TRANSACTION;");
        SeedInitialFullResourceProfileLocked();
        GenerateLeagueAndCupScheduleLocked(1);
        GenerateTransferMarketLocked(true);
        ExecSQL("COMMIT;");
    }
    return true;
}

void SandboxDatabase::CreateTablesLocked() {
    ExecSQL(R"SQL(
        CREATE TABLE IF NOT EXISTS player_profile (
            id INTEGER PRIMARY KEY CHECK(id=1),
            uid TEXT NOT NULL,
            club_name TEXT NOT NULL,
            manager_name TEXT NOT NULL,
            revision INTEGER NOT NULL,
            coins INTEGER NOT NULL,
            gems INTEGER NOT NULL,
            items_json TEXT NOT NULL,
            stadium_capacity INTEGER NOT NULL,
            stadium_tier INTEGER NOT NULL,
            commercial_level INTEGER NOT NULL,
            training_level INTEGER NOT NULL,
            medical_level INTEGER NOT NULL,
            accommodation_level INTEGER NOT NULL,
            recruitment_level INTEGER NOT NULL,
            division_tier INTEGER NOT NULL,
            season_number INTEGER NOT NULL,
            formation TEXT NOT NULL,
            squad_json TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS ledger_transactions (
            tx_id INTEGER PRIMARY KEY AUTOINCREMENT,
            tx_reason TEXT NOT NULL,
            coin_delta INTEGER NOT NULL,
            gem_delta INTEGER NOT NULL,
            items_delta_json TEXT NOT NULL,
            coins_after INTEGER NOT NULL,
            gems_after INTEGER NOT NULL,
            revision_after INTEGER NOT NULL,
            created_at_ms INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS master_athletes (
            template_id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            foot TEXT NOT NULL,
            height_cm INTEGER NOT NULL,
            rarity TEXT NOT NULL,
            ovr INTEGER NOT NULL,
            pot_max INTEGER NOT NULL,
            base_price INTEGER NOT NULL,
            spd REAL NOT NULL,
            sho REAL NOT NULL,
            pas REAL NOT NULL,
            tac REAL NOT NULL,
            sta REAL NOT NULL,
            gk REAL NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_roster (
            instance_id TEXT PRIMARY KEY,
            template_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            position TEXT NOT NULL,
            foot TEXT NOT NULL,
            height_cm INTEGER NOT NULL,
            rarity TEXT NOT NULL,
            ovr INTEGER NOT NULL,
            pot_max INTEGER NOT NULL,
            upgraded_steps INTEGER NOT NULL DEFAULT 0,
            spd REAL NOT NULL,
            sho REAL NOT NULL,
            pas REAL NOT NULL,
            tac REAL NOT NULL,
            sta REAL NOT NULL,
            gk REAL NOT NULL,
            energy INTEGER NOT NULL DEFAULT 100,
            injury_matches INTEGER NOT NULL DEFAULT 0,
            injury_type TEXT NOT NULL DEFAULT 'NONE',
            yellow_accum INTEGER NOT NULL DEFAULT 0,
            suspension_matches INTEGER NOT NULL DEFAULT 0,
            appearances INTEGER NOT NULL DEFAULT 0,
            goals INTEGER NOT NULL DEFAULT 0,
            assists INTEGER NOT NULL DEFAULT 0,
            yellow_cards INTEGER NOT NULL DEFAULT 0,
            red_cards INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS transfer_market_slots (
            slot_id INTEGER PRIMARY KEY AUTOINCREMENT,
            template_id INTEGER NOT NULL,
            price_coins INTEGER NOT NULL,
            discount_pct INTEGER NOT NULL DEFAULT 0,
            is_scout_slot INTEGER NOT NULL DEFAULT 0,
            expires_at_ms INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS league_teams (
            team_id INTEGER PRIMARY KEY,
            team_name TEXT NOT NULL,
            base_rating INTEGER NOT NULL,
            played INTEGER NOT NULL DEFAULT 0,
            won INTEGER NOT NULL DEFAULT 0,
            drawn INTEGER NOT NULL DEFAULT 0,
            lost INTEGER NOT NULL DEFAULT 0,
            gf INTEGER NOT NULL DEFAULT 0,
            ga INTEGER NOT NULL DEFAULT 0,
            points INTEGER NOT NULL DEFAULT 0
        );

        CREATE TABLE IF NOT EXISTS season_fixtures (
            fixture_id INTEGER PRIMARY KEY AUTOINCREMENT,
            comp_type TEXT NOT NULL,
            round_no INTEGER NOT NULL,
            home_team_id INTEGER NOT NULL,
            away_team_id INTEGER NOT NULL,
            home_goals INTEGER NOT NULL DEFAULT 0,
            away_goals INTEGER NOT NULL DEFAULT 0,
            played INTEGER NOT NULL DEFAULT 0,
            active_token TEXT NOT NULL DEFAULT ''
        );
    )SQL");
}

void SandboxDatabase::SeedMasterAthletesLocked() {
    struct RawAthlete {
        int id; const char* name; const char* pos; const char* foot; int h;
        const char* rar; int ovr; int pot; int price;
        double spd, sho, pas, tac, sta, gk;
    };
    static const RawAthlete kPool[] = {
        {9001, "A. Becker-QA",     "GK", "R", 193, "LEGENDARY", 85, 95, 2450, 54, 25, 62, 30, 78, 87},
        {9002, "T. Courtois-QA",   "GK", "L", 200, "LEGENDARY", 86, 96, 2600, 50, 20, 58, 28, 76, 88},
        {9003, "D. Raya-QA",       "GK", "R", 183, "RARE",      79, 89, 1420, 52, 22, 70, 30, 75, 80},
        {9004, "A. Hakimi-QA",     "RB", "R", 181, "LEGENDARY", 84, 94, 2320, 93, 75, 81, 80, 90, 12},
        {9005, "V. van Dijk-QA",   "CB", "R", 195, "LEGENDARY", 86, 96, 2650, 79, 62, 74, 90, 85, 14},
        {9006, "W. Saliba-QA",     "CB", "R", 192, "LEGENDARY", 85, 95, 2500, 83, 55, 76, 88, 86, 11},
        {9007, "R. Dias-QA",       "CB", "R", 187, "LEGENDARY", 85, 95, 2480, 76, 54, 75, 89, 87, 12},
        {9008, "T. Hernandez-QA",  "LB", "L", 184, "LEGENDARY", 84, 94, 2350, 93, 76, 80, 81, 89, 13},
        {9009, "J. Gvardiol-QA",   "LB", "L", 185, "LEGENDARY", 82, 92, 2100, 82, 68, 78, 85, 86, 12},
        {9010, "Rodri-QA",         "DM", "R", 191, "LEGENDARY", 87, 97, 2850, 74, 80, 88, 88, 92, 12},
        {9011, "J. Bellingham-QA", "CM", "R", 186, "LEGENDARY", 87, 97, 2900, 84, 86, 86, 80, 93, 14},
        {9012, "K. De Bruyne-QA",  "AM", "R", 181, "LEGENDARY", 86, 96, 2720, 76, 88, 95, 65, 84, 13},
        {9013, "F. Valverde-QA",   "CM", "R", 182, "LEGENDARY", 85, 95, 2560, 88, 84, 85, 82, 94, 11},
        {9014, "M. Odegaard-QA",   "AM", "L", 178, "LEGENDARY", 85, 95, 2520, 79, 83, 91, 66, 86, 12},
        {9015, "B. Saka-QA",       "RW", "L", 178, "LEGENDARY", 86, 96, 2750, 89, 85, 86, 65, 88, 11},
        {9016, "L. Yamal-QA",      "RW", "L", 180, "LEGENDARY", 84, 96, 2490, 90, 81, 86, 48, 83, 10},
        {9017, "Vinicius Jr-QA",   "LW", "R", 176, "LEGENDARY", 87, 97, 2950, 95, 86, 84, 42, 87, 11},
        {9018, "K. Mbappe-QA",     "CF", "R", 178, "LEGENDARY", 88, 98, 3150, 97, 91, 83, 40, 88, 12},
        {9019, "E. Haaland-QA",    "CF", "L", 195, "LEGENDARY", 88, 98, 3150, 91, 95, 75, 49, 88, 12},
        {9020, "H. Kane-QA",       "CF", "R", 188, "LEGENDARY", 86, 96, 2780, 74, 94, 86, 52, 85, 13},
        {9021, "P. Foden-QA",      "LW", "L", 171, "LEGENDARY", 85, 95, 2580, 87, 86, 87, 56, 86, 11},
        {9022, "D. Rice-QA",       "DM", "R", 188, "LEGENDARY", 84, 94, 2380, 78, 74, 83, 87, 92, 12},
        {9023, "A. Bastoni-QA",    "CB", "L", 190, "LEGENDARY", 84, 94, 2340, 77, 56, 80, 88, 85, 12},
        {9024, "N. Barella-QA",    "CM", "R", 175, "LEGENDARY", 84, 94, 2360, 82, 79, 85, 82, 93, 11},
        {9025, "L. Martinez-QA",   "CF", "R", 174, "LEGENDARY", 86, 96, 2740, 85, 90, 78, 54, 88, 12},
        {9026, "C. Palmer-QA",     "AM", "L", 189, "LEGENDARY", 84, 94, 2390, 83, 86, 87, 55, 85, 11},
        {9027, "K. Mainoo-QA",     "CM", "R", 175, "RARE",      77, 88, 1280, 78, 73, 80, 76, 82, 11},
        {9028, "M. Gusto-QA",      "RB", "R", 179, "RARE",      78, 88, 1340, 87, 64, 77, 77, 85, 11},
        {9029, "M. Murillo-QA",    "CB", "L", 184, "RARE",      77, 87, 1250, 81, 58, 72, 80, 81, 12},
        {9030, "A. Wharton-QA",    "DM", "L", 182, "RARE",      76, 87, 1190, 73, 66, 81, 78, 81, 11},
        {9031, "J. Pedro-QA",      "CF", "R", 182, "RARE",      78, 88, 1390, 83, 80, 76, 45, 80, 11},
        {9032, "B. Verbruggen-QA", "GK", "R", 194, "RARE",      76, 86, 1150, 49, 20, 65, 26, 73, 77},
        {9033, "S. Mignolet-QA",   "GK", "R", 193, "COMMON",    69, 79,  650, 44, 18, 54, 25, 68, 70},
        {9034, "T. Mengi-QA",      "CB", "R", 183, "COMMON",    68, 78,  610, 74, 45, 62, 70, 72, 11},
        {9035, "L. O'Brien-QA",    "CM", "L", 173, "COMMON",    69, 79,  640, 73, 65, 71, 69, 78, 11},
        {9036, "C. Archer-QA",     "CF", "R", 175, "COMMON",    69, 79,  670, 79, 72, 63, 36, 73, 10},
        {9037, "R. Manning-QA",    "LB", "L", 175, "COMMON",    68, 78,  590, 76, 60, 70, 67, 75, 11},
        {9038, "H. Clarke-QA",     "RB", "R", 178, "COMMON",    67, 77,  560, 77, 52, 65, 68, 76, 11},
        {9039, "J. Rak-Sakyi-QA",  "RW", "L", 178, "COMMON",    68, 78,  620, 82, 68, 67, 38, 72, 10},
        {9040, "E. Simms-QA",      "CF", "R", 191, "COMMON",    68, 78,  630, 76, 71, 59, 39, 74, 11}
    };

    for (const auto& a : kPool) {
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO master_athletes VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);", -1, &st, nullptr);
        sqlite3_bind_int(st, 1, a.id);
        sqlite3_bind_text(st, 2, a.name, -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 3, a.pos, -1, SQLITE_STATIC);
        sqlite3_bind_text(st, 4, a.foot, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 5, a.h);
        sqlite3_bind_text(st, 6, a.rar, -1, SQLITE_STATIC);
        sqlite3_bind_int(st, 7, a.ovr);
        sqlite3_bind_int(st, 8, a.pot);
        sqlite3_bind_int(st, 9, a.price);
        sqlite3_bind_double(st, 10, a.spd);
        sqlite3_bind_double(st, 11, a.sho);
        sqlite3_bind_double(st, 12, a.pas);
        sqlite3_bind_double(st, 13, a.tac);
        sqlite3_bind_double(st, 14, a.sta);
        sqlite3_bind_double(st, 15, a.gk);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

void SandboxDatabase::SeedInitialFullResourceProfileLocked() {
    const int starter_tids[11] = {9001, 9004, 9005, 9006, 9008, 9010, 9011, 9012, 9015, 9019, 9017};
    const int bench_tids[7]    = {9003, 9007, 9009, 9013, 9014, 9016, 9018};

    json starters = json::array();
    json bench    = json::array();
    for (int tid : starter_tids) starters.push_back(InsertAthleteFromTemplateLocked(tid));
    for (int tid : bench_tids)   bench.push_back(InsertAthleteFromTemplateLocked(tid));

    json items = DefaultItemsBag();
    json squad = {{"starters", starters}, {"bench", bench}};

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO player_profile VALUES("
        "1, 'QA-LOCAL-ARM64-0001', 'Sandbox United FC', 'QA Architect', 1, "
        "?, ?, ?, "
        "43000, 2, 2, 2, 2, 2, 2, "
        "1, 1, '4-3-3', ?);", -1, &st, nullptr);
    sqlite3_bind_int64(st, 1, WalletLimits::kInitCoins);
    sqlite3_bind_int64(st, 2, WalletLimits::kInitGems);
    std::string it_s = items.dump();
    std::string sq_s = squad.dump();
    sqlite3_bind_text(st, 3, it_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(st, 4, sq_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(st);
    sqlite3_finalize(st);

    sqlite3_stmt* lg = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO ledger_transactions(tx_reason, coin_delta, gem_delta, items_delta_json, "
        "coins_after, gems_after, revision_after, created_at_ms) VALUES('COLD_BOOT_SEED', ?, ?, ?, ?, ?, 1, ?);",
        -1, &lg, nullptr);
    sqlite3_bind_int64(lg, 1, WalletLimits::kInitCoins);
    sqlite3_bind_int64(lg, 2, WalletLimits::kInitGems);
    sqlite3_bind_text(lg, 3, it_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(lg, 4, WalletLimits::kInitCoins);
    sqlite3_bind_int64(lg, 5, WalletLimits::kInitGems);
    sqlite3_bind_int64(lg, 6, CurrentTimeMs());
    sqlite3_step(lg);
    sqlite3_finalize(lg);
}

bool SandboxDatabase::ApplyLedgerLocked(const std::string& reason,
                                        int64_t coin_delta,
                                        int64_t gem_delta,
                                        const std::map<std::string, int64_t>& item_deltas,
                                        json& out_delta_packet,
                                        std::string& out_err) {
    int64_t cur_coins = QueryInt64("SELECT coins FROM player_profile WHERE id=1;");
    int64_t cur_gems  = QueryInt64("SELECT gems FROM player_profile WHERE id=1;");
    json items = json::parse(QueryText("SELECT items_json FROM player_profile WHERE id=1;"), nullptr, false);
    if (items.is_discarded()) items = DefaultItemsBag();

    if (cur_coins + coin_delta < 0) {
        out_err = "INSUFFICIENT_COINS";
        return false;
    }
    if (cur_gems + gem_delta < 0) {
        out_err = "INSUFFICIENT_GEMS";
        return false;
    }
    for (const auto& kv : item_deltas) {
        int64_t cur_v = items.value(kv.first, 0LL);
        if (cur_v + kv.second < 0) {
            out_err = "INSUFFICIENT_ITEM_" + kv.first;
            return false;
        }
    }

    int64_t next_coins = std::min(WalletLimits::kCapCoins, cur_coins + coin_delta);
    int64_t next_gems  = std::min(WalletLimits::kCapGems, cur_gems + gem_delta);
    json delta_items_j = json::object();
    for (const auto& kv : item_deltas) {
        int64_t cur_v = items.value(kv.first, 0LL);
        int64_t cap   = (kv.first == "scout_ticket_legendary") ? WalletLimits::kCapScoutTickets : WalletLimits::kCapItems;
        int64_t next_v = std::min(cap, cur_v + kv.second);
        items[kv.first] = next_v;
        delta_items_j[kv.first] = next_v - cur_v;
    }

    int64_t next_rev = BumpRevisionLocked();
    std::string it_s = items.dump();

    sqlite3_stmt* up = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE player_profile SET coins=?, gems=?, items_json=? WHERE id=1;", -1, &up, nullptr);
    sqlite3_bind_int64(up, 1, next_coins);
    sqlite3_bind_int64(up, 2, next_gems);
    sqlite3_bind_text(up, 3, it_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_step(up);
    sqlite3_finalize(up);

    std::string di_s = delta_items_j.dump();
    sqlite3_stmt* lg = nullptr;
    sqlite3_prepare_v2(db_,
        "INSERT INTO ledger_transactions(tx_reason, coin_delta, gem_delta, items_delta_json, "
        "coins_after, gems_after, revision_after, created_at_ms) VALUES(?, ?, ?, ?, ?, ?, ?, ?);",
        -1, &lg, nullptr);
    sqlite3_bind_text(lg, 1, reason.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(lg, 2, next_coins - cur_coins);
    sqlite3_bind_int64(lg, 3, next_gems - cur_gems);
    sqlite3_bind_text(lg, 4, di_s.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(lg, 5, next_coins);
    sqlite3_bind_int64(lg, 6, next_gems);
    sqlite3_bind_int64(lg, 7, next_rev);
    sqlite3_bind_int64(lg, 8, CurrentTimeMs());
    sqlite3_step(lg);
    sqlite3_finalize(lg);

    out_delta_packet = {
        {"revision", next_rev},
        {"reason", reason},
        {"coin_delta", next_coins - cur_coins},
        {"gem_delta", next_gems - cur_gems},
        {"items_delta", delta_items_j},
        {"wallet_after", {
            {"coins", next_coins},
            {"gems", next_gems},
            {"items", items}
        }}
    };
    return true;
}

void SandboxDatabase::GenerateTransferMarketLocked(bool clear_normal) {
    if (clear_normal) {
        ExecSQL("DELETE FROM transfer_market_slots WHERE is_scout_slot=0;");
    }
    double club_rating = ComputeClubRatingLocked();
    int64_t rec_lvl = QueryInt64("SELECT recruitment_level FROM player_profile WHERE id=1;");
    double leg_prob  = std::clamp((club_rating - 65.0) * 0.02 + rec_lvl * 0.03, 0.08, 0.65);
    double rare_prob = 0.35;
    std::uniform_real_distribution<double> u01(0.0, 1.0);

    for (int i = 0; i < 9; ++i) {
        double r = u01(rng_);
        std::string target_rar = (r < leg_prob) ? "LEGENDARY" :
                                 ((r < leg_prob + rare_prob) ? "RARE" : "COMMON");
        sqlite3_stmt* q = nullptr;
        sqlite3_prepare_v2(db_,
            "SELECT template_id, base_price FROM master_athletes "
            "WHERE rarity=? AND template_id NOT IN (SELECT template_id FROM user_roster) "
            "AND template_id NOT IN (SELECT template_id FROM transfer_market_slots) "
            "ORDER BY RANDOM() LIMIT 1;", -1, &q, nullptr);
        sqlite3_bind_text(q, 1, target_rar.c_str(), -1, SQLITE_TRANSIENT);
        int tid = 0, price = 0;
        if (sqlite3_step(q) == SQLITE_ROW) {
            tid   = sqlite3_column_int(q, 0);
            price = sqlite3_column_int(q, 1);
        }
        sqlite3_finalize(q);

        if (tid == 0) {
            sqlite3_prepare_v2(db_,
                "SELECT template_id, base_price FROM master_athletes "
                "WHERE template_id NOT IN (SELECT template_id FROM user_roster) "
                "AND template_id NOT IN (SELECT template_id FROM transfer_market_slots) "
                "ORDER BY RANDOM() LIMIT 1;", -1, &q, nullptr);
            if (sqlite3_step(q) == SQLITE_ROW) {
                tid   = sqlite3_column_int(q, 0);
                price = sqlite3_column_int(q, 1);
            }
            sqlite3_finalize(q);
        }
        if (tid > 0) {
            int disc = static_cast<int>(rec_lvl * 2);
            int final_p = static_cast<int>(std::round(price * (100 - disc) / 100.0));
            sqlite3_stmt* ins = nullptr;
            sqlite3_prepare_v2(db_,
                "INSERT INTO transfer_market_slots(template_id, price_coins, discount_pct, is_scout_slot, expires_at_ms) "
                "VALUES(?, ?, ?, 0, 0);", -1, &ins, nullptr);
            sqlite3_bind_int(ins, 1, tid);
            sqlite3_bind_int(ins, 2, final_p);
            sqlite3_bind_int(ins, 3, disc);
            sqlite3_step(ins);
            sqlite3_finalize(ins);
        }
    }
}

void SandboxDatabase::GenerateLeagueAndCupScheduleLocked(int division_tier) {
    ExecSQL("DELETE FROM league_teams;");
    ExecSQL("DELETE FROM season_fixtures;");

    std::string user_club = QueryText("SELECT club_name FROM player_profile WHERE id=1;");
    if (user_club == "{}" || user_club.empty()) user_club = "Sandbox United FC";

    static const char* kAIClubNames[15] = {
        "Madrid Royal QA",    "Manchester Blue QA", "Munich Bavaria QA",
        "London Gunners QA",  "Paris Saint QA",     "Milan Inter QA",     "Barcelona Blau QA",
        "Merseyside Red QA",  "Turin Zebra QA",     "Dortmund Yellow QA", "Atletico Met QA",
        "Leverkusen Werk QA", "Naples Azure QA",    "Lisbon Eagles QA",   "Porto Dragons QA"
    };

    int base_tier_ovr = 72 + division_tier * 3;
    for (int i = 0; i < 16; ++i) {
        int team_id = i + 1;
        std::string tname = (team_id == 1) ? user_club : kAIClubNames[i - 1];
        int rating = (team_id == 1) ? static_cast<int>(std::round(ComputeClubRatingLocked()))
                                    : (base_tier_ovr + (15 - i) / 2);
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO league_teams(team_id, team_name, base_rating) VALUES(?,?,?);", -1, &st, nullptr);
        sqlite3_bind_int(st, 1, team_id);
        sqlite3_bind_text(st, 2, tname.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(st, 3, rating);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }

    std::vector<int> ring(16);
    for (int i = 0; i < 16; ++i) ring[i] = i + 1;

    for (int round = 1; round <= 15; ++round) {
        for (int match = 0; match < 8; ++match) {
            int t1 = ring[match];
            int t2 = ring[15 - match];
            int home = ((round + match) % 2 == 0) ? t1 : t2;
            int away = (home == t1) ? t2 : t1;

            sqlite3_stmt* st = nullptr;
            sqlite3_prepare_v2(db_,
                "INSERT INTO season_fixtures(comp_type, round_no, home_team_id, away_team_id) "
                "VALUES('LEAGUE', ?, ?, ?);", -1, &st, nullptr);
            sqlite3_bind_int(st, 1, round);
            sqlite3_bind_int(st, 2, home);
            sqlite3_bind_int(st, 3, away);
            sqlite3_step(st);
            sqlite3_finalize(st);
        }
        int last = ring.back();
        for (int k = 15; k >= 2; --k) ring[k] = ring[k - 1];
        ring[1] = last;
    }

    for (int m = 0; m < 8; ++m) {
        sqlite3_stmt* st = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO season_fixtures(comp_type, round_no, home_team_id, away_team_id) "
            "VALUES('CUP', 101, ?, ?);", -1, &st, nullptr);
        sqlite3_bind_int(st, 1, m + 1);
        sqlite3_bind_int(st, 2, 16 - m);
        sqlite3_step(st);
        sqlite3_finalize(st);
    }
}

void SandboxDatabase::SimulatePeerLeagueFixturesLocked(int round_no) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT fixture_id, home_team_id, away_team_id FROM season_fixtures "
        "WHERE comp_type='LEAGUE' AND round_no=? AND played=0;", -1, &st, nullptr);
    sqlite3_bind_int(st, 1, round_no);
    struct PeerMatch { int fid; int h; int a; };
    std::vector<PeerMatch> peers;
    while (sqlite3_step(st) == SQLITE_ROW) {
        peers.push_back({sqlite3_column_int(st, 0), sqlite3_column_int(st, 1), sqlite3_column_int(st, 2)});
    }
    sqlite3_finalize(st);

    for (const auto& pm : peers) {
        int64_t r_h = QueryInt64("SELECT base_rating FROM league_teams WHERE team_id=" + std::to_string(pm.h) + ";");
        int64_t r_a = QueryInt64("SELECT base_rating FROM league_teams WHERE team_id=" + std::to_string(pm.a) + ";");
        double lambda_h = std::clamp(1.35 + (r_h - r_a) * 0.06, 0.4, 3.6);
        double lambda_a = std::clamp(1.10 + (r_a - r_h) * 0.06, 0.3, 3.2);
        std::poisson_distribution<int> pd_h(lambda_h);
        std::poisson_distribution<int> pd_a(lambda_a);
        int gh = pd_h(rng_);
        int ga = pd_a(rng_);

        sqlite3_stmt* up = nullptr;
        sqlite3_prepare_v2(db_,
            "UPDATE season_fixtures SET home_goals=?, away_goals=?, played=1 WHERE fixture_id=?;",
            -1, &up, nullptr);
        sqlite3_bind_int(up, 1, gh);
        sqlite3_bind_int(up, 2, ga);
        sqlite3_bind_int(up, 3, pm.fid);
        sqlite3_step(up);
        sqlite3_finalize(up);

        UpdateStandingsRowLocked(pm.h, gh, ga);
        UpdateStandingsRowLocked(pm.a, ga, gh);
    }
}

void SandboxDatabase::SimulateFullRoundIncludingUserLocked(int round_no, const std::vector<std::string>& user_starters) {
    SimulatePeerLeagueFixturesLocked(round_no);
    if (user_starters.empty()) return;

    for (const auto& iid : user_starters) {
        ExecParamId("UPDATE user_roster SET appearances=appearances+1 WHERE instance_id=?;", iid);
    }
    // Attribute user team goals in this round to forwards/midfielders in starters
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT home_team_id, home_goals, away_goals FROM season_fixtures "
        "WHERE comp_type='LEAGUE' AND round_no=? AND (home_team_id=1 OR away_team_id=1);",
        -1, &st, nullptr);
    sqlite3_bind_int(st, 1, round_no);
    int user_g = 0;
    if (sqlite3_step(st) == SQLITE_ROW) {
        bool is_home = (sqlite3_column_int(st, 0) == 1);
        user_g = is_home ? sqlite3_column_int(st, 1) : sqlite3_column_int(st, 2);
    }
    sqlite3_finalize(st);

    if (user_g > 0 && user_starters.size() >= 11) {
        std::uniform_int_distribution<size_t> atk_pick(6, 10);
        for (int g = 0; g < user_g; ++g) {
            const std::string& scorer = user_starters[atk_pick(rng_)];
            const std::string& assister = user_starters[atk_pick(rng_)];
            ExecParamId("UPDATE user_roster SET goals=goals+1 WHERE instance_id=?;", scorer);
            if (assister != scorer) {
                ExecParamId("UPDATE user_roster SET assists=assists+1 WHERE instance_id=?;", assister);
            }
        }
    }
}

void SandboxDatabase::AdvanceCupBracketLocked(int round_no, int user_match_winner_id) {
    std::vector<int> winners;
    winners.push_back(user_match_winner_id);

    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT fixture_id, home_team_id, away_team_id FROM season_fixtures "
        "WHERE comp_type='CUP' AND round_no=? AND played=0;", -1, &st, nullptr);
    sqlite3_bind_int(st, 1, round_no);
    struct PeerCup { int fid; int h; int a; };
    std::vector<PeerCup> peers;
    while (sqlite3_step(st) == SQLITE_ROW) {
        peers.push_back({sqlite3_column_int(st, 0), sqlite3_column_int(st, 1), sqlite3_column_int(st, 2)});
    }
    sqlite3_finalize(st);

    std::uniform_int_distribution<int> gdist(0, 3);
    for (const auto& pc : peers) {
        int gh = gdist(rng_);
        int ga = gdist(rng_);
        if (gh == ga) gh += 1;
        sqlite3_stmt* up = nullptr;
        sqlite3_prepare_v2(db_,
            "UPDATE season_fixtures SET home_goals=?, away_goals=?, played=1 WHERE fixture_id=?;",
            -1, &up, nullptr);
        sqlite3_bind_int(up, 1, gh);
        sqlite3_bind_int(up, 2, ga);
        sqlite3_bind_int(up, 3, pc.fid);
        sqlite3_step(up);
        sqlite3_finalize(up);
        winners.push_back(gh > ga ? pc.h : pc.a);
    }

    if (winners.size() >= 2 && round_no < 104) {
        int next_round = round_no + 1;
        for (size_t i = 0; i + 1 < winners.size(); i += 2) {
            sqlite3_stmt* ins = nullptr;
            sqlite3_prepare_v2(db_,
                "INSERT INTO season_fixtures(comp_type, round_no, home_team_id, away_team_id) "
                "VALUES('CUP', ?, ?, ?);", -1, &ins, nullptr);
            sqlite3_bind_int(ins, 1, next_round);
            sqlite3_bind_int(ins, 2, winners[i]);
            sqlite3_bind_int(ins, 3, winners[i + 1]);
            sqlite3_step(ins);
            sqlite3_finalize(ins);
        }
    }
}

void SandboxDatabase::UpdateStandingsRowLocked(int team_id, int gf, int ga) {
    int w = (gf > ga) ? 1 : 0;
    int d = (gf == ga) ? 1 : 0;
    int l = (gf < ga) ? 1 : 0;
    int pts = w * 3 + d;
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "UPDATE league_teams SET played=played+1, won=won+?, drawn=drawn+?, lost=lost+?, "
        "gf=gf+?, ga=ga+?, points=points+? WHERE team_id=?;", -1, &st, nullptr);
    sqlite3_bind_int(st, 1, w);
    sqlite3_bind_int(st, 2, d);
    sqlite3_bind_int(st, 3, l);
    sqlite3_bind_int(st, 4, gf);
    sqlite3_bind_int(st, 5, ga);
    sqlite3_bind_int(st, 6, pts);
    sqlite3_bind_int(st, 7, team_id);
    sqlite3_step(st);
    sqlite3_finalize(st);
}

json SandboxDatabase::FinalizeAndRollNewSeasonLocked(int64_t& add_coins, int64_t& add_gems) {
    json table = GetStandingsTableLocked();
    int user_rank = 16;
    for (size_t i = 0; i < table.size(); ++i) {
        if (table[i]["team_id"].get<int>() == 1) {
            user_rank = static_cast<int>(i) + 1;
            break;
        }
    }
    int64_t cur_div = QueryInt64("SELECT division_tier FROM player_profile WHERE id=1;");
    int64_t cur_sea = QueryInt64("SELECT season_number FROM player_profile WHERE id=1;");
    int64_t stadium_tier = QueryInt64("SELECT stadium_tier FROM player_profile WHERE id=1;");

    bool promoted = (user_rank <= 2 && cur_div < 5 && stadium_tier >= cur_div);
    int64_t next_div = promoted ? (cur_div + 1) : cur_div;
    add_coins += (user_rank == 1) ? 1500 : (user_rank == 2 ? 900 : 400);
    add_gems  += (user_rank == 1) ? 80 : (user_rank == 2 ? 45 : 15);

    sqlite3_stmt* up = nullptr;
    sqlite3_prepare_v2(db_, "UPDATE player_profile SET division_tier=?, season_number=? WHERE id=1;", -1, &up, nullptr);
    sqlite3_bind_int64(up, 1, next_div);
    sqlite3_bind_int64(up, 2, cur_sea + 1);
    sqlite3_step(up);
    sqlite3_finalize(up);

    ExecSQL("UPDATE user_roster SET yellow_accum=0, appearances=0, goals=0, assists=0, yellow_cards=0, red_cards=0;");
    GenerateLeagueAndCupScheduleLocked(static_cast<int>(next_div));

    return {
        {"finished_season", cur_sea},
        {"final_rank", user_rank},
        {"promoted", promoted},
        {"new_division_tier", next_div},
        {"new_season_number", cur_sea + 1}
    };
}

std::string SandboxDatabase::InsertAthleteFromTemplateLocked(int template_id) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT * FROM master_athletes WHERE template_id=?;", -1, &st, nullptr);
    sqlite3_bind_int(st, 1, template_id);
    std::string inst_id = "ath_inst_" + std::to_string(template_id) + "_" + std::to_string(++inst_seq_);
    if (sqlite3_step(st) == SQLITE_ROW) {
        sqlite3_stmt* ins = nullptr;
        sqlite3_prepare_v2(db_,
            "INSERT INTO user_roster(instance_id, template_id, name, position, foot, height_cm, "
            "rarity, ovr, pot_max, spd, sho, pas, tac, sta, gk) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?);",
            -1, &ins, nullptr);
        sqlite3_bind_text(ins, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ins, 2, template_id);
        sqlite3_bind_text(ins, 3, reinterpret_cast<const char*>(sqlite3_column_text(st, 1)), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 4, reinterpret_cast<const char*>(sqlite3_column_text(st, 2)), -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(ins, 5, reinterpret_cast<const char*>(sqlite3_column_text(st, 3)), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ins, 6, sqlite3_column_int(st, 4));
        sqlite3_bind_text(ins, 7, reinterpret_cast<const char*>(sqlite3_column_text(st, 5)), -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(ins, 8, sqlite3_column_int(st, 6));
        sqlite3_bind_int(ins, 9, sqlite3_column_int(st, 7));
        for (int c = 0; c < 6; ++c) {
            sqlite3_bind_double(ins, 10 + c, sqlite3_column_double(st, 9 + c));
        }
        sqlite3_step(ins);
        sqlite3_finalize(ins);
    }
    sqlite3_finalize(st);
    return inst_id;
}

int SandboxDatabase::ComputeAthleteOvr(const std::string& pos, const double s[6]) {
    double raw = 0.0;
    if (pos == "GK") {
        raw = s[5] * 0.78 + s[2] * 0.10 + s[4] * 0.12;
    } else if (pos == "CB") {
        raw = s[3] * 0.48 + s[4] * 0.22 + s[0] * 0.16 + s[2] * 0.14;
    } else if (pos == "LB" || pos == "RB") {
        raw = s[0] * 0.28 + s[3] * 0.30 + s[2] * 0.22 + s[4] * 0.20;
    } else if (pos == "DM" || pos == "CM") {
        raw = s[2] * 0.34 + s[3] * 0.26 + s[4] * 0.20 + s[1] * 0.10 + s[0] * 0.10;
    } else if (pos == "AM" || pos == "LW" || pos == "RW") {
        raw = s[0] * 0.28 + s[1] * 0.28 + s[2] * 0.30 + s[4] * 0.14;
    } else {
        raw = s[1] * 0.46 + s[0] * 0.28 + s[2] * 0.14 + s[4] * 0.12;
    }
    return std::clamp(static_cast<int>(std::round(raw + 3.0)), 50, 99);
}

double SandboxDatabase::ComputeClubRatingLocked() {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT AVG(ovr) FROM (SELECT ovr FROM user_roster ORDER BY ovr DESC LIMIT 14);", -1, &st, nullptr);
    double avg = 80.0;
    if (sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) != SQLITE_NULL) {
        avg = sqlite3_column_double(st, 0);
    }
    sqlite3_finalize(st);
    return std::round(avg * 10.0) / 10.0;
}

json SandboxDatabase::BuildAITeamMatchSquadLocked(int ai_team_id) {
    sqlite3_stmt* ts = nullptr;
    sqlite3_prepare_v2(db_, "SELECT team_name, base_rating FROM league_teams WHERE team_id=?;", -1, &ts, nullptr);
    sqlite3_bind_int(ts, 1, ai_team_id);
    std::string tname = "AI Opponent FC";
    int rating = 80;
    if (sqlite3_step(ts) == SQLITE_ROW) {
        tname  = reinterpret_cast<const char*>(sqlite3_column_text(ts, 0));
        rating = sqlite3_column_int(ts, 1);
    }
    sqlite3_finalize(ts);

    static const char* kPositions[11] = {"GK", "RB", "CB", "CB", "LB", "DM", "CM", "AM", "RW", "CF", "LW"};
    json lineup = json::array();
    for (int i = 0; i < 11; ++i) {
        bool is_gk = (i == 0);
        lineup.push_back({
            {"ai_slot", i + 1},
            {"name", tname.substr(0, tname.find(' ')) + " #" + std::to_string(i + 1)},
            {"position", kPositions[i]},
            {"ovr", rating},
            {"attributes", {
                {"spd", is_gk ? 52 : rating + 2},
                {"sho", is_gk ? 20 : rating},
                {"pas", rating},
                {"tac", (i <= 5 && !is_gk) ? rating + 3 : rating - 10},
                {"sta", rating + 1},
                {"gk",  is_gk ? rating + 2 : 12}
            }}
        });
    }
    return {
        {"team_id", ai_team_id},
        {"club_name", tname},
        {"formation", "4-3-3"},
        {"team_rating", rating},
        {"lineup", lineup}
    };
}

json SandboxDatabase::GetTransferMarketLocked() {
    json list = json::array();
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT s.slot_id, s.price_coins, s.discount_pct, s.is_scout_slot, s.expires_at_ms, "
        "m.template_id, m.name, m.position, m.foot, m.height_cm, m.rarity, m.ovr, m.pot_max, "
        "m.spd, m.sho, m.pas, m.tac, m.sta, m.gk "
        "FROM transfer_market_slots s JOIN master_athletes m ON s.template_id = m.template_id "
        "ORDER BY s.is_scout_slot DESC, s.slot_id ASC;", -1, &st, nullptr);
    while (sqlite3_step(st) == SQLITE_ROW) {
        list.push_back({
            {"slot_id", sqlite3_column_int(st, 0)},
            {"price_coins", sqlite3_column_int(st, 1)},
            {"discount_pct", sqlite3_column_int(st, 2)},
            {"is_scout_slot", sqlite3_column_int(st, 3) == 1},
            {"expires_at_ms", sqlite3_column_int64(st, 4)},
            {"template_id", sqlite3_column_int(st, 5)},
            {"name", reinterpret_cast<const char*>(sqlite3_column_text(st, 6))},
            {"position", reinterpret_cast<const char*>(sqlite3_column_text(st, 7))},
            {"preferred_foot", reinterpret_cast<const char*>(sqlite3_column_text(st, 8))},
            {"height_cm", sqlite3_column_int(st, 9)},
            {"rarity", reinterpret_cast<const char*>(sqlite3_column_text(st, 10))},
            {"ovr", sqlite3_column_int(st, 11)},
            {"pot_max", sqlite3_column_int(st, 12)},
            {"attributes", {
                {"spd", sqlite3_column_double(st, 13)},
                {"sho", sqlite3_column_double(st, 14)},
                {"pas", sqlite3_column_double(st, 15)},
                {"tac", sqlite3_column_double(st, 16)},
                {"sta", sqlite3_column_double(st, 17)},
                {"gk",  sqlite3_column_double(st, 18)}
            }}
        });
    }
    sqlite3_finalize(st);
    return list;
}

json SandboxDatabase::GetStandingsTableLocked() {
    json arr = json::array();
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT team_id, team_name, played, won, drawn, lost, gf, ga, (gf - ga) AS gd, points "
        "FROM league_teams ORDER BY points DESC, gd DESC, gf DESC, team_id ASC;", -1, &st, nullptr);
    int rank = 1;
    while (sqlite3_step(st) == SQLITE_ROW) {
        arr.push_back({
            {"rank", rank++},
            {"team_id", sqlite3_column_int(st, 0)},
            {"team_name", reinterpret_cast<const char*>(sqlite3_column_text(st, 1))},
            {"played", sqlite3_column_int(st, 2)},
            {"won", sqlite3_column_int(st, 3)},
            {"drawn", sqlite3_column_int(st, 4)},
            {"lost", sqlite3_column_int(st, 5)},
            {"gf", sqlite3_column_int(st, 6)},
            {"ga", sqlite3_column_int(st, 7)},
            {"gd", sqlite3_column_int(st, 8)},
            {"points", sqlite3_column_int(st, 9)}
        });
    }
    sqlite3_finalize(st);
    return arr;
}

json SandboxDatabase::BuildSeasonStateLocked() {
    json fixtures = json::array();
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_,
        "SELECT fixture_id, comp_type, round_no, home_team_id, away_team_id, home_goals, away_goals, played "
        "FROM season_fixtures WHERE home_team_id=1 OR away_team_id=1 ORDER BY round_no ASC;",
        -1, &st, nullptr);
    while (sqlite3_step(st) == SQLITE_ROW) {
        fixtures.push_back({
            {"fixture_id", sqlite3_column_int(st, 0)},
            {"comp_type", reinterpret_cast<const char*>(sqlite3_column_text(st, 1))},
            {"round_no", sqlite3_column_int(st, 2)},
            {"home_team_id", sqlite3_column_int(st, 3)},
            {"away_team_id", sqlite3_column_int(st, 4)},
            {"home_goals", sqlite3_column_int(st, 5)},
            {"away_goals", sqlite3_column_int(st, 6)},
            {"played", sqlite3_column_int(st, 7) == 1}
        });
    }
    sqlite3_finalize(st);
    return {
        {"code", 0},
        {"division_tier", QueryInt64("SELECT division_tier FROM player_profile WHERE id=1;")},
        {"season_number", QueryInt64("SELECT season_number FROM player_profile WHERE id=1;")},
        {"standings", GetStandingsTableLocked()},
        {"user_fixtures", fixtures}
    };
}

json SandboxDatabase::GetSingleRosterAthleteLocked(const std::string& inst_id) {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT * FROM user_roster WHERE instance_id=?;", -1, &st, nullptr);
    sqlite3_bind_text(st, 1, inst_id.c_str(), -1, SQLITE_TRANSIENT);
    json res = nullptr;
    if (sqlite3_step(st) == SQLITE_ROW) res = RowToAthleteJson(st);
    sqlite3_finalize(st);
    return res;
}

json SandboxDatabase::RowToAthleteJson(sqlite3_stmt* st) {
    return {
        {"instance_id", reinterpret_cast<const char*>(sqlite3_column_text(st, 0))},
        {"template_id", sqlite3_column_int(st, 1)},
        {"name", reinterpret_cast<const char*>(sqlite3_column_text(st, 2))},
        {"position", reinterpret_cast<const char*>(sqlite3_column_text(st, 3))},
        {"preferred_foot", reinterpret_cast<const char*>(sqlite3_column_text(st, 4))},
        {"height_cm", sqlite3_column_int(st, 5)},
        {"rarity", reinterpret_cast<const char*>(sqlite3_column_text(st, 6))},
        {"ovr", sqlite3_column_int(st, 7)},
        {"pot_max", sqlite3_column_int(st, 8)},
        {"upgraded_steps", sqlite3_column_int(st, 9)},
        {"attributes", {
            {"spd", sqlite3_column_double(st, 10)},
            {"sho", sqlite3_column_double(st, 11)},
            {"pas", sqlite3_column_double(st, 12)},
            {"tac", sqlite3_column_double(st, 13)},
            {"sta", sqlite3_column_double(st, 14)},
            {"gk",  sqlite3_column_double(st, 15)}
        }},
        {"status", {
            {"energy", sqlite3_column_int(st, 16)},
            {"injury_matches", sqlite3_column_int(st, 17)},
            {"injury_type", reinterpret_cast<const char*>(sqlite3_column_text(st, 18))},
            {"yellow_cards_accum", sqlite3_column_int(st, 19)},
            {"suspension_matches", sqlite3_column_int(st, 20)}
        }},
        {"season_stats", {
            {"appearances", sqlite3_column_int(st, 21)},
            {"goals", sqlite3_column_int(st, 22)},
            {"assists", sqlite3_column_int(st, 23)},
            {"yellow_cards", sqlite3_column_int(st, 24)},
            {"red_cards", sqlite3_column_int(st, 25)}
        }}
    };
}

json SandboxDatabase::BuildFullProfileLocked() {
    sqlite3_stmt* st = nullptr;
    sqlite3_prepare_v2(db_, "SELECT * FROM player_profile WHERE id=1;", -1, &st, nullptr);
    json out = json::object();
    if (sqlite3_step(st) == SQLITE_ROW) {
        int acc_lvl = sqlite3_column_int(st, 13);
        json items = json::parse(reinterpret_cast<const char*>(sqlite3_column_text(st, 7)), nullptr, false);
        if (items.is_discarded()) items = DefaultItemsBag();
        json squad = json::parse(reinterpret_cast<const char*>(sqlite3_column_text(st, 18)), nullptr, false);
        if (squad.is_discarded()) squad = {{"starters", json::array()}, {"bench", json::array()}};

        out = {
            {"code", 0},
            {"schema_version", "2027.1.0"},
            {"account", {
                {"uid", reinterpret_cast<const char*>(sqlite3_column_text(st, 1))},
                {"session_token", "sbx_tok_arm64_local_2027"},
                {"club_name", reinterpret_cast<const char*>(sqlite3_column_text(st, 2))},
                {"manager_name", reinterpret_cast<const char*>(sqlite3_column_text(st, 3))},
                {"revision", sqlite3_column_int64(st, 4)},
                {"server_time_ms", CurrentTimeMs()}
            }},
            {"wallet", {
                {"coins", sqlite3_column_int64(st, 5)},
                {"gems", sqlite3_column_int64(st, 6)},
                {"items", items}
            }},
            {"facilities", {
                {"stadium_capacity", sqlite3_column_int(st, 8)},
                {"stadium_tier", sqlite3_column_int(st, 9)},
                {"commercial_level", sqlite3_column_int(st, 10)},
                {"training_level", sqlite3_column_int(st, 11)},
                {"medical_level", sqlite3_column_int(st, 12)},
                {"accommodation_level", acc_lvl},
                {"recruitment_level", sqlite3_column_int(st, 14)},
                {"max_squad_size", 16 + acc_lvl * 4}
            }},
            {"career", {
                {"division_tier", sqlite3_column_int(st, 15)},
                {"season_number", sqlite3_column_int(st, 16)}
            }},
            {"tactics", {
                {"formation", reinterpret_cast<const char*>(sqlite3_column_text(st, 17))}
            }},
            {"squad", squad}
        };
    }
    sqlite3_finalize(st);

    json roster = json::array();
    sqlite3_stmt* rs = nullptr;
    sqlite3_prepare_v2(db_, "SELECT * FROM user_roster ORDER BY ovr DESC;", -1, &rs, nullptr);
    while (sqlite3_step(rs) == SQLITE_ROW) {
        roster.push_back(RowToAthleteJson(rs));
    }
    sqlite3_finalize(rs);
    out["roster"] = roster;
    return out;
}

int64_t SandboxDatabase::BumpRevisionLocked() {
    ExecSQL("UPDATE player_profile SET revision = revision + 1 WHERE id=1;");
    return QueryInt64("SELECT revision FROM player_profile WHERE id=1;");
}

void SandboxDatabase::ExecSQL(const std::string& sql) {
    char* err = nullptr;
    sqlite3_exec(db_, sql.c_str(), nullptr, nullptr, &err);
    if (err) sqlite3_free(err);
}

void SandboxDatabase::ExecParamId(const char* sql, const std::string& id) {
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, id.c_str(), -1, SQLITE_TRANSIENT);
        sqlite3_step(st);
    }
    if (st) sqlite3_finalize(st);
}

int64_t SandboxDatabase::QueryInt64(const std::string& sql) {
    sqlite3_stmt* st = nullptr;
    int64_t v = 0;
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    }
    if (st) sqlite3_finalize(st);
    return v;
}

int64_t SandboxDatabase::QueryInt64Param(const char* sql, const std::string& param) {
    sqlite3_stmt* st = nullptr;
    int64_t v = 0;
    if (sqlite3_prepare_v2(db_, sql, -1, &st, nullptr) == SQLITE_OK) {
        sqlite3_bind_text(st, 1, param.c_str(), -1, SQLITE_TRANSIENT);
        if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
    }
    if (st) sqlite3_finalize(st);
    return v;
}

std::string SandboxDatabase::QueryText(const std::string& sql) {
    sqlite3_stmt* st = nullptr;
    std::string v = "{}";
    if (sqlite3_prepare_v2(db_, sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
            const char* t = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
            if (t) v = t;
        }
    }
    if (st) sqlite3_finalize(st);
    return v;
}

int64_t SandboxDatabase::CurrentTimeMs() {
    struct timespec ts{};
    clock_gettime(CLOCK_REALTIME, &ts);
    return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1000000LL;
}

} // namespace sandbox::db
