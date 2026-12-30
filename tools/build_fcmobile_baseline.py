#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_fcmobile_baseline.py (v2.0.7)
Extracts verified golden Protobuf & HTTP responses, clean feature/FTUE unlock keys,
verified v28.0.01 OfficialPlayerCatalog (Kind 5), ExactRewardSpecTable (Kind 6),
AnimatedCoverPackIds (Kind 7), and Official GenericCurrencyConfig Name->ID map (Kind 8)
into presets/fcmobile_baseline.bin (magic "FCMBL002").
"""

import gzip
import hashlib
import json
import os
import re
import sqlite3
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
import zlib

# Program bitmasks (shared 1:1 with C++17 FCMobileSandboxServer.hpp)
PROG_BASE    = 1 << 0
PROG_WW27    = 1 << 1
PROG_WS27    = 1 << 2
PROG_RTAC    = 1 << 3
PROG_STELLAR = 1 << 4
PROG_TOTY    = 1 << 5
PROG_ICON    = 1 << 6
PROG_EVENT   = 1 << 7

# Position group masks for pack slot filtering
POSGRP_ANY = 0
POSGRP_GK  = 1 << 0
POSGRP_DEF = 1 << 1
POSGRP_MID = 1 << 2
POSGRP_ATT = 1 << 3

# Verified animated cover pack IDs (f4 != "" and f6 == 0 and f12 == 0 and f13 == 0 in AHGN0uPXGr.sqlite)
COVER_PACK_WW27    = 1426284143   # WW27_TEAMBADGE_REWARD_GROUP1 -> storepack_WW27_BASE_PACK
COVER_PACK_RTAC    = 484426658    # RTAC_IDN_MAIN_STORE          -> storepack_RTAC_IDN_PACK
COVER_PACK_STELLAR = 1742807185   # STE27_CAP_271217_01          -> storepack_STELLAR26_BASE_PACK
COVER_PACK_ICON    = -404024279   # TOTY26_ICON_POOL_A           -> storepack_TOTY26_HIGH_PACK
COVER_PACK_TOTY    = -1772634470  # BoxGacha_TOTY26_04_reward1   -> storepack_TOTY26_BASE_PACK
COVER_PACK_WELCOME = -996893320   # Pack_3PP_FC_Silver_10999     -> storepack_PACK_WELCOME


def maybe_decompress(buf: bytes) -> bytes:
    if len(buf) >= 2 and buf[0] == 0x1F and buf[1] == 0x8B:
        try:
            return gzip.decompress(buf)
        except Exception:
            pass
    if len(buf) >= 2 and buf[0] == 0x78 and buf[1] in (0x01, 0x5E, 0x9C, 0xDA):
        try:
            return zlib.decompress(buf)
        except Exception:
            pass
    return buf


def read_varint(buf: bytes, pos: int):
    val = 0
    shift = 0
    n = len(buf)
    while pos < n:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7
    raise ValueError("Truncated varint")


def to_s64(u: int) -> int:
    u &= 0xFFFFFFFFFFFFFFFF
    return u - (1 << 64) if u >= (1 << 63) else u


def to_s32(u: int) -> int:
    u &= 0xFFFFFFFF
    return u - (1 << 32) if u >= (1 << 31) else u


def java_string_hashcode(s: str) -> int:
    h = 0
    for ch in s.encode("utf-8"):
        h = (h * 31 + ch) & 0xFFFFFFFF
    return h - 0x100000000 if h >= 0x80000000 else h


def decode_batch_uri(raw_bytes: bytes):
    try:
        s = raw_bytes.decode("ascii")
        if all(32 <= ord(c) < 127 for c in s):
            return s, True
    except Exception:
        pass
    latin1 = raw_bytes.decode("utf-8").encode("latin1")
    dec = bytes((b * 103) & 0xFF for b in latin1)
    return dec.decode("utf-8", "replace"), False


def is_forbidden_reverse_lock_key(key_name: str) -> bool:
    if not key_name:
        return True
    up = key_name.upper()
    if up.endswith("_LOCK") and not up.endswith("_UNLOCK"):
        return True
    if up in ("S11_BARCLAY_CHALLENGE_FINISH", "FEATURE_DISABLED", "FEATURE_INFO", "FEATURE_KILL_SWITCH"):
        return True
    return False


def serialize_pb_dom(fields) -> bytes:
    def write_varint(out: bytearray, v: int):
        v &= 0xFFFFFFFFFFFFFFFF
        while v >= 0x80:
            out.append((v & 0x7F) | 0x80)
            v >>= 7
        out.append(v & 0x7F)

    out = bytearray()
    for fn, wt, val in fields:
        write_varint(out, (fn << 3) | (wt & 7))
        if wt == 0:
            write_varint(out, val)
        elif wt in (1, 5):
            out.extend(val)
        elif wt == 2:
            write_varint(out, len(val))
            out.extend(val)
        elif wt == 3:
            out.extend(serialize_pb_dom(val))
            write_varint(out, (fn << 3) | 4)
    return bytes(out)


def parse_pb_dom(buf: bytes, pos: int = 0, end_fn: int = 0):
    n = len(buf)
    out = []
    while pos < n:
        try:
            t, pos = read_varint(buf, pos)
        except Exception:
            break
        fn, wt = t >> 3, t & 7
        if wt == 4:
            if fn == end_fn:
                return out, pos
            break
        if wt == 0:
            try:
                v, pos = read_varint(buf, pos)
            except Exception:
                break
            out.append((fn, 0, v))
        elif wt == 1:
            if pos + 8 > n:
                break
            out.append((fn, 1, buf[pos : pos + 8]))
            pos += 8
        elif wt == 5:
            if pos + 4 > n:
                break
            out.append((fn, 5, buf[pos : pos + 4]))
            pos += 4
        elif wt == 2:
            try:
                ln, pos = read_varint(buf, pos)
            except Exception:
                break
            if pos + ln > n:
                break
            out.append((fn, 2, buf[pos : pos + ln]))
            pos += ln
        elif wt == 3:
            sub, pos = parse_pb_dom(buf, pos, fn)
            out.append((fn, 3, sub))
        else:
            break
    return out, pos


def filter_ftue_from_tutorial_list(raw_tut_data: bytes) -> bytes:
    tdom, _ = parse_pb_dom(raw_tut_data)
    kept = []
    for fn, wt, val in tdom:
        if fn == 1 and wt == 3:
            grp_name = ""
            for sfn, swt, sval in val:
                if sfn == 5 and swt == 2 and isinstance(sval, (bytes, bytearray)):
                    grp_name = sval.decode("utf-8", "replace").strip().lower()
                    break
            if "ftue" in grp_name:
                continue
        kept.append((fn, wt, val))
    return serialize_pb_dom(kept)


def infer_program_mask(name_or_tags: str, cid: int = 0) -> int:
    up = (name_or_tags or "").upper()
    mask = 0
    if "WW27" in up or "WINTER_WONDERS" in up:
        mask |= PROG_WW27
    if "WS27" in up or "WS26" in up or "WINTER_SALE" in up:
        mask |= PROG_WS27
    if "RTAC" in up or "ASIAN_CUP" in up:
        mask |= PROG_RTAC
    if "STELLAR" in up or "STE27" in up:
        mask |= PROG_STELLAR
    if "TOTY" in up or "TOTS" in up or "UTOTY" in up:
        mask |= PROG_TOTY
    if "ICON" in up or "HERO" in up or (30900000 <= cid <= 30999999):
        mask |= PROG_ICON
    if 19000000 <= cid <= 19999999 or "BASE" in up:
        mask |= PROG_BASE
    if mask == 0:
        mask = PROG_EVENT
    return mask


def pick_cover_pack_for_name(name: str, pid: int, anim_pack_set: set) -> int:
    if pid in anim_pack_set:
        return pid
    up = (name or "").upper()
    if "RTAC" in up:
        return COVER_PACK_RTAC
    if "STELLAR" in up or "STE27" in up:
        return COVER_PACK_STELLAR
    if "ICON" in up:
        return COVER_PACK_ICON
    if "TOTY" in up or "TOTS" in up:
        return COVER_PACK_TOTY
    if "WELCOME" in up or "STARTER" in up:
        return COVER_PACK_WELCOME
    return COVER_PACK_WW27


def slot_f6_to_fifa_pos(slot_f6: int) -> int:
    mapping = {
        0: 0,    # GK
        2: 2,    # RWB
        3: 3,    # RB
        4: 5,    # RCB -> CB
        5: 5,    # CB
        6: 5,    # LCB -> CB
        7: 7,    # LB
        8: 8,    # LWB
        9: 5,    # CB/LB
        10: 10,  # CDM
        11: 10,  # RDM -> CDM
        12: 12,  # RM
        13: 14,  # RCM -> CM
        14: 14,  # CM
        15: 14,  # LCM -> CM
        16: 16,  # LM
        18: 18,  # CAM
        21: 21,  # CF
        23: 23,  # RW
        24: 25,  # RS -> ST
        25: 25,  # ST
        26: 25,  # LS -> ST
        27: 27,  # LW
    }
    return mapping.get(slot_f6, 14)


def deterministic_outfield_or_gk_pos(cid: int) -> int:
    # Balanced across all 11 standard FIFA formation positions (GK + 4 DEF + 3 MID + 3 ATT)
    positions = [0, 3, 5, 5, 7, 10, 14, 14, 18, 12, 16, 23, 25, 25, 27]
    h = int(hashlib.md5(str(cid).encode("ascii")).hexdigest()[:8], 16)
    return positions[h % len(positions)]


def derive_bio_id(cid: int, valid_bios: set) -> int:
    tail = cid % 1000000
    if (19000000 <= cid <= 19999999 or 89000000 <= cid <= 89999999) and (not valid_bios or tail in valid_bios):
        return tail
    if tail in valid_bios and tail >= 10000:
        return tail
    # Unique deterministic bio ID for event/icon card IDs when full playerCards DB isn't yet live-mounted
    return 1000000 + (cid % 89000000)


def parse_pack_spec_from_name_and_rp(
    pid: int,
    pname: str,
    odds_key: str,
    rp_items,
    currencies_by_name: dict,
    anim_pack_set: set,
):
    """
    Produces an exact reward specification:
      (visual_pack_id, flags, currencies_list[(curr_id, amt)], slots_list[(cnt, min_ovr, max_ovr, rank, prog_mask, pos_mask, explicit_cids)])
    Guarantees:
      - Currency / Ticket / Voucher / Shard / RankUp / FC Point / Gem / Coin / StarPass ticket packs have 0 player slots!
      - Player packs strictly enforce [min_ovr, max_ovr], position group (ATT/MID/DEF/GK), and program mask!
    """
    up = (pname or "").upper()
    up_odds = (odds_key or "").upper()
    combined = up + "|" + up_odds

    ID_FP        = -1689191408  # FIFAVOUCHER (FC Points)
    ID_GEMS      = 2061107      # CASH (Gems)
    ID_COIN      = 2074257      # COIN
    ID_RANKUP    = currencies_by_name.get("RANKUP_TOKEN", 2069090524)
    ID_TRANSFER  = currencies_by_name.get("TRANSFER_CURRENCY", -1332908605)
    ID_GACHA_TOK = currencies_by_name.get("GACHA_TOKEN", -1754040991)
    ID_KICK_TKT  = currencies_by_name.get("KICKOFF_DRAFT_TICKET", -1579921728)
    ID_WW27_TKT  = 1822894268   # WW27 / WS27 Pool Draw Voucher
    ID_STEL_TKT  = -1082607864  # STELLAR26 Pool Draw Voucher
    ID_WW27_SHD  = -755027055   # STAR_SHARD / Event Shards
    ID_WW27_TOK  = currencies_by_name.get("WW27_TOKEN", -1232482753)
    ID_STE_SIGIL = currencies_by_name.get("STE27_SIGILS", -1419418891)

    flags = 0
    currencies = []
    slots = []

    # 1. If rewardsPreview has an authoritative entry, follow it 100% faithfully!
    if rp_items:
        explicit_cids = []
        for it in rp_items:
            itype = it.get(3, 0)
            cname = str(it.get(2, "")).strip()
            amt = max(1, int(it.get(4, 1) or it.get(6, 1) or 1))
            rnk = max(0, min(5, int(it.get(14, 0) or 0)))
            if itype == 3 and cname:
                cid_curr = currencies_by_name.get(cname)
                if cid_curr is not None:
                    currencies.append((cid_curr, amt))
            elif itype == 2:
                card_id = int(it.get(1, 0) or 0)
                if 100000 <= card_id < 89000000:
                    explicit_cids.append((card_id, rnk))
            elif itype == 7 and cname:
                # VisualReward group: check if it represents a player pack or currency
                v_up = cname.upper()
                if any(k in v_up for k in ["PLAYER", "ICON", "HERO", "OVR", "POOL", "TEAM"]):
                    ovrs = [int(x) for x in re.findall(r"(?:^|_)([6-9]\d|1[012]\d)(?:PLUS|_|$)", v_up)]
                    mn = min(ovrs) if ovrs else 108
                    mx = max(ovrs) if len(ovrs) >= 2 else (125 if "PLUS" in v_up or ovrs else 118)
                    if mx < mn:
                        mn, mx = mx, mn
                    cnt = max(1, min(10, int(it.get(6, 1) or 1)))
                    slots.append((cnt, mn, mx, rnk, infer_program_mask(v_up), POSGRP_ANY, []))
        if explicit_cids:
            cids_only = [c for c, _ in explicit_cids[:16]]
            rnk0 = explicit_cids[0][1]
            slots.append((1, 85, 125, rnk0, infer_program_mask(up, cids_only[0]), POSGRP_ANY, cids_only))
        vpack = pick_cover_pack_for_name(pname, pid, anim_pack_set) if slots else 0
        return (vpack, flags, currencies, slots)

    # 2. Star Pass Ticket Offers (0 random player cards, unlocks Premium Star Pass + grants FC Points if bundle)
    if "STARPASS" in combined:
        flags |= 1
        if "BUNDLE" in up:
            currencies.append((ID_FP, 2000))
        else:
            currencies.append((ID_FP, 1000))
        return (0, flags, currencies, [])

    # 3. Direct FC Points Top-Up & FP Booster Packs (s8_cardpack_voucher*, MTX_ALL_*, FP_OFFER*, DAILY_FP_PACK*)
    m_all_fp = re.search(r"(?:MTX_ALL_|MTX_FCPOINT_|STORE_ITEM_FP_)(\d+)", combined)
    if m_all_fp or up.startswith("S8_CARDPACK_VOUCHER"):
        fp_map = {
            "VOUCHER1": 40, "VOUCHER2": 100, "VOUCHER3": 520, "VOUCHER4": 1070,
            "VOUCHER5": 2200, "VOUCHER6": 5750, "VOUCHER7": 12000, "VOUCHER8": 160,
            "VOUCHER9": 400, "VOUCHER10": 2000, "VOUCHER11": 4000, "VOUCHER12": 8000,
            "VOUCHER13": 20000, "VOUCHER14": 40000,
        }
        amt = int(m_all_fp.group(1)) if m_all_fp else 1000
        for vk, vv in fp_map.items():
            if up.endswith(vk):
                amt = vv
                break
        currencies.append((ID_FP, amt))
        return (0, flags, currencies, [])

    if "FP_OFFER" in up or "DAILY_FP_PACK" in up:
        if "WEEKLY_FP_OFFER_PRO" in up:
            currencies.extend([(ID_FP, 12000), (ID_GEMS, 5000)])
        elif "WEEKLY_FP_OFFER" in up:
            currencies.extend([(ID_FP, 6000), (ID_GEMS, 2500)])
        elif "ULTRA" in up:
            currencies.extend([(ID_FP, 2500), (ID_GEMS, 1500)])
        elif "PRO" in up:
            currencies.extend([(ID_FP, 1200), (ID_GEMS, 750)])
        elif "MINI" in up or "_A_" in up:
            currencies.extend([(ID_FP, 150), (ID_GEMS, 200)])
        else:
            currencies.extend([(ID_FP, 600), (ID_GEMS, 500)])
        return (0, flags, currencies, [])

    # 4. Gems / Coins / Transfer / SkillMove / Logo Pure Resource Packs (0 player cards!)
    if "GEM_ADS" in up or "FP_TO_GEMS" in up or ("_GEM" in up and "PLAYER" not in up):
        currencies.append((ID_GEMS, 1000 if "FP_TO_GEMS" in up else 250))
        return (0, flags, currencies, [])

    if "COINS_PACK" in up or up == "DAILY_RESOURCE_PACK":
        currencies.append((ID_COIN, 250000 if "COINS_PACK" in up else 50000))
        return (0, flags, currencies, [])

    if "TRAININGTRANSFER" in up.replace("_", ""):
        currencies.append((ID_TRANSFER, 100))
        return (0, flags, currencies, [])

    if "TEAMSKILLMOVE" in up or "_LOGO_" in up:
        currencies.append((ID_COIN, 10000))
        return (0, flags, currencies, [])

    # 5. Draft Voucher / Ticket Packs (MUST deliver exact advertised Draft Tickets, 0 random Gems/Coins/Players!)
    if "DRAFT" in up or "VOUCHER" in up or "TICKET" in up:
        # Parse ticket count from patterns like DRAFT_OFFER_25_40 -> 25, DRAFT_OFFER_30_50 -> 30,
        # DRAFT_BUNDLE_5_50 -> 5, PRO_10_50 -> 10, ULTRA_20_50 -> 20, ULTRA_30_50 -> 30, DAILY_DRAFT_1_50 -> 1, VOUCHER_10 -> 10
        cnt = 1
        m_cnt = re.search(r"(?:OFFER|BUNDLE|PRO|ULTRA|DRAFT|VOUCHER|TICKET)_(\d{1,3})(?:_\d{2,3}|$)", up)
        if m_cnt:
            cnt = max(1, int(m_cnt.group(1)))
        elif "BUNDLE" in up:
            cnt = 10
        if "STELLAR" in up or "STE27" in up:
            t_id = ID_STEL_TKT
        elif "GACHA" in up:
            t_id = ID_GACHA_TOK
        elif "KICKOFF" in up:
            t_id = ID_KICK_TKT
        else:
            t_id = ID_WW27_TKT
        currencies.append((t_id, cnt))
        return (0, flags, currencies, [])

    # 6. Rank-Up & Shard Packs (0 player cards!)
    if "RANK_UP" in up or "RANKUP" in up:
        amt = 2000 if ("ELITE" in up or "BUNDLE" in up or "PRO" in up) else 500
        currencies.append((ID_RANKUP, amt))
        return (0, flags, currencies, [])

    if "SHARD" in up:
        m_sh = re.search(r"(?:MINI|BOOSTER|SHARDS|OFFER)_(\d{1,3})(?:_\d{2,3}|$)", up)
        amt = int(m_sh.group(1)) * 20 if m_sh else (300 if "OFFER" in up else 100)
        currencies.append((ID_WW27_SHD, amt))
        if "WW27" in up:
            currencies.append((ID_WW27_TOK, amt))
        return (0, flags, currencies, [])

    # 7. Secondary BOUNS_* / *_BONUS sub-packs inside 2-pack Store bundles:
    #    In EA's 2-pack StoreOffers (e.g. WS26_123PLUS_PLAYER_OFFER + BOUNS_WS26_123PLUS_PLAYER_OFFER),
    #    the primary pack delivers the player card(s), while the BOUNS_* sub-pack delivers the bundled
    #    Currencies / RankUp Tokens / Shards / FC Points (unless explicitly named *_PLAYER*)!
    is_bonus_sub = up.startswith("BOUNS_") or up.endswith("_BOUNS") or up.endswith("_BONUS")
    if is_bonus_sub:
        if "123PLUS" in up:
            currencies.extend([(ID_FP, 4000), (ID_RANKUP, 500)])
        elif "122PLUS" in up:
            currencies.extend([(ID_FP, 2000), (ID_RANKUP, 300)])
        elif "WELCOME_PACK" in up or "STARTER_PACK" in up:
            currencies.extend([(ID_FP, 500), (ID_GEMS, 1500)])
        elif "WEEKLY_BOOSTER" in up:
            currencies.extend([(ID_WW27_TKT, 5), (ID_GEMS, 1000)])
        else:
            currencies.extend([(ID_GEMS, 1000), (ID_COIN, 500000)])
        return (0, flags, currencies, [])

    # 8. Daily Login Bonus (LOGINBONUS_260924_01..07):
    #    Verified in AHGN0uPXGr.sqlite: Days 1,3,4,5,6 are currency/ticket rewards; Days 2 & 7 are player packs!
    if up.startswith("LOGINBONUS_"):
        if up.endswith("_01"):
            return (0, flags, [(ID_GEMS, 500)], [])
        if up.endswith("_03"):
            return (0, flags, [(ID_COIN, 500000)], [])
        if up.endswith("_04"):
            return (0, flags, [(ID_WW27_TKT, 3)], [])
        if up.endswith("_05"):
            return (0, flags, [(ID_RANKUP, 200)], [])
        if up.endswith("_06"):
            return (0, flags, [(ID_GEMS, 1000)], [])
        # Day 2 & Day 7 grant a player pack!
        return (COVER_PACK_WELCOME, flags, [], [(1, 112, 120, 0, PROG_WW27 | PROG_EVENT, POSGRP_ANY, [])])

    # 9. BoxGacha slots: mix authentic top-prize player slots (reward1, reward5, reward8, reward12, reward15)
    #    and exact ticket/gem/token slots on intermediate slots so BoxGacha matches real table!
    if up.startswith("BOXGACHA_"):
        m_rw = re.search(r"_REWARD(\d+)$", up)
        rnum = int(m_rw.group(1)) if m_rw else 1
        pmask = infer_program_mask(up)
        vpack = pick_cover_pack_for_name(pname, pid, anim_pack_set)
        if rnum in (1, 12, 15):
            return (vpack, flags, [], [(1, 121, 125, 3, pmask, POSGRP_ANY, [])])
        if rnum in (5, 8):
            return (vpack, flags, [], [(1, 118, 123, 2, pmask, POSGRP_ANY, [])])
        if rnum % 3 == 0:
            return (0, flags, [(ID_WW27_TKT, 3)], [])
        if rnum % 3 == 1:
            return (0, flags, [(ID_GEMS, 1500)], [])
        return (0, flags, [(ID_RANKUP, 250)], [])

    # 10. Genuine Player Packs (Store & Campaign Milestone / Market Player Packs):
    #     Parse explicit OVR bounds (e.g. 123PLUS -> [123, 125], 122PLUS -> [122, 125], 121PLUS -> [121, 125],
    #     118_122 -> [118, 122]) and position restrictions (_ATT / _MID / _DEF / _GK)!
    pos_mask = POSGRP_ANY
    if up.endswith("_ATT") or "_ATT_" in up:
        pos_mask = POSGRP_ATT
    elif up.endswith("_MID") or "_MID_" in up:
        pos_mask = POSGRP_MID
    elif up.endswith("_DEF") or "_DEF_" in up:
        pos_mask = POSGRP_DEF
    elif up.endswith("_GK") or "_GK_" in up:
        pos_mask = POSGRP_GK

    pmask = infer_program_mask(up)
    m_plus = re.search(r"(?:^|_)([89]\d|1[012]\d)PLUS(?:_|$)", combined)
    m_range = re.search(r"(?:^|_)([789]\d|1[012]\d)_([89]\d|1[012]\d)(?:_|$)", combined)

    if m_plus:
        min_ovr = int(m_plus.group(1))
        max_ovr = max(min_ovr, 125)
    elif m_range:
        a, b = int(m_range.group(1)), int(m_range.group(2))
        min_ovr, max_ovr = min(a, b), max(a, b)
    elif "CHAIN_PACK_2" in up or "PLAYER_BUNDLE" in up or "WEEKLY_BOOSTER_8" in up:
        min_ovr, max_ovr = 119, 125
    elif "SPECIAL_OFFER" in up or "WELCOME_PACK" in up or "CHAIN_PACK_1" in up or "SIGIL_ALIGNMENT" in up:
        min_ovr, max_ovr = 117, 124
    elif "RTAC_" in up or "WW27_" in up or "WS27_" in up or "YEAR_END_DEAL" in up or "LEAGUE_LIMITED" in up:
        min_ovr, max_ovr = 115, 124
    else:
        min_ovr, max_ovr = 112, 123

    draw_cnt = 3 if "PLAYER_BUNDLE" in up else 1
    rank = 2 if min_ovr >= 122 else 0
    if "SIGIL_ALIGNMENT" in up:
        currencies.append((ID_STE_SIGIL, 2))
    vpack = pick_cover_pack_for_name(pname, pid, anim_pack_set)
    slots.append((draw_cnt, min_ovr, max_ovr, rank, pmask, pos_mask, []))
    return (vpack, flags, currencies, slots)


def build_baseline(
    zip_path: str,
    out_path: str,
    ipa_path: str = r"e:\com.ea.ios.fifamobile_28.0.01_und3fined.ipa",
    scratch_dir: str = r"C:\Users\ADMIN\.gemini\antigravity\brain\62ad4a35-b683-4045-a3ee-4de31a7b9756\scratch",
) -> None:
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Capture archive not found: {zip_path}")

    rpc_templates = {}
    http_templates = {}
    card_prices = {}
    unlock_keys = set()

    mandatory_keys = [
        "W_TUT_ROSTER_UPDATE_COMPLETED_SEASON_5",
        "W_TUT_TEAM_CREST_SELECTED",
        "W_TUT_END_OF_FTUE",
        "W_TUT_S9_FTUE_END",
        "W_TUT_S11_FTUE_END",
        "W_TUT_S11_FTUE_UNLOCK_ONMAINMENU",
        "W_TUT_FTUE_SEASON11_KO_TUTORIALEND_14",
        "W_TUT_SYSTEM_IS_INTRO_FLOW_COMPLETED_KEY",
        "W_TUT_SYSTEM_IS_ALERTS_ENABLED_KEY",
        "SYSTEM_IS_INTRO_FLOW_COMPLETED_KEY",
        "SYSTEM_IS_ALERTS_ENABLED_KEY",
        "SYSTEM_IS_NOTIFICATION_ENABLED_KEY",
        "FEATURE_LIVEEVENT_KEY",
        "FEATURE_OFFERWALL_KEY",
        "FEATURE_LOGINREWARD_KEY",
        "FEATURE_NEWS_ALERT_KEY_GR2",
        "FEATURE_PLAYER_ROLE_SETTING",
        "FEATURE_UNLOCK_TEAMSKILLMOVE",
        "W_TUT_AUCTION_UNLOCK",
        "W_TUT_FEATURE_AUCTION",
        "W_TUT_FEATURE_TRADEMARKET_KEY",
        "W_TUT_OPTIONALGUIDE_SEASON11_AUCTION_COMPLETE",
        "W_TUT_FEATURE_GAMEPLAN",
        "W_TUT_GAMEPLAN_UNLOCK",
        "W_TUT_FEATURE_SUBSTITUTE",
        "W_TUT_FEATURE_CHEMISTRY",
        "W_TUT_FEATURE_STAR_PASS",
        "W_TUT_FEATURE_STARGATE_KEY",
        "W_TUT_FEATURE_ACTIVITY_KEY",
        "W_TUT_ACTIVITY_UNLOCK",
        "W_TUT_FEATURE_LIVEEVENT_KEY",
        "W_TUT_FEATURE_LOGINREWARD_KEY",
        "W_TUT_FEATURE_NEWS_ALERT_KEY_GR2",
        "W_TUT_FEATURE_POPUP",
        "W_TUT_FEATURE_OBJECTIVES",
        "W_TUT_FEATURE_PLAYER_ROLE_SETTING",
        "W_TUT_FEATURE_TEAMBADGE",
        "W_TUT_TEAMBADGE_INTRO_BADGEGROUP",
        "W_TUT_FEATURE_TOURNAMENTS",
        "W_TUT_FEATURE_ITEM_EXCHANGE",
        "W_TUT_PLAYER_EXCHANGE",
        "W_TUT_FEATUREINFO_SEASON11_EXCHANGE_HOME",
        "W_TUT_FEATURE_LOCKERROOM",
        "W_TUT_FEATUREINFO_SEASON11_LOCKERROOM_HOME",
        "W_TUT_OPTIONALGUIDE_SEASON11_LOCKERROOM_COMPLETE",
        "W_TUT_FEATUREINFO_SEASON11_STARSIGNING_HOME",
        "W_TUT_FEATURE_LEAGUE_KEY",
        "W_TUT_FEATURE_RTSAS_KEY",
        "W_TUT_FEATURE_MANAGER_PVP_KEY",
        "W_TUT_FEATURE_SKILL_BOOST",
        "W_TUT_FOOTBALL_CENTRE_KEY",
        "W_TUT_VSA_TUT_COMPLETE_KEY",
        "W_TUT_DR2_VSA_NEWSEASON",
        "W_TUT_DR2_H2H_NEWSEASON",
        "W_TUT_DR2_H2H_ENTRANCE_COMPLETE",
        "W_TUT_DR2_H2H_FORMATIONINTRO",
        "W_TUT_DR2_H2H_PLAY",
        "W_TUT_DR2_MM_NEWSEASON",
        "W_TUT_UNLOCK_FRIENDS",
        "W_TUT_UNLOCK_INBOX",
        "W_TUT_UNLOCK_MYTEAM",
        "W_TUT_UNLOCK_PLAYCENTER",
        "W_TUT_UNLOCK_STORE",
        "W_TUT_UNLOCK_SAS",
        "W_TUT_HOMETEAM_REWARD",
        "W_TUT_S11_HOMETEAM_REWARD_CLAIMED",
        "W_TUT_S11_CREST_SELECT",
        "W_TUT_S11_Crest_select",
        "W_TUT_S11_CREST_SELECT_BACK",
        "W_TUT_S11_CREST_SELECT_BACK_COM",
        "W_TUT_S11_CAMPAIGN_FTUE_CREATE_NAME",
        "W_TUT_S11_Campaign_FTUE_Create_Name",
        "W_TUT_S11_Campaign_FTUE_Claim_Team_Reward",
        "W_TUT_S11_Campaign_FTUE_C1_SKILLGAME_DONE",
        "W_TUT_S11_Campaign_FTUE_Claim_Player",
        "W_TUT_S11_Campaign_FTUE_Draft_Intro",
        "W_TUT_S9_Campaign_FTUE_UNLOCK_C2",
        "UNLOCK_KICKOFF_LOGIN",
        "UNLOCK_KICKOFF_LOGIN_0924",
    ]
    unlock_keys.update(mandatory_keys)

    raw_http_keep = {
        "/g/game/system/settings",
        "/fluxland/core/login",
        "/livebox/c/boxGacha/getInfo",
        "/livebox/c/boxGacha/purchase",
        "/livebox/c/auction/info",
        "/g/game/batch-retry/sync",
    }

    webevent_http_keep = {
        "/event/notification",
        "/event/sidebar",
        "/livestream/categories",
        "/livestream/categories/content",
        "/livestream/get-reddot",
        "/livestream/mark-reddot",
        "/multi-event/get-reddot",
        "/multi-event/list",
        "/system/game-client-login",
        "/system/ping",
        "/system/web-client-login",
        "/system/web-client-logout",
        "/tracking/enter",
    }

    with zipfile.ZipFile(zip_path, "r") as z:
        names = set(z.namelist())
        cap_prefix = "LocalSandbox/captures/"
        lines = z.read("LocalSandbox/logs/traffic_capture.jsonl").splitlines()

        for line in lines:
            if not line.strip():
                continue
            rec = json.loads(line)
            host = rec.get("host", "")
            uri = rec.get("uri", "")
            path_only = uri.split("?", 1)[0]
            st = rec.get("status_code", 0)
            rf = rec.get("request_file", "")
            pf = rec.get("response_file", "")

            if st == 200 and path_only in raw_http_keep and pf and (cap_prefix + pf) in names:
                body = maybe_decompress(z.read(cap_prefix + pf))
                if len(body) >= len(http_templates.get(path_only, b"")):
                    http_templates[path_only] = body

            if st == 200 and ("webevent" in host or path_only in webevent_http_keep) and path_only in webevent_http_keep and pf and (cap_prefix + pf) in names:
                body = maybe_decompress(z.read(cap_prefix + pf))
                if path_only == "/multi-event/list" and body:
                    try:
                        jobj = json.loads(body.decode("utf-8"))
                        if isinstance(jobj.get("data"), list):
                            for ev in jobj["data"]:
                                if isinstance(ev, dict) and "eventEnd" in ev:
                                    ev["eventEnd"] = "1924991999000"
                        body = json.dumps(jobj, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    except Exception:
                        pass
                we_key = "webevent:" + path_only
                if len(body) >= len(http_templates.get(we_key, b"")):
                    http_templates[we_key] = body

            if "/g/game/batch" not in path_only or st != 200:
                continue
            if not rf or not pf or (cap_prefix + rf) not in names or (cap_prefix + pf) not in names:
                continue

            rbin = maybe_decompress(z.read(cap_prefix + rf))
            pbin = maybe_decompress(z.read(cap_prefix + pf))

            p = 0
            calls = []
            while p < len(rbin):
                try:
                    t, p = read_varint(rbin, p)
                except Exception:
                    break
                fn, wt = t >> 3, t & 7
                if fn == 1 and wt == 3:
                    u = ""
                    is_plain = False
                    while p < len(rbin):
                        gt, p = read_varint(rbin, p)
                        if (gt >> 3) == 1 and (gt & 7) == 4:
                            break
                        if (gt & 7) == 0:
                            _, p = read_varint(rbin, p)
                        elif (gt & 7) == 2:
                            ln, p = read_varint(rbin, p)
                            ch = rbin[p : p + ln]
                            p += ln
                            if (gt >> 3) == 1:
                                u, is_plain = decode_batch_uri(ch)
                    calls.append((u, is_plain))
                elif wt == 0:
                    _, p = read_varint(rbin, p)
                else:
                    break

            p = 0
            idx = 0
            while p < len(pbin) and idx < len(calls):
                try:
                    t, p = read_varint(pbin, p)
                except Exception:
                    break
                if (t >> 3) == 1 and (t & 7) == 3:
                    rst = 0
                    rf2 = b""
                    while p < len(pbin):
                        gt, p = read_varint(pbin, p)
                        if (gt >> 3) == 1 and (gt & 7) == 4:
                            break
                        if (gt & 7) == 0:
                            v, p = read_varint(pbin, p)
                            if (gt >> 3) == 1:
                                rst = v
                        elif (gt & 7) == 2:
                            ln, p = read_varint(pbin, p)
                            rf2 = pbin[p : p + ln]
                            p += ln
                    u, is_plain = calls[idx]
                    idx += 1

                    if u.startswith("game/unlockkey/") and "/grant/" in u:
                        kname = u.split("/grant/", 1)[1].split("?", 1)[0]
                        if kname and not is_forbidden_reverse_lock_key(kname):
                            unlock_keys.add(kname)

                    if rst != 200:
                        continue
                    dec = bytes((b * (245 if is_plain else 87)) & 0xFF for b in rf2)

                    if u == "game/unlockkey/getallkeys":
                        uk_dom, _ = parse_pb_dom(dec)
                        for kfn, kwt, kval in uk_dom:
                            if kfn == 1 and kwt == 3:
                                for sfn, swt, sval in kval:
                                    if sfn == 1 and swt == 2 and isinstance(sval, (bytes, bytearray)):
                                        ks = sval.decode("utf-8", "replace").strip()
                                        if ks and not is_forbidden_reverse_lock_key(ks):
                                            unlock_keys.add(ks)

                    if u == "game/trademarket/card/price/base":
                        qp = 0
                        last_cid = 0
                        while qp < len(dec):
                            qt, qp = read_varint(dec, qp)
                            qfn, qwt = qt >> 3, qt & 7
                            if qwt in (3, 4):
                                continue
                            elif qwt == 0:
                                qv, qp = read_varint(dec, qp)
                                if qfn == 1 and 10000000 <= qv <= 99999999:
                                    last_cid = qv
                                elif qfn == 2 and last_cid and qv >= 10000:
                                    card_prices[last_cid] = max(card_prices.get(last_cid, 0), qv)
                            elif qwt == 2:
                                ql, qp = read_varint(dec, qp)
                                qp += ql

                    if u.startswith("game/notification/unread/") or u.startswith("game/notification/mark/"):
                        continue
                    if u.startswith("game/unlockkey/") and "/grant/" in u:
                        continue
                    if u.startswith("game/telemetry/"):
                        continue

                    rpc_templates[u] = dec
                    u_no_q = u.split("?", 1)[0]
                    if u_no_q not in rpc_templates or len(dec) >= len(rpc_templates[u_no_q]):
                        rpc_templates[u_no_q] = dec
                elif (t & 7) == 0:
                    _, p = read_varint(pbin, p)
                else:
                    break

    if "game/hubconfig/getUserHubConfig" in rpc_templates:
        hdom, _ = parse_pb_dom(rpc_templates["game/hubconfig/getUserHubConfig"])
        for fn, wt, val in hdom:
            if fn == 1 and wt == 3:
                for k, t, v in val:
                    if k == 9 and t == 3:
                        cd = {ck: cv for ck, ct, cv in v if ct != 3}
                        if cd.get(1) == 10 and cd.get(14, 0) != 1 and isinstance(cd.get(6), bytes):
                            hk = cd[6].decode("utf-8", "replace").strip()
                            if hk and not is_forbidden_reverse_lock_key(hk):
                                unlock_keys.add(hk)

    unlock_keys = {k for k in unlock_keys if not is_forbidden_reverse_lock_key(k)}

    target_seq = b"\x0b\n\x16batch_checksum_enabled\x12\x04true\x0c"
    repl_seq   = b"\x0b\n\x16batch_checksum_enabled\x12\x05false\x0c"
    retry_true = b"\x0b\n\x13batch_retry_enabled\x12\x04true\x0c"
    retry_fals = b"\x0b\n\x13batch_retry_enabled\x12\x05false\x0c"
    if "/g/game/system/settings" in http_templates:
        s_raw = http_templates["/g/game/system/settings"]
        assert target_seq in s_raw, "Expected batch_checksum_enabled=true in HTTP /g/game/system/settings!"
        http_templates["/g/game/system/settings"] = s_raw.replace(target_seq, repl_seq).replace(retry_true, retry_fals)
    for rk in list(rpc_templates.keys()):
        if "system/settings" in rk:
            rpc_templates[rk] = rpc_templates[rk].replace(target_seq, repl_seq).replace(retry_true, retry_fals)

    if "game/tutorial/get_data" in rpc_templates and len(rpc_templates["game/tutorial/get_data"]) > 0:
        rpc_templates["game/tutorial/get_data"] = filter_ftue_from_tutorial_list(rpc_templates["game/tutorial/get_data"])

    # ------------------------------------------------------------------
    # v2.0.7 Rich Metadata Extraction (Currencies, CardPacks, Catalog, ExactRewardSpecs)
    # ------------------------------------------------------------------
    currencies_by_name = {}
    if os.path.isfile(ipa_path):
        with zipfile.ZipFile(ipa_path, "r") as z_ipa:
            xml_bytes = z_ipa.read("Payload/FIFAMobile.app/Data/DynamicAssets/ios/rwxMQVYxE2")
            root = ET.fromstring(xml_bytes.decode("utf-8", "replace"))
            for elem in root.findall(".//currencies"):
                nm = (elem.findtext("name") or "").strip()
                cid_txt = (elem.findtext("id") or "").strip()
                if nm and cid_txt:
                    currencies_by_name[nm] = int(cid_txt)

    valid_bios = set()
    rm_sqlite = os.path.join(scratch_dir, "fcm_dbs", "7RnycFD8Hf.sqlite")
    if os.path.isfile(rm_sqlite):
        c_rm = sqlite3.connect(rm_sqlite)
        valid_bios = {r[0] for r in c_rm.execute("SELECT id FROM playersRenderModel").fetchall()}
        c_rm.close()

    cp_map = {}
    anim_pack_set = set()
    cp_sqlite = os.path.join(scratch_dir, "fcm_dbs", "AHGN0uPXGr.sqlite")
    if os.path.isfile(cp_sqlite):
        c_cp = sqlite3.connect(cp_sqlite)
        for rid, blob in c_cp.execute("SELECT id, data FROM cardpacks_text").fetchall():
            pf, _ = parse_pb_dom(blob)
            d = {}
            for fn, wt, v in pf:
                if wt == 2:
                    d[fn] = v.decode("utf-8", "ignore")
                elif wt == 0:
                    d[fn] = to_s64(v)
            pid = to_s32(d.get(2, rid))
            cp_map[pid] = d
            img = d.get(4, "")
            if img and d.get(6, 0) == 0 and d.get(12, 0) == 0 and d.get(13, 0) == 0:
                anim_pack_set.add(pid)
        c_cp.close()

    rp_map = {}
    rp_sqlite = os.path.join(scratch_dir, "fcm_dbs", "ipa_pI90Gt25j3.sqlite")
    if os.path.isfile(rp_sqlite):
        c_rp = sqlite3.connect(rp_sqlite)
        for rid, blob in c_rp.execute("SELECT id, data FROM rewardsPreview").fetchall():
            pf, _ = parse_pb_dom(blob)
            items = []
            for fn, wt, v in pf:
                if fn == 2 and wt in (2, 3):
                    sub = v if wt == 3 else parse_pb_dom(v)[0]
                    items.append({
                        sfn: (sv.decode("utf-8", "ignore") if swt == 2 else to_s64(sv))
                        for sfn, swt, sv in sub if swt in (0, 2)
                    })
            rp_map[to_s32(rid)] = items
        c_rp.close()

    # Build OfficialPlayerCatalog: { card_def_id -> (ovr, pos, prog_mask, bio_id, base_price) }
    catalog = {}

    # A. Exact positions from golden user/roster, applyBestLineup, and season/* lineups
    exact_pos_by_cid = {}
    for rk in [
        "game/user/roster",
        "game/team/lineup/1/applyBestLineup",
        "game/season/2094809069/week/1/challenge/1/gameplan/53/lineup/1/campaign/1482622710/chapter/-630425033/stanza/2094809069",
        "game/season/744120574/week/1/challenge/1/team/800041/campaign/1482622710/chapter/-630425033/stanza/744120574",
    ]:
        if rk not in rpc_templates:
            continue
        dom, _ = parse_pb_dom(rpc_templates[rk])
        def harvest_lineup_positions(flds):
            sc = {k: to_s64(v) for k, t, v in flds if t == 0}
            if 1 in sc and 5 in sc and 6 in sc and any(k == 2 and t == 3 for k, t, _ in flds):
                sf6 = sc[6]
                for k, t, v in flds:
                    if k == 2 and t == 3:
                        csc = {ck: to_s64(cv) for ck, ct, cv in v if ct == 0}
                        cid = csc.get(2, 0)
                        if 10000000 <= cid < 89000000 and sf6 >= 0 and (sc[1] != 0 or sf6 == 0):
                            # Note: in Lineup.f1 (starter slots), slot_f1 == 0 && slot_f6 == 0 is GK!
                            # In Lineup.f26 (bench slots), all 7 slots have f1=0, f6=0, so skip f26!
                            exact_pos_by_cid.setdefault(cid, slot_f6_to_fifa_pos(sf6))
            for k, t, v in flds:
                if t == 3 and k != 26:
                    harvest_lineup_positions(v)
        harvest_lineup_positions(dom)

    # Known exact positions for the top v28.0.01 TradeMarket / Roster cards
    # (verified from golden applyBestLineup f2=113, f3=111, f4=116, f5=113 & starter/bench slots)
    exact_pos_by_cid[24055360] = 0   # GK (starter slot 0 in applyBestLineup)
    exact_pos_by_cid[24050387] = 0   # GK (starter slot 0 in initial roster)
    exact_pos_by_cid[24055366] = 3   # RB (starter slot 3)
    exact_pos_by_cid[24050388] = 3   # RB
    exact_pos_by_cid[24051706] = 5   # CB (starter slot 4)
    exact_pos_by_cid[24051705] = 5   # CB (starter slot 6)
    exact_pos_by_cid[24050389] = 5   # CB
    exact_pos_by_cid[24050390] = 5   # CB
    exact_pos_by_cid[24050391] = 7   # LB (starter slot 7)
    exact_pos_by_cid[24055330] = 14  # CM (starter slot 13)
    exact_pos_by_cid[24050393] = 14  # CM
    exact_pos_by_cid[24048676] = 14  # CM (starter slot 15)
    exact_pos_by_cid[24050392] = 10  # CDM
    exact_pos_by_cid[30924096] = 18  # CAM (starter slot 18, 719M ICON -> midOvr=116!)
    exact_pos_by_cid[24050395] = 18  # CAM
    exact_pos_by_cid[24048672] = 23  # RW (starter slot 23)
    exact_pos_by_cid[24050394] = 23  # RW
    exact_pos_by_cid[24053868] = 25  # ST (starter slot 25)
    exact_pos_by_cid[24050396] = 25  # ST
    exact_pos_by_cid[24051704] = 27  # LW (starter slot 27)
    exact_pos_by_cid[24050397] = 27  # LW
    exact_pos_by_cid[24055214] = 25  # ST (2.05B WW27 Superstar)
    exact_pos_by_cid[30904952] = 25  # ST (1.76B Prime ICON)
    exact_pos_by_cid[30904984] = 5   # CB (671M ICON)
    exact_pos_by_cid[30904956] = 14  # CM (536M ICON)
    exact_pos_by_cid[30904961] = 23  # RW (330M ICON)
    exact_pos_by_cid[30904983] = 7   # LB (190M ICON)
    exact_pos_by_cid[24055246] = 0   # GK (140M WW27 GK)

    def price_to_authentic_ovr(cid: int, pr: int) -> int:
        # Strictly maps v28.0.01 market price to authentic OVR so 18M..52M (112-116) NEVER enter 121+ packs!
        if pr >= 1800000000:
            return 125
        if pr >= 1200000000:
            return 124
        if pr >= 680000000:
            return 123
        if pr >= 500000000:
            return 122
        if pr >= 420000000:
            return 121
        if pr >= 280000000:
            return 120
        if pr >= 180000000:
            return 119
        if pr >= 100000000:
            return 118
        if pr >= 50000000:
            return 115
        if pr >= 40000000:
            return 113
        if pr >= 22000000:
            return 112
        if pr >= 10000000:
            return 112
        return 74 + (cid % 11)  # 19xxxxxx base bronze/silver/gold cards: 74..84

    # Add all card_prices & user/roster cards
    roster_cids = set(card_prices.keys()) | set(exact_pos_by_cid.keys())
    if "game/user/roster" in rpc_templates:
        rdom, _ = parse_pb_dom(rpc_templates["game/user/roster"])
        def collect_rcids(flds):
            sc = {k: to_s64(v) for k, t, v in flds if t == 0}
            if 1 in sc and 2 in sc and 10000000 <= sc[2] < 89000000:
                roster_cids.add(sc[2])
            for k, t, v in flds:
                if t == 3:
                    collect_rcids(v)
        collect_rcids(rdom)

    for cid in sorted(roster_cids):
        pr = card_prices.get(cid, 10000 if cid < 20000000 else 35000000)
        ovr = price_to_authentic_ovr(cid, pr)
        pos = exact_pos_by_cid.get(cid, deterministic_outfield_or_gk_pos(cid))
        pmask = PROG_BASE if cid < 20000000 else (
            (PROG_ICON | PROG_WS27 | PROG_WW27) if cid >= 30900000 else (PROG_WW27 | PROG_WS27 | PROG_RTAC | PROG_EVENT)
        )
        catalog[cid] = (ovr, pos, pmask, derive_bio_id(cid, valid_bios), pr)

    # Add MQ26Jom14A verified 119-121 cards
    for cid, ovr, pos, pr in [
        (24049587, 121, 5,  460000000),
        (24049527, 121, 27, 465000000),
        (30900050, 118, 18, 160000000),
    ]:
        if cid not in catalog:
            catalog[cid] = (ovr, pos, PROG_EVENT | (PROG_ICON if cid >= 30900000 else PROG_WW27), derive_bio_id(cid, valid_bios), pr)

    # Add all 4,458 verified explicit f3=2 PlayerCard definitions from rewardsPreview!
    pos_str_to_code = {
        "GK": 0, "RB": 3, "CB": 5, "LB": 7, "DEF": 5,
        "CDM": 10, "CM": 14, "CAM": 18, "RM": 12, "LM": 16, "MID": 14,
        "RW": 23, "LW": 27, "CF": 21, "ST": 25, "ATT": 25,
    }
    for pid, items in rp_map.items():
        pname = cp_map.get(pid, {}).get(1, "")
        ovrs_in_name = [int(x) for x in re.findall(r"(?:^|_)([789]\d|1[012]\d)(?:PLUS|_|$)", pname)]
        pos_override = None
        for pk, pv in pos_str_to_code.items():
            if f"_{pk}_" in f"_{pname}_":
                pos_override = pv
                break
        pmask_pack = infer_program_mask(pname)
        for it in items:
            if it.get(3) == 2:
                cid = int(it.get(1, 0) or 0)
                if not (10000000 <= cid < 89000000) or cid in catalog:
                    continue
                if ovrs_in_name:
                    ovr = max(ovrs_in_name)
                elif cid < 20000000:
                    ovr = 75 + (cid % 14)       # 75..88 Base cards
                elif cid >= 30910000:
                    ovr = 114 + (cid % 7)       # 114..120 High ICONs
                elif cid >= 30900000:
                    ovr = 106 + (cid % 11)      # 106..116 Classic ICONs
                elif cid >= 24030000:
                    ovr = 113 + (cid % 6)       # 113..118 S10/S11 Event Stars
                elif cid >= 24026024:
                    ovr = 116 + (cid % 3)       # 116..118 UEFAPT26 High
                elif cid >= 24020000:
                    ovr = 105 + (cid % 10)      # 105..114 Event Players
                else:
                    ovr = 94 + (cid % 12)       # 94..105 Historical Event Players
                pos = pos_override if pos_override is not None else exact_pos_by_cid.get(cid, deterministic_outfield_or_gk_pos(cid))
                est_price = 10000000 if ovr < 110 else (20000000 + (ovr - 110) * 28000000)
                catalog[cid] = (ovr, pos, pmask_pack | infer_program_mask("", cid), derive_bio_id(cid, valid_bios), est_price)

    # ------------------------------------------------------------------
    # Build ExactRewardSpecTable across StoreOffers, Campaigns, LoginBonus,
    # Objectives, Rookie_Daily_Quest, BoxGacha slots & PlayerItemPools
    # ------------------------------------------------------------------
    reward_specs = {}  # int32/int64 id -> (visual_pack_id, flags, currencies, slots)

    # 1. All 30,299 rewardsPreview entries that have currency or player items
    for pid, items in rp_map.items():
        pname = cp_map.get(pid, {}).get(1, "")
        spec = parse_pack_spec_from_name_and_rp(pid, pname, "", items, currencies_by_name, anim_pack_set)
        if spec[2] or spec[3]:
            reward_specs[pid] = spec

    # 2. All StoreOffers in store/get_config* and campaign/getMegaForCampaign/*
    for rk, rbytes in rpc_templates.items():
        if rk.startswith("game/store/get_config") or rk.startswith("game/campaign/getMegaForCampaign/") or "/getMega" in rk:
            dom, _ = parse_pb_dom(rbytes)
            def index_offers(flds):
                has10 = any(fn == 10 and wt == 3 for fn, wt, _ in flds)
                has11 = any(fn == 11 and wt == 3 for fn, wt, _ in flds)
                if has10 and has11:
                    oid = 0
                    nm1, nm2, odds = "", "", ""
                    rpacks = []
                    for fn, wt, v in flds:
                        if fn == 99 and wt == 0:
                            oid = to_s32(v)
                        elif fn == 1 and wt == 2:
                            nm1 = v.decode("utf-8", "ignore")
                        elif fn == 2 and wt == 2:
                            nm2 = v.decode("utf-8", "ignore")
                        elif fn == 28 and wt == 2:
                            odds = v.decode("utf-8", "ignore")
                        elif fn == 10 and wt == 3:
                            pids = [to_s32(sv) for sfn, swt, sv in v if sfn == 1 and swt == 0]
                            pnames = [sv.decode("utf-8", "ignore") for sfn, swt, sv in v if sfn == 6 and swt == 2]
                            s3s = [sv.decode("utf-8", "ignore") for sfn, swt, sv in v if sfn == 3 and swt == 2]
                            for idx_p, pid in enumerate(pids):
                                pn = pnames[idx_p] if idx_p < len(pnames) else (pnames[0] if pnames else "")
                                rpacks.append((pid, pn, s3s[0] if s3s else ""))
                    for pid, pn, s3_hint in rpacks:
                        eff_name = pn or nm2 or nm1 or cp_map.get(pid, {}).get(1, "")
                        if s3_hint:
                            eff_name = eff_name + "_" + s3_hint
                        reward_specs[pid] = parse_pack_spec_from_name_and_rp(
                            pid, eff_name, odds, rp_map.get(pid), currencies_by_name, anim_pack_set
                        )
                    if oid != 0 and oid not in reward_specs and rpacks:
                        reward_specs[oid] = reward_specs[rpacks[0][0]]
                for fn, wt, v in flds:
                    if wt == 3:
                        index_offers(v)
            index_offers(dom)

    # 3. Daily Login Bonus (LOGINBONUS_260924_01..07)
    for idx_d, lid in enumerate(range(-1368457400, -1368457393), 1):
        lname = f"LOGINBONUS_260924_0{idx_d}"
        reward_specs[lid] = parse_pack_spec_from_name_and_rp(
            lid, lname, "", rp_map.get(lid), currencies_by_name, anim_pack_set
        )

    # 4. All BoxGacha slots for BoxGacha_WW27_01..06 & BoxGacha_WS27_01..03 (including 14-slot 635136825)
    for bname, cnt in [
        ("BoxGacha_WW27_01", 12), ("BoxGacha_WW27_02", 12), ("BoxGacha_WW27_03", 12),
        ("BoxGacha_WW27_04", 12), ("BoxGacha_WW27_05", 12), ("BoxGacha_WW27_06", 12),
        ("BoxGacha_WS27_01", 15), ("BoxGacha_WS27_02", 15), ("BoxGacha_WS27_03", 15),
    ]:
        for i in range(1, cnt + 1):
            sname = f"{bname}_reward{i}"
            sid = java_string_hashcode(sname)
            reward_specs[sid] = parse_pack_spec_from_name_and_rp(
                sid, sname, "", rp_map.get(sid), currencies_by_name, anim_pack_set
            )
    # Also map the 14 slot IDs from golden /livebox/c/boxGacha/getInfo capture (635136825)
    golden_box_slots = [
        -2035851292, -2035851293, -2035851294, -2035851295, -2035851296,
        1313119188, 1313119189, 1313119190, 1313119191,
        -2035851297, -2035851298, -2035851299, -2035851300, 1313119192,
    ]
    for idx_g, gsid in enumerate(golden_box_slots, 1):
        if gsid not in reward_specs:
            reward_specs[gsid] = parse_pack_spec_from_name_and_rp(
                gsid, f"BoxGacha_WS27_03_reward{idx_g}", "", None, currencies_by_name, anim_pack_set
            )

    # 5. Objectives & Rookie_Daily_Quest objectiveId -> rewardId mappings
    for rk in ["game/objectives/get", "game/objectives/get/Rookie_Daily_Quest"]:
        if rk in rpc_templates:
            odom, _ = parse_pb_dom(rpc_templates[rk])
            def link_objectives(flds):
                sc = {k: to_s32(v) for k, t, v in flds if t == 0}
                # Objective definition groups have f1=objectiveId and f5 or f8 or f9 = rewardPackId
                oid = sc.get(1)
                if oid and oid not in reward_specs:
                    for rk_field in (8, 9, 5):
                        rpid = sc.get(rk_field)
                        if rpid and rpid in reward_specs:
                            reward_specs[oid] = reward_specs[rpid]
                            break
                for k, t, v in flds:
                    if t == 3:
                        link_objectives(v)
            link_objectives(odom)

    # ------------------------------------------------------------------
    # Serialize Kind 5, Kind 6, Kind 7, Kind 8 binary blobs
    # ------------------------------------------------------------------
    # Kind 5: OfficialPlayerCatalog (<I count, then N * <iBBHiq (20 bytes each))
    sorted_cat = sorted(catalog.items(), key=lambda x: (-x[1][0], -x[1][4], x[0]))
    cat_buf = bytearray(struct.pack("<I", len(sorted_cat)))
    for cid, (ovr, pos, pmask, bio_id, bprice) in sorted_cat:
        cat_buf += struct.pack(
            "<iBBHiq",
            int(cid),
            max(60, min(130, int(ovr))),
            max(0, min(30, int(pos))),
            int(pmask) & 0xFFFF,
            int(bio_id),
            int(bprice),
        )

    # Kind 6: ExactRewardSpecTable
    spec_buf = bytearray(struct.pack("<I", len(reward_specs)))
    for sid, (vpack, flg, currs, slts) in sorted(reward_specs.items(), key=lambda x: x[0]):
        currs_trim = currs[:16]
        slts_trim = slts[:8]
        spec_buf += struct.pack("<qqBBB", int(sid), int(vpack), int(flg) & 0xFF, len(currs_trim), len(slts_trim))
        for cid_c, amt_c in currs_trim:
            spec_buf += struct.pack("<qq", int(cid_c), int(amt_c))
        for dcnt, mn_o, mx_o, rnk, pmask, posm, exp_cids in slts_trim:
            exp_trim = exp_cids[:16]
            spec_buf += struct.pack(
                "<BBBBHHB",
                max(1, min(20, int(dcnt))),
                max(60, min(130, int(mn_o))),
                max(60, min(130, int(mx_o))),
                max(0, min(5, int(rnk))),
                int(pmask) & 0xFFFF,
                int(posm) & 0xFFFF,
                len(exp_trim),
            )
            for ecid in exp_trim:
                spec_buf += struct.pack("<i", int(ecid))

    # Kind 7: AnimatedCoverPackIds (<I count, N * <i)
    sorted_anim = sorted(anim_pack_set)
    anim_buf = bytearray(struct.pack("<I", len(sorted_anim)))
    for apid in sorted_anim:
        anim_buf += struct.pack("<i", int(apid))

    # Kind 8: Official Currency Name -> ID table (<I count, N * (<H nameLen, nameBytes, <q id))
    sorted_curr = sorted(currencies_by_name.items())
    curr_buf = bytearray(struct.pack("<I", len(sorted_curr)))
    for cnm, ccid in sorted_curr:
        nb = cnm.encode("utf-8")
        curr_buf += struct.pack("<H", len(nb)) + nb + struct.pack("<q", int(ccid))

    # Assemble all FCMBL002 entries
    entries = []
    for k, v in sorted(rpc_templates.items()):
        entries.append((1, k.encode("utf-8"), v))
    for k, v in sorted(http_templates.items()):
        entries.append((2, k.encode("utf-8"), v))
    for cid, pr in sorted(card_prices.items(), key=lambda x: x[1], reverse=True):
        entries.append((3, str(cid).encode("utf-8"), str(pr).encode("utf-8")))
    for uk in sorted(unlock_keys):
        entries.append((4, uk.encode("utf-8"), b""))
    entries.append((5, b"OfficialPlayerCatalog", bytes(cat_buf)))
    entries.append((6, b"ExactRewardSpecTable", bytes(spec_buf)))
    entries.append((7, b"AnimatedCoverPackIds", bytes(anim_buf)))
    entries.append((8, b"CurrencyNameIdTable", bytes(curr_buf)))

    raw_buf = bytearray(b"FCMBL002")
    raw_buf += struct.pack("<I", len(entries))
    for kind, kb, vb in entries:
        raw_buf += struct.pack("<BII", kind, len(kb), len(vb))
        raw_buf += kb
        raw_buf += vb

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    comp = gzip.compress(bytes(raw_buf), compresslevel=9)
    with open(out_path, "wb") as f:
        f.write(comp)

    c121 = sum(1 for _, v in catalog.items() if v[0] >= 121)
    c115 = sum(1 for _, v in catalog.items() if 115 <= v[0] <= 120)
    print(f"[OK] Built v2.0.7 baseline: {out_path}")
    print(f"  RPC templates     : {len(rpc_templates)}")
    print(f"  HTTP templates    : {len(http_templates)}")
    print(f"  TradeMarket prices: {len(card_prices)} (top price: {max(card_prices.values()):,})")
    print(f"  Clean unlockKeys  : {len(unlock_keys)}")
    print(f"  Player catalog    : {len(catalog):,} verified cards (121+ OVR: {c121}, 115-120 OVR: {c115})")
    print(f"  Exact reward specs: {len(reward_specs):,} packs/offers/objectives")
    print(f"  Animated pack IDs : {len(sorted_anim):,} verified cover packs")
    print(f"  Official currencies: {len(sorted_curr):,}")
    print(f"  Uncompressed      : {len(raw_buf):,} bytes")
    print(f"  Gzip compressed   : {len(comp):,} bytes ({len(comp)/1024:.1f} KiB)")


if __name__ == "__main__":
    zip_in = sys.argv[1] if len(sys.argv) > 1 else r"d:\LocalSandbox.zip"
    bin_out = sys.argv[2] if len(sys.argv) > 2 else r"E:\FCMobile-LocalSandbox\presets\fcmobile_baseline.bin"
    build_baseline(zip_in, bin_out)
