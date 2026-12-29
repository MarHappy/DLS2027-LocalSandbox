#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_fcmobile_baseline.py
Extracts verified golden Protobuf & HTTP responses (including gzip-compressed batches),
verified high-value cardDefIds, and complete clean W_TUT_* / FEATURE_* / SYSTEM_* / UNLOCK_*
feature & tutorial-completion keys from real iPhone capture archive (LocalSandbox.zip)
into presets/fcmobile_baseline.bin (magic "FCMBL002").
"""

import gzip
import json
import os
import struct
import sys
import zipfile
import zlib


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
    # Never grant reverse lock keys (such as S8_FTUE_OBJECTIVE_Achievements_LOCK / DailyQuest_LOCK)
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


def filter_ftue_from_tutorial_list(raw_tut_data: bytes) -> bytes:
    """Keeps a valid non-empty TutorialList while stripping mandatory 'ftue' group tutorials."""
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
            v, pos = read_varint(buf, pos)
            out.append((fn, 0, v))
        elif wt == 1:
            out.append((fn, 1, buf[pos : pos + 8]))
            pos += 8
        elif wt == 5:
            out.append((fn, 5, buf[pos : pos + 4]))
            pos += 4
        elif wt == 2:
            ln, pos = read_varint(buf, pos)
            out.append((fn, 2, buf[pos : pos + ln]))
            pos += ln
        elif wt == 3:
            sub, pos = parse_pb_dom(buf, pos, fn)
            out.append((fn, 3, sub))
        else:
            break
    return out, pos


def build_baseline(zip_path: str, out_path: str) -> None:
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Capture archive not found: {zip_path}")

    rpc_templates = {}   # canonical_rpc_uri -> plaintext_protobuf_bytes
    http_templates = {}  # http_path -> raw_body_bytes
    card_prices = {}     # cardDefId (int) -> price (int)
    unlock_keys = set()

    # Complete verified feature, HubConfig, and FTUE-skip keys (both W_TUT_*, FEATURE_*, SYSTEM_*, UNLOCK_*)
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

            # Parse batch request calls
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

            # Parse batch responses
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

                    # Extract verified UnlockKey.f1 names ONLY from genuine game/unlockkey/getallkeys responses
                    if u == "game/unlockkey/getallkeys":
                        uk_dom, _ = parse_pb_dom(dec)
                        for kfn, kwt, kval in uk_dom:
                            if kfn == 1 and kwt == 3:
                                for sfn, swt, sval in kval:
                                    if sfn == 1 and swt == 2 and isinstance(sval, (bytes, bytearray)):
                                        ks = sval.decode("utf-8", "replace").strip()
                                        if ks and not is_forbidden_reverse_lock_key(ks):
                                            unlock_keys.add(ks)

                    # Extract verified cardDefIds and market prices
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

    # Extract ALL positive CondType 10 keys from game/hubconfig/getUserHubConfig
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

    # Final safety sweep: guarantee zero reverse *_LOCK keys
    unlock_keys = {k for k in unlock_keys if not is_forbidden_reverse_lock_key(k)}

    # Patch both HTTP /g/game/system/settings and batch RPC game/system/settings so batch_checksum_enabled & batch_retry_enabled are "false"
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

    # Keep a valid non-empty TutorialList in game/tutorial/get_data with only mandatory 'ftue' items filtered out!
    if "game/tutorial/get_data" in rpc_templates and len(rpc_templates["game/tutorial/get_data"]) > 0:
        rpc_templates["game/tutorial/get_data"] = filter_ftue_from_tutorial_list(rpc_templates["game/tutorial/get_data"])

    # Assemble binary entries
    entries = []
    for k, v in sorted(rpc_templates.items()):
        entries.append((1, k.encode("utf-8"), v))
    for k, v in sorted(http_templates.items()):
        entries.append((2, k.encode("utf-8"), v))
    for cid, pr in sorted(card_prices.items(), key=lambda x: x[1], reverse=True):
        entries.append((3, str(cid).encode("utf-8"), str(pr).encode("utf-8")))
    for uk in sorted(unlock_keys):
        entries.append((4, uk.encode("utf-8"), b""))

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

    print(f"[OK] Built baseline: {out_path}")
    print(f"  RPC templates   : {len(rpc_templates)}")
    print(f"  HTTP templates  : {len(http_templates)}")
    print(f"  Verified cards  : {len(card_prices)} (top price: {max(card_prices.values()):,})")
    print(f"  Clean unlockKeys: {len(unlock_keys)}")
    print(f"  Uncompressed    : {len(raw_buf):,} bytes")
    print(f"  Gzip compressed : {len(comp):,} bytes ({len(comp)/1024:.1f} KiB)")


if __name__ == "__main__":
    zip_in = sys.argv[1] if len(sys.argv) > 1 else r"d:\LocalSandbox.zip"
    bin_out = sys.argv[2] if len(sys.argv) > 2 else r"E:\FCMobile-LocalSandbox\presets\fcmobile_baseline.bin"
    build_baseline(zip_in, bin_out)
