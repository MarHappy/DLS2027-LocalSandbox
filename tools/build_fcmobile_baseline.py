#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
build_fcmobile_baseline.py
Extracts verified golden Protobuf & HTTP responses, verified high-value cardDefIds,
and clean W_TUT_* / UNLOCK_* feature keys from real iPhone capture archive (LocalSandbox.zip)
into a compact gzip-compressed binary bundle: presets/fcmobile_baseline.bin (magic "FCMBL002").
"""

import gzip
import json
import os
import struct
import sys
import zipfile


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


def extract_clean_protobuf_unlock_strings(buf: bytes, out_keys: set):
    """Walks Protobuf wire format recursively so length-delimited strings never include trailing tag bytes."""
    pos = 0
    n = len(buf)
    while pos < n:
        try:
            tag, pos = read_varint(buf, pos)
        except Exception:
            break
        fn, wt = tag >> 3, tag & 7
        if fn == 0:
            break
        if wt == 0:
            try:
                _, pos = read_varint(buf, pos)
            except Exception:
                break
        elif wt == 1:
            if pos + 8 > n:
                break
            pos += 8
        elif wt == 5:
            if pos + 4 > n:
                break
            pos += 4
        elif wt == 2:
            try:
                ln, pos = read_varint(buf, pos)
            except Exception:
                break
            if pos + ln > n:
                break
            chunk = buf[pos : pos + ln]
            pos += ln
            if 5 <= ln <= 96:
                try:
                    s = chunk.decode("ascii")
                    if (s.startswith("W_TUT_") or s.startswith("UNLOCK_")) and all(
                        ("A" <= c <= "Z") or ("a" <= c <= "z") or ("0" <= c <= "9") or c == "_" for c in s
                    ):
                        out_keys.add(s)
                        continue
                except Exception:
                    pass
        elif wt == 3:
            # Enter group; tags inside are parsed naturally until END_GROUP (wt == 4)
            continue
        elif wt == 4:
            continue
        else:
            break


def build_baseline(zip_path: str, out_path: str) -> None:
    if not os.path.isfile(zip_path):
        raise FileNotFoundError(f"Capture archive not found: {zip_path}")

    rpc_templates = {}   # canonical_rpc_uri -> plaintext_protobuf_bytes
    http_templates = {}  # http_path -> raw_body_bytes
    card_prices = {}     # cardDefId (int) -> price (int)
    unlock_keys = set()

    # Core mandatory feature & mode unlock keys (guaranteed even if not encountered in one session)
    mandatory_keys = [
        "W_TUT_ROSTER_UPDATE_COMPLETED_SEASON_5",
        "W_TUT_TEAM_CREST_SELECTED",
        "W_TUT_END_OF_FTUE",
        "W_TUT_S9_FTUE_END",
        "W_TUT_S11_FTUE_END",
        "W_TUT_S11_FTUE_UNLOCK_ONMAINMENU",
        "W_TUT_FTUE_SEASON11_KO_TUTORIALEND_14",
        "W_TUT_SYSTEM_IS_INTRO_FLOW_COMPLETED_KEY",
        "W_TUT_AUCTION_UNLOCK",
        "W_TUT_FEATURE_AUCTION",
        "W_TUT_FEATURE_TRADEMARKET_KEY",
        "W_TUT_OPTIONALGUIDE_SEASON11_AUCTION_COMPLETE",
        "W_TUT_FEATURE_GAMEPLAN",
        "W_TUT_GAMEPLAN_UNLOCK",
        "W_TUT_FEATURE_SUBSTITUTE",
        "W_TUT_FEATURE_STAR_PASS",
        "W_TUT_FEATURE_STARGATE_KEY",
        "W_TUT_FEATURE_ACTIVITY_KEY",
        "W_TUT_ACTIVITY_UNLOCK",
        "W_TUT_FEATURE_LIVEEVENT_KEY",
        "W_TUT_FEATURE_LOGINREWARD_KEY",
        "W_TUT_FEATURE_OBJECTIVES",
        "W_TUT_FEATURE_PLAYER_ROLE_SETTING",
        "W_TUT_FEATURE_TEAMBADGE",
        "W_TUT_FEATURE_ITEM_EXCHANGE",
        "W_TUT_PLAYER_EXCHANGE",
        "W_TUT_FEATUREINFO_SEASON11_EXCHANGE_HOME",
        "W_TUT_FEATURE_LOCKERROOM",
        "W_TUT_FEATUREINFO_SEASON11_LOCKERROOM_HOME",
        "W_TUT_OPTIONALGUIDE_SEASON11_LOCKERROOM_COMPLETE",
        "W_TUT_FEATUREINFO_SEASON11_STARSIGNING_HOME",
        "W_TUT_FEATURE_LEAGUE_KEY",
        "W_TUT_FEATURE_MANAGER_PVP_KEY",
        "W_TUT_FEATURE_SKILL_BOOST",
        "W_TUT_FOOTBALL_CENTRE_KEY",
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

    with zipfile.ZipFile(zip_path, "r") as z:
        names = set(z.namelist())
        cap_prefix = "LocalSandbox/captures/"
        lines = z.read("LocalSandbox/logs/traffic_capture.jsonl").splitlines()

        for line in lines:
            rec = json.loads(line)
            host = rec.get("host", "")
            uri = rec.get("uri", "")
            path_only = uri.split("?", 1)[0]
            st = rec.get("status_code", 0)
            rf = rec.get("request_file", "")
            pf = rec.get("response_file", "")

            if st == 200 and path_only in raw_http_keep and pf and (cap_prefix + pf) in names:
                body = z.read(cap_prefix + pf)
                if len(body) >= len(http_templates.get(path_only, b"")):
                    http_templates[path_only] = body

            if "/g/game/batch" not in path_only or st != 200:
                continue
            if not rf or not pf or (cap_prefix + rf) not in names or (cap_prefix + pf) not in names:
                continue

            rbin = z.read(cap_prefix + rf)
            pbin = z.read(cap_prefix + pf)

            # Parse batch request calls
            p = 0
            calls = []
            while p < len(rbin):
                t, p = read_varint(rbin, p)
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
                t, p = read_varint(pbin, p)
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
                        if kname:
                            unlock_keys.add(kname)

                    if rst != 200:
                        continue
                    dec = bytes((b * (245 if is_plain else 87)) & 0xFF for b in rf2)
                    extract_clean_protobuf_unlock_strings(dec, unlock_keys)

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

                    # Skip transient per-cursor notification polling & empty mark/grant spam
                    if u.startswith("game/notification/unread/") or u.startswith("game/notification/mark/"):
                        continue
                    if u.startswith("game/unlockkey/") and "/grant/" in u:
                        continue
                    if u.startswith("game/telemetry/"):
                        continue

                    # Keep latest/richest response for each route (and also store path-without-query alias!)
                    rpc_templates[u] = dec
                    u_no_q = u.split("?", 1)[0]
                    if u_no_q not in rpc_templates or len(dec) >= len(rpc_templates[u_no_q]):
                        rpc_templates[u_no_q] = dec
                elif (t & 7) == 0:
                    _, p = read_varint(pbin, p)
                else:
                    break

    # Patch both HTTP /g/game/system/settings and batch RPC game/system/settings so batch_checksum_enabled is "false"
    target_seq = b"\x0b\n\x16batch_checksum_enabled\x12\x04true\x0c"
    repl_seq   = b"\x0b\n\x16batch_checksum_enabled\x12\x05false\x0c"
    if "/g/game/system/settings" in http_templates:
        s_raw = http_templates["/g/game/system/settings"]
        assert target_seq in s_raw, "Expected batch_checksum_enabled=true in HTTP /g/game/system/settings!"
        http_templates["/g/game/system/settings"] = s_raw.replace(target_seq, repl_seq)
    for rk in list(rpc_templates.keys()):
        if "system/settings" in rk and target_seq in rpc_templates[rk]:
            rpc_templates[rk] = rpc_templates[rk].replace(target_seq, repl_seq)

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
