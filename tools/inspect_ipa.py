#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DLS2027-LocalSandbox Windows Static .ipa Inspector & Config Generator
---------------------------------------------------------------------
Extracts Info.plist metadata, parses 64-bit / Universal Mach-O headers,
enumerates LC_LOAD_DYLIB & LC_RPATH entries, scans binary sections for
HTTPS server domains and REST API route strings, and generates a tailored
sandbox_config.json for in-process iOS loopback interception.
"""

from __future__ import annotations

import argparse
import datetime
import io
import json
import os
import plistlib
import re
import struct
import sys
import tempfile
import uuid
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Mach-O Constants
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_TYPE_ARM64 = 0x0100000C
CPU_TYPE_X86_64 = 0x01000007

LC_SEGMENT_64 = 0x19
LC_UUID = 0x1B
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LAZY_LOAD_DYLIB = 0x20
LC_ID_DYLIB = 0x0D
LC_RPATH = 0x8000001C

DYLIB_COMMANDS = {
    LC_LOAD_DYLIB: "LC_LOAD_DYLIB",
    LC_LOAD_WEAK_DYLIB: "LC_LOAD_WEAK_DYLIB",
    LC_REEXPORT_DYLIB: "LC_REEXPORT_DYLIB",
    LC_LAZY_LOAD_DYLIB: "LC_LAZY_LOAD_DYLIB",
}

NOISE_DOMAIN_SUFFIXES = (
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "cdn-apple.com",
    "digicert.com",
    "symantec.com",
    "verisign.com",
    "entrust.net",
    "globalsign.com",
    "sectigo.com",
    "letsencrypt.org",
    "w3.org",
    "xmlsoap.org",
    "purl.org",
    "llvm.org",
    "clang.llvm.org",
    "github.com",
    "googleapis.com",
    "gstatic.com",
)

FILE_EXT_FALSE_POSITIVES = {
    "png", "jpg", "jpeg", "webp", "ktx", "pvr", "astc", "gif", "svg",
    "ogg", "wav", "mp3", "m4a", "aac", "caf", "mp4", "mov",
    "plist", "nib", "storyboardc", "car", "metallib", "frag", "vert", "glsl",
    "json", "xml", "txt", "csv", "dat", "bin", "pak", "obb", "bundle", " app",
    "dylib", "framework", "so", "a", "o", "c", "cc", "cpp", "cxx", "h", "hpp", "m", "mm",
}

VALID_TLDS = {
    "com", "net", "org", "io", "gg", "co", "uk", "de", "fr", "es", "it", "nl",
    "eu", "us", "ca", "au", "jp", "kr", "sg", "hk", "cn", "dev", "app", "game",
    "games", "cloud", "live", "online", "internal", "local", "qa", "test", "tech",
}

URL_REGEX = re.compile(
    rb"(https?|wss?)://([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+)(?::(\d{2,5}))?(/[a-zA-Z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?"
)

BARE_HOST_REGEX = re.compile(
    rb"\b((?:api|gate|gateway|auth|login|live|match|game|cdn|cfg|config|telemetry|events|prod|staging|qa|dev|dls[0-9]*)"
    rb"(?:-[a-zA-Z0-9]+)*\.(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,12})\b"
)

API_ROUTE_REGEX = re.compile(
    rb"(?<![a-zA-Z0-9._-])(/(?:api|v[0-9]{1,4}|auth|boot|session|handshake|user|player|profile|"
    rb"squad|transfer|market|scout|coach|coaching|train|facility|stadium|club|career|season|"
    rb"league|cup|match|multiplayer|live|pvp|config|shop|store|wallet|item)"
    rb"(?:/[a-zA-Z0-9._~{}:%-]+){1,8})"
)

SYSTEM_PATH_PREFIXES = (
    "/System/",
    "/Library/",
    "/usr/",
    "/bin/",
    "/sbin/",
    "/var/",
    "/private/",
    "/dev/",
    "/etc/",
    "/Users/",
    "/Applications/",
    "/Xcode",
)


def format_macho_version(packed: int) -> str:
    major = (packed >> 16) & 0xFFFF
    minor = (packed >> 8) & 0xFF
    patch = packed & 0xFF
    return f"{major}.{minor}.{patch}"


def cpu_arch_name(cputype: int, cpusubtype: int) -> str:
    sub = cpusubtype & 0x00FFFFFF
    if cputype == CPU_TYPE_ARM64:
        return "arm64e" if sub == 2 else "arm64"
    if cputype == CPU_TYPE_X86_64:
        return "x86_64"
    return f"cpu_0x{cputype:x}_sub_0x{sub:x}"


def extract_MachO_slices(blob: bytes) -> List[Tuple[int, int]]:
    """Returns list of (offset, size) for each 64-bit Mach-O slice inside blob."""
    if len(blob) < 32:
        return []
    magic_be = struct.unpack_from(">I", blob, 0)[0]
    magic_le = struct.unpack_from("<I", blob, 0)[0]

    if magic_le == MH_MAGIC_64:
        return [(0, len(blob))]
    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        endian = ">" if magic_be == FAT_MAGIC else "<"
        nfat = struct.unpack_from(f"{endian}I", blob, 4)[0]
        slices: List[Tuple[int, int]] = []
        off = 8
        for _ in range(min(nfat, 16)):
            if off + 20 > len(blob):
                break
            _cputype, _cpusub, s_offset, s_size, _align = struct.unpack_from(f"{endian}iiIII", blob, off)
            if s_offset + s_size <= len(blob):
                slices.append((s_offset, s_size))
            off += 20
        return slices
    if magic_be in (FAT_MAGIC_64, FAT_CIGAM_64):
        endian = ">" if magic_be == FAT_MAGIC_64 else "<"
        nfat = struct.unpack_from(f"{endian}I", blob, 4)[0]
        slices = []
        off = 8
        for _ in range(min(nfat, 16)):
            if off + 32 > len(blob):
                break
            _cputype, _cpusub, s_offset, s_size, _align, _res = struct.unpack_from(f"{endian}iiQQII", blob, off)
            if s_offset + s_size <= len(blob):
                slices.append((int(s_offset), int(s_size)))
            off += 32
        return slices
    return []


def parse_macho_64_slice(blob: bytes, slice_offset: int, slice_size: int) -> Dict[str, Any]:
    end_limit = min(len(blob), slice_offset + slice_size)
    if slice_offset + 32 > end_limit:
        return {}

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, _reserved = struct.unpack_from(
        "<IIIIIIII", blob, slice_offset
    )
    if magic != MH_MAGIC_64:
        return {}

    arch = cpu_arch_name(cputype, cpusubtype)
    uuid_str: Optional[str] = None
    dylibs: List[Dict[str, str]] = []
    rpaths: List[str] = []
    segments: List[Dict[str, Any]] = []

    cmd_cursor = slice_offset + 32
    cmd_end = min(end_limit, cmd_cursor + sizeofcmds)

    for _ in range(ncmds):
        if cmd_cursor + 8 > cmd_end:
            break
        cmd, cmdsize = struct.unpack_from("<II", blob, cmd_cursor)
        if cmdsize < 8 or cmd_cursor + cmdsize > cmd_end:
            break

        if cmd in DYLIB_COMMANDS:
            if cmdsize >= 24:
                str_off, _ts, cur_ver, compat_ver = struct.unpack_from("<IIII", blob, cmd_cursor + 8)
                if 8 <= str_off < cmdsize:
                    raw_name = blob[cmd_cursor + str_off : cmd_cursor + cmdsize].split(b"\x00", 1)[0]
                    dylibs.append({
                        "load_command": DYLIB_COMMANDS[cmd],
                        "path": raw_name.decode("utf-8", errors="replace"),
                        "current_version": format_macho_version(cur_ver),
                        "compatibility_version": format_macho_version(compat_ver),
                    })
        elif cmd == LC_RPATH:
            if cmdsize >= 12:
                str_off = struct.unpack_from("<I", blob, cmd_cursor + 8)[0]
                if 8 <= str_off < cmdsize:
                    raw_rp = blob[cmd_cursor + str_off : cmd_cursor + cmdsize].split(b"\x00", 1)[0]
                    rpaths.append(raw_rp.decode("utf-8", errors="replace"))
        elif cmd == LC_UUID and cmdsize >= 24:
            uuid_bytes = blob[cmd_cursor + 8 : cmd_cursor + 24]
            uuid_str = str(uuid.UUID(bytes=uuid_bytes)).upper()
        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            segname_raw, vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, _sflags = struct.unpack_from(
                "<16sQQQQiiII", blob, cmd_cursor + 8
            )
            segname = segname_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            sec_list: List[Dict[str, Any]] = []
            sec_cursor = cmd_cursor + 72
            for _s in range(nsects):
                if sec_cursor + 80 > cmd_cursor + cmdsize:
                    break
                sect_raw, seg_raw, s_addr, s_size, s_off = struct.unpack_from("<16s16sQQI", blob, sec_cursor)
                sectname = sect_raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sec_list.append({
                    "sectname": sectname,
                    "offset": s_off,
                    "size": s_size,
                })
                sec_cursor += 80
            segments.append({
                "segname": segname,
                "fileoff": fileoff,
                "filesize": filesize,
                "initprot": initprot,
                "sections": sec_list,
            })

        cmd_cursor += cmdsize

    return {
        "architecture": arch,
        "uuid": uuid_str,
        "filetype": filetype,
        "flags": f"0x{flags:08x}",
        "rpaths": rpaths,
        "has_frameworks_rpath": "@executable_path/Frameworks" in rpaths,
        "linked_dylibs": dylibs,
        "segments": segments,
    }


def is_valid_candidate_domain(host: str) -> bool:
    host = host.strip().lower().strip(".")
    if not host or "." not in host or len(host) < 4 or len(host) > 128:
        return False
    parts = host.split(".")
    tld = parts[-1]
    if tld in FILE_EXT_FALSE_POSITIVES:
        return False
    if tld not in VALID_TLDS:
        return False
    for noise in NOISE_DOMAIN_SUFFIXES:
        if host == noise or host.endswith("." + noise):
            return False
    return True


STATIC_OR_AD_ROUTE_PREFIXES = (
    "/dls7/playerphotos/",
    "/dls7/html_ios/",
    "/mads/",
    "/pagead/",
    "/dfp",
    "/sct/",
    "/odm/",
    "/odf/",
    "/muf/",
    "/a/consent",
    "/getconfig/",
    "/hostsetting",
    "/docs/",
    "/hc/",
    "/s/reportad",
    "/stadium/ambient_occlusion",
    "/dummy/",
    "/sdk-exp",
    "/skan",
)

AD_OR_STATIC_CDN_HOSTS = (
    "adjust",
    "applovin",
    "app-ads-services",
    "app-analytics-services",
    "doubleclick",
    "googlesyndication",
    "googleadservices",
    "fundingchoicesmessages",
    "admob-gmats",
    "badad.googleplex",
    "google.com",
    "googleplex.com",
    "firebase",
    "crashlytics",
    "mtgglobals",
    "unityads.unity3d.com",
    "b-cdn.net",
    "cachefly.net",
    "cloudfront.net",
    "local.com",
    "support.ftgames.com",
)


def is_valid_api_route(route: str) -> bool:
    if not route or len(route) < 5 or len(route) > 140:
        return False
    for sys_prefix in SYSTEM_PATH_PREFIXES:
        if route.startswith(sys_prefix):
            return False
    lower = route.lower()
    if lower in ("/dls7/deviceonlinecheck.txt", "/assetdelivery"):
        return True
    for skip_prefix in STATIC_OR_AD_ROUTE_PREFIXES:
        if lower.startswith(skip_prefix):
            return False
    for ext in (".png", ".jpg", ".jpeg", ".webp", ".ogg", ".wav", ".plist", ".nib", ".dylib",
                ".framework", ".metallib", ".cpp", ".mm", ".zip", ".html", ".js", ".css", ".pak"):
        if lower.endswith(ext):
            return False
    if "//" in route:
        return False
    return True


def classify_route_to_sandbox_handler(route: str) -> Optional[str]:
    r = route.lower()
    if r == "/dls7/deviceonlinecheck.txt":
        return "/dls7/DeviceOnlineCheck.txt"
    if r == "/assetdelivery" or r.startswith("/assetdelivery/"):
        return "/AssetDelivery"
    if r.startswith("/dls_frontline_"):
        return "/internal/dls_frontline"
    if r.startswith("/iapvalidationstage/lambdastart_"):
        return "/internal/iap_validation"
    if any(k in r for k in ("handshake", "login", "boot", "auth/init", "session/init", "session/start")):
        return "/api/v1/boot/handshake"
    if "squad" in r and any(k in r for k in ("save", "sync", "update", "set", "formation")):
        return "/api/v1/profile/squad/sync"
    if any(k in r for k in ("profile", "account/load", "user/data", "player/load")) and "squad" not in r:
        return "/api/v1/profile/full"
    if "scout" in r:
        return "/api/v1/transfer/scout"
    if any(k in r for k in ("market", "transfer")) and any(k in r for k in ("sign", "buy", "purchase", "hire")):
        return "/api/v1/transfer/sign"
    if any(k in r for k in ("market", "transfer", "roster")) and any(k in r for k in ("release", "sell", "dismiss")):
        return "/api/v1/transfer/release"
    if any(k in r for k in ("market", "transfer")):
        return "/api/v1/transfer/market"
    if any(k in r for k in ("coach", "train", "attribute/upgrade", "player/upgrade")):
        return "/api/v1/coaching/upgrade"
    if any(k in r for k in ("consume", "heal", "physio", "energy")):
        return "/api/v1/item/consume"
    if any(k in r for k in ("facility", "facilities")):
        return "/api/v1/facility/upgrade"
    if any(k in r for k in ("multiplayer", "pvp", "matchmake", "matchmaking")):
        return "/api/v1/live/matchmake"
    if "match" in r and any(k in r for k in ("settle", "end", "finish", "result", "report", "complete")):
        return "/api/v1/match/settle"
    if "match" in r and any(k in r for k in ("start", "begin", "kickoff", "enter")):
        return "/api/v1/match/start"
    if any(k in r for k in ("season", "career", "league", "standings", "fixture")):
        return "/api/v1/season/state"
    return None


def scan_binary_endpoints(blob: bytes) -> Tuple[List[str], List[str], List[str]]:
    urls: Set[str] = set()
    domains: Set[str] = set()
    routes: Set[str] = set()

    for m in URL_REGEX.finditer(blob):
        scheme = m.group(1).decode("ascii", errors="ignore").lower()
        host = m.group(2).decode("ascii", errors="ignore").lower()
        port = m.group(3).decode("ascii", errors="ignore") if m.group(3) else ""
        path = m.group(4).decode("ascii", errors="ignore") if m.group(4) else ""

        if is_valid_candidate_domain(host):
            domains.add(host)
            port_part = f":{port}" if port else ""
            full_url = f"{scheme}://{host}{port_part}{path}"
            urls.add(full_url[:180])
            clean_path = path.split("?", 1)[0]
            if is_valid_api_route(clean_path):
                routes.add(clean_path.rstrip("/") or "/")

    for m in BARE_HOST_REGEX.finditer(blob):
        host = m.group(1).decode("ascii", errors="ignore").lower()
        if is_valid_candidate_domain(host):
            domains.add(host)

    for m in API_ROUTE_REGEX.finditer(blob):
        route = m.group(1).decode("ascii", errors="ignore")
        clean_route = route.split("?", 1)[0]
        if is_valid_api_route(clean_route):
            routes.add(clean_route.rstrip("/") or "/")

    return sorted(urls), sorted(domains), sorted(routes)


def inspect_ipa_archive(ipa_path: Path) -> Dict[str, Any]:
    if not ipa_path.is_file():
        raise FileNotFoundError(f"IPA file not found: {ipa_path}")

    with zipfile.ZipFile(ipa_path, "r") as zf:
        namelist = zf.namelist()

        info_plist_entry: Optional[str] = None
        app_dir_prefix: Optional[str] = None
        for entry in namelist:
            m = re.match(r"^(Payload/[^/]+\.app/)Info\.plist$", entry)
            if m:
                info_plist_entry = entry
                app_dir_prefix = m.group(1)
                break

        if not info_plist_entry or not app_dir_prefix:
            raise ValueError("Invalid .ipa structure: Payload/<App>.app/Info.plist not found.")

        plist_bytes = zf.read(info_plist_entry)
        plist_data = plistlib.loads(plist_bytes)

        bundle_id = str(plist_data.get("CFBundleIdentifier", "unknown.bundle.id"))
        bundle_name = str(plist_data.get("CFBundleDisplayName") or plist_data.get("CFBundleName") or "UnknownApp")
        exec_name = str(plist_data.get("CFBundleExecutable", ""))
        short_ver = str(plist_data.get("CFBundleShortVersionString", "0.0.0"))
        build_ver = str(plist_data.get("CFBundleVersion", "0"))
        min_os = str(plist_data.get("MinimumOSVersion", "15.0"))
        file_sharing = bool(plist_data.get("UIFileSharingEnabled", False))

        ats_domains: Set[str] = set()
        ats = plist_data.get("NSAppTransportSecurity", {})
        if isinstance(ats, dict):
            exc = ats.get("NSExceptionDomains", {})
            if isinstance(exc, dict):
                for d_key in exc.keys():
                    if is_valid_candidate_domain(str(d_key)):
                        ats_domains.add(str(d_key).lower())

        # Scan embedded Frameworks / dylibs in bundle
        bundled_frameworks: List[str] = []
        fw_prefix = app_dir_prefix + "Frameworks/"
        for entry in namelist:
            if entry.startswith(fw_prefix) and not entry.endswith("/"):
                rel = entry[len(fw_prefix):]
                if "/" not in rel or rel.endswith(".dylib") or rel.count("/") == 1:
                    bundled_frameworks.append(rel)

        if not exec_name:
            raise ValueError("CFBundleExecutable is missing in Info.plist")

        main_bin_entry = app_dir_prefix + exec_name
        if main_bin_entry not in namelist:
            raise FileNotFoundError(f"Main Mach-O binary '{main_bin_entry}' not found inside IPA archive")

        bin_bytes = zf.read(main_bin_entry)

        # Also scan embedded config JSON/plist files in root app bundle for server URLs
        aux_urls: Set[str] = set()
        aux_domains: Set[str] = set(ats_domains)
        aux_routes: Set[str] = set()
        for entry in namelist:
            if entry.startswith(app_dir_prefix) and entry.lower().endswith((".json", ".plist", ".cfg", ".ini", ".xml")):
                try:
                    info = zf.getinfo(entry)
                    if info.file_size <= 2 * 1024 * 1024:
                        raw_cfg = zf.read(entry)
                        u_list, d_list, r_list = scan_binary_endpoints(raw_cfg)
                        aux_urls.update(u_list)
                        aux_domains.update(d_list)
                        aux_routes.update(r_list)
                except Exception:
                    pass

    slices = extract_MachO_slices(bin_bytes)
    parsed_slices: List[Dict[str, Any]] = []
    for s_off, s_size in slices:
        parsed = parse_macho_64_slice(bin_bytes, s_off, s_size)
        if parsed:
            parsed_slices.append(parsed)

    bin_urls, bin_domains, bin_routes = scan_binary_endpoints(bin_bytes)

    all_urls = sorted(set(bin_urls) | aux_urls)
    all_domains = sorted(set(bin_domains) | aux_domains)
    all_routes = sorted(set(bin_routes) | aux_routes)

    canonical_sandbox_routes = {
        "/api/v1/boot/handshake",
        "/api/v1/profile/full",
        "/api/v1/profile/squad/sync",
        "/api/v1/transfer/market",
        "/api/v1/transfer/scout",
        "/api/v1/transfer/sign",
        "/api/v1/transfer/release",
        "/api/v1/coaching/upgrade",
        "/api/v1/item/consume",
        "/api/v1/facility/upgrade",
        "/api/v1/season/state",
        "/api/v1/match/start",
        "/api/v1/match/settle",
        "/api/v1/live/matchmake",
    }

    auto_aliases: Dict[str, str] = {}
    unmapped_routes: List[str] = []
    for route in all_routes:
        if route in canonical_sandbox_routes:
            continue
        target = classify_route_to_sandbox_handler(route)
        if target:
            auto_aliases[route] = target
        else:
            unmapped_routes.append(route)

    return {
        "inspected_at_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ipa_file": str(ipa_path.resolve()),
        "ipa_size_bytes": ipa_path.stat().st_size,
        "bundle_metadata": {
            "bundle_identifier": bundle_id,
            "bundle_name": bundle_name,
            "executable_name": exec_name,
            "short_version": short_ver,
            "build_version": build_ver,
            "minimum_ios_version": min_os,
            "ui_file_sharing_enabled": file_sharing,
            "ats_exception_domains": sorted(ats_domains),
        },
        "macho_binary": {
            "binary_path_in_ipa": main_bin_entry,
            "binary_size_bytes": len(bin_bytes),
            "slices": parsed_slices,
            "bundled_frameworks": sorted(bundled_frameworks),
        },
        "discovered_network_surface": {
            "candidate_domains": all_domains,
            "discovered_urls": all_urls,
            "discovered_api_routes": all_routes,
            "recommended_route_aliases": auto_aliases,
            "unmapped_routes_for_traffic_logger": unmapped_routes,
        },
    }


def is_ad_or_static_cdn_host(host: str) -> bool:
    h = host.lower()
    return any(tok in h for tok in AD_OR_STATIC_CDN_HOSTS)


def build_sandbox_config_from_report(report: Dict[str, Any]) -> Dict[str, Any]:
    surface = report.get("discovered_network_surface", {})
    discovered_domains = surface.get("candidate_domains", [])

    target_domains: List[str] = []
    capture_domains: List[str] = ["ftpub.net", "ftpcf.net"]
    bypass_domains: List[str] = [
        "apple.com",
        "icloud.com",
        "mzstatic.com",
        "cdn-apple.com",
        "dls7.ftpcf.net",
        "dls7.cf.cdn.ftpub.net",
        "ftgdls7.b-cdn.net",
        "ftgdls7.cachefly.net",
        "d2rgopxhbo2gka.cloudfront.net",
    ]

    # Classify discovered hosts cleanly:
    # - Public ODR/CDN hosts (dls7.ftpcf.net, dls7.cf.cdn.ftpub.net) & ad SDKs -> bypass_domains
    # - First-party API / IAP gateways (dls7.cf.api.ftpub.net, api.ftpub.net) -> target_domains
    for d in discovered_domains:
        dl = d.lower()
        if dl in ("dls7.ftpcf.net", "dls7.cf.cdn.ftpub.net") or ".cdn.ftpub.net" in dl:
            if dl not in bypass_domains:
                bypass_domains.append(dl)
        elif is_ad_or_static_cdn_host(dl):
            if dl not in bypass_domains:
                bypass_domains.append(dl)
        else:
            if dl not in target_domains:
                target_domains.append(dl)

    for core_host in ("dls7.cf.api.ftpub.net", "api.ftpub.net"):
        if core_host not in target_domains:
            target_domains.append(core_host)

    default_aliases = {
        "/DLS_Frontline_*": "/internal/dls_frontline",
        "/IAPValidationStage/lambdastart_*": "/internal/iap_validation",
        "/AssetDelivery*": "/AssetDelivery",
        "/dls7/DeviceOnlineCheck.txt": "/dls7/DeviceOnlineCheck.txt",
    }

    for src_r, dst_r in surface.get("recommended_route_aliases", {}).items():
        if "%" in src_r:
            prefix = src_r.split("%", 1)[0]
            if prefix:
                default_aliases[prefix + "*"] = dst_r
        else:
            default_aliases[src_r] = dst_r

    meta = report.get("bundle_metadata", {})
    return {
        "config_version": "2027.4.0",
        "generated_for_bundle_id": meta.get("bundle_identifier", ""),
        "generated_for_version": f"{meta.get('short_version', '')} ({meta.get('build_version', '')})",
        "sandbox_enabled": True,
        "sandbox_mode": "smart_auto",
        "network_interception": {
            "intercept_all_non_apple_hosts": False,
            "beacon_loopback_ip": "127.0.0.77",
            "target_domains": target_domains,
            "capture_domains": capture_domains,
            "path_scoped_domains": {},
            "bypass_domains": bypass_domains,
        },
        "traffic_logger": {
            "enabled": True,
            "log_all_requests": True,
            "log_unmatched_requests": True,
            "max_payload_capture_bytes": 524288,
            "relative_log_path": "logs/traffic_capture.jsonl",
        },
        "route_aliases": dict(sorted(default_aliases.items())),
        "custom_static_responses": {},
        "unmatched_fallback_response": {
            "code": 0,
            "status": "ok",
            "success": True,
            "sandbox_fallback": True,
            "message": "Captured by LocalSandbox traffic logger",
            "data": {},
        },
    }


def create_synthetic_test_ipa(target_ipa: Path) -> None:
    """Builds a valid miniature arm64 Mach-O + binary Info.plist .ipa fixture for Windows self-testing."""
    info_dict = {
        "CFBundleIdentifier": "com.ftg.dls2027.qa",
        "CFBundleDisplayName": "DLS 2027 QA",
        "CFBundleName": "DLS2027",
        "CFBundleExecutable": "DLS2027Engine",
        "CFBundleShortVersionString": "2027.1.0",
        "CFBundleVersion": "270104",
        "MinimumOSVersion": "15.0",
        "UIFileSharingEnabled": False,
        "NSAppTransportSecurity": {
            "NSExceptionDomains": {
                "staging-api.dls2027.ftgames.com": {"NSIncludesSubdomains": True}
            }
        },
    }
    bplist_bytes = plistlib.dumps(info_dict, fmt=plistlib.FMT_BINARY)

    # Build a valid 64-bit arm64 Mach-O header with LC_UUID, LC_RPATH, LC_LOAD_DYLIB, and embedded __cstring endpoints
    dylib_str = b"/usr/lib/libsqlite3.dylib\x00"
    while len(dylib_str) % 8 != 0:
        dylib_str += b"\x00"
    lc_dylib = struct.pack("<IIIIII", LC_LOAD_DYLIB, 24 + len(dylib_str), 24, 2, 0x00030000, 0x00010000) + dylib_str

    rpath_str = b"@executable_path/Frameworks\x00"
    while len(rpath_str) % 8 != 0:
        rpath_str += b"\x00"
    lc_rpath = struct.pack("<III", LC_RPATH, 12 + len(rpath_str), 12) + rpath_str

    lc_uuid = struct.pack("<II", LC_UUID, 24) + uuid.uuid4().bytes

    cmds = lc_uuid + lc_rpath + lc_dylib
    mach_hdr = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,
        2,  # MH_EXECUTE
        3,  # ncmds
        len(cmds),
        0x00200085,
        0,
    )

    cstrings = b"\x00".join([
        b"https://dls7.cf.api.ftpub.net/DLS_Frontline_%i%s",
        b"https://dls7.cf.cdn.ftpub.net/dls7/DeviceOnlineCheck.txt",
        b"https://dls7.cf.cdn.ftpub.net/dls7/playerphotos/%i_%i.webp",
        b"https://dls7.ftpcf.net/AssetDelivery",
        b"https://api.ftpub.net/IAPValidationStage/lambdastart_%i",
        b"https://ftgdls7.b-cdn.net",
        b"https://analytics.adjust.com",
    ]) + b"\x00"

    macho_blob = mach_hdr + cmds + (b"\x00" * 64) + cstrings

    with zipfile.ZipFile(target_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Payload/DLS2027.app/Info.plist", bplist_bytes)
        zf.writestr("Payload/DLS2027.app/DLS2027Engine", macho_blob)


def write_json_utf8_nobom(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2, ensure_ascii=False) + "\n"
    path.write_bytes(text.encode("utf-8"))


def print_summary(report: Dict[str, Any], out_cfg_path: Optional[Path]) -> None:
    meta = report["bundle_metadata"]
    macho = report["macho_binary"]
    surf = report["discovered_network_surface"]

    print("=" * 72)
    print(" DLS2027-LocalSandbox Static .ipa Inspection Summary")
    print("=" * 72)
    print(f" IPA Path          : {report['ipa_file']} ({report['ipa_size_bytes']:,} bytes)")
    print(f" Bundle Identifier : {meta['bundle_identifier']}")
    print(f" App Name / Ver    : {meta['bundle_name']} v{meta['short_version']} (Build {meta['build_version']})")
    print(f" Main Executable   : {meta['executable_name']} ({macho['binary_size_bytes']:,} bytes)")
    print(f" Min iOS Version   : {meta['minimum_ios_version']}")
    print(f" UIFileSharing     : {meta['ui_file_sharing_enabled']} (Enable in ESign for Files.app DB access)")

    for idx, sl in enumerate(macho["slices"], 1):
        print(f" Mach-O Slice #{idx}   : arch={sl['architecture']} uuid={sl['uuid']} "
              f"dylibs={len(sl['linked_dylibs'])} Frameworks_RPATH={sl['has_frameworks_rpath']}")

    print("-" * 72)
    print(f" Candidate Domains ({len(surf['candidate_domains'])}):")
    for d in surf["candidate_domains"][:25]:
        print(f"   - {d}")

    print(f" Auto-Mapped API Route Aliases ({len(surf['recommended_route_aliases'])}):")
    for src_r, dst_r in list(surf["recommended_route_aliases"].items())[:25]:
        print(f"   {src_r:<38} -> {dst_r}")

    if surf["unmapped_routes_for_traffic_logger"]:
        print(f" Unmapped Routes (will be captured by traffic_capture.jsonl) ({len(surf['unmapped_routes_for_traffic_logger'])}):")
        for ur in surf["unmapped_routes_for_traffic_logger"][:15]:
            print(f"   * {ur}")

    if out_cfg_path:
        print("-" * 72)
        print(f" [OK] Generated tailored sandbox_config.json -> {out_cfg_path.resolve()}")
    print("=" * 72)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect an iOS .ipa archive on Windows and generate sandbox_config.json."
    )
    parser.add_argument("ipa", nargs="?", help="Path to target .ipa file")
    parser.add_argument(
        "--out-config",
        default=None,
        help="Output path for generated sandbox_config.json (default: presets/sandbox_config.generated.json)",
    )
    parser.add_argument(
        "--out-report",
        default=None,
        help="Optional output path for full JSON inspection report",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in synthetic arm64 Mach-O .ipa self-test on Windows",
    )
    args = parser.parse_args()

    if args.self_test:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_ipa = Path(tmpdir) / "DLS2027_Synthetic_QA.ipa"
            tmp_cfg = Path(tmpdir) / "sandbox_config.selftest.json"
            tmp_rep = Path(tmpdir) / "inspection_report.selftest.json"
            create_synthetic_test_ipa(tmp_ipa)
            report = inspect_ipa_archive(tmp_ipa)
            cfg = build_sandbox_config_from_report(report)
            write_json_utf8_nobom(tmp_cfg, cfg)
            write_json_utf8_nobom(tmp_rep, report)
            print_summary(report, tmp_cfg)
            assert report["bundle_metadata"]["bundle_identifier"] == "com.ftg.dls2027.qa"
            assert len(report["macho_binary"]["slices"]) == 1
            assert report["macho_binary"]["slices"][0]["architecture"] == "arm64"
            assert cfg["config_version"] == "2027.4.0"
            assert cfg["sandbox_mode"] == "smart_auto"
            assert cfg["traffic_logger"]["max_payload_capture_bytes"] == 524288
            assert cfg["network_interception"]["intercept_all_non_apple_hosts"] is False
            assert cfg["traffic_logger"]["log_all_requests"] is True
            assert "dls7.cf.api.ftpub.net" in cfg["network_interception"]["target_domains"]
            assert "dls7.ftpcf.net" in cfg["network_interception"]["bypass_domains"]
            assert "dls7.cf.cdn.ftpub.net" in cfg["network_interception"]["bypass_domains"]
            assert "ftpub.net" in cfg["network_interception"]["capture_domains"]
            assert "ftgdls7.b-cdn.net" in cfg["network_interception"]["bypass_domains"]
            assert cfg["route_aliases"]["/DLS_Frontline_*"] == "/internal/dls_frontline"
            assert cfg["route_aliases"]["/AssetDelivery*"] == "/AssetDelivery"
            print("[SELF-TEST PASSED] Binary plist + arm64 Mach-O + v4.0 smart_auto config verified.")
        return 0

    if not args.ipa:
        parser.error("Please provide a path to an .ipa file, or pass --self-test.")

    ipa_path = Path(args.ipa)
    project_root = Path(__file__).resolve().parent.parent
    out_cfg = Path(args.out_config) if args.out_config else (project_root / "presets" / "sandbox_config.json")
    out_rep = Path(args.out_report) if args.out_report else (project_root / "tools" / "last_ipa_report.json")

    report = inspect_ipa_archive(ipa_path)
    cfg = build_sandbox_config_from_report(report)
    write_json_utf8_nobom(out_cfg, cfg)
    write_json_utf8_nobom(out_rep, report)
    print_summary(report, out_cfg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
