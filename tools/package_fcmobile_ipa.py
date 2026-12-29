#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
package_fcmobile_ipa.py
Builds LCSign-ready EA SPORTS FC Mobile v28.0.01 LocalSandbox IPA (v2.0):
  1. Strips App Store FairPlay SC_Info/* (.sinf/.supp/.supf/.supx) across main app & all embedded frameworks,
     plus old _CodeSignature/* so LCSign re-signs cleanly without installd / amfid errors.
  2. Patches Info.plist (UIFileSharingEnabled, LSSupportsOpeningDocumentsInPlace, CADisableMinimumFrameDurationOnPhone).
  3. Disables GluAds / IronSource / Tapjoy natively in GluAdsIOSConfigProd.json & GluAdsIOSConfigDebug.json.
  4. Injects W^X-compliant ARM64 trampolines into __TEXT cave (0x1067bc100..0x1067bc240) reading __DATA
     control block (0x10c043f40) with safe NULL fallback, and verifies every instruction with Capstone.
  5. Injects LC_LOAD_DYLIB (@rpath/libFCMobileSandbox.dylib) and embeds Frameworks/libFCMobileSandbox.dylib
     + fcmobile_config.json with proper UNIX 0755/0644 permissions.
"""

import argparse
import hashlib
import json
import os
import plistlib
import struct
import sys
import zipfile

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

MACHO_BASE_VA         = 0x100000000
CAVE_BASE_VA          = 0x1067BC100
CONTROL_BLOCK_VA      = 0x10C043F40  # +0x08 connect, +0x10 send, +0x18 recv, +0x20 http1, +0x28 fps

ORIG_PROTOSSL_CONNECT = 0x101B71D24
ORIG_PROTOSSL_SEND    = 0x101B754F0
ORIG_PROTOSSL_RECV    = 0x101B75AF8
ORIG_VAL_TO_BOOL      = 0x102770D98
ORIG_SET_FPS_MODE     = 0x1036B8F18

SET_HTTP2_CALLSITE_VA = 0x1052F3E00  # bl #0x102770d98 inside system_setConnectionManagerHttp2Enabled

DYLIB_INSTALL_NAME    = "@rpath/libFCMobileSandbox.dylib"


def encode_adrp(rd: int, pc_va: int, target_va: int) -> int:
    pc_page = pc_va & ~0xFFF
    target_page = target_va & ~0xFFF
    imm_pages = (target_page - pc_page) >> 12
    assert -(1 << 20) <= imm_pages < (1 << 20), f"ADRP out of range: {imm_pages}"
    imm21 = imm_pages & 0x1FFFFF
    immlo = imm21 & 0x3
    immhi = (imm21 >> 2) & 0x7FFFF
    return 0x90000000 | (immlo << 29) | (immhi << 5) | (rd & 0x1F)


def encode_ldr_x_uimm(rt: int, rn: int, byte_offset: int) -> int:
    assert byte_offset % 8 == 0 and 0 <= (byte_offset // 8) < 4096
    imm12 = byte_offset // 8
    return 0xF9400000 | (imm12 << 10) | ((rn & 0x1F) << 5) | (rt & 0x1F)


def encode_cbz(is_64bit: bool, rt: int, pc_va: int, target_va: int) -> int:
    diff = target_va - pc_va
    assert diff % 4 == 0 and -(1 << 20) <= diff < (1 << 20)
    imm19 = (diff >> 2) & 0x7FFFF
    sf = 1 if is_64bit else 0
    return (sf << 31) | 0x34000000 | (imm19 << 5) | (rt & 0x1F)


def encode_br(rn: int) -> int:
    return 0xD61F0000 | ((rn & 0x1F) << 5)


def encode_b_or_bl(is_bl: bool, pc_va: int, target_va: int) -> int:
    diff = target_va - pc_va
    assert diff % 4 == 0 and -(1 << 27) <= diff < (1 << 27), f"Branch out of +-128MB range: {hex(diff)}"
    imm26 = (diff >> 2) & 0x03FFFFFF
    return (0x94000000 if is_bl else 0x14000000) | imm26


def write_u32(buf: bytearray, va: int, insn: int) -> None:
    foff = va - MACHO_BASE_VA
    struct.pack_into("<I", buf, foff, insn)


def build_pointer_dispatch_trampoline(buf: bytearray, tramp_va: int, cb_field_offset: int, orig_target_va: int) -> None:
    """
    Emits 5 instructions (20 bytes) using only ABI-scratch IP0 (x16):
      +0x00: adrp x16, #CONTROL_BLOCK_PAGE
      +0x04: ldr  x16, [x16, #(0xf40 + cb_field_offset)]
      +0x08: cbz  x16, +0x10
      +0x0c: br   x16
      +0x10: b    #orig_target_va
    """
    cb_slot_va = CONTROL_BLOCK_VA + cb_field_offset
    page_off = cb_slot_va & 0xFFF
    write_u32(buf, tramp_va + 0x00, encode_adrp(16, tramp_va + 0x00, cb_slot_va))
    write_u32(buf, tramp_va + 0x04, encode_ldr_x_uimm(16, 16, page_off))
    write_u32(buf, tramp_va + 0x08, encode_cbz(True, 16, tramp_va + 0x08, tramp_va + 0x10))
    write_u32(buf, tramp_va + 0x0C, encode_br(16))
    write_u32(buf, tramp_va + 0x10, encode_b_or_bl(False, tramp_va + 0x10, orig_target_va))


def apply_arm64_trampolines_and_verify(exe_buf: bytearray) -> dict:
    # Verify cave region 0x1067bc100..0x1067bc280 is all zero in clean binary
    cave_off = CAVE_BASE_VA - MACHO_BASE_VA
    if any(b != 0 for b in exe_buf[cave_off:cave_off + 0x180]):
        raise RuntimeError("Expected all-zero __TEXT cave at 0x1067bc100..0x1067bc280!")

    tramp_connect = CAVE_BASE_VA + 0x00  # 0x1067bc100 -> +0x08 on_protossl_connect
    tramp_send    = CAVE_BASE_VA + 0x40  # 0x1067bc140 -> +0x10 on_protossl_send
    tramp_recv    = CAVE_BASE_VA + 0x80  # 0x1067bc180 -> +0x18 on_protossl_recv
    tramp_http1   = CAVE_BASE_VA + 0xC0  # 0x1067bc1c0 -> +0x20 force_http1_flag
    tramp_fps     = CAVE_BASE_VA + 0x100 # 0x1067bc200 -> +0x28 forced_fps_mode

    build_pointer_dispatch_trampoline(exe_buf, tramp_connect, 0x08, ORIG_PROTOSSL_CONNECT)
    build_pointer_dispatch_trampoline(exe_buf, tramp_send,    0x10, ORIG_PROTOSSL_SEND)
    build_pointer_dispatch_trampoline(exe_buf, tramp_recv,    0x18, ORIG_PROTOSSL_RECV)

    # Trampoline 4: Force HTTP/1.1 toggle in SetHttp2Enabled (0x1067bc1c0)
    cb_http1_va = CONTROL_BLOCK_VA + 0x20
    write_u32(exe_buf, tramp_http1 + 0x00, encode_adrp(16, tramp_http1 + 0x00, cb_http1_va))
    write_u32(exe_buf, tramp_http1 + 0x04, encode_ldr_x_uimm(16, 16, cb_http1_va & 0xFFF))
    write_u32(exe_buf, tramp_http1 + 0x08, encode_cbz(True, 16, tramp_http1 + 0x08, tramp_http1 + 0x14))
    write_u32(exe_buf, tramp_http1 + 0x0C, 0x52800000)  # mov w0, #0
    write_u32(exe_buf, tramp_http1 + 0x10, 0xD65F03C0)  # ret
    write_u32(exe_buf, tramp_http1 + 0x14, encode_b_or_bl(False, tramp_http1 + 0x14, ORIG_VAL_TO_BOOL))

    # Trampoline 5: Persistent Foreground 120/60/30 FPS Lock (0x1067bc200)
    # Preserves w0 == 0 (background render pause) and w0 == 0xff (sentinel) untouched!
    cb_fps_va = CONTROL_BLOCK_VA + 0x28
    write_u32(exe_buf, tramp_fps + 0x00, encode_cbz(False, 0, tramp_fps + 0x00, tramp_fps + 0x18))
    write_u32(exe_buf, tramp_fps + 0x04, encode_adrp(16, tramp_fps + 0x04, cb_fps_va))
    write_u32(exe_buf, tramp_fps + 0x08, encode_ldr_x_uimm(16, 16, cb_fps_va & 0xFFF))
    write_u32(exe_buf, tramp_fps + 0x0C, encode_cbz(True, 16, tramp_fps + 0x0C, tramp_fps + 0x18))
    write_u32(exe_buf, tramp_fps + 0x10, 0x7103FC1F)  # cmp w0, #0xff
    write_u32(exe_buf, tramp_fps + 0x14, 0x1A900000)  # csel w0, w0, w16, eq
    write_u32(exe_buf, tramp_fps + 0x18, encode_b_or_bl(False, tramp_fps + 0x18, ORIG_SET_FPS_MODE))

    # Scan __text (0x4000..0x57bb798) and redirect all B/BL callers of ProtoSSLConnect/Send/Recv & SetTargetFPSMode
    redirect_map = {
        ORIG_PROTOSSL_CONNECT: tramp_connect,
        ORIG_PROTOSSL_SEND:    tramp_send,
        ORIG_PROTOSSL_RECV:    tramp_recv,
        ORIG_SET_FPS_MODE:     tramp_fps,
    }
    patched_counts = {k: 0 for k in redirect_map}

    for foff in range(0x4000, 0x57BB798, 4):
        w = struct.unpack_from("<I", exe_buf, foff)[0]
        top6 = w & 0xFC000000
        if top6 in (0x94000000, 0x14000000):
            imm26 = w & 0x03FFFFFF
            if imm26 & 0x02000000:
                imm26 -= 0x04000000
            pc_va = MACHO_BASE_VA + foff
            dest_va = pc_va + (imm26 << 2)
            if dest_va in redirect_map:
                is_bl = (top6 == 0x94000000)
                new_insn = encode_b_or_bl(is_bl, pc_va, redirect_map[dest_va])
                struct.pack_into("<I", exe_buf, foff, new_insn)
                patched_counts[dest_va] += 1

    # Patch single callsite at 0x1052f3e00 (bl #0x102770d98 -> bl tramp_http1)
    h2_foff = SET_HTTP2_CALLSITE_VA - MACHO_BASE_VA
    orig_h2_w = struct.unpack_from("<I", exe_buf, h2_foff)[0]
    expected_orig_h2 = encode_b_or_bl(True, SET_HTTP2_CALLSITE_VA, ORIG_VAL_TO_BOOL)
    if orig_h2_w != expected_orig_h2:
        raise RuntimeError(f"Unexpected instruction at 0x1052f3e00: {hex(orig_h2_w)}")
    write_u32(exe_buf, SET_HTTP2_CALLSITE_VA, encode_b_or_bl(True, SET_HTTP2_CALLSITE_VA, tramp_http1))

    assert patched_counts[ORIG_PROTOSSL_CONNECT] == 7, f"Expected 7 ProtoSSLConnect callers, got {patched_counts[ORIG_PROTOSSL_CONNECT]}"
    assert patched_counts[ORIG_PROTOSSL_SEND] == 9,    f"Expected 9 ProtoSSLSend callers, got {patched_counts[ORIG_PROTOSSL_SEND]}"
    assert patched_counts[ORIG_PROTOSSL_RECV] == 11,   f"Expected 11 ProtoSSLRecv callers, got {patched_counts[ORIG_PROTOSSL_RECV]}"
    assert patched_counts[ORIG_SET_FPS_MODE] == 6,     f"Expected 6 SetTargetFPSMode callers, got {patched_counts[ORIG_SET_FPS_MODE]}"

    # Capstone verification of all 5 generated trampolines
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    disasm_report = {}
    for name, va, n_insns, must_contain_hex in [
        ("tramp_ProtoSSLConnect", tramp_connect, 5, hex(ORIG_PROTOSSL_CONNECT)),
        ("tramp_ProtoSSLSend",    tramp_send,    5, hex(ORIG_PROTOSSL_SEND)),
        ("tramp_ProtoSSLRecv",    tramp_recv,    5, hex(ORIG_PROTOSSL_RECV)),
        ("tramp_Http2ValToBool",  tramp_http1,   6, hex(ORIG_VAL_TO_BOOL)),
        ("tramp_SetTargetFPSMode",tramp_fps,     7, hex(ORIG_SET_FPS_MODE)),
    ]:
        foff = va - MACHO_BASE_VA
        lines = [
            f"0x{ins.address:x}: {ins.mnemonic} {ins.op_str}"
            for ins in md.disasm(bytes(exe_buf[foff:foff + n_insns * 4]), va)
        ]
        assert len(lines) == n_insns, f"Disassembly length mismatch in {name}: {lines}"
        assert any(must_contain_hex in ln for ln in lines), f"Fallback target {must_contain_hex} missing in {name}: {lines}"
        disasm_report[name] = lines

    return {
        "patched_connect_callers": patched_counts[ORIG_PROTOSSL_CONNECT],
        "patched_send_callers": patched_counts[ORIG_PROTOSSL_SEND],
        "patched_recv_callers": patched_counts[ORIG_PROTOSSL_RECV],
        "patched_fps_callers": patched_counts[ORIG_SET_FPS_MODE],
        "patched_http2_callsite": hex(SET_HTTP2_CALLSITE_VA),
        "trampolines": disasm_report,
    }


def inject_lc_load_dylib(exe_buf: bytearray, install_name: str = DYLIB_INSTALL_NAME) -> None:
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IIIIIIII", exe_buf, 0
    )
    if magic != 0xFEEDFACF:
        raise RuntimeError(f"Not a 64-bit Mach-O binary: magic={hex(magic)}")

    # Find lowest non-zero section fileoff to guarantee safe header padding
    first_sect_off = len(exe_buf)
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", exe_buf, off)
        if cmd == 0x0C:  # LC_LOAD_DYLIB
            str_off = struct.unpack_from("<I", exe_buf, off + 8)[0]
            raw_name = exe_buf[off + str_off : off + cmdsize].split(b"\x00", 1)[0].decode("utf-8", "ignore")
            if raw_name == install_name:
                return  # Already injected
        elif cmd == 0x19:  # LC_SEGMENT_64
            nsects = struct.unpack_from("<I", exe_buf, off + 64)[0]
            soff = off + 72
            for _s in range(nsects):
                s_size = struct.unpack_from("<Q", exe_buf, soff + 40)[0]
                s_foff = struct.unpack_from("<I", exe_buf, soff + 48)[0]
                if s_size > 0 and s_foff > 0:
                    first_sect_off = min(first_sect_off, s_foff)
                soff += 80
        off += cmdsize

    name_bytes = install_name.encode("utf-8") + b"\x00"
    raw_len = 24 + len(name_bytes)
    cmdsize = (raw_len + 7) & ~7
    pad_len = cmdsize - raw_len

    insert_off = 32 + sizeofcmds
    if insert_off + cmdsize > first_sect_off:
        raise RuntimeError(
            f"Insufficient Mach-O header padding: need {insert_off + cmdsize}, first section @ {first_sect_off}"
        )

    lc_bytes = struct.pack("<IIIIII", 0x0C, cmdsize, 24, 2, 0x00010000, 0x00010000) + name_bytes + (b"\x00" * pad_len)
    exe_buf[insert_off : insert_off + cmdsize] = lc_bytes
    struct.pack_into("<II", exe_buf, 16, ncmds + 1, sizeofcmds + cmdsize)


def patch_gluads_json(raw_bytes: bytes) -> bytes:
    obj = json.loads(raw_bytes.decode("utf-8"))
    obj["disabled"] = {"gluAds": True}
    if isinstance(obj.get("csdk"), dict) and isinstance(obj["csdk"].get("gluAds"), dict):
        obj["csdk"]["gluAds"]["disabled"] = {"gluAds": True}
    return (json.dumps(obj, indent=4) + "\n").encode("utf-8")


def patch_info_plist(raw_bytes: bytes) -> bytes:
    pl = plistlib.loads(raw_bytes)
    pl["UIFileSharingEnabled"] = True
    pl["LSSupportsOpeningDocumentsInPlace"] = True
    pl["CADisableMinimumFrameDurationOnPhone"] = True
    pl.pop("UISupportedDevices", None)
    return plistlib.dumps(pl, fmt=plistlib.FMT_XML)


def make_unix_zipinfo(filename: str, is_exec: bool = False) -> zipfile.ZipInfo:
    zi = zipfile.ZipInfo(filename=filename, date_time=(2026, 12, 29, 12, 0, 0))
    zi.create_system = 3  # UNIX
    mode = 0o100755 if is_exec else 0o100644
    zi.external_attr = (mode & 0xFFFF) << 16
    zi.compress_type = zipfile.ZIP_DEFLATED
    return zi


def package_ipa(base_ipa: str, dylib_path: str, config_path: str, baseline_path: str, out_ipa: str) -> None:
    if not os.path.isfile(base_ipa):
        raise FileNotFoundError(f"Base IPA not found: {base_ipa}")
    if not os.path.isfile(dylib_path):
        raise FileNotFoundError(f"Compiled arm64 dylib not found: {dylib_path}")
    if not os.path.isfile(config_path):
        raise FileNotFoundError(f"Config JSON not found: {config_path}")
    if not os.path.isfile(baseline_path):
        raise FileNotFoundError(f"Golden baseline bundle not found: {baseline_path}")

    with open(dylib_path, "rb") as f:
        dylib_bytes = f.read()
    dylib_magic, dylib_cpu, _, dylib_type = struct.unpack_from("<IIII", dylib_bytes, 0)
    if dylib_magic != 0xFEEDFACF or dylib_cpu != 0x0100000C or dylib_type != 0x6:
        raise RuntimeError("libFCMobileSandbox.dylib is not a valid arm64 MH_DYLIB Mach-O!")

    with open(config_path, "rb") as f:
        config_bytes = f.read()
    json.loads(config_bytes.decode("utf-8"))  # Validate JSON
    with open(baseline_path, "rb") as f:
        baseline_bytes = f.read()
    assert len(baseline_bytes) > 1000, "fcmobile_baseline.bin is unexpectedly small!"

    os.makedirs(os.path.dirname(os.path.abspath(out_ipa)), exist_ok=True)
    tmp_out = out_ipa + ".tmp"

    stripped_entries = 0
    patched_files = []

    with zipfile.ZipFile(base_ipa, "r") as zin, zipfile.ZipFile(
        tmp_out, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            # Strip App Store FairPlay SC_Info and existing _CodeSignature across entire bundle
            if "/_CodeSignature/" in name or name.endswith("/_CodeSignature") or \
               "/SC_Info/" in name or name.endswith("/SC_Info") or \
               name.endswith((".sinf", ".supp", ".supf", ".supx", "iTunesMetadata.plist")):
                stripped_entries += 1
                continue

            # Skip if re-running on an already packaged IPA
            if name in (
                "Payload/FIFAMobile.app/Frameworks/libFCMobileSandbox.dylib",
                "Payload/FIFAMobile.app/fcmobile_config.json",
                "Payload/FIFAMobile.app/fcmobile_baseline.bin",
            ):
                continue

            data = zin.read(name)

            if name == "Payload/FIFAMobile.app/FIFAMobile":
                exe_buf = bytearray(data)
                report = apply_arm64_trampolines_and_verify(exe_buf)
                inject_lc_load_dylib(exe_buf, DYLIB_INSTALL_NAME)
                zi = make_unix_zipinfo(name, is_exec=True)
                zout.writestr(zi, bytes(exe_buf))
                patched_files.append((name, report))
            elif name == "Payload/FIFAMobile.app/Info.plist":
                new_plist = patch_info_plist(data)
                zi = make_unix_zipinfo(name, is_exec=False)
                zout.writestr(zi, new_plist)
                patched_files.append((name, "UIFileSharingEnabled + ProMotion 120Hz"))
            elif name in (
                "Payload/FIFAMobile.app/GluAdsIOSConfigProd.json",
                "Payload/FIFAMobile.app/GluAdsIOSConfigDebug.json",
            ):
                new_ads = patch_gluads_json(data)
                zi = make_unix_zipinfo(name, is_exec=False)
                zout.writestr(zi, new_ads)
                patched_files.append((name, "disabled.gluAds = true"))
            else:
                # Preserve original ZipInfo permissions and compression cleanly
                new_zi = zipfile.ZipInfo(filename=info.filename, date_time=info.date_time)
                new_zi.create_system = info.create_system
                new_zi.external_attr = info.external_attr
                new_zi.compress_type = info.compress_type
                zout.writestr(new_zi, data)

        # Embed arm64 companion dylib & default runtime config
        zout.writestr(
            make_unix_zipinfo("Payload/FIFAMobile.app/Frameworks/libFCMobileSandbox.dylib", is_exec=True),
            dylib_bytes,
        )
        zout.writestr(
            make_unix_zipinfo("Payload/FIFAMobile.app/fcmobile_config.json", is_exec=False),
            config_bytes,
        )
        zout.writestr(
            make_unix_zipinfo("Payload/FIFAMobile.app/fcmobile_baseline.bin", is_exec=False),
            baseline_bytes,
        )

    if os.path.exists(out_ipa):
        os.remove(out_ipa)
    os.replace(tmp_out, out_ipa)

    # Full post-packaging integrity verification
    with zipfile.ZipFile(out_ipa, "r") as zver:
        bad = zver.testzip()
        if bad is not None:
            raise RuntimeError(f"ZIP CRC verification failed on entry: {bad}")
        assert "Payload/FIFAMobile.app/Frameworks/libFCMobileSandbox.dylib" in zver.namelist()
        assert "Payload/FIFAMobile.app/fcmobile_config.json" in zver.namelist()
        assert "Payload/FIFAMobile.app/fcmobile_baseline.bin" in zver.namelist()
        for n in zver.namelist():
            assert "/SC_Info/" not in n and "/_CodeSignature/" not in n, f"Residual signature/DRM entry: {n}"

    sha256 = hashlib.sha256()
    with open(out_ipa, "rb") as f:
        while True:
            blk = f.read(1024 * 1024)
            if not blk:
                break
            sha256.update(blk)

    fsize = os.path.getsize(out_ipa)
    print(f"[OK] Packaged IPA: {out_ipa}")
    print(f"[OK] Size: {fsize:,} bytes ({fsize / (1024*1024):.2f} MiB)")
    print(f"[OK] SHA-256: {sha256.hexdigest()}")
    print(f"[OK] Stripped DRM/Signature entries: {stripped_entries}")
    for pf, detail in patched_files:
        if isinstance(detail, dict):
            print(f"[OK] Patched {pf}: {json.dumps(detail, indent=2)}")
        else:
            print(f"[OK] Patched {pf}: {detail}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Package FC Mobile v28.0.01 LocalSandbox IPA (v2.0)")
    ap.add_argument("--base-ipa", default=r"e:\com.ea.ios.fifamobile_28.0.01_und3fined.ipa")
    ap.add_argument("--dylib", default=r"E:\FCMobile-LocalSandbox\dist\libFCMobileSandbox.dylib")
    ap.add_argument("--config", default=r"E:\FCMobile-LocalSandbox\presets\fcmobile_config.json")
    ap.add_argument("--baseline", default=r"E:\FCMobile-LocalSandbox\presets\fcmobile_baseline.bin")
    ap.add_argument("--out-ipa", default=r"E:\FCMobile_v28.0.01_LocalSandbox_v2.0.ipa")
    ap.add_argument("--dry-run-binary-test", action="store_true", help="Test ARM64 binary patching in memory only")
    args = ap.parse_args()

    if args.dry_run_binary_test:
        with zipfile.ZipFile(args.base_ipa, "r") as zf:
            exe_buf = bytearray(zf.read("Payload/FIFAMobile.app/FIFAMobile"))
        report = apply_arm64_trampolines_and_verify(exe_buf)
        inject_lc_load_dylib(exe_buf, DYLIB_INSTALL_NAME)
        print("[DRY-RUN PASS] ARM64 trampolines & LC_LOAD_DYLIB verified via Capstone:")
        print(json.dumps(report, indent=2))
        return 0

    package_ipa(args.base_ipa, args.dylib, args.config, args.baseline, args.out_ipa)
    return 0


if __name__ == "__main__":
    sys.exit(main())
