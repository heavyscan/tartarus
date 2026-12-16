#!/usr/bin/env python3
"""
HeavyScan Tartarus Pre-Parse Structural Integrity, Multi-Region Entropy, Section W+X Map,
Steganography/Overlay Carving, and Cascading Auto-Unpacker.
"""

import os
import math
import shutil
import struct
import hashlib
import subprocess
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple

SAMPLE_CHUNK_SIZE = 65536
ENTROPY_PACKED_THRESHOLD = 7.15
NULL_RATIO_SUSPICIOUS = 0.68
NULL_RATIO_CORRUPT = 0.96

_KNOWN_PE_MACHINES = {
    0x0: "UNKNOWN", 0x14C: "I386 (x86)", 0x8664: "AMD64 (x64)",
    0x1C0: "ARM", 0x1C4: "ARMNT", 0xAA64: "ARM64",
    0x5032: "RISCV32", 0x5064: "RISCV64", 0x200: "IA64",
}

_IMAGE_MARKERS = {
    "PNG": {"header": b"\x89PNG\r\n\x1a\n", "eof": b"\x00\x00\x00\x00IEND\xaeB`\x82"},
    "JPEG": {"header": b"\xff\xd8\xff", "eof": b"\xff\xd9"},
    "GIF": {"header": b"GIF8", "eof": b"\x3b"},
}


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    counts = Counter(data)
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 4)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def analyze_integrity_and_sections(file_path: str) -> Dict[str, Any]:
    """
    Fast (<100ms) pre-parse binary integrity check, multi-region entropy analysis,
    binary padding/bloating detection (MITRE T1027.001), and PE/ELF section W+X map.
    """
    issues: List[Dict[str, str]] = []
    flags = {
        "truncated": False,
        "null_padded": False,
        "binary_bloating_evasion": False,
        "high_entropy": False,
        "header_corrupt": False,
        "sections_oob": False,
        "wx_sections": False,
        "has_overlay": False,
    }
    sections: List[Dict[str, Any]] = []
    format_details: Dict[str, Any] = {}
    region_entropy = {"head": 0.0, "middle": 0.0, "tail": 0.0, "sampled_composite": 0.0}

    try:
        file_size = os.path.getsize(file_path)
    except OSError:
        return {
            "status": "error",
            "issues": [{"severity": "critical", "code": "FILE_UNREADABLE", "message": "Arquivo inacessível."}],
            "flags": flags,
            "sections": [],
            "region_entropy": region_entropy,
            "null_ratio": 0.0,
            "format_details": {},
        }

    if file_size == 0:
        issues.append({"severity": "critical", "code": "FILE_EMPTY", "message": "Arquivo vazio (0 bytes)."})
        return {
            "status": "corrupt",
            "issues": issues,
            "flags": flags,
            "sections": [],
            "region_entropy": region_entropy,
            "null_ratio": 1.0,
            "format_details": {},
        }

    # Read up to 64 MB directly for fast structural & null-ratio checks; stream if larger
    max_direct = 64 * 1024 * 1024
    with open(file_path, "rb") as f:
        if file_size <= max_direct:
            data = f.read()
            null_count = data.count(0)
            head_chunk = data[:SAMPLE_CHUNK_SIZE]
            mid_off = max(0, (file_size // 2) - (SAMPLE_CHUNK_SIZE // 2))
            mid_chunk = data[mid_off:mid_off + SAMPLE_CHUNK_SIZE]
            tail_chunk = data[max(0, file_size - SAMPLE_CHUNK_SIZE):]
        else:
            head_chunk = f.read(SAMPLE_CHUNK_SIZE)
            f.seek(max(0, (file_size // 2) - (SAMPLE_CHUNK_SIZE // 2)))
            mid_chunk = f.read(SAMPLE_CHUNK_SIZE)
            f.seek(max(0, file_size - SAMPLE_CHUNK_SIZE))
            tail_chunk = f.read(SAMPLE_CHUNK_SIZE)
            f.seek(0)
            data = f.read(4 * 1024 * 1024)  # First 4MB for header/section parsing
            null_count = head_chunk.count(0) + mid_chunk.count(0) + tail_chunk.count(0)

    denom = file_size if file_size <= max_direct else max(1, len(head_chunk) + len(mid_chunk) + len(tail_chunk))
    null_ratio = round(null_count / max(1, denom), 4)

    region_entropy["head"] = shannon_entropy(head_chunk)
    region_entropy["middle"] = shannon_entropy(mid_chunk)
    region_entropy["tail"] = shannon_entropy(tail_chunk)
    region_entropy["sampled_composite"] = shannon_entropy(head_chunk + mid_chunk + tail_chunk)

    # Detect binary padding / bloating (high entropy payload + near-zero entropy tail)
    if file_size > SAMPLE_CHUNK_SIZE * 2 and region_entropy["head"] >= 6.2 and region_entropy["tail"] < 0.35:
        flags["null_padded"] = True
        flags["binary_bloating_evasion"] = True
        issues.append({
            "severity": "high",
            "code": "BINARY_PADDING_EVASION",
            "message": (
                f"Detectada inflação artificial de binário (Binary Padding / T1027.001): "
                f"início com entropia {region_entropy['head']} bits/byte e cauda com entropia {region_entropy['tail']} bits/byte."
            ),
        })
    elif null_ratio >= NULL_RATIO_CORRUPT:
        flags["null_padded"] = True
        issues.append({
            "severity": "high",
            "code": "NULL_NEAR_TOTAL",
            "message": f"Arquivo contém {null_ratio:.1%} de bytes nulos (possível dump de memória bruto ou corrupção).",
        })
    elif null_ratio >= NULL_RATIO_SUSPICIOUS:
        flags["null_padded"] = True
        issues.append({
            "severity": "medium",
            "code": "NULL_DOMINATED",
            "message": f"Alta proporção de bytes nulos ({null_ratio:.1%}) — provável null-padding.",
        })

    if max(region_entropy["head"], region_entropy["middle"], region_entropy["sampled_composite"]) >= ENTROPY_PACKED_THRESHOLD:
        flags["high_entropy"] = True
        issues.append({
            "severity": "info",
            "code": "HIGH_ENTROPY_REGION",
            "message": f"Região de alta entropia detectada (máx {max(region_entropy.values()):.2f}/8.0) — indicativo de packer ou payload cifrado.",
        })

    # ── PE Structural & Section W+X Analysis ──────────────────────────────
    if data[:2] == b"MZ":
        format_details["container"] = "PE"
        if len(data) < 0x40:
            flags["truncated"] = True
            issues.append({"severity": "high", "code": "PE_DOS_TRUNCATED", "message": "Cabeçalho DOS truncado antes de e_lfanew."})
        else:
            (e_lfanew,) = struct.unpack_from("<I", data, 0x3C)
            if e_lfanew == 0 or e_lfanew > len(data) - 4:
                if e_lfanew > file_size - 4:
                    flags["header_corrupt"] = True
                    issues.append({"severity": "critical", "code": "PE_LFANEW_OOB", "message": f"e_lfanew ({e_lfanew:#x}) fora dos limites do arquivo."})
            elif data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
                coff_off = e_lfanew + 4
                if len(data) >= coff_off + 20:
                    machine, num_sections, timestamp, _, _, size_opt, characteristics = struct.unpack_from("<HHIIIHH", data, coff_off)
                    format_details["machine"] = _KNOWN_PE_MACHINES.get(machine, f"{machine:#06x}")
                    format_details["num_sections"] = num_sections
                    format_details["compile_timestamp_raw"] = timestamp
                    format_details["is_dll"] = bool(characteristics & 0x2000)

                    opt_off = coff_off + 20
                    image_size = 0
                    if size_opt >= 2 and len(data) >= opt_off + 2:
                        (opt_magic,) = struct.unpack_from("<H", data, opt_off)
                        format_details["pe_type"] = "PE32+" if opt_magic == 0x20B else ("PE32" if opt_magic == 0x10B else f"{opt_magic:#x}")
                        if opt_magic in (0x10B, 0x20B) and len(data) >= opt_off + 64:
                            (entry_rva,) = struct.unpack_from("<I", data, opt_off + 16)
                            (image_size,) = struct.unpack_from("<I", data, opt_off + 56)
                            (hdr_size,) = struct.unpack_from("<I", data, opt_off + 60)
                            format_details["entry_point_rva"] = f"{entry_rva:#x}"
                            format_details["image_size"] = image_size
                            if hdr_size > file_size:
                                flags["header_corrupt"] = True
                                issues.append({"severity": "high", "code": "PE_HEADER_OOB", "message": f"SizeOfHeaders ({hdr_size}) excede o tamanho do arquivo ({file_size})."})

                    sec_table_off = opt_off + size_opt
                    max_end_raw = 0
                    for idx in range(min(num_sections, 96)):
                        s_off = sec_table_off + idx * 40
                        if s_off + 40 > len(data):
                            flags["truncated"] = True
                            issues.append({"severity": "high", "code": "PE_SECTION_TABLE_TRUNCATED", "message": f"Tabela de seções truncada no índice {idx}."})
                            break
                        raw_name = data[s_off:s_off + 8].split(b"\x00", 1)[0].decode("latin-1", errors="replace").strip() or f"sec_{idx}"
                        v_size, v_addr, raw_size, raw_ptr = struct.unpack_from("<IIII", data, s_off + 8)
                        (chars,) = struct.unpack_from("<I", data, s_off + 36)

                        is_r = bool(chars & 0x40000000)
                        is_w = bool(chars & 0x80000000)
                        is_x = bool(chars & 0x20000000)
                        perms = f"{'R' if is_r else '-'}{'W' if is_w else '-'}{'X' if is_x else '-'}"
                        is_wx = is_w and is_x

                        sec_ent = 0.0
                        if raw_ptr > 0 and raw_size > 0:
                            end_ptr = raw_ptr + raw_size
                            if end_ptr > max_end_raw:
                                max_end_raw = end_ptr
                            if end_ptr > file_size:
                                flags["sections_oob"] = True
                                issues.append({
                                    "severity": "medium",
                                    "code": "PE_SECTION_OOB",
                                    "message": f"Seção '{raw_name}' ({raw_ptr:#x}+{raw_size:#x}) excede o tamanho do arquivo ({file_size:#x}).",
                                })
                            if raw_ptr < len(data):
                                sec_bytes = data[raw_ptr:min(len(data), raw_ptr + min(raw_size, 2097152))]
                                sec_ent = shannon_entropy(sec_bytes)

                        anomaly = []
                        if is_wx:
                            flags["wx_sections"] = True
                            anomaly.append("W+X (Self-Modifying / Unpacker Stub)")
                        if sec_ent >= ENTROPY_PACKED_THRESHOLD and raw_size > 512:
                            flags["high_entropy"] = True
                            anomaly.append("Packed/Encrypted Entropy")
                        if raw_size == 0 and v_size > 4096 and is_x:
                            anomaly.append("Virtual-Only Executable Section (Unpacking Buffer)")
                        if raw_name.upper().startswith(("UPX", ".ASPACK", ".THEMIDA", ".VMP", ".ENIGMA", ".MPRESS", ".NSP")):
                            anomaly.append(f"Known Packer Section ({raw_name})")

                        if is_wx:
                            issues.append({
                                "severity": "high",
                                "code": "PE_SECTION_WX",
                                "message": f"Seção PE '{raw_name}' possui permissão simultânea de Escrita e Execução (RWX) — forte indicador de packer ou injeção.",
                            })

                        sections.append({
                            "name": raw_name,
                            "virtual_address": f"{v_addr:#x}",
                            "virtual_size": v_size,
                            "raw_offset": raw_ptr,
                            "raw_offset_hex": f"{raw_ptr:#x}",
                            "raw_size": raw_size,
                            "permissions": perms,
                            "is_wx": is_wx,
                            "entropy": sec_ent,
                            "anomalies": anomaly,
                        })

                    if max_end_raw > 0 and file_size > max_end_raw + 64:
                        overlay_size = file_size - max_end_raw
                        overlay_ent = 0.0
                        if max_end_raw < len(data):
                            overlay_ent = shannon_entropy(data[max_end_raw:min(len(data), max_end_raw + 1048576)])
                        flags["has_overlay"] = True
                        format_details["overlay"] = {
                            "offset": max_end_raw,
                            "offset_hex": f"{max_end_raw:#x}",
                            "size": overlay_size,
                            "entropy": overlay_ent,
                        }
                        issues.append({
                            "severity": "medium" if overlay_ent >= 6.8 else "info",
                            "code": "PE_OVERLAY_DETECTED",
                            "message": f"Overlay PE detectado após a última seção em {max_end_raw:#x} ({overlay_size:,} bytes, entropia {overlay_ent}).",
                        })

                    if image_size > 0 and file_size > image_size * 4 and not flags["has_overlay"]:
                        flags["null_padded"] = True
                        issues.append({
                            "severity": "medium",
                            "code": "PE_LARGER_THAN_IMAGE",
                            "message": f"Arquivo ({file_size:,} B) é {file_size // image_size}x maior que SizeOfImage ({image_size:#x}).",
                        })

    # ── ELF Structural & Section W+X Analysis ─────────────────────────────
    elif data[:4] == b"\x7fELF" and len(data) >= 64:
        format_details["container"] = "ELF"
        ei_class = data[4]
        ei_data = data[5]
        endian = "<" if ei_data == 1 else ">"
        format_details["elf_class"] = "ELF64" if ei_class == 2 else "ELF32"
        format_details["endianness"] = "little" if ei_data == 1 else "big"

        try:
            if ei_class == 2:
                (e_shoff,) = struct.unpack_from(f"{endian}Q", data, 40)
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 58)
            else:
                (e_shoff,) = struct.unpack_from(f"{endian}I", data, 32)
                e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(f"{endian}HHH", data, 46)

            strtab = b""
            if e_shoff > 0 and e_shstrndx < e_shnum:
                st_entry = e_shoff + e_shstrndx * e_shentsize
                if st_entry + e_shentsize <= len(data):
                    if ei_class == 2:
                        st_off, st_sz = struct.unpack_from(f"{endian}QQ", data, st_entry + 24)
                    else:
                        st_off, st_sz = struct.unpack_from(f"{endian}II", data, st_entry + 16)
                    if st_off + st_sz <= len(data):
                        strtab = data[st_off:st_off + min(st_sz, 262144)]

            for idx in range(min(e_shnum, 96)):
                sh_pos = e_shoff + idx * e_shentsize
                if sh_pos + e_shentsize > len(data):
                    break
                if ei_class == 2:
                    sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(f"{endian}IIQQQQ", data, sh_pos)
                else:
                    sh_name_idx, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(f"{endian}IIIIII", data, sh_pos)

                if sh_type == 0 and idx == 0:
                    continue
                sname = f"sec_{idx}"
                if strtab and sh_name_idx < len(strtab):
                    sname = strtab[sh_name_idx:].split(b"\x00", 1)[0].decode("latin-1", errors="replace") or sname

                is_w = bool(sh_flags & 0x1)
                is_a = bool(sh_flags & 0x2)
                is_x = bool(sh_flags & 0x4)
                perms = f"{'R' if is_a else '-'}{'W' if is_w else '-'}{'X' if is_x else '-'}"
                is_wx = is_w and is_x
                sec_ent = 0.0
                if sh_type != 8 and sh_offset > 0 and sh_size > 0 and sh_offset < len(data):
                    sec_ent = shannon_entropy(data[sh_offset:min(len(data), sh_offset + min(sh_size, 2097152))])

                anomaly = []
                if is_wx:
                    flags["wx_sections"] = True
                    anomaly.append("W+X Segment/Section")
                    issues.append({
                        "severity": "high",
                        "code": "ELF_SECTION_WX",
                        "message": f"Seção ELF '{sname}' possui flag simultânea SHF_WRITE | SHF_EXECINSTR (RWX).",
                    })
                if sec_ent >= ENTROPY_PACKED_THRESHOLD and sh_size > 512:
                    flags["high_entropy"] = True
                    anomaly.append("High Entropy")

                sections.append({
                    "name": sname,
                    "virtual_address": f"{sh_addr:#x}",
                    "virtual_size": sh_size,
                    "raw_offset": sh_offset,
                    "raw_offset_hex": f"{sh_offset:#x}",
                    "raw_size": 0 if sh_type == 8 else sh_size,
                    "permissions": perms,
                    "is_wx": is_wx,
                    "entropy": sec_ent,
                    "anomalies": anomaly,
                })
        except Exception:
            pass

    status = "healthy"
    if flags["header_corrupt"] or flags["truncated"]:
        status = "corrupt_or_truncated"
    elif flags["wx_sections"] or flags["binary_bloating_evasion"]:
        status = "anomalous"
    elif issues:
        status = "warnings"

    return {
        "status": status,
        "issues": issues[:30],
        "flags": flags,
        "sections": sections[:64],
        "region_entropy": region_entropy,
        "null_ratio": null_ratio,
        "format_details": format_details,
    }


def extract_steganography_and_overlays(file_path: str, integrity_res: Dict[str, Any], artifacts_dir: str) -> List[Dict[str, Any]]:
    """
    Scans for data appended after PNG/JPEG/GIF EOF markers, embedded secondary MZ/ELF payloads,
    and PE overlays. Saves carved artifacts to `artifacts_dir`.
    """
    carved: List[Dict[str, Any]] = []
    try:
        fsize = os.path.getsize(file_path)
        if fsize == 0 or fsize > 80 * 1024 * 1024:
            return carved
        with open(file_path, "rb") as f:
            data = f.read()
    except Exception:
        return carved

    os.makedirs(artifacts_dir, exist_ok=True)

    # 1. Check Image EOF trailing payloads
    for fmt, markers in _IMAGE_MARKERS.items():
        hdr = markers["header"]
        eof = markers["eof"]
        if data.startswith(hdr):
            eof_pos = data.find(eof, len(hdr))
            if eof_pos != -1:
                payload_start = eof_pos + len(eof)
                trailing = data[payload_start:]
                if len(trailing) >= 64 and trailing.count(0) < len(trailing) * 0.98:
                    sha = _sha256_bytes(trailing)
                    ext = ".exe" if trailing[:2] == b"MZ" else (".zip" if trailing[:2] == b"PK" else ".bin")
                    out_name = f"stego_eof_{fmt.lower()}_{sha[:10]}{ext}"
                    out_path = os.path.join(artifacts_dir, out_name)
                    with open(out_path, "wb") as out_f:
                        out_f.write(trailing)
                    carved.append({
                        "type": f"{fmt}_EOF_STEGANOGRAPHY",
                        "filename": out_name,
                        "path": out_path,
                        "offset_hex": f"{payload_start:#x}",
                        "size_bytes": len(trailing),
                        "entropy": shannon_entropy(trailing),
                        "sha256": sha,
                        "magic_hint": "Embedded PE (MZ)" if trailing[:2] == b"MZ" else ("ZIP/Archive" if trailing[:2] == b"PK" else "Raw Binary Blob"),
                    })

    # 2. Extract PE Overlay if non-trivial
    overlay_info = (integrity_res.get("format_details") or {}).get("overlay")
    if overlay_info and overlay_info.get("size", 0) >= 128:
        off = overlay_info["offset"]
        ov_bytes = data[off:]
        if ov_bytes and ov_bytes.count(0) < len(ov_bytes) * 0.95:
            sha = _sha256_bytes(ov_bytes)
            magic_hint = "Raw Overlay Data"
            ext = ".bin"
            if ov_bytes[:2] == b"MZ":
                magic_hint = "Embedded PE in Overlay"
                ext = ".exe"
            elif ov_bytes[:4] == b"\x7fELF":
                magic_hint = "Embedded ELF in Overlay"
                ext = ".elf"
            elif ov_bytes[:2] == b"PK":
                magic_hint = "Embedded ZIP/JAR/OOXML in Overlay"
                ext = ".zip"
            elif b"AU3!EA0" in ov_bytes[:2048] or bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d41553321") in ov_bytes:
                magic_hint = "Compiled AutoIt3 Script in Overlay"
                ext = ".a3x"

            out_name = f"pe_overlay_{sha[:10]}{ext}"
            out_path = os.path.join(artifacts_dir, out_name)
            with open(out_path, "wb") as out_f:
                out_f.write(ov_bytes[:25 * 1024 * 1024])
            carved.append({
                "type": "PE_OVERLAY",
                "filename": out_name,
                "path": out_path,
                "offset_hex": f"{off:#x}",
                "size_bytes": len(ov_bytes),
                "entropy": overlay_info.get("entropy", shannon_entropy(ov_bytes[:262144])),
                "sha256": sha,
                "magic_hint": magic_hint,
            })

    return carved


def auto_unpack_cascade(file_path: str, integrity_res: Dict[str, Any], work_dir: str) -> Dict[str, Any]:
    """
    Tartarus 'Unpack before analysing' cascade:
      1. Detects UPX / known packer markers in sections or raw bytes.
      2. Attempts host `upx -d` or `kali-sandbox` `upx -d` unpacking into `work_dir/artifacts/`.
      3. Carves steganographic EOF payloads & PE overlays.
      4. If an unpacked primary executable is obtained, returns `analysis_target_path` pointing
         to the unpacked payload so Tartarus / capa / FLOSS inspect the real unpacked code!
    """
    artifacts_dir = os.path.join(work_dir, "artifacts")
    os.makedirs(artifacts_dir, exist_ok=True)

    result: Dict[str, Any] = {
        "packer_detected": None,
        "unpacked_success": False,
        "unpack_method": None,
        "unpacked_artifact": None,
        "analysis_target_path": file_path,
        "carved_artifacts": [],
        "attempts": [],
    }

    # Carve overlays & EOF stego first
    carved = extract_steganography_and_overlays(file_path, integrity_res, artifacts_dir)
    result["carved_artifacts"] = [
        {k: v for k, v in item.items() if k != "path"}
        for item in carved
    ]

    # Detect packer signature
    sec_names = [s.get("name", "").upper() for s in integrity_res.get("sections", [])]
    has_upx = any("UPX" in sn for sn in sec_names)
    if not has_upx:
        try:
            with open(file_path, "rb") as f:
                head = f.read(262144)
            if b"UPX!" in head or b"UPX0" in head or b"UPX1" in head:
                has_upx = True
            elif any(".VMP" in sn for sn in sec_names):
                result["packer_detected"] = "VMProtect"
            elif any("THEMIDA" in sn or ".WINLIC" in sn for sn in sec_names):
                result["packer_detected"] = "Themida / WinLicense"
            elif any("ASPACK" in sn for sn in sec_names):
                result["packer_detected"] = "ASPack"
            elif any("MPRESS" in sn for sn in sec_names):
                result["packer_detected"] = "MPRESS"
        except Exception:
            pass

    if has_upx:
        result["packer_detected"] = "UPX"
        base_name = os.path.basename(file_path)
        unpacked_name = f"unpacked_{base_name}"
        unpacked_path = os.path.join(artifacts_dir, unpacked_name)

        # Method 1a: Host `upx -d`
        if shutil.which("upx"):
            try:
                shutil.copy2(file_path, unpacked_path)
                proc = subprocess.run(["upx", "-d", "-q", unpacked_path], capture_output=True, text=True, timeout=20)
                if proc.returncode == 0 and os.path.isfile(unpacked_path) and os.path.getsize(unpacked_path) > os.path.getsize(file_path):
                    with open(unpacked_path, "rb") as uf:
                        u_bytes = uf.read()
                    result["unpacked_success"] = True
                    result["unpack_method"] = "upx_host"
                    result["analysis_target_path"] = unpacked_path
                    result["unpacked_artifact"] = {
                        "filename": unpacked_name,
                        "size_bytes": len(u_bytes),
                        "sha256": _sha256_bytes(u_bytes),
                        "entropy": shannon_entropy(u_bytes[:524288]),
                    }
                    result["attempts"].append({"method": "upx_host", "status": "success"})
                    return result
                else:
                    if os.path.exists(unpacked_path):
                        os.remove(unpacked_path)
                    result["attempts"].append({"method": "upx_host", "status": "failed", "detail": proc.stderr.strip()[:200]})
            except Exception as e:
                result["attempts"].append({"method": "upx_host", "status": "error", "detail": str(e)[:200]})

        # Method 1b: `kali-sandbox` container `upx -d`
        if shutil.which("docker"):
            try:
                tmp_in = f"/tmp/upx_in_{os.getpid()}_{base_name}"
                tmp_out = f"/tmp/upx_out_{os.getpid()}_{base_name}"
                subprocess.run(["docker", "cp", "-L", file_path, f"kali-sandbox:{tmp_in}"], capture_output=True, timeout=12)
                proc = subprocess.run(
                    ["docker", "exec", "kali-sandbox", "upx", "-d", "-q", "-o", tmp_out, tmp_in],
                    capture_output=True, text=True, timeout=25
                )
                if proc.returncode == 0:
                    subprocess.run(["docker", "cp", f"kali-sandbox:{tmp_out}", unpacked_path], capture_output=True, timeout=12)
                subprocess.run(["docker", "exec", "kali-sandbox", "rm", "-f", tmp_in, tmp_out], capture_output=True, timeout=8)

                if os.path.isfile(unpacked_path) and os.path.getsize(unpacked_path) > 0:
                    with open(unpacked_path, "rb") as uf:
                        u_bytes = uf.read()
                    result["unpacked_success"] = True
                    result["unpack_method"] = "upx_kali_sandbox"
                    result["analysis_target_path"] = unpacked_path
                    result["unpacked_artifact"] = {
                        "filename": unpacked_name,
                        "size_bytes": len(u_bytes),
                        "sha256": _sha256_bytes(u_bytes),
                        "entropy": shannon_entropy(u_bytes[:524288]),
                    }
                    result["attempts"].append({"method": "upx_kali_sandbox", "status": "success"})
                    return result
                else:
                    result["attempts"].append({"method": "upx_kali_sandbox", "status": "failed", "detail": proc.stderr.strip()[:200]})
            except Exception as e:
                result["attempts"].append({"method": "upx_kali_sandbox", "status": "error", "detail": str(e)[:200]})

    # Method 2: If an embedded PE was carved from Stego EOF or Overlay, promote info
    for item in carved:
        if "Embedded PE" in item.get("magic_hint", "") and os.path.isfile(item.get("path", "")):
            result["attempts"].append({
                "method": "carved_embedded_pe",
                "status": "extracted",
                "artifact": item["filename"],
                "sha256": item["sha256"],
            })

    return result
