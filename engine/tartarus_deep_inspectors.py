#!/usr/bin/env python3
"""
HeavyScan Tartarus Deep Binary & Format Inspectors:
  1. FLARE FLOSS (stack, tight, decoded strings) + FLARE capa (ATT&CK / MBC capabilities) + StringSifter Scorer
  2. Speakeasy Windows API Emulator (PE / DLL / Driver / Shellcode) + Anti-VM / Anti-Analysis Audit
  3. Office VBA / Excel 4.0 XLM Macro Inspector (oletools) with Obfuscation Score (0-100)
  4. Dual-PRNG AutoIt3 Script Decryptor & Decompiler (MT19937 + RanRot + autoit-ripper)
  5. .NET Obfuscator Detector (10 signatures via dnfile), Identifier Entropy & #US Heap Extractor
  6. Function Inventory & Call Graph Builder (Rizin aflj/agCj) for Cytoscape.js Dagre Graph
"""

import os
import re
import math
import json
import shutil
import struct
import subprocess
from typing import Any, Dict, List, Optional, Tuple


# ===========================================================================
# 1. StringSifter Analytical Relevance Scorer + FLARE FLOSS & FLARE capa
# ===========================================================================

_HIGH_VALUE_PATTERNS = [
    (re.compile(r"https?://[^\s\"'<>]{6,}", re.I), 4.8, "network_url"),
    (re.compile(r"\b(?:stratum\+tcp|ws|wss|ftp)://", re.I), 4.6, "c2_protocol"),
    (re.compile(r"(?:HKEY_LOCAL_MACHINE|HKLM|HKEY_CURRENT_USER|HKCU)\\[^\s\"']+", re.I), 4.2, "registry_key"),
    (re.compile(r"CurrentVersion\\Run", re.I), 4.7, "persistence_run_key"),
    (re.compile(r"(?:powershell|pwsh|cmd\.exe|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|schtasks|vssadmin|wbadmin|bcdedit)", re.I), 4.4, "lolbin_execution"),
    (re.compile(r"(?:-enc|-EncodedCommand|FromBase64String|Invoke-Expression|IEX\b|DownloadString|-ExecutionPolicy\s+Bypass)", re.I), 4.9, "script_evasion"),
    (re.compile(r"(?:Login Data|Local State|Web Data|cookies\.sqlite|key4\.db|wallet\.dat|\\Ethereum\\keystore|\\Telegram Desktop\\tdata)", re.I), 4.9, "credential_stealer_target"),
    (re.compile(r"(?:VirtualAllocEx|WriteProcessMemory|CreateRemoteThread|NtUnmapViewOfSection|QueueUserAPC|MiniDumpWriteDump|lsass\.exe)", re.I), 4.8, "injection_or_dump"),
    (re.compile(r"(?:/etc/shadow|/etc/passwd|authorized_keys|/dev/shm/|memfd_create|LD_PRELOAD|crontab)", re.I), 4.5, "linux_post_exploitation"),
    (re.compile(r"\.pdb$", re.I), 4.1, "pdb_operator_path"),
    (re.compile(r"(?:Mozilla/5\.0|User-Agent:|Authorization:\s*Bearer|X-Beacon|Content-Type:\s*application/)", re.I), 3.7, "http_header"),
    (re.compile(r"(?:Global\\|Local\\)[A-Za-z0-9_.-]{4,}", re.I), 3.9, "mutex_or_named_object"),
]

_NOISE_PATTERNS = re.compile(
    r"^(?:\?AV|\.?AV|__cdecl|__stdcall|__fastcall|__thiscall|_Z[A-Z0-9]|std::|core::|alloc::|runtime\.|type\.\.|go\.itab\.|\[A-Z_]{2,}\]|@@@|___)"
)


def score_and_sift_strings(
    static_strings: List[str],
    floss_decoded: Optional[List[str]] = None,
    floss_stack: Optional[List[str]] = None,
    floss_tight: Optional[List[str]] = None,
    limit: int = 80,
) -> List[Dict[str, Any]]:
    """
    Ranks all strings (ASCII/UTF-16 + FLOSS decoded/stack/tight) on a 0.0-10.0 relevance scale
    (StringSifter analytical ranking), surfacing C2 URLs, LOLBins, stealer paths, PDBs, and decoded secrets first.
    """
    entries: List[Tuple[str, str]] = []
    for s in (floss_decoded or []):
        entries.append((s, "FLOSS_DECODED"))
    for s in (floss_stack or []):
        entries.append((s, "FLOSS_STACK"))
    for s in (floss_tight or []):
        entries.append((s, "FLOSS_TIGHT"))
    for s in static_strings[:4000]:
        entries.append((s, "STATIC"))

    scored: List[Dict[str, Any]] = []
    seen = set()

    for raw_s, origin in entries:
        s = (raw_s or "").strip()
        if len(s) < 5 or len(s) > 260 or s in seen:
            continue
        seen.add(s)

        base_score = 1.5
        category = "general"

        # Origin boost: strings dynamically obfuscated on stack or decoded by FLOSS are ultra-high signal!
        if origin == "FLOSS_DECODED":
            base_score += 3.8
            category = "decoded_secret"
        elif origin in ("FLOSS_STACK", "FLOSS_TIGHT"):
            base_score += 3.2
            category = "stack_obfuscated"

        for pat, boost, cat in _HIGH_VALUE_PATTERNS:
            if pat.search(s):
                if base_score + boost > base_score:
                    base_score += boost
                    if category in ("general", "stack_obfuscated"):
                        category = cat

        if _NOISE_PATTERNS.search(s):
            base_score -= 1.8

        # Demote pure repeated chars or hex gibberish without spaces/punctuation
        if len(set(s)) <= 3:
            base_score -= 1.5

        final_score = round(max(0.1, min(10.0, base_score)), 2)
        scored.append({
            "string": s,
            "origin": origin,
            "category": category,
            "sifter_score": final_score,
        })

    scored.sort(key=lambda x: (x["sifter_score"], x["origin"] != "STATIC"), reverse=True)
    return scored[:limit]


def run_floss_and_capa(file_path: str, is_native_binary: bool) -> Dict[str, Any]:
    """
    Executes FLARE FLOSS (stack/tight/decoded string recovery) and FLARE capa
    (behavioral capability detection mapped to MITRE ATT&CK and MBC) on host or via `kali-sandbox`.
    """
    out = {
        "floss": {
            "executed": False,
            "decoded_strings": [],
            "stack_strings": [],
            "tight_strings": [],
            "counts": {"decoded": 0, "stack": 0, "tight": 0},
        },
        "capa": {
            "executed": False,
            "total_matches": 0,
            "capabilities": [],
            "mitre_techniques": [],
            "mbc_behaviors": [],
        },
    }
    if not is_native_binary:
        return out
    try:
        fsize = os.path.getsize(file_path)
        if fsize == 0 or fsize > 25 * 1024 * 1024:
            return out
    except OSError:
        return out

    use_host_floss = shutil.which("floss") is not None
    use_host_capa = shutil.which("capa") is not None
    has_docker = shutil.which("docker") is not None

    base_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(file_path))
    remote_tmp = f"/tmp/tartarus_{os.getpid()}_{base_name}"
    copied_to_kali = False

    try:
        if (not use_host_floss or not use_host_capa) and has_docker:
            cp_proc = subprocess.run(["docker", "cp", "-L", file_path, f"kali-sandbox:{remote_tmp}"], capture_output=True, timeout=12)
            copied_to_kali = (cp_proc.returncode == 0)

        # 1. Run FLOSS (positional sample BEFORE `--only decoded stack tight` so argparse doesn't eat the path!)
        floss_json_str = ""
        try:
            if use_host_floss:
                p = subprocess.run(
                    ["floss", "-q", "-j", file_path, "--only", "decoded", "stack", "tight"],
                    capture_output=True, text=True, timeout=22
                )
                floss_json_str = p.stdout
            elif copied_to_kali:
                p = subprocess.run(
                    ["docker", "exec", "kali-sandbox", "floss", "-q", "-j", remote_tmp, "--only", "decoded", "stack", "tight"],
                    capture_output=True, text=True, timeout=24
                )
                floss_json_str = p.stdout
        except Exception:
            pass

        if floss_json_str and "{" in floss_json_str:
            try:
                jstart = floss_json_str.find("{")
                fdata = json.loads(floss_json_str[jstart:])
                strs_obj = fdata.get("strings") or {}
                dec = [x.get("string", "") if isinstance(x, dict) else str(x) for x in (strs_obj.get("decoded_strings") or [])]
                stk = [x.get("string", "") if isinstance(x, dict) else str(x) for x in (strs_obj.get("stack_strings") or [])]
                tgt = [x.get("string", "") if isinstance(x, dict) else str(x) for x in (strs_obj.get("tight_strings") or [])]
                dec = [s for s in dec if s and len(s.strip()) >= 3]
                stk = [s for s in stk if s and len(s.strip()) >= 3]
                tgt = [s for s in tgt if s and len(s.strip()) >= 3]
                out["floss"] = {
                    "executed": True,
                    "decoded_strings": dec[:50],
                    "stack_strings": stk[:50],
                    "tight_strings": tgt[:40],
                    "counts": {"decoded": len(dec), "stack": len(stk), "tight": len(tgt)},
                }
            except Exception:
                pass

        # 2. Run FLARE capa (`capa -q -j`)
        capa_json_str = ""
        try:
            if use_host_capa:
                p = subprocess.run(["capa", "-q", "-j", file_path], capture_output=True, text=True, timeout=28)
                capa_json_str = p.stdout
            elif copied_to_kali:
                p = subprocess.run(
                    ["docker", "exec", "kali-sandbox", "capa", "-q", "-j", remote_tmp],
                    capture_output=True, text=True, timeout=30
                )
                capa_json_str = p.stdout
        except Exception:
            pass

        if capa_json_str and "{" in capa_json_str:
            try:
                jstart = capa_json_str.find("{")
                cdata = json.loads(capa_json_str[jstart:])
                rules = cdata.get("rules") or {}
                cap_list = []
                mitre_list = []
                mbc_list = []
                seen_mitre = set()

                for rname, rdetail in rules.items():
                    meta = rdetail.get("meta") or {}
                    ns = meta.get("namespace") or "general"
                    if meta.get("lib") or ns.startswith("internal/"):
                        continue
                    # Extract matched function addresses
                    addrs = []
                    matches_raw = rdetail.get("matches") or []
                    if isinstance(matches_raw, list):
                        for m_item in matches_raw[:4]:
                            if isinstance(m_item, list) and m_item and isinstance(m_item[0], dict):
                                val = m_item[0].get("value")
                                if isinstance(val, int):
                                    addrs.append(f"0x{val:x}")
                    elif isinstance(matches_raw, dict):
                        for k_addr in list(matches_raw.keys())[:4]:
                            try:
                                addrs.append(f"0x{int(k_addr):x}")
                            except Exception:
                                addrs.append(str(k_addr))

                    attck = meta.get("att&ck") or meta.get("attack") or []
                    rule_attck_ids = []
                    for a in attck:
                        if isinstance(a, dict) and a.get("id"):
                            tid = a["id"]
                            rule_attck_ids.append(tid)
                            if tid not in seen_mitre:
                                seen_mitre.add(tid)
                                mitre_list.append({
                                    "id": tid,
                                    "tactic": a.get("tactic", "Behavioral Capability"),
                                    "name": a.get("technique") or a.get("name") or rname,
                                    "source": f"capa:{rname}",
                                })

                    mbc = meta.get("mbc") or []
                    for mb in mbc:
                        if isinstance(mb, dict) and mb.get("id"):
                            mbc_list.append({
                                "id": mb["id"],
                                "objective": mb.get("objective", ""),
                                "behavior": mb.get("behavior", ""),
                            })

                    cap_list.append({
                        "name": rname,
                        "namespace": ns,
                        "addresses": addrs[:4],
                        "attck_ids": rule_attck_ids,
                    })

                out["capa"] = {
                    "executed": True,
                    "total_matches": len(cap_list),
                    "capabilities": cap_list[:60],
                    "mitre_techniques": mitre_list[:30],
                    "mbc_behaviors": mbc_list[:25],
                }
            except Exception:
                pass
    finally:
        if copied_to_kali:
            try:
                subprocess.run(["docker", "exec", "kali-sandbox", "rm", "-f", remote_tmp], capture_output=True, timeout=6)
            except Exception:
                pass

    return out


# ===========================================================================
# 2. Anti-VM / Anti-Analysis Audit & Speakeasy Windows API Emulation
# ===========================================================================

_ANTI_VM_ARTIFACTS = {
    "VMware": ["vmtoolsd.exe", "vmwaretray.exe", "vmwareuser.exe", "vmmouse.sys", "vmhgfs.sys", "VMware, Inc.", "VMXh"],
    "VirtualBox": ["vboxservice.exe", "vboxtray.exe", "VBoxGuest", "VBoxMouse", "VBoxSF", "VBoxVideo", "innotek GmbH"],
    "QEMU / KVM": ["qemu-ga.exe", "QEMU HARDDISK", "SeaBIOS", "KVMKVMKVM", "Bochs"],
    "Sandboxie / Cuckoo / Analysis": ["SbieDll.dll", "sbiectrl.exe", "cuckoomon.dll", "wireshark.exe", "procmon.exe", "x64dbg.exe", "ida64.exe", "fiddler.exe"],
    "Anti-Debugging APIs": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "OutputDebugStringA", "NtSetInformationThread"],
}


def audit_anti_vm_and_emulate_speakeasy(file_path: str, data: bytes, all_strings: List[str], is_pe: bool) -> Dict[str, Any]:
    """
    1. Audits binary instructions & strings for Anti-VM / Anti-Sandbox / Anti-Debug triggers
       (VMware port 0x5658 / magic 0x564D5868, CPUID hypervisor leaf 0x40000000, RDTSC timing deltas, VM artifacts).
    2. Emulates Windows PE / DLL / Kernel Driver via Speakeasy Emulator (`kali-sandbox` or host),
       capturing WinAPI calls, arguments, simulated network traffic, and RWX memory allocation anomalies!
    """
    evasion_findings: List[Dict[str, str]] = []
    scan_buf = data[:6 * 1024 * 1024]
    str_low = "\n".join(all_strings[:4000]).lower()

    # Check VMware Backdoor magic 'VMXh' (0x564D5868)
    if struct.pack("<I", 0x564D5868) in scan_buf or struct.pack(">I", 0x564D5868) in scan_buf:
        evasion_findings.append({
            "category": "Anti-VM Instruction",
            "indicator": "VMware I/O Backdoor Magic (0x564D5868 / 'VMXh' port 0x5658)",
            "mitre": "T1497.001",
        })
    # Check CPUID Hypervisor Leaf 0x40000000 alongside CPUID opcode 0F A2
    if b"\x0f\xa2" in scan_buf and struct.pack("<I", 0x40000000) in scan_buf:
        evasion_findings.append({
            "category": "Anti-VM Instruction",
            "indicator": "CPUID Hypervisor Vendor Leaf Check (EAX=0x40000000 + CPUID 0F A2)",
            "mitre": "T1497.001",
        })

    for cat_name, markers in _ANTI_VM_ARTIFACTS.items():
        hits = [m for m in markers if m.lower() in str_low]
        if hits:
            evasion_findings.append({
                "category": cat_name,
                "indicator": ", ".join(hits[:6]),
                "mitre": "T1622" if "Debug" in cat_name else "T1497.001",
            })

    speakeasy_res: Dict[str, Any] = {
        "executed": False,
        "entry_points_emulated": 0,
        "api_calls": [],
        "memory_anomalies": [],
        "network_events": [],
        "file_access": [],
        "registry_access": [],
    }

    if is_pe and len(data) <= 15 * 1024 * 1024 and shutil.which("docker"):
        base_name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(file_path))
        remote_pe = f"/tmp/se_{os.getpid()}_{base_name}"
        py_runner = (
            "import sys, json, signal, speakeasy\n"
            "se = speakeasy.Speakeasy()\n"
            "signal.signal(signal.SIGALRM, lambda s, f: se.stop())\n"
            "signal.alarm(5)\n"
            "mod = se.load_module(sys.argv[1])\n"
            "try: se.run_module(mod)\n"
            "except Exception: pass\n"
            "signal.alarm(0)\n"
            "r_obj = se.get_report()\n"
            "rep = r_obj.model_dump() if hasattr(r_obj, 'model_dump') else r_obj\n"
            "apis, allocs, nets, files, regs = [], [], [], [], []\n"
            "runs = rep.get('runs') or rep.get('entry_points') or []\n"
            "for ep in runs:\n"
            "    ev_list = ep.get('events') or ep.get('apis') or []\n"
            "    for c in ev_list[:150]:\n"
            "        an = c.get('api_name') or ''\n"
            "        if not an: continue\n"
            "        raw_args = c.get('args') or []\n"
            "        args = [f\"{a.get('name','')}=\"+str(a.get('display') or a.get('value',''))[:75] if isinstance(a, dict) else str(a)[:90] for a in raw_args[:5]]\n"
            "        ret_v = c.get('return_value') if 'return_value' in c else c.get('ret_val', '')\n"
            "        apis.append({'api': an, 'args': args, 'ret': str(ret_v)})\n"
            "        al = an.lower()\n"
            "        if ('virtualalloc' in al or 'virtualprotect' in al) and any('0x40' in x.lower() or 'execute_readwrite' in x.lower() for x in args):\n"
            "            allocs.append({'api': an, 'args': args, 'anomaly': 'RWX Executable Memory Allocation'})\n"
            "    for dc in (ep.get('dynamic_code') or [])[:10]:\n"
            "        allocs.append({'api': 'DynamicCodeExecution', 'args': [str(dc)[:120]], 'anomaly': 'Self-Modifying / Unpacked Dynamic Code Executed'})\n"
            "    net_ev = (ep.get('network_events') or {}).get('traffic') or []\n"
            "    for n in net_ev[:20]: nets.append(str(n)[:160])\n"
            "    for fa in (ep.get('file_access') or ep.get('dropped_files') or [])[:20]: files.append(str(fa)[:160])\n"
            "    for ra in (ep.get('registry_access') or [])[:20]: regs.append(str(ra)[:160])\n"
            "print(json.dumps({'eps': len(runs), 'apis': apis[:75], 'allocs': allocs[:15], 'nets': nets, 'files': files, 'regs': regs}))\n"
        )
        try:
            cp = subprocess.run(["docker", "cp", "-L", file_path, f"kali-sandbox:{remote_pe}"], capture_output=True, timeout=10)
            if cp.returncode == 0:
                p = subprocess.run(
                    ["docker", "exec", "kali-sandbox", "timeout", "16s", "python3", "-c", py_runner, remote_pe],
                    capture_output=True, text=True, timeout=20
                )
                subprocess.run(["docker", "exec", "kali-sandbox", "rm", "-f", remote_pe], capture_output=True, timeout=6)
                if p.stdout and "{" in p.stdout:
                    lines = [ln for ln in p.stdout.splitlines() if ln.strip().startswith("{")]
                    if lines:
                        parsed = json.loads(lines[-1])
                        speakeasy_res = {
                            "executed": True,
                            "entry_points_emulated": parsed.get("eps", 0),
                            "api_calls": parsed.get("apis", []),
                            "memory_anomalies": parsed.get("allocs", []),
                            "network_events": parsed.get("nets", []),
                            "file_access": parsed.get("files", []),
                            "registry_access": parsed.get("regs", []),
                        }
        except Exception:
            try:
                subprocess.run(["docker", "exec", "kali-sandbox", "rm", "-f", remote_pe], capture_output=True, timeout=5)
            except Exception:
                pass

    return {
        "anti_analysis_vectors": evasion_findings,
        "speakeasy_emulation": speakeasy_res,
    }


# ===========================================================================
# 3. Office VBA & Excel 4.0 (XLM) Macro Analyzer (oletools)
# ===========================================================================

_OBFUSCATION_FUNCS = ("chr(", "chrw(", "chrb(", "asc(", "strreverse(", "replace(", "callbyname", "executeglobal", "mid(")


def analyze_office_macros_deep(file_path: str, filename: str) -> Optional[Dict[str, Any]]:
    ext = os.path.splitext(filename)[1].lower()
    if ext not in (".doc", ".docm", ".docx", ".dotm", ".xls", ".xlsm", ".xlsx", ".xlsb", ".ppt", ".pptm", ".rtf", ".mht"):
        return None
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return None

    vba_parser = None
    try:
        vba_parser = VBA_Parser(file_path)
        if not vba_parser.detect_vba_macros() and not vba_parser.detect_xlm_macros():
            return {
                "has_macros": False,
                "vba_detected": False,
                "xlm_detected": False,
                "obfuscation_score": 0,
                "auto_exec_triggers": [],
                "suspicious_keywords": [],
                "macro_iocs": [],
                "code_previews": [],
            }

        has_vba = bool(vba_parser.detect_vba_macros())
        has_xlm = bool(vba_parser.detect_xlm_macros())
        full_code_parts = []
        previews = []

        for (_, stream_path, vba_filename, vba_code) in vba_parser.extract_all_macros():
            if vba_code:
                full_code_parts.append(vba_code)
                previews.append({
                    "module": vba_filename or stream_path,
                    "preview": vba_code[:900],
                })

        auto_triggers = []
        suspicious_kws = []
        macro_iocs = []
        results = vba_parser.analyze_macros() or []
        for kw_type, keyword, description in results:
            entry = f"{keyword} ({description})"
            if kw_type == "AutoExec":
                auto_triggers.append(entry)
            elif kw_type == "Suspicious":
                suspicious_kws.append(entry)
            elif kw_type == "IOC":
                macro_iocs.append({"indicator": keyword, "type": description})

        combined = "\n".join(full_code_parts).lower()
        obf_score = 0
        if combined:
            ind_hits = sum(combined.count(fn) for fn in _OBFUSCATION_FUNCS)
            concat_hits = combined.count('" & "') + combined.count('" + "')
            density = ((ind_hits * 15) + (concat_hits * 10)) * 1000 / max(1, len(combined))
            obf_score = min(100, int(density))
            if "chrw(" in combined:
                obf_score = min(100, obf_score + 12)
            if "strreverse(" in combined or "callbyname" in combined:
                obf_score = min(100, obf_score + 15)

        return {
            "has_macros": True,
            "vba_detected": has_vba,
            "xlm_detected": has_xlm,
            "obfuscation_score": obf_score,
            "auto_exec_triggers": auto_triggers[:25],
            "suspicious_keywords": suspicious_kws[:40],
            "macro_iocs": macro_iocs[:40],
            "code_previews": previews[:6],
        }
    except Exception as e:
        return {"has_macros": False, "error": str(e)[:180]}
    finally:
        if vba_parser is not None:
            try:
                vba_parser.close()
            except Exception:
                pass


# ===========================================================================
# 4. AutoIt3 Compiled Script Detector & Decompiler (EA05/EA06 + RanRot/MT)
# ===========================================================================

_EA05_MAGIC = bytes.fromhex("a3484bbe986c4aa9994c530a86d6487d41553321")
_RANROT_MULT = struct.pack("<I", 0x53A9B4FB)
_MT_MULT = struct.pack("<I", 0x6C078965)


def inspect_autoit_payload(file_path: str, data: bytes) -> Optional[Dict[str, Any]]:
    offset = data.find(_EA05_MAGIC)
    if offset == -1 and b"AU3!EA06" not in data and b"AU3!EA05" not in data:
        return None

    prng_type = "ranrot_modified" if _RANROT_MULT in data else ("mersenne_twister_standard" if _MT_MULT in data else "unknown")
    extracted_scripts = []

    try:
        from autoit_ripper import extract as autoit_extract
        items = autoit_extract(data=data) or []
        for name, content in items[:10]:
            text_preview = ""
            if isinstance(content, (bytes, bytearray)):
                text_preview = content.decode("utf-8", errors="replace")[:2000]
            else:
                text_preview = str(content)[:2000]
            extracted_scripts.append({
                "name": name,
                "size_bytes": len(content) if content else 0,
                "script_preview": text_preview,
            })
    except Exception:
        pass

    return {
        "detected": True,
        "magic_offset_hex": f"0x{offset:x}" if offset >= 0 else "embedded",
        "prng_variant": prng_type,
        "recovered_files_count": len(extracted_scripts),
        "recovered_scripts": extracted_scripts,
    }


# ===========================================================================
# 5. .NET Obfuscator Detector, Metadata Inspector & #US UserStrings Extractor
# ===========================================================================

_DOTNET_OBFUSCATORS = [
    ("ConfuserEx", ["ConfusedByAttribute", "ConfuserEx", "Confuser.Core"], "de4dot-cex"),
    (".NET Reactor", ["ReactorHelper", ".Reactored", "__$<"], "NETReactorSlayer"),
    ("SmartAssembly", ["PoweredByAttribute", "SmartAssembly.Attributes"], "de4dot"),
    ("Dotfuscator", ["DotfuscatorAttribute", "PreEmptive.SoS.Dotfuscator"], "de4dot"),
    ("Babel .NET", ["BabelAttribute", "Babel.Licensing"], "de4dot"),
    ("Crypto Obfuscator", ["CryptoObfuscator"], "de4dot"),
    ("Agile.NET / CliSecure", ["CliSecureAttribute", "AgileDotNetRT"], "de4dot"),
    ("Eazfuscator.NET", ["Eazfuscator", "EazAttribute"], "de4dot"),
    ("Costura.Fody Packer", ["Costura.AssemblyLoader", "costura."], "Embedded Resource Unpack"),
]


def _str_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def inspect_dotnet_deep(file_path: str, data: bytes) -> Optional[Dict[str, Any]]:
    if data[:2] != b"MZ":
        return None
    try:
        import dnfile
        dn = dnfile.dnPE(file_path)
        if not getattr(dn, "net", None):
            return None
    except Exception:
        return None

    user_strings: List[str] = []
    type_names: List[str] = []
    method_names: List[str] = []
    assembly_refs: List[str] = []
    member_refs: List[str] = []
    resources: List[Dict[str, Any]] = []

    try:
        if dn.net.user_strings:
            # Iterate #US stream safely
            us = dn.net.user_strings
            size = us.sizeof()
            offset = 1
            while offset < min(size, 262144) and len(user_strings) < 300:
                try:
                    item = us.get_us(offset)
                    if item is None:
                        break
                    val = item.value
                    if val and len(val.strip()) >= 3:
                        user_strings.append(val.strip()[:260])
                    raw_len = item.raw_size if hasattr(item, "raw_size") else (len(val) * 2 + 2)
                    offset += max(1, raw_len)
                except Exception:
                    offset += 2
    except Exception:
        pass

    try:
        md = dn.net.mdtables
        if md:
            if md.TypeDef:
                for row in list(md.TypeDef)[:400]:
                    tn = str(getattr(row, "TypeName", "") or "")
                    ns = str(getattr(row, "TypeNamespace", "") or "")
                    if tn:
                        type_names.append(f"{ns}.{tn}".strip("."))
            if md.MethodDef:
                for row in list(md.MethodDef)[:500]:
                    mn = str(getattr(row, "Name", "") or "")
                    if mn:
                        method_names.append(mn)
            if md.AssemblyRef:
                for row in list(md.AssemblyRef)[:80]:
                    an = str(getattr(row, "Name", "") or "")
                    if an:
                        assembly_refs.append(an)
            if md.MemberRef:
                for row in list(md.MemberRef)[:200]:
                    mr = str(getattr(row, "Name", "") or "")
                    if mr and not mr.startswith("."):
                        member_refs.append(mr)
    except Exception:
        pass

    try:
        for res in (dn.net.resources or [])[:30]:
            rname = str(getattr(res, "name", "") or "")
            rdata = getattr(res, "data", b"")
            rlen = len(rdata) if isinstance(rdata, (bytes, bytearray)) else 0
            resources.append({"name": rname, "size_bytes": rlen})
    except Exception:
        pass

    # Detect obfuscator by attributes/names + identifier entropy / non-ASCII symbols
    combined_meta = "\n".join(type_names + method_names + [r["name"] for r in resources])
    raw_ascii = data[:4 * 1024 * 1024].decode("latin-1", errors="ignore")
    detected_obf = []
    recommended_unpacker = None
    for obf_name, pats, rec in _DOTNET_OBFUSCATORS:
        if any(p in combined_meta or p in raw_ascii for p in pats):
            detected_obf.append(obf_name)
            recommended_unpacker = recommended_unpacker or rec

    non_ascii_names = sum(1 for n in (type_names + method_names) if any(ord(c) > 127 or ord(c) < 32 for c in n))
    avg_name_ent = round(
        sum(_str_entropy(n) for n in type_names[:100]) / max(1, len(type_names[:100])),
        3
    ) if type_names else 0.0
    is_obfuscated = bool(detected_obf) or non_ascii_names >= 5 or avg_name_ent >= 4.25 or (len(type_names) <= 1 and len(member_refs) >= 15)

    return {
        "is_dotnet": True,
        "is_obfuscated": is_obfuscated,
        "detected_obfuscators": detected_obf,
        "recommended_deobfuscator": recommended_unpacker,
        "non_ascii_identifiers": non_ascii_names,
        "avg_typename_entropy": avg_name_ent,
        "counts": {
            "types": len(type_names),
            "methods": len(method_names),
            "user_strings": len(user_strings),
            "assembly_refs": len(assembly_refs),
        },
        "assembly_references": sorted(set(assembly_refs))[:40],
        "notable_member_refs": sorted(set(member_refs))[:50],
        "embedded_resources": resources[:20],
        "user_strings": user_strings[:80],
    }


# ===========================================================================
# 6. Function Inventory & Call Graph Builder (Rizin aflj + agCj)
# ===========================================================================

_SUSPICIOUS_CALL_KEYWORDS = (
    "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
    "WinExec", "ShellExecute", "CreateProcess", "InternetOpen", "HttpSendRequest",
    "URLDownloadToFile", "CryptEncrypt", "BCryptEncrypt", "RegSetValue", "IsDebuggerPresent",
    "NtQueryInformationProcess", "ptrace", "execve", "socket", "connect", "memfd_create",
    "dlopen", "dlsym", "system", "popen",
)


def extract_call_graph_and_functions(file_path: str, is_native_binary: bool) -> Dict[str, Any]:
    """
    Uses Rizin (`aa; aflj; agCj`) to build a structured Function Explorer table AND
    an interactive Cytoscape.js + Dagre Call Graph (`nodes` and `edges`) enriched with
    cyclomatic complexity, size, caller/callee counts, and suspicious API triage tags!
    """
    empty = {"executed": False, "functions": [], "graph": {"nodes": [], "edges": []}}
    if not is_native_binary or not shutil.which("rizin"):
        return empty
    try:
        if os.path.getsize(file_path) > 16 * 1024 * 1024:
            return empty
    except OSError:
        return empty

    try:
        proc = subprocess.run(
            ["rizin", "-2", "-q", "-c", "aa; aac; echo ===AFLJ===; aflj", file_path],
            capture_output=True, text=True, timeout=18
        )
        out = proc.stdout or ""
        if "===AFLJ===" not in out:
            return empty

        aflj_str = out.split("===AFLJ===", 1)[1].strip()
        funcs_raw = json.loads(aflj_str) if aflj_str.startswith("[") else []

        func_map: Dict[str, Dict[str, Any]] = {}
        offset_to_name: Dict[int, str] = {}
        functions_out: List[Dict[str, Any]] = []

        for fn in funcs_raw[:400]:
            name = fn.get("name", "fcn.unknown")
            offset = fn.get("offset", 0)
            if isinstance(offset, int):
                offset_to_name[offset] = name
            addr_hex = f"0x{offset:x}" if isinstance(offset, int) else str(offset)
            size = fn.get("size", 0)
            cc = fn.get("cc", 1)
            nbbs = fn.get("nbbs", 1)
            callrefs = [r for r in (fn.get("callrefs") or []) if isinstance(r, dict) and r.get("type") in ("CALL", "C", None)]

            is_sus = any(k.lower() in name.lower() for k in _SUSPICIOUS_CALL_KEYWORDS)
            triage = "SUSPICIOUS" if is_sus else ("ENTRY" if name in ("entry0", "main", "sym.main", "_start") else "NORMAL")
            enrichment_score = min(100, int(cc * 4 + (35 if is_sus else 0) + (20 if triage == "ENTRY" else 0) + min(25, len(callrefs) * 2)))

            f_entry = {
                "name": name,
                "address": addr_hex,
                "size": size,
                "complexity": cc,
                "basic_blocks": nbbs,
                "outdegree": len(callrefs),
                "triage": triage,
                "score": enrichment_score,
                "_raw_callrefs": callrefs,
            }
            func_map[name] = f_entry
            functions_out.append(f_entry)

        # Build Cytoscape nodes & edges directly from aflj `callrefs` (works across all Rizin versions!)
        edges = []
        seen_edges = set()
        referenced_names = set()
        for f_entry in functions_out:
            src = f_entry["name"]
            for cref in f_entry.get("_raw_callrefs", [])[:25]:
                to_addr = cref.get("to") if cref.get("to") is not None else cref.get("addr")
                dst = offset_to_name.get(to_addr) if isinstance(to_addr, int) else None
                if not dst or dst == src or (src, dst) in seen_edges:
                    continue
                seen_edges.add((src, dst))
                referenced_names.add(src)
                referenced_names.add(dst)
                if any(k.lower() in dst.lower() for k in _SUSPICIOUS_CALL_KEYWORDS):
                    f_entry["triage"] = "SUSPICIOUS"
                    f_entry["score"] = min(100, f_entry["score"] + 30)
                edges.append({"source": src, "target": dst})
                if len(edges) >= 160:
                    break
            f_entry.pop("_raw_callrefs", None)
            if len(edges) >= 160:
                break
        for f_entry in functions_out:
            f_entry.pop("_raw_callrefs", None)

        # If binary has symbols/functions without resolved direct CALL targets, include top functions as standalone nodes
        if not referenced_names and functions_out:
            for f_entry in functions_out[:30]:
                referenced_names.add(f_entry["name"])

        nodes = []
        for nm in list(referenced_names)[:90]:
            if nm in func_map:
                info = func_map[nm]
                nodes.append({
                    "id": nm,
                    "label": nm[:34],
                    "address": info["address"],
                    "size": info["size"],
                    "complexity": info["complexity"],
                    "triage": info["triage"],
                    "score": info["score"],
                })
            else:
                is_sus_imp = any(k.lower() in nm.lower() for k in _SUSPICIOUS_CALL_KEYWORDS)
                nodes.append({
                    "id": nm,
                    "label": nm[:34],
                    "address": "import",
                    "size": 0,
                    "complexity": 1,
                    "triage": "SUSPICIOUS_API" if is_sus_imp else "IMPORT",
                    "score": 85 if is_sus_imp else 20,
                })

        valid_node_ids = {n["id"] for n in nodes}
        edges = [e for e in edges if e["source"] in valid_node_ids and e["target"] in valid_node_ids]
        functions_out.sort(key=lambda x: x["score"], reverse=True)

        return {
            "executed": True,
            "functions": functions_out[:120],
            "graph": {
                "nodes": nodes,
                "edges": edges,
            },
        }
    except Exception:
        return empty
