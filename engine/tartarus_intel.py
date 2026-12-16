#!/usr/bin/env python3
"""
HeavyScan Tartarus Threat Intelligence, API Hash Resolver, Crypto Constant Scanner,
DGA Triad & BYOVD Kernel Driver Detector, Malware Family Attribution (YAML KB),
and Automated C2 Configuration Extractor (RC4 / XOR / Base64 / .NET Settings).
"""

import os
import re
import json
import base64
import struct
import binascii
import threading
from typing import Any, Dict, List, Optional, Set, Tuple

import yaml

_DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data")
_API_DB_PATH = os.path.join(_DATA_DIR, "windows_api_names.json")
_MALWARE_KB_PATH = os.path.join(_DATA_DIR, "malware_signatures.yaml")

_cache_lock = threading.RLock()
_api_lookup_tables: Optional[Dict[str, Dict[int, Tuple[str, str]]]] = None
_malware_kb_cache: Optional[List[Dict[str, Any]]] = None

# ---------------------------------------------------------------------------
# 1. API Hash Algorithms & Lookup Builder (ROR13, DJB2, CRC32, FNV-1a)
# ---------------------------------------------------------------------------

def ror13_hash(name: str, seed: int = 0) -> int:
    h = seed & 0xFFFFFFFF
    for c in name:
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + ord(c)) & 0xFFFFFFFF
    return h


def djb2_hash(name: str, seed: int = 5381) -> int:
    h = seed & 0xFFFFFFFF
    for c in name:
        h = ((h << 5) + h + ord(c)) & 0xFFFFFFFF
    return h


def crc32_hash(name: str, seed: int = 0) -> int:
    return binascii.crc32(name.encode("ascii", errors="ignore")) & 0xFFFFFFFF


def fnv1a_hash(name: str, seed: int = 0x811C9DC5) -> int:
    h = seed & 0xFFFFFFFF
    for c in name:
        h = (h ^ ord(c)) & 0xFFFFFFFF
        h = (h * 0x01000193) & 0xFFFFFFFF
    return h


def _load_malware_kb() -> List[Dict[str, Any]]:
    global _malware_kb_cache
    if _malware_kb_cache is not None:
        return _malware_kb_cache
    with _cache_lock:
        if _malware_kb_cache is not None:
            return _malware_kb_cache
        if not os.path.isfile(_MALWARE_KB_PATH):
            _malware_kb_cache = []
            return _malware_kb_cache
        try:
            _Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
            with open(_MALWARE_KB_PATH, "r", encoding="utf-8") as f:
                doc = yaml.load(f, Loader=_Loader) or {}
            _malware_kb_cache = doc.get("families", []) if isinstance(doc, dict) else []
        except Exception:
            _malware_kb_cache = []
        return _malware_kb_cache


def _get_api_hash_tables() -> Dict[str, Dict[int, Tuple[str, str]]]:
    global _api_lookup_tables
    if _api_lookup_tables is not None:
        return _api_lookup_tables
    with _cache_lock:
        if _api_lookup_tables is not None:
            return _api_lookup_tables

        api_pairs: List[Tuple[str, str]] = []
        if os.path.isfile(_API_DB_PATH):
            try:
                with open(_API_DB_PATH, "r", encoding="utf-8") as f:
                    raw_db = json.load(f)
                for dll, funcs in raw_db.items():
                    for fn in funcs:
                        api_pairs.append((fn, dll))
            except Exception:
                pass

        tables: Dict[str, Dict[int, Tuple[str, str]]] = {
            "ror13": {},
            "djb2_5381": {},
            "djb2_lower_5381": {},
            "crc32": {},
            "fnv1a": {},
            "fnv1a_lower": {},
            "kb_known": {},
        }

        for fn, dll in api_pairs:
            tables["ror13"][ror13_hash(fn, 0)] = (fn, dll)
            # Metasploit module+function ROR13 variant also common, plus plain API ROR13
            tables["djb2_5381"][djb2_hash(fn, 5381)] = (fn, dll)
            tables["djb2_lower_5381"][djb2_hash(fn.lower(), 5381)] = (fn, dll)
            tables["crc32"][crc32_hash(fn)] = (fn, dll)
            tables["fnv1a"][fnv1a_hash(fn)] = (fn, dll)
            tables["fnv1a_lower"][fnv1a_hash(fn.lower())] = (fn, dll)

        # Also index known custom-seed API hashes from malware_signatures.yaml
        for fam in _load_malware_kb():
            fam_name = fam.get("family", "Unknown")
            ah = fam.get("api_hash") or {}
            known = ah.get("known_hashes") or {}
            algo = ah.get("algorithm", "custom")
            for api_name, hval in known.items():
                try:
                    hv = int(str(hval), 0) if isinstance(hval, str) else int(hval)
                    if hv > 0xFFFF:
                        tables["kb_known"][hv & 0xFFFFFFFF] = (api_name, f"{algo} ({fam_name})")
                except Exception:
                    pass

        _api_lookup_tables = tables
        return _api_lookup_tables


# High-signal Windows APIs that prove real dynamic API hash resolution (reduces random 32-bit collisions)
_HIGH_SIGNAL_HASH_APIS = frozenset({
    "VirtualAlloc", "VirtualAllocEx", "VirtualProtect", "VirtualProtectEx",
    "WriteProcessMemory", "CreateRemoteThread", "NtAllocateVirtualMemory",
    "NtProtectVirtualMemory", "NtWriteVirtualMemory", "NtCreateThreadEx",
    "NtUnmapViewOfSection", "NtFlushInstructionCache", "NtQueryInformationProcess",
    "LoadLibraryA", "LoadLibraryW", "GetProcAddress", "LdrLoadDll", "LdrGetProcedureAddress",
    "WinExec", "CreateProcessA", "CreateProcessW", "InternetOpenA", "InternetOpenW",
    "InternetConnectA", "HttpOpenRequestA", "HttpSendRequestA", "WinHttpOpen",
    "WSAStartup", "WSASocketA", "connect", "URLDownloadToFileA", "IsDebuggerPresent",
})


def scan_api_hashes(data: bytes) -> Dict[str, Any]:
    """
    Scans 32-bit little-endian constants (4-byte aligned and immediate push/mov operands)
    against precomputed API hash tables. Requires >= 2 matches in an algorithm (or 1 KB-specific match)
    with at least 1 high-signal security API to avoid false-positive random integer collisions.
    """
    if not data or len(data) < 64:
        return {"resolved_count": 0, "dominant_algorithm": None, "resolved_apis": []}

    scan_buf = data[:8 * 1024 * 1024]  # Cap at 8 MB for instant response
    tables = _get_api_hash_tables()

    # Collect candidate 32-bit constants from aligned DWORDs + x86 MOV/PUSH/CMP immediates
    candidates: Set[int] = set()
    limit = len(scan_buf) - 4
    # Aligned scan
    for off in range(0, limit, 4):
        val = struct.unpack_from("<I", scan_buf, off)[0]
        if 0x00100000 <= val <= 0xFFFFFFFE:
            candidates.add(val)
    # Common x86/x64 opcodes before 32-bit immediate: 0x68 (push imm32), 0xB8..0xBF (mov reg, imm32), 0x3D/0x81 (cmp)
    for m in re.finditer(b"[\x68\xb8-\xbf\x3d\x81](.{4})", scan_buf, re.DOTALL):
        val = struct.unpack("<I", m.group(1))[0]
        if 0x00100000 <= val <= 0xFFFFFFFE:
            candidates.add(val)

    confirmed: List[Dict[str, Any]] = []
    dominant_algo = None
    best_count = 0

    for algo_name, lookup in tables.items():
        hits = []
        high_signal = 0
        for val in candidates:
            if val in lookup:
                api_name, dll_info = lookup[val]
                hits.append({
                    "api": api_name,
                    "dll_or_source": dll_info,
                    "hash_hex": f"0x{val:08x}",
                    "hash_int": val,
                    "algorithm": algo_name,
                })
                if api_name in _HIGH_SIGNAL_HASH_APIS:
                    high_signal += 1

        min_required = 1 if algo_name == "kb_known" else 3
        if len(hits) >= min_required and high_signal >= 1:
            confirmed.extend(hits[:35])
            if len(hits) > best_count:
                best_count = len(hits)
                dominant_algo = algo_name

    # Deduplicate by (api, hash_hex)
    seen = set()
    deduped = []
    for item in confirmed:
        k = (item["api"], item["hash_hex"])
        if k not in seen:
            seen.add(k)
            deduped.append(item)

    return {
        "resolved_count": len(deduped),
        "dominant_algorithm": dominant_algo,
        "resolved_apis": deduped[:40],
    }


# ---------------------------------------------------------------------------
# 2. Cryptographic Constant Scanner
# ---------------------------------------------------------------------------

_CRYPTO_SIGNATURES = [
    ("AES Rijndael S-Box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76"), "T1027 / T1573 — Symmetric AES Encryption"),
    ("AES Inverse S-Box", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb"), "Symmetric AES Decryption"),
    ("ChaCha20 / Salsa20 256-bit", b"expand 32-byte k", "Stream Cipher ChaCha20/Salsa20 (Comum em Ransomware/RATs)"),
    ("Salsa20 128-bit", b"expand 16-byte k", "Stream Cipher Salsa20"),
    ("TEA / XTEA Delta (LE)", struct.pack("<I", 0x9E3779B9), "Tiny Encryption Algorithm (TEA/XTEA / Rust Hash)"),
    ("SHA-256 IV Constants (LE)", struct.pack("<II", 0x6A09E667, 0xBB67AE85), "SHA-256 Cryptographic Hashing"),
    ("CRC32 IEEE Polynomial (LE)", struct.pack("<I", 0xEDB88320), "CRC32 Table / API Hashing"),
    ("DES Initial S-Box1", bytes.fromhex("0e040d01020f0b08030a060c05090007"), "DES / 3DES Block Cipher"),
    ("Blowfish P-Array Init (LE)", struct.pack("<II", 0x243F6A88, 0x85A308D3), "Blowfish Block Cipher"),
]


def detect_crypto_constants(data: bytes) -> List[Dict[str, Any]]:
    if not data:
        return []
    buf = data[:16 * 1024 * 1024]
    found = []
    for name, pat, context in _CRYPTO_SIGNATURES:
        idx = buf.find(pat)
        if idx != -1:
            found.append({
                "algorithm": name,
                "offset_hex": f"0x{idx:x}",
                "pattern_hex": pat[:12].hex(),
                "context": context,
            })
    return found


# ---------------------------------------------------------------------------
# 3. DGA Triad & BYOVD Vulnerable Kernel Driver Heuristics
# ---------------------------------------------------------------------------

_DGA_TIME_APIS = {
    "GetSystemTime", "GetSystemTimeAsFileTime", "GetLocalTime",
    "GetTickCount", "GetTickCount64", "QueryPerformanceCounter",
    "gettimeofday", "clock_gettime", "mktime", "gmtime",
}
_DGA_PRNG_APIS = {
    "srand", "rand", "random", "CryptGenRandom", "BCryptGenRandom", "RtlGenRandom",
}
_DGA_STRING_APIS = {
    "wsprintfA", "wsprintfW", "sprintf", "snprintf", "_snprintf",
    "strcat", "strncat", "lstrcatA", "lstrcatW", "StringCchPrintfA",
}
_DGA_DNS_APIS = {
    "getaddrinfo", "GetAddrInfoW", "gethostbyname",
    "DnsQuery_A", "DnsQuery_W", "DnsQueryEx",
    "InternetOpenUrlA", "InternetOpenUrlW", "WinHttpConnect",
}

_BYOVD_KERNEL_APIS = {
    "MmMapIoSpace": "Mapeamento direto de memória física no Kernel (BYOVD / Leitura/Escrita Arbitrária)",
    "MmMapIoSpaceEx": "Mapeamento direto de memória física estendido no Kernel",
    "ZwMapViewOfSection": "Mapeamento de seção (frequentemente \\Device\\PhysicalMemory em drivers vulneráveis)",
    "ZwTerminateProcess": "Encerramento forçado de processos protegidos (EDR/AV Killer em ring-0)",
    "PsLookupProcessByProcessId": "Resolução de estrutura EPROCESS no Kernel (manipulação de tokens/PPL)",
    "ObRegisterCallbacks": "Interceptação de callbacks de objetos de processo/thread no Kernel",
    "IoCreateSymbolicLink": "Exposição de dispositivo simbólico Userland <-> Kernel para envio de IOCTLs",
    "MmCopyMemory": "Cópia direta de memória física ou virtual arbitrária em modo Kernel",
    "MmGetPhysicalAddress": "Tradução de endereço virtual do Kernel para endereço físico",
}


def detect_dga_and_byovd(file_path: str, data: bytes, all_strings: List[str], filename: str) -> Dict[str, Any]:
    token_pool: Set[str] = set()
    # Extract PE imports accurately via pefile if PE
    is_native_subsystem = False
    pe_imports_by_dll: Dict[str, List[str]] = {}

    if data[:2] == b"MZ":
        try:
            import pefile
            pe = pefile.PE(data=data[:16 * 1024 * 1024], fast_load=False)
            if hasattr(pe, "OPTIONAL_HEADER") and getattr(pe.OPTIONAL_HEADER, "Subsystem", 0) == 1:
                is_native_subsystem = True  # IMAGE_SUBSYSTEM_NATIVE (Kernel Driver .sys)
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = (entry.dll or b"").decode("latin-1", errors="ignore")
                    funcs = []
                    for imp in entry.imports:
                        if imp.name:
                            fn = imp.name.decode("latin-1", errors="ignore")
                            funcs.append(fn)
                            token_pool.add(fn)
                    if dll:
                        pe_imports_by_dll[dll] = funcs
        except Exception:
            pass

    for s in all_strings[:5000]:
        if len(s) <= 48:
            token_pool.add(s.strip())

    # DGA Scoring
    t_hits = sorted(token_pool.intersection(_DGA_TIME_APIS))
    p_hits = sorted(token_pool.intersection(_DGA_PRNG_APIS))
    s_hits = sorted(token_pool.intersection(_DGA_STRING_APIS))
    d_hits = sorted(token_pool.intersection(_DGA_DNS_APIS))

    dga_score = 0.0
    dga_indicators = []
    if t_hits and s_hits and d_hits:
        dga_score += 0.55
        dga_indicators.append(f"Tríade DGA completa: Tempo ({', '.join(t_hits[:3])}) + Formatação ({', '.join(s_hits[:3])}) + DNS ({', '.join(d_hits[:3])})")
    elif (t_hits or p_hits) and d_hits:
        dga_score += 0.30
        dga_indicators.append(f"Co-ocorrência Tempo/PRNG + DNS ({', '.join((t_hits + p_hits)[:3])} + {', '.join(d_hits[:3])})")
    if p_hits and d_hits:
        dga_score += 0.25
        dga_indicators.append(f"Gerador pseudo-aleatório combinado com resolução DNS ({', '.join(p_hits[:3])})")

    dga_score = round(min(1.0, dga_score), 2)
    dga_level = "HIGH" if dga_score >= 0.6 else ("MEDIUM" if dga_score >= 0.3 else ("LOW" if dga_score > 0 else "NONE"))

    # BYOVD / Kernel Driver Analysis
    ext = os.path.splitext(filename)[1].lower()
    has_ntoskrnl = any(k.lower() in ("ntoskrnl.exe", "hal.dll", "fltmgr.sys", "ndis.sys") for k in pe_imports_by_dll)
    byovd_hits = []
    for api, desc in _BYOVD_KERNEL_APIS.items():
        if api in token_pool:
            byovd_hits.append({"api": api, "risk": desc})

    has_phys_mem = b"\\Device\\PhysicalMemory" in data[:8 * 1024 * 1024] or b"PhysicalMemory" in data[:8 * 1024 * 1024]
    is_kernel_driver = is_native_subsystem or ext == ".sys" or has_ntoskrnl

    return {
        "pe_imports_by_dll": pe_imports_by_dll,
        "dga": {
            "score": dga_score,
            "assessment": dga_level,
            "indicators": dga_indicators,
        },
        "kernel_byovd": {
            "is_kernel_driver": is_kernel_driver,
            "physical_memory_access": has_phys_mem,
            "dangerous_kernel_apis": byovd_hits,
            "byovd_risk": "CRITICAL" if (is_kernel_driver and (len(byovd_hits) >= 2 or has_phys_mem)) else ("MEDIUM" if is_kernel_driver and byovd_hits else "NONE"),
        },
    }


# ---------------------------------------------------------------------------
# 4. Automated C2 Configuration Extractor & Malware Family Attribution
# ---------------------------------------------------------------------------

def _rc4_crypt(key: bytes, data: bytes) -> bytes:
    if not key or not data:
        return b""
    S = list(range(256))
    j = 0
    klen = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % klen]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out[idx] = b ^ S[(S[i] + S[j]) & 0xFF]
    return bytes(out)


_C2_URL_PATTERN = re.compile(rb"https?://[A-Za-z0-9._:-]{4,120}(?:/[A-Za-z0-9._/?=&%-]{0,120})?", re.I)
_HOST_PORT_PATTERN = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?):\d{2,5}\b")


def extract_c2_configs_automated(data: bytes, strings_list: List[str], dotnet_user_strings: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Tartarus Automated C2 Config & Obfuscated Endpoint Extractor:
      1. Decodes Base64-encoded URLs, C2 JSON/XML configs, and PowerShell UTF-16LE `-EncodedCommand` payloads.
      2. Scans single-byte XOR keys (0x01..0xFF) for hidden `http://` and `https://` C2 beacons.
      3. Tests AdaptixC2 / structured `.rdata` RC4 config blocks (`size_4B_le | ciphertext | rc4_key_16B`).
      4. Parses `.NET` `#US` heap strings for AsyncRAT/QuasarRAT/AgentTesla configuration fields (Ports, Hosts, Mutex, Pastebin, Telegram Bot Tokens, Discord Webhooks).
    """
    decoded_b64_items: List[Dict[str, str]] = []
    xor_decoded_urls: List[Dict[str, str]] = []
    rc4_configs: List[Dict[str, Any]] = []
    rat_config_fields: Dict[str, Any] = {}

    candidate_strings = list(strings_list[:1500]) + list(dotnet_user_strings or [])

    # 1. Base64 & PowerShell EncodedCommand decoding
    b64_re = re.compile(r"^[A-Za-z0-9+/]{16,512}={0,2}$")
    seen_b64 = set()
    for s in candidate_strings:
        tok = s.strip().strip("\"'")
        if tok in seen_b64 or not b64_re.match(tok) or len(tok) % 4 != 0:
            continue
        seen_b64.add(tok)
        try:
            raw = base64.b64decode(tok, validate=True)
            if not raw:
                continue
            # Check UTF-16LE (PowerShell -enc) or UTF-8 printable
            if len(raw) >= 12 and raw[1::2].count(0) >= (len(raw) // 2) * 0.75:
                txt = raw.decode("utf-16le", errors="ignore").strip()
            else:
                txt = raw.decode("utf-8", errors="ignore").strip()
            printable_ratio = sum(1 for c in txt if 32 <= ord(c) <= 126 or c in "\r\n\t") / max(1, len(txt))
            if len(txt) >= 8 and printable_ratio >= 0.85:
                if any(k in txt.lower() for k in ("http", "tcp", "host", "port", "mutex", "powershell", "invoke", "cmd", "exec", "socket", "key", "bot", "api.telegram", "discord.com/api/webhooks")):
                    decoded_b64_items.append({"encoded": tok[:70], "decoded": txt[:260]})
        except Exception:
            pass

    # 2. Single-byte XOR scan for hidden `http://` / `https://` in first 2 MB
    scan_slice = data[:2 * 1024 * 1024]
    target_plain = b"http://"
    target_plain_s = b"https://"
    for key in range(1, 256):
        if key == 0x20:  # space XOR case-flip causes noise on ASCII text
            continue
        x_http = bytes(b ^ key for b in target_plain)
        x_https = bytes(b ^ key for b in target_plain_s)
        for pat in (x_https, x_http):
            pos = scan_slice.find(pat)
            if pos != -1:
                window = bytes(b ^ key for b in scan_slice[pos:pos + 140])
                m = _C2_URL_PATTERN.match(window)
                if m:
                    url_str = m.group(0).decode("ascii", errors="ignore")
                    if "." in url_str and len(url_str) >= 12:
                        xor_decoded_urls.append({
                            "xor_key": f"0x{key:02x}",
                            "offset_hex": f"0x{pos:x}",
                            "decoded_url": url_str,
                        })
        if len(xor_decoded_urls) >= 15:
            break

    # 3. Structured RC4 blob check (`size_4B_le | ciphertext | key_16B`) in first 1 MB
    buf_rc4 = data[:1024 * 1024]
    for off in range(0, max(0, len(buf_rc4) - 32), 4):
        (c_size,) = struct.unpack_from("<I", buf_rc4, off)
        if 24 <= c_size <= 2048 and off + 4 + c_size + 16 <= len(buf_rc4):
            ct = buf_rc4[off + 4:off + 4 + c_size]
            rc4_key = buf_rc4[off + 4 + c_size:off + 4 + c_size + 16]
            if rc4_key.count(0) <= 4 and ct.count(0) <= c_size // 3:
                pt = _rc4_crypt(rc4_key, ct)
                urls_found = [m.decode("ascii", errors="ignore") for m in _C2_URL_PATTERN.findall(pt)]
                if urls_found or b"Mozilla/5.0" in pt or b"X-Beacon" in pt:
                    rc4_configs.append({
                        "offset_hex": f"0x{off:x}",
                        "cipher": "RC4 (16-byte trailing key)",
                        "key_hex": rc4_key.hex(),
                        "extracted_urls": urls_found[:10],
                        "plaintext_preview": "".join(chr(b) if 32 <= b <= 126 else "." for b in pt[:180]),
                    })
                    if len(rc4_configs) >= 5:
                        break

    # 4. High-value C2 channels (Telegram Bot API, Discord Webhooks, Pastebin/Dead-Drop, Host:Port, Mutexes)
    telegram_tokens = []
    discord_webhooks = []
    host_ports = []
    mutexes = []
    tg_re = re.compile(r"\b\d{8,11}:AA[A-Za-z0-9_-]{32,36}\b")
    dc_re = re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+", re.I)
    mtx_re = re.compile(r"^(?:Global\\|Local\\|[A-Za-z0-9_-]*Mutex[A-Za-z0-9_-]*|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$")

    for s in candidate_strings:
        st = s.strip()
        for m in tg_re.findall(st):
            telegram_tokens.append(m)
        for m in dc_re.findall(st):
            discord_webhooks.append(m)
        for m in _HOST_PORT_PATTERN.findall(st):
            if not m.startswith(("127.", "0.")):
                host_ports.append(m)
        if 8 <= len(st) <= 64 and mtx_re.match(st):
            mutexes.append(st)

    if telegram_tokens:
        rat_config_fields["telegram_c2_tokens"] = sorted(set(telegram_tokens))[:10]
    if discord_webhooks:
        rat_config_fields["discord_c2_webhooks"] = sorted(set(discord_webhooks))[:10]
    if host_ports:
        rat_config_fields["c2_host_ports"] = sorted(set(host_ports))[:15]
    if mutexes:
        rat_config_fields["candidate_mutexes"] = sorted(set(mutexes))[:15]

    return {
        "has_extracted_config": bool(decoded_b64_items or xor_decoded_urls or rc4_configs or rat_config_fields),
        "decoded_base64_payloads": decoded_b64_items[:20],
        "xor_decoded_c2_urls": xor_decoded_urls[:15],
        "rc4_decrypted_configs": rc4_configs,
        "c2_channels_and_rat_fields": rat_config_fields,
    }


def identify_malware_family(
    data: bytes,
    all_strings: List[str],
    api_hash_res: Dict[str, Any],
    crypto_consts: List[Dict[str, Any]],
    c2_config_res: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Matches binary evidence against Tartarus `malware_signatures.yaml` knowledge base
    plus built-in behavioral family fingerprints (AsyncRAT, Cobalt Strike, LockBit, AgentTesla, Mirai, XMRig, etc.).
    """
    families = _load_malware_kb()
    str_blob_lower = "\n".join(all_strings[:4000]).lower()
    resolved_hash_ints = {item["hash_int"] for item in api_hash_res.get("resolved_apis", [])}
    dominant_algo = (api_hash_res.get("dominant_algorithm") or "").lower()

    candidates: List[Dict[str, Any]] = []

    for fam in families:
        fname = fam.get("family", "")
        if not fname:
            continue
        aliases = fam.get("aliases") or []
        score = 0.0
        evidence: List[str] = []

        # 1. Direct family / alias / YARA string indicators
        for name_chk in [fname] + list(aliases):
            if len(name_chk) >= 5 and name_chk.lower() in str_blob_lower:
                score += 0.55
                evidence.append(f"Assinatura nominal/alias encontrada: '{name_chk}'")
                break

        yara_ind = fam.get("yara_indicators") or {}
        str_patterns = yara_ind.get("strings") or fam.get("strings") or []
        matched_yara_strs = 0
        for sp in str_patterns[:30]:
            sp_str = sp.get("value", "") if isinstance(sp, dict) else str(sp)
            if len(sp_str) >= 5 and sp_str.lower() in str_blob_lower:
                matched_yara_strs += 1
                if matched_yara_strs <= 3:
                    evidence.append(f"Indicador string KB: '{sp_str[:50]}'")
        if matched_yara_strs:
            score += min(0.55, matched_yara_strs * 0.18)

        # 2. API Hash match
        ah = fam.get("api_hash") or {}
        if ah:
            kb_algo = (ah.get("algorithm") or "").lower()
            if dominant_algo and kb_algo and (kb_algo in dominant_algo or dominant_algo in kb_algo):
                score += 0.25
                evidence.append(f"Algoritmo de API Hash compatível: {kb_algo}")
            known_hashes = ah.get("known_hashes") or {}
            kh_hits = 0
            for api_n, hv in known_hashes.items():
                try:
                    hv_int = int(str(hv), 0) if isinstance(hv, str) else int(hv)
                    if (hv_int & 0xFFFFFFFF) in resolved_hash_ints:
                        kh_hits += 1
                except Exception:
                    pass
            if kh_hits >= 2:
                score += min(0.70, 0.30 + kh_hits * 0.12)
                evidence.append(f"{kh_hits} constantes exatas de API Hash confirmadas para {fname}")

        # 3. Network headers / URIs
        net = fam.get("network") or {}
        for hdr in (net.get("default_headers") or []):
            if len(hdr) >= 5 and hdr.lower() in str_blob_lower:
                score += 0.30
                evidence.append(f"Header HTTP C2 característico: '{hdr}'")
        for uri in (net.get("uri_patterns") or []):
            if len(uri) >= 5 and uri.lower() in str_blob_lower:
                score += 0.25
                evidence.append(f"Padrão URI C2: '{uri}'")

        # 4. Commands / Config cipher match
        cmds = (fam.get("commands") or {}).get("known_names") or []
        if len(cmds) >= 5:
            cmd_hits = sum(1 for c in cmds[:25] if len(str(c)) >= 5 and str(c).lower() in str_blob_lower)
            if cmd_hits >= 4:
                score += 0.30
                evidence.append(f"{cmd_hits} comandos internos de agente C2 identificados")

        if score >= 0.35:
            candidates.append({
                "family": fname,
                "confidence": round(min(0.99, score), 2),
                "description": (fam.get("description") or "")[:220],
                "evidence": evidence[:6],
            })

    # Supplemental high-prevalence cross-OS signatures (Cobalt Strike, AsyncRAT, Mirai, XMRig)
    supplemental = [
        ("Cobalt Strike Beacon", ["beacon.dll", "beacon.x64.dll", "%c%c%c%c%c%c%c%c%cMSSE-", "reflectiveLoader", "/stage2/beacon"], "Implant comercial/adversário C2 com comunicação HTTP/Named Pipe."),
        ("AsyncRAT / DcRat (.NET)", ["asyncrat", "pastebindomain", "msgpacklib", "aes256", "pong", "antivm"], "RAT modular em .NET com serialização MessagePack e criptografia AES-256."),
        ("XMRig / Cryptominer", ["stratum+tcp://", "stratum+ssl://", "donate-level", "randomx", "cryptonight"], "Minerador de criptomoedas Monero (RandomX / Stratum)."),
        ("Mirai / Gafgyt Botnet (ELF)", ["/bin/busybox", "enable\x00system\x00shell", "/dev/watchdog", "dvrhelper"], "Botnet IoT/Linux voltada para varredura Telnet/SSH e ataques DDoS."),
    ]
    existing_names = {c["family"].lower() for c in candidates}
    for s_name, s_tokens, s_desc in supplemental:
        if s_name.lower() in existing_names:
            continue
        matched = [t for t in s_tokens if t.lower() in str_blob_lower]
        if len(matched) >= 2 or (len(matched) == 1 and len(matched[0]) >= 14):
            candidates.append({
                "family": s_name,
                "confidence": round(min(0.95, 0.45 + 0.2 * len(matched)), 2),
                "description": s_desc,
                "evidence": [f"Padrão característico detectado: '{m}'" for m in matched[:4]],
            })

    candidates.sort(key=lambda x: x["confidence"], reverse=True)
    top = candidates[0] if candidates else None

    return {
        "attributed_family": top["family"] if top and top["confidence"] >= 0.45 else None,
        "confidence": top["confidence"] if top else 0.0,
        "candidates": candidates[:5],
    }
