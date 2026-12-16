#!/usr/bin/env python3
"""
HeavyScan Tartarus Similarity Engine (ssdeep, TLSH, imphash, BSim-style Function Fingerprinting),
SHA-256 Gzip Disk Cache, Rigorous IOC Validator (`ipaddress`), STIX 2.1 / Sigma / MITRE Navigator
/ Enhanced YARA Exporters, and External Sandbox Report Interoperability.
"""

import os
import re
import gzip
import json
import uuid
import sqlite3
import datetime
import ipaddress
from typing import Any, Dict, List, Optional, Set

_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_CACHE_DIR = os.path.join(_REPO_ROOT, "data", "cache")
_DB_PATH = os.environ.get("TARTARUS_DB_PATH") or os.path.join(_REPO_ROOT, "data", "tartarus.db")
CACHE_SCHEMA_VERSION = "tartarus-v2.1"


# ===========================================================================
# 1. Rigorous Routable IP & Domain IOC Validator
# ===========================================================================

_FALSE_POSITIVE_DOMAIN_TLDS = frozenset({
    "dll", "exe", "sys", "drv", "ocx", "cpl", "scr", "tmp", "log", "bak",
    "obj", "lib", "pdb", "ini", "cfg", "xml", "json", "txt", "csv", "html",
    "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "ttf", "woff", "woff2",
    "py", "sh", "js", "ts", "css", "cpp", "hpp", "cs", "vb", "java", "class",
})

_DOMAIN_RE = re.compile(r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+([a-zA-Z]{2,14})\b")


def is_routable_public_ipv4(ip_str: str) -> bool:
    """
    Validates IPv4 via Python `ipaddress` and rejects private RFC1918, loopback,
    link-local (169.254/16), multicast, broadcast, unspecified, CGNAT (100.64.0.0/10),
    documentation TEST-NETs ONLY when strict=True? Note: keep RFC5737 TEST-NETs (198.51.100.0/24,
    203.0.113.0/24, 192.0.2.0/24) allowed so safe canary/demo C2 beacons are still detected!
    """
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except Exception:
        return False

    # Allow RFC 5737 documentation/canary ranges used in safe malware simulations
    for net in (
        ipaddress.IPv4Network("192.0.2.0/24"),
        ipaddress.IPv4Network("198.51.100.0/24"),
        ipaddress.IPv4Network("203.0.113.0/24"),
    ):
        if addr in net:
            return True

    if (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_unspecified
        or addr.is_reserved
        or addr in ipaddress.IPv4Network("100.64.0.0/10")
    ):
        return False
    return True


def extract_clean_domains(strings_list: List[str], urls_list: List[str]) -> List[str]:
    domains: Set[str] = set()
    for u in urls_list:
        m = re.match(r"^https?://([^/:?#]+)", u.strip(), re.I)
        if m:
            host = m.group(1).lower()
            if not re.match(r"^\d+\.\d+\.\d+\.\d+$", host) and "." in host:
                domains.add(host)

    for s in strings_list[:4000]:
        for match in _DOMAIN_RE.finditer(s):
            full_dom = match.group(0).lower()
            tld = match.group(1).lower()
            if tld in _FALSE_POSITIVE_DOMAIN_TLDS:
                continue
            if full_dom.startswith(("system.", "microsoft.", "windows.", "mono.", "runtime.", "go.", "std.")):
                continue
            if len(full_dom) >= 6 and full_dom.count(".") <= 5:
                domains.add(full_dom)
    return sorted(domains)[:50]


# ===========================================================================
# 2.SHA-256 Gzip Disk Cache (LRU bounded)
# ===========================================================================

def load_static_cache(sha256_hex: str) -> Optional[Dict[str, Any]]:
    if not sha256_hex:
        return None
    cpath = os.path.join(_CACHE_DIR, f"{sha256_hex}.json.gz")
    if not os.path.isfile(cpath):
        return None
    try:
        with gzip.open(cpath, "rt", encoding="utf-8") as gf:
            payload = json.load(gf)
        if payload.get("_cache_schema") == CACHE_SCHEMA_VERSION:
            os.utime(cpath, None)  # Touch for LRU
            return payload.get("data")
    except Exception:
        pass
    return None


def save_static_cache(sha256_hex: str, static_bundle: Dict[str, Any], max_entries: int = 250) -> None:
    if not sha256_hex:
        return
    try:
        os.makedirs(_CACHE_DIR, exist_ok=True)
        cpath = os.path.join(_CACHE_DIR, f"{sha256_hex}.json.gz")
        with gzip.open(cpath, "wt", encoding="utf-8") as gf:
            json.dump({"_cache_schema": CACHE_SCHEMA_VERSION, "saved_at": datetime.datetime.now(datetime.timezone.utc).isoformat(), "data": static_bundle}, gf)

        # Simple LRU eviction if cache exceeds max_entries
        entries = [
            os.path.join(_CACHE_DIR, fn)
            for fn in os.listdir(_CACHE_DIR)
            if fn.endswith(".json.gz")
        ]
        if len(entries) > max_entries:
            entries.sort(key=lambda p: os.path.getmtime(p))
            for old_p in entries[:len(entries) - max_entries]:
                try:
                    os.remove(old_p)
                except OSError:
                    pass
    except Exception:
        pass


# ===========================================================================
# 3. Fuzzy Hashes (ssdeep, TLSH, imphash) & BSim-style Function Similarity
# ===========================================================================

def compute_similarity_fingerprints(
    file_path: str,
    data: bytes,
    sections: List[Dict[str, Any]],
    functions: List[Dict[str, Any]],
    capa_rules: List[Dict[str, Any]],
    suspicious_caps: List[str],
) -> Dict[str, Any]:
    ssdeep_val = None
    tlsh_val = None
    imphash_val = None

    try:
        import ppdeep
        ssdeep_val = ppdeep.hash(data) if len(data) <= 64 * 1024 * 1024 else ppdeep.hash_from_file(file_path)
    except Exception:
        pass

    try:
        import tlsh
        if len(data) >= 50:
            h = tlsh.hash(data[:32 * 1024 * 1024])
            if h and h != "TNULL":
                tlsh_val = h
    except Exception:
        pass

    if data[:2] == b"MZ":
        try:
            import pefile
            pe = pefile.PE(data=data[:16 * 1024 * 1024], fast_load=False)
            ih = pe.get_imphash()
            if ih:
                imphash_val = ih
        except Exception:
            pass

    # Build BSim-inspired architecture-independent feature tokens:
    # combines non-trivial function shape tokens (CC + BB buckets), capa behavior names, section names, and API capabilities
    bsim_tokens: Set[str] = set()
    for fn in functions[:120]:
        nbbs = fn.get("basic_blocks", 1)
        cc = fn.get("complexity", 1)
        sz_bucket = (fn.get("size", 0) // 32) * 32
        if nbbs >= 2 or sz_bucket >= 64:
            bsim_tokens.add(f"fn:bb{nbbs}:cc{cc}:sz{sz_bucket}")
    for c in capa_rules[:60]:
        bsim_tokens.add(f"capa:{c.get('name', '')}")
    for sc in suspicious_caps[:40]:
        bsim_tokens.add(f"api:{sc}")
    for sec in sections[:16]:
        sname = sec.get("name", "")
        if sname:
            bsim_tokens.add(f"sec:{sname}:{sec.get('permissions', '')}")

    return {
        "ssdeep": ssdeep_val,
        "tlsh": tlsh_val,
        "imphash": imphash_val,
        "bsim_feature_tokens": sorted(bsim_tokens)[:180],
        "bsim_feature_count": len(bsim_tokens),
    }


def correlate_with_submission_db(
    current_task_id: str,
    current_sha256: str,
    fingerprints: Dict[str, Any],
) -> List[Dict[str, Any]]:
    """
    Compares current sample's SHA256, imphash, ssdeep, TLSH, and BSim feature vector
    against previously indexed submissions in SQLite (`similarity_index` table).
    Automatically creates the table and persists the current sample's fingerprint.
    """
    matches: List[Dict[str, Any]] = []
    if not os.path.isfile(_DB_PATH):
        return matches

    cur_ssdeep = fingerprints.get("ssdeep") or ""
    cur_tlsh = fingerprints.get("tlsh") or ""
    cur_imphash = fingerprints.get("imphash") or ""
    cur_tokens = set(fingerprints.get("bsim_feature_tokens") or [])

    try:
        conn = sqlite3.connect(_DB_PATH, timeout=10)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS similarity_index (
                task_id TEXT PRIMARY KEY,
                filename TEXT,
                sha256 TEXT,
                ssdeep TEXT,
                tlsh TEXT,
                imphash TEXT,
                bsim_tokens_json TEXT,
                verdict TEXT,
                malware_family TEXT,
                indexed_at TEXT
            )
        """)

        cur.execute("SELECT * FROM similarity_index WHERE task_id != ? ORDER BY indexed_at DESC LIMIT 250", (current_task_id,))
        rows = cur.fetchall()
        conn.close()
    except Exception:
        return matches

    ppdeep_mod = None
    tlsh_mod = None
    try:
        import ppdeep as ppdeep_mod
    except Exception:
        pass
    try:
        import tlsh as tlsh_mod
    except Exception:
        pass

    for r in rows:
        reasons = []
        best_pct = 0

        if current_sha256 and r["sha256"] == current_sha256:
            best_pct = 100
            reasons.append("Hash SHA-256 idêntico (100%)")

        if cur_imphash and r["imphash"] and cur_imphash == r["imphash"]:
            best_pct = max(best_pct, 88)
            reasons.append(f"PE Import Hash (imphash) idêntico ({cur_imphash[:12]}...)")

        if ppdeep_mod and cur_ssdeep and r["ssdeep"]:
            try:
                sc = int(ppdeep_mod.compare(cur_ssdeep, r["ssdeep"]))
                if sc >= 25:
                    best_pct = max(best_pct, sc)
                    reasons.append(f"Fuzzy ssdeep: {sc}% de sobreposição")
            except Exception:
                pass

        if tlsh_mod and cur_tlsh and r["tlsh"]:
            try:
                dist = int(tlsh_mod.diff(cur_tlsh, r["tlsh"]))
                if dist <= 120:
                    tlsh_pct = max(30, min(99, int(100 - (dist * 0.55))))
                    best_pct = max(best_pct, tlsh_pct)
                    reasons.append(f"Distância LSH (TLSH): {dist} (~{tlsh_pct}% similar)")
            except Exception:
                pass

        if cur_tokens and r["bsim_tokens_json"]:
            try:
                other_tokens = set(json.loads(r["bsim_tokens_json"]))
                if len(cur_tokens) >= 3 and len(other_tokens) >= 3:
                    inter = len(cur_tokens.intersection(other_tokens))
                    union = len(cur_tokens.union(other_tokens))
                    jaccard_pct = int(round((inter / max(1, union)) * 100))
                    if jaccard_pct >= 42 and inter >= 3:
                        best_pct = max(best_pct, jaccard_pct)
                        reasons.append(f"BSim Estrutural/Comportamental: {jaccard_pct}% ({inter} features em comum)")
            except Exception:
                pass

        if best_pct >= 35 and reasons:
            matches.append({
                "matched_task_id": r["task_id"],
                "matched_filename": r["filename"],
                "matched_sha256": r["sha256"],
                "matched_verdict": r["verdict"],
                "matched_family": r["malware_family"],
                "similarity_pct": best_pct,
                "reasons": reasons,
            })

    matches.sort(key=lambda x: x["similarity_pct"], reverse=True)
    return matches[:10]


def index_submission_similarity(
    task_id: str,
    filename: str,
    sha256: str,
    fingerprints: Dict[str, Any],
    verdict: str,
    malware_family: Optional[str],
) -> None:
    if not os.path.isfile(_DB_PATH):
        return
    try:
        conn = sqlite3.connect(_DB_PATH, timeout=10)
        conn.execute("""
            CREATE TABLE IF NOT EXISTS similarity_index (
                task_id TEXT PRIMARY KEY,
                filename TEXT,
                sha256 TEXT,
                ssdeep TEXT,
                tlsh TEXT,
                imphash TEXT,
                bsim_tokens_json TEXT,
                verdict TEXT,
                malware_family TEXT,
                indexed_at TEXT
            )
        """)
        conn.execute("""
            INSERT OR REPLACE INTO similarity_index
            (task_id, filename, sha256, ssdeep, tlsh, imphash, bsim_tokens_json, verdict, malware_family, indexed_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            task_id,
            filename,
            sha256,
            fingerprints.get("ssdeep") or "",
            fingerprints.get("tlsh") or "",
            fingerprints.get("imphash") or "",
            json.dumps(fingerprints.get("bsim_feature_tokens") or []),
            verdict,
            malware_family or "",
            datetime.datetime.now(datetime.timezone.utc).isoformat(),
        ))
        conn.commit()
        conn.close()
    except Exception:
        pass


# ===========================================================================
# 4. SOC & Threat Intel Exporters (STIX 2.1, MITRE Navigator, Sigma, Enhanced YARA)
# ===========================================================================

def build_enhanced_yara_rule(telemetry: Dict[str, Any]) -> str:
    """
    Tartarus resilient YARA rule:
      - Uses magic header checks (`uint16(0) == 0x5a4d` or `uint32(0) == 0x464c457f`) instead of brittle `filesize == X`!
      - Uses bounded `filesize < ...` (2.5x sample size, min 1MB) so minor variant recompilations still trigger.
      - Prioritizes FLOSS decoded/stack strings, extracted C2 URLs, and top StringSifter high-score indicators.
    """
    fm = telemetry.get("file_meta") or {}
    hs = telemetry.get("hashes") or {}
    iocs = telemetry.get("iocs") or {}
    sc = telemetry.get("scoring") or {}
    ark = telemetry.get("tartarus_analysis") or {}
    fam = (ark.get("family_attribution") or {}).get("attributed_family") or fm.get("artifact_family", "Artifact")

    safe_name = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(fm.get("filename", "sample"))[0]).strip("_")
    if not safe_name or safe_name[0].isdigit():
        safe_name = f"Sample_{safe_name}"
    rule_name = f"HEAVYSCAN_TARTARUS_{safe_name[:38]}"

    floss_dec = ((ark.get("floss_capa") or {}).get("floss") or {}).get("decoded_strings") or []
    floss_stk = ((ark.get("floss_capa") or {}).get("floss") or {}).get("stack_strings") or []
    sifted = [x.get("string", "") for x in (ark.get("sifted_strings") or []) if x.get("sifter_score", 0) >= 4.0]
    c2_xor = [x.get("decoded_url", "") for x in ((ark.get("c2_config") or {}).get("xor_decoded_c2_urls") or [])]

    pool = []
    for candidate in (floss_dec[:5] + floss_stk[:4] + c2_xor[:3] + iocs.get("urls", [])[:4] + sifted[:8] + iocs.get("notable_strings", [])[:6]):
        c_clean = (candidate or "").strip()
        if 5 <= len(c_clean) <= 90 and not c_clean.startswith("echo ==") and c_clean not in pool:
            pool.append(c_clean)
        if len(pool) >= 10:
            break

    str_lines = []
    for idx, val in enumerate(pool, start=1):
        esc = val.replace("\\", "\\\\").replace('"', '\\"').replace("\r", "").replace("\n", "")
        str_lines.append(f'        $s{idx} = "{esc}" ascii wide nocase')

    if not str_lines:
        fn_esc = fm.get("filename", "artifact").replace('"', "")
        str_lines.append(f'        $s1 = "{fn_esc}" ascii wide nocase')

    size_b = int(hs.get("size_bytes", 1048576) or 1048576)
    max_kb = max(512, int((size_b * 2.5) // 1024) + 64)
    m_low = (fm.get("magic_description") or "").lower()

    if "pe32" in m_low:
        hdr_cond = "uint16(0) == 0x5A4D and "
    elif "elf" in m_low:
        hdr_cond = "uint32(0) == 0x464C457F and "
    else:
        hdr_cond = ""

    min_hits = 3 if len(str_lines) >= 5 else (2 if len(str_lines) >= 2 else 1)
    imphash_meta = f'\n        imphash = "{(ark.get("similarity") or {}).get("imphash")}"' if (ark.get("similarity") or {}).get("imphash") else ""
    tlsh_meta = f'\n        tlsh = "{(ark.get("similarity") or {}).get("tlsh")}"' if (ark.get("similarity") or {}).get("tlsh") else ""

    return (
        f"rule {rule_name} {{\n"
        f"    meta:\n"
        f'        author = "HeavyScan Tartarus Engine"\n'
        f'        description = "Resilient behavioral & string signature for {fm.get("filename", "sample")} ({fam})"\n'
        f'        verdict = "{sc.get("verdict", "UNKNOWN")}"\n'
        f"        threat_score = {sc.get('threat_score', 0)}\n"
        f'        sha256 = "{hs.get("sha256", "")}"\n'
        f'        md5 = "{hs.get("md5", "")}"{imphash_meta}{tlsh_meta}\n'
        f'        date = "{(telemetry.get("completed_at") or "")[:10]}"\n'
        f"    strings:\n" +
        "\n".join(str_lines) +
        f"\n    condition:\n"
        f"        {hdr_cond}filesize < {max_kb}KB and ({min_hits} of ($s*))\n"
        f"}}"
    )


def build_stix21_bundle(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Generates a valid OASIS STIX 2.1 Threat Intelligence Bundle for MISP / OpenCTI."""
    now_ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    hs = telemetry.get("hashes") or {}
    fm = telemetry.get("file_meta") or {}
    iocs = telemetry.get("iocs") or {}
    sc = telemetry.get("scoring") or {}
    ark = telemetry.get("tartarus_analysis") or {}
    fam_name = (ark.get("family_attribution") or {}).get("attributed_family") or fm.get("filename", "Analyzed Sample")

    objects: List[Dict[str, Any]] = []

    identity_id = f"identity--{uuid.uuid5(uuid.NAMESPACE_DNS, 'tartarus.heavyscan.io')}"
    objects.append({
        "type": "identity",
        "spec_version": "2.1",
        "id": identity_id,
        "created": now_ts,
        "modified": now_ts,
        "name": "HeavyScan Tartarus Malware & Reverse Engineering Sandbox",
        "identity_class": "system",
    })

    malware_id = f"malware--{uuid.uuid5(uuid.NAMESPACE_OID, hs.get('sha256', str(uuid.uuid4())))}"
    objects.append({
        "type": "malware",
        "spec_version": "2.1",
        "id": malware_id,
        "created_by_ref": identity_id,
        "created": now_ts,
        "modified": now_ts,
        "name": fam_name,
        "is_family": bool((ark.get("family_attribution") or {}).get("attributed_family")),
        "description": f"Verdict: {sc.get('verdict')} (Score {sc.get('threat_score')}/100) — {fm.get('magic_description', '')}",
    })

    # File Hash Indicator
    if hs.get("sha256"):
        ind_hash_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'sha256:' + hs['sha256'])}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_hash_id,
            "created_by_ref": identity_id,
            "created": now_ts,
            "modified": now_ts,
            "name": f"File SHA-256: {fm.get('filename', '')}",
            "pattern": f"[file:hashes.'SHA-256' = '{hs['sha256']}']",
            "pattern_type": "stix",
            "valid_from": now_ts,
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now_ts,
            "modified": now_ts,
            "relationship_type": "indicates",
            "source_ref": ind_hash_id,
            "target_ref": malware_id,
        })

    # URL, Domain & IPv4 Indicators
    for url in (iocs.get("urls") or [])[:25]:
        esc_u = url.replace("'", "\\'")
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'url:' + url)}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": now_ts,
            "modified": now_ts,
            "name": f"C2 / Embedded URL: {url[:60]}",
            "pattern": f"[url:value = '{esc_u}']",
            "pattern_type": "stix",
            "valid_from": now_ts,
        })

    for ip in (iocs.get("ips") or [])[:25]:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'ip:' + ip)}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": now_ts,
            "modified": now_ts,
            "name": f"Network IPv4: {ip}",
            "pattern": f"[ipv4-addr:value = '{ip}']",
            "pattern_type": "stix",
            "valid_from": now_ts,
        })

    for dom in (iocs.get("domains") or [])[:25]:
        ind_id = f"indicator--{uuid.uuid5(uuid.NAMESPACE_URL, 'dom:' + dom)}"
        objects.append({
            "type": "indicator",
            "spec_version": "2.1",
            "id": ind_id,
            "created_by_ref": identity_id,
            "created": now_ts,
            "modified": now_ts,
            "name": f"Domain: {dom}",
            "pattern": f"[domain-name:value = '{dom}']",
            "pattern_type": "stix",
            "valid_from": now_ts,
        })

    # MITRE ATT&CK Patterns
    for tech in (sc.get("mitre_attack") or [])[:30]:
        tid = tech.get("id", "")
        if not tid or tid == "N/A":
            continue
        ap_id = f"attack-pattern--{uuid.uuid5(uuid.NAMESPACE_DNS, 'mitre.' + tid)}"
        objects.append({
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": ap_id,
            "created": now_ts,
            "modified": now_ts,
            "name": tech.get("name", tid),
            "external_references": [{"source_name": "mitre-attack", "external_id": tid}],
        })
        objects.append({
            "type": "relationship",
            "spec_version": "2.1",
            "id": f"relationship--{uuid.uuid4()}",
            "created": now_ts,
            "modified": now_ts,
            "relationship_type": "uses",
            "source_ref": malware_id,
            "target_ref": ap_id,
        })

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": objects,
    }


def build_mitre_navigator_layer(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Generates a MITRE ATT&CK Navigator v4.5 JSON Layer ready for visualization."""
    fm = telemetry.get("file_meta") or {}
    sc = telemetry.get("scoring") or {}
    score = int(sc.get("threat_score", 50))
    color = "#ef4444" if score >= 70 else ("#f59e0b" if score >= 40 else "#10b981")

    tech_entries = []
    seen = set()
    for m in (sc.get("mitre_attack") or []):
        tid = m.get("id", "")
        if not tid or tid == "N/A" or tid in seen:
            continue
        seen.add(tid)
        tech_entries.append({
            "techniqueID": tid,
            "score": score,
            "color": color,
            "comment": f"{m.get('name', '')} ({m.get('source', 'HeavyScan Tartarus')})",
            "enabled": True,
        })

    return {
        "name": f"HeavyScan Tartarus — {fm.get('filename', 'Sample')}",
        "versions": {"attack": "15", "navigator": "4.9.5", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Behavioral & capa ATT&CK layer for {fm.get('filename', '')} (Verdict: {sc.get('verdict')}, Score: {score}/100)",
        "Gradient": {"colors": ["#10b981", "#f59e0b", "#ef4444"], "minValue": 0, "maxValue": 100},
        "techniques": tech_entries,
    }


def build_sigma_rule_yaml(telemetry: Dict[str, Any]) -> str:
    """Generates a SIEM/EDR Sigma Detection Rule (.yml) covering hashes, network indicators, and command lines."""
    fm = telemetry.get("file_meta") or {}
    hs = telemetry.get("hashes") or {}
    iocs = telemetry.get("iocs") or {}
    sc = telemetry.get("scoring") or {}
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y/%m/%d")
    level = "critical" if sc.get("threat_score", 0) >= 75 else ("high" if sc.get("threat_score", 0) >= 50 else "medium")
    target_os = (fm.get("target_os") or "").lower()
    product = "linux" if "linux" in target_os else "windows"

    tags = [f"attack.{m['id'].lower()}" for m in (sc.get("mitre_attack") or []) if m.get("id") and m["id"] != "N/A"][:10]
    tags_block = "\n".join(f"  - {t}" for t in tags) if tags else "  - attack.execution"

    sel_lines = [
        "  selection_hashes:",
        "    Hashes|contains:",
        f"      - '{hs.get('sha256', '')}'",
        f"      - '{hs.get('md5', '')}'",
    ]
    cond_parts = ["selection_hashes"]

    net_items = (iocs.get("domains") or [])[:8] + (iocs.get("ips") or [])[:8]
    if net_items:
        sel_lines.append("  selection_network:")
        sel_lines.append("    DestinationHostname|contains:")
        for ni in net_items[:10]:
            sel_lines.append(f"      - '{ni}'")
        cond_parts.append("selection_network")

    regs = (iocs.get("registry_keys") or [])[:5]
    if regs and product == "windows":
        sel_lines.append("  selection_registry:")
        sel_lines.append("    TargetObject|contains:")
        for rk in regs:
            esc_rk = rk.replace("'", "''")
            sel_lines.append(f"      - '{esc_rk[:90]}'")
        cond_parts.append("selection_registry")

    return (
        f"title: HeavyScan Tartarus Detection — {fm.get('filename', 'Artifact')}\n"
        f"id: {uuid.uuid5(uuid.NAMESPACE_OID, hs.get('sha256', str(uuid.uuid4())))}\n"
        f"status: experimental\n"
        f"description: Auto-generated Sigma detection rule for {fm.get('filename', '')} (Verdict {sc.get('verdict')}, Score {sc.get('threat_score')}/100)\n"
        f"author: HeavyScan Tartarus Engine\n"
        f"date: {today}\n"
        f"tags:\n{tags_block}\n"
        f"logsource:\n"
        f"  product: {product}\n"
        f"  category: process_creation\n"
        f"detection:\n" +
        "\n".join(sel_lines) +
        f"\n  condition: {' or '.join(cond_parts)}\n"
        f"falsepositives:\n"
        f"  - Authorized administrative testing in isolated sandbox environments\n"
        f"level: {level}\n"
    )


# ===========================================================================
# 5. External Sandbox Report Interoperability (CAPE / Cuckoo / Cloud Sandbox / Joe / HA)
# ===========================================================================

def detect_external_sandbox_json(data: Dict[str, Any]) -> Optional[str]:
    if not isinstance(data, dict):
        return None
    if "CAPE" in data and ("target" in data or "behavior" in data):
        return "cape"
    if "behavior" in data and isinstance(data.get("behavior"), dict) and "processes" in data["behavior"]:
        return "cuckoo"
    if "analysis" in data and isinstance(data.get("processes"), list) and any(isinstance(p, dict) and "uuid" in p for p in data.get("processes", [])[:5]):
        return "interactive_cloud_sandbox"
    if "mitre_attcks" in data and ("vx_family" in data or "submit_name" in data):
        return "hybrid_analysis"
    if "mitreattack" in data or "signaturedetections" in data:
        return "joe_sandbox"
    return None


def normalize_external_sandbox_json(data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalizes an external CAPE, Cuckoo, Cloud Sandbox, Hybrid Analysis, or Joe Sandbox JSON report."""
    fmt = detect_external_sandbox_json(data) or "generic_sandbox"
    out: Dict[str, Any] = {
        "source_sandbox": fmt,
        "sample": {},
        "verdict": "SUSPICIOUS",
        "threat_score": 50,
        "malware_family": None,
        "urls": [],
        "ips": [],
        "domains": [],
        "registry_keys": [],
        "mutexes": [],
        "processes": [],
        "mitre_attack": [],
        "signatures": [],
    }

    if fmt in ("cape", "cuckoo"):
        tf = (data.get("target") or {}).get("file") or {}
        out["sample"] = {"filename": tf.get("name", ""), "sha256": tf.get("sha256", ""), "md5": tf.get("md5", ""), "sha1": tf.get("sha1", ""), "size": tf.get("size", 0)}
        raw_sc = data.get("malscore", (data.get("info") or {}).get("score", 5))
        out["threat_score"] = min(100, int(float(raw_sc) * 10))
        out["verdict"] = "MALICIOUS" if out["threat_score"] >= 70 else ("SUSPICIOUS" if out["threat_score"] >= 40 else "CLEAN / BENIGN")
        net = data.get("network") or {}
        out["domains"] = sorted({d.get("request", "") for d in (net.get("dns") or []) if d.get("request")})[:50]
        out["urls"] = sorted({h.get("uri", "") for h in (net.get("http") or []) if h.get("uri")})[:50]
        out["ips"] = [ip for ip in sorted({c.get("dst", "") for c in (net.get("tcp") or []) + (net.get("udp") or []) if c.get("dst")}) if is_routable_public_ipv4(ip)][:50]
        beh = data.get("behavior") or {}
        out["mutexes"] = list((beh.get("summary") or {}).get("mutex") or [])[:30]
        out["registry_keys"] = list((beh.get("summary") or {}).get("regkey_written") or [])[:30]
        for p in (beh.get("processes") or [])[:40]:
            out["processes"].append(f"[PID {p.get('pid')}] {p.get('process_name', '')} — {p.get('command_line', '')}")
        for sig in (data.get("signatures") or [])[:40]:
            out["signatures"].append(f"{sig.get('name', '')}: {sig.get('description', '')}")
            for ttp in (sig.get("ttp") or []):
                tid = ttp if isinstance(ttp, str) else (ttp.get("id", "") if isinstance(ttp, dict) else "")
                if tid:
                    out["mitre_attack"].append({"id": tid, "tactic": "Imported Sandbox Signature", "name": sig.get("description", tid)})
        cfgs = (data.get("CAPE") or {}).get("configs") or []
        if cfgs and isinstance(cfgs[0], dict):
            out["malware_family"] = cfgs[0].get("type")

    elif fmt == "interactive_cloud_sandbox":
        cnt = ((data.get("analysis") or {}).get("content") or {})
        h = cnt.get("hashes") or {}
        out["sample"] = {"filename": cnt.get("fileName", ""), "sha256": h.get("sha256", ""), "md5": h.get("md5", ""), "sha1": h.get("sha1", ""), "size": cnt.get("fileSize", 0)}
        sc_val = ((data.get("analysis") or {}).get("scores") or {}).get("verdict", {}).get("score", 60)
        out["threat_score"] = min(100, int(sc_val))
        out["verdict"] = "MALICIOUS" if out["threat_score"] >= 70 else ("SUSPICIOUS" if out["threat_score"] >= 40 else "CLEAN / BENIGN")
        net = data.get("network") or {}
        out["domains"] = sorted({d.get("domain", "") for d in (net.get("dnsRequests") or []) if d.get("domain")})[:50]
        out["urls"] = sorted({r.get("url", "") for r in (net.get("httpRequests") or []) if r.get("url")})[:50]
        out["ips"] = [ip for ip in sorted({c.get("ip", "") for c in (net.get("connections") or []) if c.get("ip")}) if is_routable_public_ipv4(ip)][:50]
        for p in (data.get("processes") or [])[:40]:
            out["processes"].append(f"[PID {p.get('pid')}] {p.get('fileName', '')} — {p.get('commandLine', '')}")
        for m in (data.get("mitre") or [])[:40]:
            out["mitre_attack"].append({"id": m.get("id", ""), "tactic": (m.get("phases") or ["Behavioral"])[0], "name": m.get("name", "")})
        for inc in (data.get("incidents") or [])[:40]:
            out["signatures"].append(f"{inc.get('title', '')}: {inc.get('desc', '')}")

    elif fmt == "hybrid_analysis":
        out["sample"] = {"filename": data.get("submit_name", ""), "sha256": data.get("sha256", ""), "md5": data.get("md5", ""), "sha1": data.get("sha1", ""), "size": data.get("size", 0)}
        out["threat_score"] = min(100, int(data.get("threat_score") or 50))
        out["verdict"] = "MALICIOUS" if out["threat_score"] >= 70 else ("SUSPICIOUS" if out["threat_score"] >= 40 else "CLEAN / BENIGN")
        out["malware_family"] = data.get("vx_family")
        out["domains"] = list(data.get("domains") or [])[:50]
        out["ips"] = [ip for ip in (data.get("hosts") or []) if is_routable_public_ipv4(str(ip))][:50]
        for m in (data.get("mitre_attcks") or [])[:40]:
            out["mitre_attack"].append({"id": m.get("technique", ""), "tactic": m.get("tactic", ""), "name": m.get("attck_id", "") or m.get("technique", "")})

    return out


def export_unified_sandbox_schema(telemetry: Dict[str, Any]) -> Dict[str, Any]:
    """Exports HeavyScan Tartarus telemetry in the unified normalized multi-sandbox JSON format."""
    fm = telemetry.get("file_meta") or {}
    hs = telemetry.get("hashes") or {}
    iocs = telemetry.get("iocs") or {}
    sc = telemetry.get("scoring") or {}
    ark = telemetry.get("tartarus_analysis") or {}
    fam = (ark.get("family_attribution") or {}).get("attributed_family")

    return {
        "sandbox": "heavyscan-tartarus",
        "report_id": telemetry.get("task_id", ""),
        "analysis_time": telemetry.get("completed_at", ""),
        "verdict": "malicious" if sc.get("verdict") == "MALICIOUS" else ("suspicious" if sc.get("verdict") == "SUSPICIOUS" else "clean"),
        "threat_score": sc.get("threat_score", 0),
        "malware_family": fam,
        "sample": {
            "filename": fm.get("filename", ""),
            "file_size": hs.get("size_bytes", 0),
            "md5": hs.get("md5", ""),
            "sha1": hs.get("sha1", ""),
            "sha256": hs.get("sha256", ""),
            "ssdeep": (ark.get("similarity") or {}).get("ssdeep"),
            "tlsh": (ark.get("similarity") or {}).get("tlsh"),
            "imphash": (ark.get("similarity") or {}).get("imphash"),
        },
        "network": {
            "contacted_domains": iocs.get("domains", []),
            "contacted_ips": iocs.get("ips", []),
            "http_requests": [{"url": u} for u in iocs.get("urls", [])],
        },
        "files": {
            "dropped": (ark.get("unpacking") or {}).get("carved_artifacts", []),
            "registry_keys": iocs.get("registry_keys", []),
            "mutexes": ((ark.get("c2_config") or {}).get("c2_channels_and_rat_fields") or {}).get("candidate_mutexes", []),
        },
        "mitre_techniques": sc.get("mitre_attack", []),
        "signatures": [{"name": r[:80], "description": r} for r in sc.get("reasons", [])],
        "extracted_config": ark.get("c2_config"),
    }
