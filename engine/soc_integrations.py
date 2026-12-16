#!/usr/bin/env python3
"""
SOC, Zero Trust, Threat Intelligence & Diff Integrations for HeavyScan Tartarus Sandbox:
  1. Privacy-Safe Hash-Only External Threat Intel (abuse.ch MalwareBazaar, ThreatFox, URLhaus + optional VirusTotal v3)
     — NEVER uploads sample bytes externally!
  2. Direct Zero Trust Policy Enforcement against local `threatlocker-zt` Control Plane (`http://127.0.0.1:9443`)
  3. Telegram Bot (Executive Message + Forensic PDF attachment) & Generic SOC Webhook Alerts
  4. Side-by-Side Submission Diff Comparator (Threat Score, ssdeep/TLSH similarity, IOC deltas, capa/MITRE & Section changes)
"""

import os
import json
import urllib.parse
import urllib.request
import urllib.error
from typing import Any, Dict, List, Optional


# ===========================================================================
# 1. Privacy-Safe Hash/IOC-Only External Threat Intel (Zero File Upload!)
# ===========================================================================

def query_hash_only_threat_intel(
    sha256: str,
    urls: Optional[List[str]] = None,
    vt_api_key: str = "",
    enabled: bool = True,
) -> Dict[str, Any]:
    """
    Queries public Threat Intelligence feeds strictly by cryptographic SHA-256 hash / URL string
    (4-second fast timeout, graceful degradation when offline, zero sample byte leakage).
    """
    res: Dict[str, Any] = {
        "queried": False,
        "privacy_mode": "HASH_ONLY_NO_UPLOAD",
        "malwarebazaar": None,
        "threatfox": None,
        "urlhaus": [],
        "virustotal": None,
        "known_malicious_external": False,
    }
    if not enabled or not sha256 or len(sha256) != 64:
        return res

    res["queried"] = True

    # 1a. abuse.ch MalwareBazaar (SHA-256 lookup)
    try:
        mb_body = urllib.parse.urlencode({"query": "get_info", "hash": sha256}).encode("utf-8")
        mb_req = urllib.request.Request(
            "https://mb-api.abuse.ch/api/v1/",
            data=mb_body,
            headers={"User-Agent": "HeavyScan-Tartarus-DFIR/2.1"},
            method="POST",
        )
        with urllib.request.urlopen(mb_req, timeout=4.0) as resp:
            mb_json = json.loads(resp.read().decode("utf-8"))
            if mb_json.get("query_status") == "ok" and mb_json.get("data"):
                d0 = mb_json["data"][0]
                res["malwarebazaar"] = {
                    "found": True,
                    "signature": d0.get("signature"),
                    "file_type": d0.get("file_type"),
                    "first_seen": d0.get("first_seen"),
                    "tags": d0.get("tags") or [],
                    "delivery_method": d0.get("delivery_method"),
                }
                res["known_malicious_external"] = True
            else:
                res["malwarebazaar"] = {"found": False, "status": mb_json.get("query_status", "not_found")}
    except Exception as e:
        res["malwarebazaar"] = {"found": False, "notice": str(e)[:100]}

    # 1b. abuse.ch ThreatFox (SHA-256 IOC lookup)
    try:
        tf_payload = json.dumps({"query": "search_hash", "hash": sha256}).encode("utf-8")
        tf_req = urllib.request.Request(
            "https://threatfox-api.abuse.ch/api/v1/",
            data=tf_payload,
            headers={"Content-Type": "application/json", "User-Agent": "HeavyScan-Tartarus-DFIR/2.1"},
            method="POST",
        )
        with urllib.request.urlopen(tf_req, timeout=4.0) as resp:
            tf_json = json.loads(resp.read().decode("utf-8"))
            if tf_json.get("query_status") == "ok" and tf_json.get("data"):
                t0 = tf_json["data"][0]
                res["threatfox"] = {
                    "found": True,
                    "malware": t0.get("malware_printable") or t0.get("malware"),
                    "threat_type": t0.get("threat_type"),
                    "confidence_level": t0.get("confidence_level"),
                    "first_seen": t0.get("first_seen"),
                }
                res["known_malicious_external"] = True
            else:
                res["threatfox"] = {"found": False}
    except Exception:
        res["threatfox"] = {"found": False}

    # 1c. abuse.ch URLhaus (Check top 2 embedded URLs if present)
    for u in (urls or [])[:2]:
        if "evil-simulation.example" in u or "198.51.100." in u:
            continue
        try:
            uh_body = urllib.parse.urlencode({"url": u}).encode("utf-8")
            uh_req = urllib.request.Request(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data=uh_body,
                headers={"User-Agent": "HeavyScan-Tartarus-DFIR/2.1"},
                method="POST",
            )
            with urllib.request.urlopen(uh_req, timeout=3.5) as resp:
                uh_json = json.loads(resp.read().decode("utf-8"))
                if uh_json.get("query_status") == "ok":
                    res["urlhaus"].append({
                        "url": u,
                        "url_status": uh_json.get("url_status"),
                        "threat": uh_json.get("threat"),
                        "tags": uh_json.get("tags") or [],
                    })
                    res["known_malicious_external"] = True
        except Exception:
            pass

    # 1d. Optional VirusTotal v3 SHA-256 lookup (only when API key configured)
    if vt_api_key and not vt_api_key.endswith("..."):
        try:
            vt_req = urllib.request.Request(
                f"https://www.virustotal.com/api/v3/files/{sha256}",
                headers={"x-apikey": vt_api_key, "Accept": "application/json"},
                method="GET",
            )
            with urllib.request.urlopen(vt_req, timeout=5.0) as resp:
                vt_json = json.loads(resp.read().decode("utf-8"))
                attrs = (vt_json.get("data") or {}).get("attributes") or {}
                stats = attrs.get("last_analysis_stats") or {}
                mal = int(stats.get("malicious", 0))
                sus = int(stats.get("suspicious", 0))
                tot = sum(int(v) for v in stats.values()) if stats else 0
                res["virustotal"] = {
                    "found": True,
                    "malicious": mal,
                    "suspicious": sus,
                    "total_engines": tot,
                    "popular_threat_label": ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")),
                }
                if mal >= 3:
                    res["known_malicious_external"] = True
        except urllib.error.HTTPError as he:
            res["virustotal"] = {"found": False, "http_status": he.code}
        except Exception as e:
            res["virustotal"] = {"found": False, "notice": str(e)[:100]}

    return res


# ===========================================================================
# 2. ThreatLocker Zero Trust Control Plane Integration (Port 9443)
# ===========================================================================

def enforce_threatlocker_zt_policy(
    telemetry: Dict[str, Any],
    status_action: str = "blocked",
    tl_base_url: str = "http://127.0.0.1:9443",
) -> Dict[str, Any]:
    """
    Pushes a SHA-256 Application Control rule (`blocked`, `allowed`, or `ringfenced`)
    directly to the local ThreatLocker Zero Trust Control Plane (`POST /api/applications/add`).
    """
    if status_action not in ("blocked", "allowed", "ringfenced"):
        return {"ok": False, "error": f"Ação inválida: {status_action}"}

    fm = telemetry.get("file_meta") or {}
    hs = telemetry.get("hashes") or {}
    sc = telemetry.get("scoring") or {}
    task_id = telemetry.get("task_id", "unknown")
    filename = fm.get("filename") or "artifact.bin"
    sha256 = hs.get("sha256") or ""

    if not sha256:
        return {"ok": False, "error": "Hash SHA-256 ausente na telemetria."}

    target_os_str = (fm.get("target_os") or "").lower()
    os_type = "windows" if "windows" in target_os_str else "linux"

    payload = {
        "name": f"[Tartarus] {filename}",
        "exe_path": f"/sandbox/submissions/{task_id}/{filename}",
        "sha256": sha256,
        "status": status_action,
        "category": fm.get("artifact_family") or "Forensic Detonation Sample",
        "os_type": os_type,
        "notes": f"Auto-enforced from HeavyScan Tartarus Sandbox (Task: {task_id} | Verdict: {sc.get('verdict')} | Score: {sc.get('threat_score')}/100)",
    }

    endpoint = f"{tl_base_url.rstrip('/')}/api/applications/add"
    try:
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=6.0) as resp:
            resp_data = json.loads(resp.read().decode("utf-8"))
            return {
                "ok": bool(resp_data.get("ok")),
                "policy_id": resp_data.get("id"),
                "enforced_status": status_action,
                "sha256": sha256,
                "control_plane": tl_base_url,
            }
    except Exception as e:
        return {"ok": False, "error": f"Falha ao contatar ThreatLocker-ZT ({endpoint}): {str(e)[:180]}"}


# ===========================================================================
# 3. Telegram Bot (Message + Forensic PDF) & SOC Webhook Alerts
# ===========================================================================

def send_soc_notifications(
    telemetry: Dict[str, Any],
    pdf_path: Optional[str],
    telegram_bot_token: str = "",
    telegram_chat_id: str = "",
    webhook_url: str = "",
) -> Dict[str, Any]:
    """
    Sends executive verdict notifications + Forensic PDF Report to Telegram and/or a SOC Webhook URL.
    """
    out: Dict[str, Any] = {"telegram_sent": False, "webhook_sent": False, "errors": []}
    fm = telemetry.get("file_meta") or {}
    hs = telemetry.get("hashes") or {}
    sc = telemetry.get("scoring") or {}
    ark = telemetry.get("tartarus_analysis") or {}
    fam = (ark.get("family_attribution") or {}).get("attributed_family") or "N/A"
    task_id = telemetry.get("task_id", "")

    summary_msg = (
        f"🔬 *HeavyScan Tartarus Sandbox Alert*\n"
        f"• *Artefato:* `{fm.get('filename', '')}`\n"
        f"• *Veredito:* *{sc.get('verdict', '')}* ({sc.get('threat_score', 0)}/100)\n"
        f"• *Família:* `{fam}`\n"
        f"• *SO Alvo:* {fm.get('target_os', '')}\n"
        f"• *SHA-256:* `{hs.get('sha256', '')}`\n"
        f"• *Task ID:* `{task_id}`"
    )

    if telegram_bot_token and telegram_chat_id and not telegram_bot_token.endswith("..."):
        try:
            if pdf_path and os.path.isfile(pdf_path):
                import requests
                with open(pdf_path, "rb") as pf:
                    r = requests.post(
                        f"https://api.telegram.org/bot{telegram_bot_token}/sendDocument",
                        data={"chat_id": telegram_chat_id, "caption": summary_msg[:1000], "parse_mode": "Markdown"},
                        files={"document": (f"{task_id}_forensic_report.pdf", pf, "application/pdf")},
                        timeout=15,
                    )
                out["telegram_sent"] = (r.status_code == 200)
                if r.status_code != 200:
                    out["errors"].append(f"Telegram HTTP {r.status_code}: {r.text[:140]}")
            else:
                tg_body = json.dumps({"chat_id": telegram_chat_id, "text": summary_msg, "parse_mode": "Markdown"}).encode("utf-8")
                req = urllib.request.Request(
                    f"https://api.telegram.org/bot{telegram_bot_token}/sendMessage",
                    data=tg_body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=10) as resp:
                    out["telegram_sent"] = (resp.status == 200)
        except Exception as e:
            out["errors"].append(f"Telegram error: {str(e)[:150]}")

    if webhook_url:
        try:
            wh_payload = json.dumps({
                "event": "tartarus_detonation_completed",
                "task_id": task_id,
                "filename": fm.get("filename"),
                "sha256": hs.get("sha256"),
                "verdict": sc.get("verdict"),
                "threat_score": sc.get("threat_score"),
                "attributed_family": fam,
                "mitre_attack": sc.get("mitre_attack", []),
                "iocs": {
                    "urls": (telemetry.get("iocs") or {}).get("urls", []),
                    "domains": (telemetry.get("iocs") or {}).get("domains", []),
                    "ips": (telemetry.get("iocs") or {}).get("ips", []),
                },
            }).encode("utf-8")
            req = urllib.request.Request(
                webhook_url,
                data=wh_payload,
                headers={"Content-Type": "application/json", "User-Agent": "HeavyScan-Tartarus-Webhook/2.1"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=8) as resp:
                out["webhook_sent"] = (200 <= resp.status < 300)
        except Exception as e:
            out["errors"].append(f"Webhook error: {str(e)[:150]}")

    return out


# ===========================================================================
# 4. Side-by-Side Submission Diff Comparator (BinDiff / Behavioral Delta)
# ===========================================================================

def compare_two_submissions(rep_a: Dict[str, Any], rep_b: Dict[str, Any]) -> Dict[str, Any]:
    """
    Computes a complete structural & behavioral diff between two analyzed submissions (A vs B).
    """
    fm_a, fm_b = rep_a.get("file_meta") or {}, rep_b.get("file_meta") or {}
    hs_a, hs_b = rep_a.get("hashes") or {}, rep_b.get("hashes") or {}
    sc_a, sc_b = rep_a.get("scoring") or {}, rep_b.get("scoring") or {}
    io_a, io_b = rep_a.get("iocs") or {}, rep_b.get("iocs") or {}
    ark_a, ark_b = rep_a.get("tartarus_analysis") or {}, rep_b.get("tartarus_analysis") or {}
    sim_a, sim_b = ark_a.get("similarity") or {}, ark_b.get("similarity") or {}

    # Compute direct ssdeep, TLSH, and BSim Jaccard similarity between A and B
    ssdeep_score = None
    tlsh_distance = None
    bsim_jaccard_pct = None

    if sim_a.get("ssdeep") and sim_b.get("ssdeep"):
        try:
            import ppdeep
            ssdeep_score = int(ppdeep.compare(sim_a["ssdeep"], sim_b["ssdeep"]))
        except Exception:
            pass

    if sim_a.get("tlsh") and sim_b.get("tlsh"):
        try:
            import tlsh
            tlsh_distance = int(tlsh.diff(sim_a["tlsh"], sim_b["tlsh"]))
        except Exception:
            pass

    tok_a = set(sim_a.get("bsim_feature_tokens") or [])
    tok_b = set(sim_b.get("bsim_feature_tokens") or [])
    if tok_a or tok_b:
        bsim_jaccard_pct = round((len(tok_a & tok_b) / max(1, len(tok_a | tok_b))) * 100, 1)

    def _diff_lists(la: List[str], lb: List[str]) -> Dict[str, List[str]]:
        sa, sb = set(la or []), set(lb or [])
        return {
            "shared": sorted(sa & sb)[:40],
            "only_in_a": sorted(sa - sb)[:40],
            "added_in_b": sorted(sb - sa)[:40],
        }

    capa_a = [c.get("name", "") for c in (((ark_a.get("floss_capa") or {}).get("capa") or {}).get("capabilities") or []) if c.get("name")]
    capa_b = [c.get("name", "") for c in (((ark_b.get("floss_capa") or {}).get("capa") or {}).get("capabilities") or []) if c.get("name")]

    mitre_a = [f"{m.get('id')} ({m.get('name')})" for m in (sc_a.get("mitre_attack") or []) if m.get("id")]
    mitre_b = [f"{m.get('id')} ({m.get('name')})" for m in (sc_b.get("mitre_attack") or []) if m.get("id")]

    secs_a = [f"{s.get('name')}[{s.get('permissions')}]" for s in ((ark_a.get("integrity") or {}).get("sections") or [])]
    secs_b = [f"{s.get('name')}[{s.get('permissions')}]" for s in ((ark_b.get("integrity") or {}).get("sections") or [])]

    return {
        "sample_a": {
            "task_id": rep_a.get("task_id"),
            "filename": fm_a.get("filename"),
            "sha256": hs_a.get("sha256"),
            "size_bytes": hs_a.get("size_bytes"),
            "entropy": hs_a.get("entropy"),
            "verdict": sc_a.get("verdict"),
            "threat_score": sc_a.get("threat_score"),
            "family": (ark_a.get("family_attribution") or {}).get("attributed_family"),
        },
        "sample_b": {
            "task_id": rep_b.get("task_id"),
            "filename": fm_b.get("filename"),
            "sha256": hs_b.get("sha256"),
            "size_bytes": hs_b.get("size_bytes"),
            "entropy": hs_b.get("entropy"),
            "verdict": sc_b.get("verdict"),
            "threat_score": sc_b.get("threat_score"),
            "family": (ark_b.get("family_attribution") or {}).get("attributed_family"),
        },
        "deltas": {
            "identical_sha256": hs_a.get("sha256") == hs_b.get("sha256"),
            "identical_imphash": bool(sim_a.get("imphash") and sim_a.get("imphash") == sim_b.get("imphash")),
            "size_delta_bytes": int(hs_b.get("size_bytes", 0)) - int(hs_a.get("size_bytes", 0)),
            "entropy_delta": round(float(hs_b.get("entropy", 0)) - float(hs_a.get("entropy", 0)), 4),
            "threat_score_delta": int(sc_b.get("threat_score", 0)) - int(sc_a.get("threat_score", 0)),
            "ssdeep_similarity_pct": ssdeep_score,
            "tlsh_distance": tlsh_distance,
            "bsim_structural_jaccard_pct": bsim_jaccard_pct,
        },
        "capa_capabilities_diff": _diff_lists(capa_a, capa_b),
        "mitre_techniques_diff": _diff_lists(mitre_a, mitre_b),
        "sections_diff": _diff_lists(secs_a, secs_b),
        "urls_diff": _diff_lists(io_a.get("urls", []), io_b.get("urls", [])),
        "domains_diff": _diff_lists(io_a.get("domains", []), io_b.get("domains", [])),
        "ips_diff": _diff_lists(io_a.get("ips", []), io_b.get("ips", [])),
        "registry_diff": _diff_lists(io_a.get("registry_keys", []), io_b.get("registry_keys", [])),
        "api_primitives_diff": _diff_lists(io_a.get("suspicious_capabilities", []), io_b.get("suspicious_capabilities", [])),
    }
