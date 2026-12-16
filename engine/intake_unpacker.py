#!/usr/bin/env python3
"""
Advanced Intake & Pre-Detonation Unpacker for HeavyScan Tartarus Sandbox:
  1. Password-Protected Archive Extractor (.zip, .7z, .rar) with user password + 22 lab password auto-bruteforce & Zip-Bomb protection
  2. Phishing Email Forensics (.eml & .msg) — SPF/DKIM/DMARC, spoofing checks, phishing links & recursive attachment extraction
  3. Suspicious URL Reconnaissance & Detonation Artifact Builder (redirect chain, TLS certificate, DOM credential-harvesting & payload inspection)
"""

import os
import re
import ssl
import json
import email
import shutil
import socket
import hashlib
import subprocess
import urllib.parse
import urllib.request
import urllib.error
from email import policy
from typing import Any, Dict, List, Optional, Tuple

COMMON_MALWARE_PASSWORDS = [
    "infected",
    "malware",
    "virus",
    "1234",
    "123456",
    "password",
    "clean",
    "infected!",
    "infected123",
    "malicious",
    "sample",
    "quarantine",
    "danger",
    "cuckoo",
    "cape",
    "tartarus",
    "soc",
    "dfir",
    "av",
    "test",
    "admin",
    "VelvetSweatshop",
]

ARCHIVE_EXTENSIONS = {".zip", ".7z", ".rar"}
# Do NOT treat Office OOXML or Android APKs/JARs as generic ZIP archives to unpack!
OOXML_AND_PACKAGE_EXTENSIONS = {".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".apk", ".aab", ".jar", ".war", ".whl", ".nupkg", ".odt", ".ods"}

EXECUTABLE_PRIORITY_EXTS = (
    ".exe", ".scr", ".dll", ".sys", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".lnk",
    ".elf", ".bin", ".run", ".sh", ".py", ".docm", ".xlsm", ".doc", ".xls", ".rtf", ".pdf", ".apk", ".jar",
)

MAX_EXTRACTED_TOTAL_BYTES = 150 * 1024 * 1024  # 150 MB anti-zip-bomb ceiling
MAX_EXTRACTED_FILES = 40


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(131072)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ===========================================================================
# 1. Password-Protected Archive Extractor (.zip / .7z / .rar)
# ===========================================================================

def try_unpack_archive(file_path: str, filename: str, work_dir: str, user_password: str = "") -> Optional[Dict[str, Any]]:
    """
    If `file_path` is a .zip, .7z, or .rar archive (excluding APK/DOCX/JAR packages):
      - Lists archive members via `7z l -slt` to check encryption & total uncompressed size (Zip-Bomb guard).
      - Tries `user_password` (if supplied), empty password, and `COMMON_MALWARE_PASSWORDS`.
      - Selects the highest-priority inner executable/script/document as the primary detonation target!
    """
    ext = os.path.splitext(filename)[1].lower()
    if ext in OOXML_AND_PACKAGE_EXTENSIONS:
        return None

    is_archive = ext in ARCHIVE_EXTENSIONS
    if not is_archive:
        try:
            with open(file_path, "rb") as f:
                hdr = f.read(8)
            if hdr.startswith(b"7z\xbc\xaf\x27\x1c") or hdr.startswith(b"Rar!\x1a\x07"):
                is_archive = True
        except Exception:
            pass

    if not is_archive or not shutil.which("7z"):
        return None

    extract_root = os.path.join(work_dir, "extracted_archive")
    os.makedirs(extract_root, exist_ok=True)

    # Build ordered password candidates
    pw_candidates: List[str] = []
    if user_password:
        pw_candidates.append(user_password)
    pw_candidates.append("")  # Unencrypted archive check
    for pw in COMMON_MALWARE_PASSWORDS:
        if pw not in pw_candidates:
            pw_candidates.append(pw)

    # Quick pre-check with `7z l -slt` to detect zip-bombs when unencrypted header is readable
    encrypted_detected = False
    try:
        probe = subprocess.run(
            ["7z", "l", "-slt", "-p", "-y", file_path],
            capture_output=True, text=True, timeout=10
        )
        out_l = probe.stdout or ""
        if "Encrypted = +" in out_l or "Wrong password" in (probe.stderr or "") or "Can not open encrypted archive" in out_l:
            encrypted_detected = True
        sizes = [int(m) for m in re.findall(r"^Size = (\d+)", out_l, re.M)]
        if sum(sizes) > MAX_EXTRACTED_TOTAL_BYTES:
            return {
                "is_archive": True,
                "encrypted": encrypted_detected,
                "unpacked_success": False,
                "zip_bomb_blocked": True,
                "error": f"Zip-Bomb bloqueado: tamanho descomprimido ({sum(sizes):,} B) excede o limite seguro ({MAX_EXTRACTED_TOTAL_BYTES:,} B).",
                "extracted_files": [],
                "selected_target_path": None,
            }
    except Exception:
        pass

    cracked_password: Optional[str] = None
    unpacked_ok = False

    for pw in pw_candidates:
        # Clean extract_root before each attempt
        for entry in os.listdir(extract_root):
            ep = os.path.join(extract_root, entry)
            shutil.rmtree(ep, ignore_errors=True) if os.path.isdir(ep) else os.remove(ep)

        try:
            proc = subprocess.run(
                ["7z", "x", f"-p{pw}", "-y", f"-o{extract_root}", file_path],
                capture_output=True, text=True, timeout=18
            )
            if proc.returncode == 0:
                # Verify at least 1 non-empty file was extracted
                found_any = False
                for root_d, _, files in os.walk(extract_root):
                    for fn in files:
                        fp = os.path.join(root_d, fn)
                        if os.path.isfile(fp) and os.path.getsize(fp) > 0:
                            found_any = True
                            break
                if found_any:
                    unpacked_ok = True
                    cracked_password = pw if pw else None
                    if pw:
                        encrypted_detected = True
                    break
            else:
                combined_err = (proc.stdout or "") + (proc.stderr or "")
                if "Wrong password" in combined_err or "Encrypted" in combined_err or "Data Error in encrypted file" in combined_err:
                    encrypted_detected = True
        except Exception:
            continue

    if not unpacked_ok:
        return {
            "is_archive": True,
            "encrypted": encrypted_detected,
            "unpacked_success": False,
            "password_used": None,
            "error": "Arquivo protegido por senha desconhecida (forneça a senha no campo de upload)." if encrypted_detected else "Falha ao extrair pacote compactado.",
            "extracted_files": [],
            "selected_target_path": None,
        }

    # Inventory extracted files safely (enforcing total byte & count cap)
    extracted_items: List[Dict[str, Any]] = []
    running_bytes = 0
    for root_d, _, files in os.walk(extract_root):
        for fn in sorted(files):
            if len(extracted_items) >= MAX_EXTRACTED_FILES:
                break
            fp = os.path.realpath(os.path.join(root_d, fn))
            if not fp.startswith(os.path.realpath(extract_root) + os.sep):
                continue
            if not os.path.isfile(fp) or os.path.islink(fp):
                continue
            fsize = os.path.getsize(fp)
            running_bytes += fsize
            if running_bytes > MAX_EXTRACTED_TOTAL_BYTES:
                break
            rel_name = os.path.relpath(fp, extract_root)
            fext = os.path.splitext(fn)[1].lower()
            prio = EXECUTABLE_PRIORITY_EXTS.index(fext) if fext in EXECUTABLE_PRIORITY_EXTS else 999
            extracted_items.append({
                "filename": os.path.basename(fn),
                "relative_path": rel_name,
                "full_path": fp,
                "size_bytes": fsize,
                "sha256": _sha256_file(fp),
                "extension": fext,
                "_priority": prio,
            })

    if not extracted_items:
        return {
            "is_archive": True,
            "encrypted": encrypted_detected,
            "unpacked_success": False,
            "password_used": cracked_password,
            "error": "Nenhum arquivo regular encontrado dentro do pacote.",
            "extracted_files": [],
            "selected_target_path": None,
        }

    extracted_items.sort(key=lambda x: (x["_priority"], -x["size_bytes"]))
    primary = extracted_items[0]

    clean_list = [
        {k: v for k, v in item.items() if not k.startswith("_") and k != "full_path"}
        for item in extracted_items
    ]

    return {
        "is_archive": True,
        "encrypted": encrypted_detected,
        "unpacked_success": True,
        "password_used": cracked_password,
        "extracted_count": len(clean_list),
        "extracted_files": clean_list,
        "selected_target_path": primary["full_path"],
        "selected_target_filename": primary["filename"],
    }


# ===========================================================================
# 2. Phishing Email Forensics (.eml & .msg)
# ===========================================================================

_URL_EXTRACT_RE = re.compile(r"https?://[^\s\"'<>)\]]{6,260}", re.I)
_HREF_MISMATCH_RE = re.compile(r'<a[^>]+href=["\'](https?://[^"\']+)["\'][^>]*>(.*?)</a>', re.I | re.S)


def analyze_phishing_email(file_path: str, filename: str, work_dir: str) -> Optional[Dict[str, Any]]:
    """
    Parses RFC822 `.eml` and Outlook `.msg` phishing emails:
      - Headers (`From`, `To`, `Reply-To`, `Return-Path`, `Subject`, `Date`, `Message-ID`)
      - Authentication verdicts (`SPF`, `DKIM`, `DMARC`) + Sender/Reply-To spoofing detection
      - Received IP hop chain
      - Phishing URLs & HTML anchor spoofing (`<a href="evil.com">https://bank.com</a>`)
      - Extracts attachments to `work_dir/artifacts/email_attachments/` and selects the highest-risk attachment!
    """
    ext = os.path.splitext(filename)[1].lower()
    is_eml = ext in (".eml", ".mht")
    is_msg = ext == ".msg"

    if not is_eml and not is_msg:
        try:
            with open(file_path, "rb") as f:
                head = f.read(2048)
            if head.startswith((b"Received:", b"Return-Path:", b"Delivered-To:", b"MIME-Version:", b"From:")):
                is_eml = True
        except Exception:
            pass

    if not is_eml and not is_msg:
        return None

    att_dir = os.path.join(work_dir, "artifacts", "email_attachments")
    os.makedirs(att_dir, exist_ok=True)

    headers_info: Dict[str, Any] = {}
    auth_results = {"spf": "none", "dkim": "none", "dmarc": "none", "raw": ""}
    spoofing_alerts: List[str] = []
    phishing_urls: List[str] = []
    deceptive_anchors: List[Dict[str, str]] = []
    received_ips: List[str] = []
    attachments: List[Dict[str, Any]] = []
    body_preview = ""

    if is_eml:
        try:
            with open(file_path, "rb") as f:
                msg = email.message_from_binary_file(f, policy=policy.default)

            from_hdr = str(msg.get("From", ""))
            reply_to = str(msg.get("Reply-To", ""))
            return_path = str(msg.get("Return-Path", ""))
            subject = str(msg.get("Subject", ""))
            auth_raw = " ; ".join(str(x) for x in msg.get_all("Authentication-Results", []))

            headers_info = {
                "from": from_hdr,
                "to": str(msg.get("To", "")),
                "reply_to": reply_to,
                "return_path": return_path,
                "subject": subject,
                "date": str(msg.get("Date", "")),
                "message_id": str(msg.get("Message-ID", "")),
                "x_mailer": str(msg.get("X-Mailer", msg.get("User-Agent", ""))),
            }

            auth_low = auth_raw.lower()
            auth_results["raw"] = auth_raw[:400]
            for proto in ("spf", "dkim", "dmarc"):
                m = re.search(rf"\b{proto}=(pass|fail|softfail|neutral|temperror|permerror|none)\b", auth_low)
                if m:
                    auth_results[proto] = m.group(1)

            if auth_results["spf"] in ("fail", "softfail") or auth_results["dmarc"] == "fail":
                spoofing_alerts.append(f"Falha de autenticação de remetente detectada (SPF={auth_results['spf']}, DMARC={auth_results['dmarc']}).")

            # Check From domain vs Reply-To domain mismatch
            from_dom_m = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", from_hdr)
            reply_dom_m = re.search(r"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", reply_to)
            if from_dom_m and reply_dom_m and from_dom_m.group(1).lower() != reply_dom_m.group(1).lower():
                spoofing_alerts.append(
                    f"Divergência suspeita entre domínio From ({from_dom_m.group(1)}) e Reply-To ({reply_dom_m.group(1)}) — típico de BEC/Phishing."
                )

            # Extract Received chain IPs
            ip_re = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
            for rec in msg.get_all("Received", []):
                for ip in ip_re.findall(str(rec)):
                    if not ip.startswith(("127.", "0.")):
                        if ip not in received_ips:
                            received_ips.append(ip)

            # Walk MIME parts
            plain_chunks = []
            html_chunks = []
            for part in msg.walk():
                if part.is_multipart():
                    continue
                ctype = part.get_content_type()
                disp = str(part.get_content_disposition() or "")
                att_name = part.get_filename()

                if att_name or disp == "attachment":
                    safe_att = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(att_name or f"attachment_{len(attachments)+1}.bin"))
                    payload_bytes = part.get_payload(decode=True) or b""
                    if payload_bytes:
                        att_path = os.path.join(att_dir, safe_att)
                        with open(att_path, "wb") as af:
                            af.write(payload_bytes)
                        aext = os.path.splitext(safe_att)[1].lower()
                        prio = EXECUTABLE_PRIORITY_EXTS.index(aext) if aext in EXECUTABLE_PRIORITY_EXTS else 999
                        attachments.append({
                            "filename": safe_att,
                            "content_type": ctype,
                            "size_bytes": len(payload_bytes),
                            "sha256": hashlib.sha256(payload_bytes).hexdigest(),
                            "full_path": att_path,
                            "_priority": prio,
                        })
                elif ctype == "text/plain":
                    try:
                        plain_chunks.append(part.get_content())
                    except Exception:
                        raw_b = part.get_payload(decode=True) or b""
                        plain_chunks.append(raw_b.decode("utf-8", errors="replace"))
                elif ctype == "text/html":
                    try:
                        html_chunks.append(part.get_content())
                    except Exception:
                        raw_b = part.get_payload(decode=True) or b""
                        html_chunks.append(raw_b.decode("utf-8", errors="replace"))

            full_text = "\n".join(plain_chunks)
            full_html = "\n".join(html_chunks)
            body_preview = (full_text or re.sub(r"<[^>]+>", " ", full_html)).strip()[:1800]

            url_set = set(_URL_EXTRACT_RE.findall(full_text + "\n" + full_html))
            phishing_urls = sorted(url_set)[:50]

            for href_url, anchor_inner in _HREF_MISMATCH_RE.findall(full_html):
                clean_inner = re.sub(r"<[^>]+>", "", anchor_inner).strip()
                if clean_inner.startswith(("http://", "https://")):
                    h_host = urllib.parse.urlparse(href_url).netloc.lower()
                    a_host = urllib.parse.urlparse(clean_inner).netloc.lower()
                    if h_host and a_host and h_host != a_host:
                        deceptive_anchors.append({"visible_text": clean_inner[:120], "actual_href": href_url[:160]})
                        spoofing_alerts.append(f"Link HTML enganoso: texto exibe '{a_host}', mas redireciona para '{h_host}'.")

        except Exception as e:
            spoofing_alerts.append(f"Aviso ao analisar estrutura MIME: {str(e)[:140]}")

    else:
        # Outlook .msg OLE2 stream extraction
        try:
            with open(file_path, "rb") as f:
                raw_msg = f.read(16 * 1024 * 1024)
            utf16_strs = [m.decode("utf-16le", errors="ignore") for m in re.findall(rb"(?:[\x20-\x7e]\x00){6,}", raw_msg)]
            ascii_strs = [m.decode("latin-1", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{6,}", raw_msg)]
            combined = "\n".join(utf16_strs + ascii_strs)
            phishing_urls = sorted(set(_URL_EXTRACT_RE.findall(combined)))[:50]
            body_preview = "\n".join(utf16_strs[:40])[:1500]
            headers_info = {"format": "Outlook OLE2 .MSG", "extracted_streams_strings": len(utf16_strs)}
        except Exception:
            pass

    selected_attachment = None
    if attachments:
        attachments.sort(key=lambda x: (x["_priority"], -x["size_bytes"]))
        if attachments[0]["_priority"] < 999:
            selected_attachment = {
                "filename": attachments[0]["filename"],
                "full_path": attachments[0]["full_path"],
                "sha256": attachments[0]["sha256"],
            }

    clean_attachments = [
        {k: v for k, v in a.items() if not k.startswith("_") and k != "full_path"}
        for a in attachments
    ]

    return {
        "is_email": True,
        "headers": headers_info,
        "authentication": auth_results,
        "spoofing_alerts": spoofing_alerts,
        "received_hops_ips": received_ips[:20],
        "phishing_urls": phishing_urls,
        "deceptive_anchors": deceptive_anchors[:15],
        "attachments": clean_attachments,
        "selected_attachment": selected_attachment,
        "body_preview": body_preview,
    }


# ===========================================================================
# 3. Live URL Reconnaissance & Phishing / Payload Detonation Builder
# ===========================================================================

def detonate_and_inspect_url(target_url: str, work_dir: str) -> Tuple[str, str, Dict[str, Any]]:
    """
    Performs safe, bounded HTTP/HTTPS + TLS + DOM Phishing & Payload inspection of a submitted URL,
    saving the captured response artifact into `work_dir` for full Tartarus static, dynamic, video & AI analysis!
    Returns `(saved_artifact_path, synthetic_filename, url_report_dict)`.
    """
    parsed = urllib.parse.urlparse(target_url.strip())
    if not parsed.scheme:
        target_url = "https://" + target_url.strip()
        parsed = urllib.parse.urlparse(target_url)

    host = parsed.hostname or "unknown-host"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    safe_host = re.sub(r"[^A-Za-z0-9._-]", "_", host)[:48]

    report: Dict[str, Any] = {
        "submitted_url": target_url,
        "final_url": target_url,
        "host": host,
        "resolved_ips": [],
        "tls_certificate": None,
        "http_status": None,
        "response_headers": {},
        "redirect_chain": [],
        "dom_indicators": {
            "has_password_input": False,
            "external_form_actions": [],
            "suspicious_iframes": [],
            "external_scripts": [],
            "credential_keywords": [],
            "auto_download_triggers": False,
        },
        "downloaded_content_type": None,
        "downloaded_bytes": 0,
        "error": None,
    }

    # 1. DNS Resolution
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        report["resolved_ips"] = sorted({item[4][0] for item in infos if item and item[4]})[:10]
    except Exception as e:
        report["error"] = f"DNS resolution notice: {str(e)[:120]}"

    # 2. TLS Certificate Inspection (if HTTPS)
    if parsed.scheme == "https":
        try:
            ctx_cert = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx_cert.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert()
                    if cert:
                        subj = dict(x[0] for x in cert.get("subject", []) if x)
                        iss = dict(x[0] for x in cert.get("issuer", []) if x)
                        sans = [v for (k, v) in cert.get("subjectAltName", []) if k == "DNS"]
                        report["tls_certificate"] = {
                            "common_name": subj.get("commonName", ""),
                            "issuer": iss.get("organizationName") or iss.get("commonName", ""),
                            "not_before": cert.get("notBefore", ""),
                            "not_after": cert.get("notAfter", ""),
                            "san_count": len(sans),
                            "sample_sans": sans[:8],
                        }
        except Exception as tls_err:
            report["tls_certificate"] = {"verification_warning": str(tls_err)[:160]}

    # 3. Bounded HTTP Fetch (max 8 MB, follows redirects while recording chain)
    redirects: List[str] = []

    class _ChainRedirectHandler(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            redirects.append(f"HTTP {code} -> {newurl}")
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    body_bytes = b""
    ctype = "text/html"
    try:
        ctx_fetch = ssl.create_default_context()
        ctx_fetch.check_hostname = False
        ctx_fetch.verify_mode = ssl.CERT_NONE
        opener = urllib.request.build_opener(
            _ChainRedirectHandler(),
            urllib.request.HTTPSHandler(context=ctx_fetch),
        )
        req = urllib.request.Request(
            target_url,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"},
        )
        with opener.open(req, timeout=10) as resp:
            report["http_status"] = resp.status
            report["final_url"] = resp.geturl()
            report["redirect_chain"] = redirects
            hdrs = {k: v for k, v in list(resp.headers.items())[:25]}
            report["response_headers"] = hdrs
            ctype = (resp.headers.get("Content-Type") or "application/octet-stream").split(";")[0].strip().lower()
            body_bytes = resp.read(8 * 1024 * 1024)
            report["downloaded_content_type"] = ctype
            report["downloaded_bytes"] = len(body_bytes)
    except urllib.error.HTTPError as he:
        report["http_status"] = he.code
        try:
            body_bytes = he.read(524288)
        except Exception:
            pass
        report["error"] = f"HTTP {he.code}: {he.reason}"
    except Exception as e:
        report["error"] = str(e)[:200]

    # 4. If response is HTML/JS, inspect DOM for phishing credential harvesting & drive-by downloads;
    #    if response is a binary payload (MZ / ELF / PDF / ZIP), save with its true extension so Tartarus analyzes the payload!
    if body_bytes[:2] == b"MZ":
        syn_name = f"url_payload_{safe_host}.exe"
    elif body_bytes[:4] == b"\x7fELF":
        syn_name = f"url_payload_{safe_host}.elf"
    elif body_bytes[:4] == b"%PDF":
        syn_name = f"url_payload_{safe_host}.pdf"
    elif body_bytes[:2] == b"PK":
        syn_name = f"url_payload_{safe_host}.zip"
    else:
        syn_name = f"url_capture_{safe_host}.html"
        html_txt = body_bytes.decode("utf-8", errors="replace") if body_bytes else f"<!-- URL Target: {target_url} | Error: {report['error']} -->"
        if not body_bytes:
            body_bytes = html_txt.encode("utf-8")

        low_html = html_txt.lower()
        dom = report["dom_indicators"]
        dom["has_password_input"] = bool(re.search(r'type\s*=\s*["\']?password', low_html))
        dom["external_form_actions"] = re.findall(r'<form[^>]+action=["\']([^"\']+)["\']', html_txt, re.I)[:10]
        dom["suspicious_iframes"] = re.findall(r'<iframe[^>]+src=["\']([^"\']+)["\']', html_txt, re.I)[:10]
        dom["external_scripts"] = re.findall(r'<script[^>]+src=["\']([^"\']+)["\']', html_txt, re.I)[:15]
        dom["auto_download_triggers"] = any(k in low_html for k in ("window.location.replace(", "meta http-equiv=\"refresh\"", "createobjecturl(", ".download ="))
        cred_kws = [k for k in ("login", "password", "senha", "microsoft", "office365", "outlook", "banco", "pix", "token", "2fa", "wallet", "seed phrase", "metamask") if k in low_html]
        dom["credential_keywords"] = cred_kws

    saved_path = os.path.join(work_dir, syn_name)
    with open(saved_path, "wb") as out_f:
        out_f.write(body_bytes)

    return saved_path, syn_name, report
