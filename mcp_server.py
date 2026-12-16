#!/usr/bin/env python3
"""
HeavyScan Tartarus — Model Context Protocol (MCP) Server (stdio & HTTP JSON-RPC 2.0)
Exposes 6 MCP tools so AI Agents (Claude Code, Antigravity, Hermes Agent, SOAR) can submit files/URLs,
fetch forensic verdicts & IOCs, diff two samples, list analyzed submissions, and enforce ThreatLocker-ZT rules!

Usage (Claude Code / Antigravity MCP config):
  python3 /opt/tartarus/mcp_server.py
"""

import os
import sys
import json
import urllib.parse
import urllib.request

TARTARUS_BASE_URL = os.environ.get("TARTARUS_API_URL", "http://127.0.0.1:9550").rstrip("/")

MCP_TOOLS = [
    {
        "name": "tartarus_submit_file",
        "description": "Submit a local file (or password-protected .zip/.7z/.rar, .eml/.msg, PE/ELF/APK/PDF) to HeavyScan Tartarus Sandbox for full static & dynamic air-gapped detonation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {"type": "string", "description": "Absolute path to the local sample file to analyze."},
                "archive_password": {"type": "string", "description": "Optional password if the file is an encrypted archive."},
            },
            "required": ["file_path"],
        },
    },
    {
        "name": "tartarus_submit_url",
        "description": "Detonate and inspect a suspicious URL in HeavyScan Tartarus (redirect chain, TLS cert, DOM phishing checks, payload analysis, video recording, and AI verdict).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Target HTTP/HTTPS URL to detonate."},
            },
            "required": ["url"],
        },
    },
    {
        "name": "tartarus_get_report",
        "description": "Retrieve Tartarus submission status, threat score, malware family attribution, IOCs, FLARE capa capabilities, FakeNet/PCAP summary, and Evidence-First AI report.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Submission task_id returned by tartarus_submit_file or tartarus_submit_url."},
            },
            "required": ["task_id"],
        },
    },
    {
        "name": "tartarus_compare_submissions",
        "description": "Compare two Tartarus submissions side-by-side (ssdeep/TLSH/BSim similarity, score delta, added/removed C2 IOCs, capa capabilities, and MITRE ATT&CK techniques).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_a": {"type": "string", "description": "Baseline task_id (Sample A)."},
                "task_b": {"type": "string", "description": "Comparison task_id (Sample B)."},
            },
            "required": ["task_a", "task_b"],
        },
    },
    {
        "name": "tartarus_list_submissions",
        "description": "List recent HeavyScan Tartarus submissions with verdicts, threat scores, SHA-256 hashes, and attributed malware families.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "limit": {"type": "integer", "description": "Maximum submissions to return (default 20)."},
            },
        },
    },
    {
        "name": "tartarus_enforce_zero_trust",
        "description": "Enforce a SHA-256 policy ('blocked', 'allowed', or 'ringfenced') for a Tartarus submission directly on the Zero Trust Control Plane.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "task_id": {"type": "string", "description": "Submission task_id."},
                "action": {"type": "string", "enum": ["blocked", "allowed", "ringfenced"], "description": "Zero Trust policy status."},
            },
            "required": ["task_id", "action"],
        },
    },
]


def execute_mcp_tool(tool_name: str, args: dict) -> dict:
    if tool_name == "tartarus_submit_file":
        fp = args.get("file_path", "")
        pw = args.get("archive_password", "")
        if not fp or not os.path.isfile(fp):
            return {"error": f"File not found: {fp}"}
        fname = urllib.parse.quote(os.path.basename(fp))
        pw_q = f"&password={urllib.parse.quote(pw)}" if pw else ""
        with open(fp, "rb") as f:
            raw = f.read()
        req = urllib.request.Request(
            f"{TARTARUS_BASE_URL}/api/submit-raw?filename={fname}{pw_q}",
            data=raw,
            headers={"Content-Type": "application/octet-stream", "X-File-Name": fname},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            return json.loads(resp.read().decode("utf-8"))

    elif tool_name == "tartarus_submit_url":
        payload = json.dumps({"url": args.get("url", "")}).encode("utf-8")
        req = urllib.request.Request(
            f"{TARTARUS_BASE_URL}/api/submit-url",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=20) as resp:
            return json.loads(resp.read().decode("utf-8"))

    elif tool_name == "tartarus_get_report":
        tid = urllib.parse.quote(str(args.get("task_id", "")))
        with urllib.request.urlopen(f"{TARTARUS_BASE_URL}/api/submission/{tid}", timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        rep = data.get("report") or {}
        tart = rep.get("tartarus_analysis") or {}
        return {
            "submission": data.get("submission"),
            "scoring": rep.get("scoring"),
            "family_attribution": tart.get("family_attribution"),
            "iocs": rep.get("iocs"),
            "external_threat_intel": rep.get("external_threat_intel"),
            "fakenet": (rep.get("dynamic") or {}).get("fakenet"),
            "dropped_files": (rep.get("dynamic") or {}).get("dropped_files"),
            "ai_report_markdown": ((rep.get("ai_report") or {}).get("markdown") or "")[:4000],
        }

    elif tool_name == "tartarus_compare_submissions":
        ta = urllib.parse.quote(str(args.get("task_a", "")))
        tb = urllib.parse.quote(str(args.get("task_b", "")))
        with urllib.request.urlopen(f"{TARTARUS_BASE_URL}/api/diff?task_a={ta}&task_b={tb}", timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))

    elif tool_name == "tartarus_list_submissions":
        lim = int(args.get("limit") or 20)
        with urllib.request.urlopen(f"{TARTARUS_BASE_URL}/api/submissions", timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        return {"submissions": (data.get("submissions") or [])[:lim]}

    elif tool_name == "tartarus_enforce_zero_trust":
        tid = urllib.parse.quote(str(args.get("task_id", "")))
        payload = json.dumps({"action": args.get("action", "blocked")}).encode("utf-8")
        req = urllib.request.Request(
            f"{TARTARUS_BASE_URL}/api/submission/{tid}/threatlocker",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=12) as resp:
            return json.loads(resp.read().decode("utf-8"))

    return {"error": f"Unknown tool: {tool_name}"}


def handle_jsonrpc_message(msg: dict) -> dict | None:
    method = msg.get("method", "")
    msg_id = msg.get("id")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "heavyscan-tartarus", "version": "2.1.0"},
            },
        }
    elif method.startswith("notifications/"):
        return None
    elif method == "tools/list":
        return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS}}
    elif method == "tools/call":
        params = msg.get("params") or {}
        tname = params.get("name", "")
        targs = params.get("arguments") or {}
        try:
            res = execute_mcp_tool(tname, targs)
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, ensure_ascii=False, indent=2)}]},
            }
        except Exception as e:
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {"isError": True, "content": [{"type": "text", "text": f"Error: {e}"}]},
            }
    elif msg_id is not None:
        return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": -32601, "message": f"Method not found: {method}"}}
    return None


def main_stdio():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            resp = handle_jsonrpc_message(req)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
        except Exception as e:
            err = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(e)}}
            sys.stdout.write(json.dumps(err) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main_stdio()
