#!/usr/bin/env python3
"""
Enterprise Dynamic Detonation Runtime for HeavyScan Tartarus Sandbox:
  1. Air-Gapped Ephemeral Docker Containment (`--rm --network none`) for Linux ELF, Scripts & Windows Wine
  2. Embedded FakeNet-NG Multi-Protocol Sinkhole (DNS + HTTP + Raw TCP) & Real Wireshark `.pcap` Capture
  3. Live Interactive Browser Remote Screen (Xvfb Live Frame Capture + ctypes libX11/libXtst Mouse/Keyboard Injection + Human Anti-Evasion Jitter)
     NOTE: Strictly enforces display >= :85 so NOTHING ever opens on host desktop `:0`!
  4. Runtime Dropped Files Collector & Anonymous RWX Memory Segment Scanner
  5. Hierarchical Process Tree (PID -> PPID) & Video-Synchronized Behavioral Timeline (`strace -f -ttt`)
"""

import os
import re
import math
import json
import time
import shlex
import shutil
import struct
import ctypes
import ctypes.util
import hashlib
import threading
import subprocess
from collections import Counter
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

EPHEMERAL_IMAGE = os.environ.get("TARTARUS_SANDBOX_IMAGE", "kalilinux/kali-rolling:headless-full")

# Thread-safe registry of currently active isolated Xvfb displays (`task_id -> {"display": ":123", "lock": Lock()}`)
_ACTIVE_SESSIONS_LOCK = threading.Lock()
ACTIVE_XVFB_SESSIONS: Dict[str, Dict[str, Any]] = {}


def _entropy_bytes(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    counts = Counter(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


# ===========================================================================
# 1. Live Interactive Xvfb Frame Capture & Safe X11/XTest Input Injection
# ===========================================================================

def _assert_safe_virtual_display(display_str: str) -> bool:
    """Guarantees we ONLY touch isolated virtual Xvfb displays (:85 .. :299), NEVER host :0 or :1!"""
    m = re.match(r"^:(\d+)(?:\.\d+)?$", (display_str or "").strip())
    if not m:
        return False
    dnum = int(m.group(1))
    return 85 <= dnum <= 299


def register_active_xvfb(task_id: str, display_str: str) -> None:
    if not _assert_safe_virtual_display(display_str):
        return
    with _ACTIVE_SESSIONS_LOCK:
        ACTIVE_XVFB_SESSIONS[task_id] = {
            "display": display_str,
            "started_at": time.time(),
            "lock": threading.Lock(),
        }


def unregister_active_xvfb(task_id: str) -> None:
    with _ACTIVE_SESSIONS_LOCK:
        ACTIVE_XVFB_SESSIONS.pop(task_id, None)


def is_session_interactive_live(task_id: str) -> bool:
    with _ACTIVE_SESSIONS_LOCK:
        return task_id in ACTIVE_XVFB_SESSIONS


def capture_live_xvfb_png(task_id: str) -> Optional[bytes]:
    """Captures a live PNG frame directly from the task's isolated Xvfb display."""
    with _ACTIVE_SESSIONS_LOCK:
        sess = ACTIVE_XVFB_SESSIONS.get(task_id)
    if not sess:
        return None
    disp = sess["display"]
    if not _assert_safe_virtual_display(disp) or not shutil.which("import"):
        return None

    env = os.environ.copy()
    env["DISPLAY"] = disp
    try:
        proc = subprocess.run(
            ["import", "-window", "root", "-quality", "75", "png:-"],
            env=env, capture_output=True, timeout=2.5
        )
        if proc.returncode == 0 and proc.stdout.startswith(b"\x89PNG"):
            return proc.stdout
    except Exception:
        pass
    return None


class _X11Injector:
    """Thread-safe ctypes wrapper over libX11.so.6 + libXtst.so.6 for isolated Xvfb input & human jitter."""
    _loaded = False
    _x11 = None
    _xtst = None
    _init_lock = threading.Lock()
    _call_lock = threading.RLock()

    @classmethod
    def _ensure_loaded(cls) -> bool:
        if cls._loaded:
            return cls._x11 is not None and cls._xtst is not None
        with cls._init_lock:
            if cls._loaded:
                return cls._x11 is not None and cls._xtst is not None
            cls._loaded = True
            try:
                p_x11 = ctypes.util.find_library("X11") or "libX11.so.6"
                p_xtst = ctypes.util.find_library("Xtst") or "libXtst.so.6"
                x11 = ctypes.CDLL(p_x11)
                xtst = ctypes.CDLL(p_xtst)

                try:
                    x11.XInitThreads.argtypes = []
                    x11.XInitThreads.restype = ctypes.c_int
                    x11.XInitThreads()
                except Exception:
                    pass

                x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
                x11.XOpenDisplay.restype = ctypes.c_void_p
                x11.XCloseDisplay.argtypes = [ctypes.c_void_p]
                x11.XFlush.argtypes = [ctypes.c_void_p]
                x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
                x11.XStringToKeysym.restype = ctypes.c_ulong
                x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
                x11.XKeysymToKeycode.restype = ctypes.c_uint

                xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
                xtst.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
                xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]

                cls._x11 = x11
                cls._xtst = xtst
            except Exception:
                cls._x11 = None
                cls._xtst = None
            return cls._x11 is not None and cls._xtst is not None

    @classmethod
    def send_event(cls, display_str: str, action: str, x: int = 0, y: int = 0, button: int = 1, text: str = "", key: str = "") -> bool:
        if not _assert_safe_virtual_display(display_str) or not cls._ensure_loaded():
            return False
        with cls._call_lock:
            dpy = cls._x11.XOpenDisplay(display_str.encode("ascii"))
            if not dpy:
                return False
            try:
                x_clamped = max(0, min(1279, int(x)))
                y_clamped = max(0, min(719, int(y)))
                btn = max(1, min(5, int(button)))

                if action in ("move", "click"):
                    cls._xtst.XTestFakeMotionEvent(dpy, -1, x_clamped, y_clamped, 0)
                    cls._x11.XFlush(dpy)
                    if action == "click":
                        cls._xtst.XTestFakeButtonEvent(dpy, btn, 1, 0)
                        cls._x11.XFlush(dpy)
                        time.sleep(0.03)
                        cls._xtst.XTestFakeButtonEvent(dpy, btn, 0, 0)
                        cls._x11.XFlush(dpy)
                elif action == "key" and key:
                    ksym = cls._x11.XStringToKeysym(key.encode("ascii", errors="ignore"))
                    if ksym:
                        kcode = cls._x11.XKeysymToKeycode(dpy, ksym)
                        if kcode:
                            cls._xtst.XTestFakeKeyEvent(dpy, kcode, 1, 0)
                            cls._xtst.XTestFakeKeyEvent(dpy, kcode, 0, 10)
                            cls._x11.XFlush(dpy)
                elif action == "type" and text:
                    char_map = {
                        " ": "space", "\n": "Return", "\r": "Return", "\t": "Tab",
                        ".": "period", ",": "comma", "-": "minus", "_": "underscore",
                        "/": "slash", ":": "colon", ";": "semicolon", "@": "at",
                    }
                    for ch in text[:120]:
                        sym_name = char_map.get(ch, ch if ch.isalnum() else "")
                        if not sym_name:
                            continue
                        need_shift = ch.isupper() or ch in ("_", ":", "@")
                        ksym = cls._x11.XStringToKeysym(sym_name.encode("ascii", errors="ignore"))
                        if not ksym:
                            continue
                        kcode = cls._x11.XKeysymToKeycode(dpy, ksym)
                        if not kcode:
                            continue
                        shift_code = cls._x11.XKeysymToKeycode(dpy, cls._x11.XStringToKeysym(b"Shift_L")) if need_shift else 0
                        if shift_code:
                            cls._xtst.XTestFakeKeyEvent(dpy, shift_code, 1, 0)
                        cls._xtst.XTestFakeKeyEvent(dpy, kcode, 1, 0)
                        cls._xtst.XTestFakeKeyEvent(dpy, kcode, 0, 5)
                        if shift_code:
                            cls._xtst.XTestFakeKeyEvent(dpy, shift_code, 0, 5)
                        cls._x11.XFlush(dpy)
                return True
            except Exception:
                return False
            finally:
                cls._x11.XCloseDisplay(dpy)


def inject_live_interaction(task_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    with _ACTIVE_SESSIONS_LOCK:
        sess = ACTIVE_XVFB_SESSIONS.get(task_id)
    if not sess:
        return {"ok": False, "error": "Sessão não está em execução ativa no momento."}

    with sess["lock"]:
        ok = _X11Injector.send_event(
            display_str=sess["display"],
            action=str(payload.get("action", "click")),
            x=int(payload.get("x", 640)),
            y=int(payload.get("y", 360)),
            button=int(payload.get("button", 1)),
            text=str(payload.get("text", "")),
            key=str(payload.get("key", "")),
        )
    return {"ok": ok, "display": sess["display"]}


def start_human_mouse_jitter_thread(display_str: str, stop_event: threading.Event) -> Optional[threading.Thread]:
    """Moves cursor organically inside the isolated Xvfb display to defeat GetCursorPos anti-sandbox evasion."""
    if not _assert_safe_virtual_display(display_str):
        return None

    waypoints = [(240, 200), (410, 290), (590, 340), (760, 280), (640, 420), (350, 460), (510, 240)]

    def _worker():
        idx = 0
        while not stop_event.is_set():
            wx, wy = waypoints[idx % len(waypoints)]
            _X11Injector.send_event(display_str, "move", x=wx, y=wy)
            idx += 1
            stop_event.wait(1.1)

    t = threading.Thread(target=_worker, daemon=True, name="xvfb-human-jitter")
    t.start()
    return t


# ===========================================================================
# 2. Ephemeral Air-Gapped Container + FakeNet-NG Sinkhole + PCAP + Dropped Files
# ===========================================================================

_FAKENET_DAEMON_PY = r'''#!/usr/bin/env python3
"""In-container FakeNet-NG Multi-Protocol Sinkhole (DNS UDP:53 + HTTP/TCP Sinkhole Ports)."""
import sys, json, time, socket, struct, threading

OUT_JSON = sys.argv[1]
PORTS = [int(p) for p in sys.argv[2].split(",") if p.strip().isdigit()]
events = {"dns_queries": [], "http_requests": [], "tcp_connections": []}
lock = threading.Lock()

def flush_events():
    with lock:
        try:
            with open(OUT_JSON, "w") as f:
                json.dump(events, f, indent=2)
        except Exception:
            pass

def dns_server():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("0.0.0.0", 53))
    except Exception:
        return
    while True:
        try:
            data, addr = sock.recvfrom(512)
            if len(data) < 12:
                continue
            tid = data[:2]
            # Parse QNAME
            pos = 12
            labels = []
            while pos < len(data):
                ln = data[pos]
                if ln == 0:
                    pos += 1
                    break
                pos += 1
                labels.append(data[pos:pos+ln].decode("ascii", errors="ignore"))
                pos += ln
            qname = ".".join(labels)
            if qname:
                with lock:
                    events["dns_queries"].append({"domain": qname, "resolved_ip": "127.0.0.1", "ts": round(time.time(), 3)})
                flush_events()
            # Build DNS A response -> 127.0.0.1
            qsection = data[12:pos+4]
            resp = tid + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + qsection
            resp += b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01"
            sock.sendto(resp, addr)
        except Exception:
            pass

def handle_tcp(conn, addr, port):
    try:
        conn.settimeout(2.5)
        raw = b""
        try:
            raw = conn.recv(4096)
        except Exception:
            pass
        text = raw.decode("latin-1", errors="replace")
        with lock:
            events["tcp_connections"].append({"dst_port": port, "bytes_sent": len(raw), "preview": text[:160]})
        if text.startswith(("GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ", "DELETE ")):
            lines = text.split("\r\n")
            req_line = lines[0].split(" ")
            method = req_line[0]
            uri = req_line[1] if len(req_line) > 1 else "/"
            hdrs = {}
            for ln in lines[1:20]:
                if not ln:
                    break
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()
            body = text.split("\r\n\r\n", 1)[1][:300] if "\r\n\r\n" in text else ""
            with lock:
                events["http_requests"].append({
                    "port": port,
                    "method": method,
                    "host": hdrs.get("host", f"127.0.0.1:{port}"),
                    "uri": uri,
                    "user_agent": hdrs.get("user-agent", ""),
                    "body_preview": body,
                })
            body_resp = b'{"status":"ok","stage":"tartarus_fakenet_sinkhole","code":200}'
            http_resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Server: nginx/1.24.0\r\n"
                b"Content-Type: application/json\r\n"
                + f"Content-Length: {len(body_resp)}\r\nConnection: close\r\n\r\n".encode()
                + body_resp
            )
            conn.sendall(http_resp)
        else:
            conn.sendall(b"220 FakeNet-NG Service Ready\r\n")
        flush_events()
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass

def tcp_listener(port):
    try:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(16)
    except Exception:
        return
    while True:
        try:
            c, a = srv.accept()
            threading.Thread(target=handle_tcp, args=(c, a, port), daemon=True).start()
        except Exception:
            pass

flush_events()
threading.Thread(target=dns_server, daemon=True).start()
for pt in PORTS:
    threading.Thread(target=tcp_listener, args=(pt,), daemon=True).start()

while True:
    time.sleep(1)
'''


def run_isolated_ephemeral_detonation(
    file_path: str,
    file_meta: Dict[str, Any],
    iocs: Dict[str, Any],
    work_dir: str,
    sed_sanitize_expr: str,
) -> Dict[str, Any]:
    """
    Executes the sample inside a 100% air-gapped ephemeral Docker container (`--rm --network none`)
    with FakeNet-NG sinkhole (DNS + HTTP + custom C2 ports/IPs bound to `lo`), `tcpdump` `.pcap` recording,
    `strace -f -ttt` timestamped process tracing, RWX memory inspection, and Dropped Files collection!
    """
    sandbox_io = os.path.join(work_dir, "ephemeral_io")
    os.makedirs(sandbox_io, exist_ok=True)
    dropped_out_dir = os.path.join(work_dir, "dropped_files")
    os.makedirs(dropped_out_dir, exist_ok=True)

    fname = re.sub(r"[^A-Za-z0-9._-]", "_", file_meta.get("filename") or os.path.basename(file_path))
    ext = (file_meta.get("extension") or os.path.splitext(fname)[1]).lower()
    m_low = (file_meta.get("magic_description") or "").lower()

    staged_sample = os.path.join(sandbox_io, fname)
    shutil.copy2(file_path, staged_sample)

    fakenet_script = os.path.join(sandbox_io, "_fakenet_daemon.py")
    with open(fakenet_script, "w", encoding="utf-8") as fnf:
        fnf.write(_FAKENET_DAEMON_PY)

    # Extract candidate C2 IPs, Domains, and Ports from static IOCs so FakeNet binds them on `lo`!
    c2_ips = list(iocs.get("ips") or [])[:12]
    c2_domains = list(iocs.get("domains") or [])[:25]
    c2_ports = {80, 443, 8080, 8443, 4444, 1337, 9001}
    for u in (iocs.get("urls") or [])[:25]:
        try:
            pu = urlparse(u)
            if pu.hostname and not re.match(r"^\d+\.\d+\.\d+\.\d+$", pu.hostname):
                if pu.hostname not in c2_domains:
                    c2_domains.append(pu.hostname)
            elif pu.hostname and pu.hostname not in c2_ips:
                c2_ips.append(pu.hostname)
            if pu.port and 1 <= pu.port <= 65535:
                c2_ports.add(pu.port)
        except Exception:
            pass

    ports_csv = ",".join(str(p) for p in sorted(c2_ports)[:15])
    ip_cmds = "\n".join(f"ip addr add {shlex.quote(ip)}/32 dev lo 2>/dev/null || true" for ip in c2_ips if re.match(r"^\d+\.\d+\.\d+\.\d+$", ip))
    hosts_cmds = "\n".join(f"echo '127.0.0.1 {shlex.quote(dom)}' >> /etc/hosts" for dom in c2_domains if re.match(r"^[A-Za-z0-9.-]+$", dom))

    # Build format-specific execution command inside the air-gapped container
    if "pe32" in m_low or ext in (".exe", ".dll", ".msi", ".bat", ".cmd"):
        if ext == ".dll":
            exec_cmd = f'timeout 6s strace -f -ttt -s 140 -e trace=execve,clone,clone3,fork,vfork,openat,connect,socket,sendto,unlink -o /io/strace_raw.log wine rundll32.exe "/sandbox/run/{fname}",DllMain 2>&1 | head -n 35 || true'
        else:
            exec_cmd = f'timeout 6s strace -f -ttt -s 140 -e trace=execve,clone,clone3,fork,vfork,openat,connect,socket,sendto,unlink -o /io/strace_raw.log wine cmd.exe /c "/sandbox/run/{fname}" 2>&1 | head -n 35 || true'
    elif "elf" in m_low or ext in (".elf", ".bin", ".run"):
        exec_cmd = f'chmod +x "/sandbox/run/{fname}" && timeout 5s strace -f -ttt -s 140 -e trace=execve,clone,clone3,fork,vfork,openat,connect,socket,sendto,unlink -o /io/strace_raw.log "/sandbox/run/{fname}" 2>&1 | head -n 35 || true'
    elif ext in (".py", ".sh", ".js", ".pl"):
        interp = "python3" if ext == ".py" else ("node" if ext == ".js" else ("perl" if ext == ".pl" else "bash"))
        exec_cmd = f'timeout 5s strace -f -ttt -s 140 -e trace=execve,clone,clone3,fork,vfork,openat,connect,socket,sendto,unlink -o /io/strace_raw.log {interp} "/sandbox/run/{fname}" 2>&1 | head -n 35 || true'
    else:
        exec_cmd = f'timeout 4s strace -f -ttt -s 140 -e trace=execve,openat,read -o /io/strace_raw.log file "/sandbox/run/{fname}" 2>&1 || true'

    inner_entry = os.path.join(sandbox_io, "_container_entry.sh")
    with open(inner_entry, "w", encoding="utf-8") as ef:
        ef.write(f"""#!/usr/bin/env bash
set +e
ip link set lo up 2>/dev/null || true
{ip_cmds}
{hosts_cmds}
echo "nameserver 127.0.0.1" > /etc/resolv.conf 2>/dev/null || true

mkdir -p /sandbox/run /sandbox/drop_watch
cp -f "/io/{fname}" "/sandbox/run/{fname}"
touch /tmp/_baseline_marker

# 1. Start tcpdump PCAP capture on loopback sinkhole (-Z root avoids permission drop failure on bind mount)
chmod 777 /io 2>/dev/null || true
tcpdump -i lo -Z root -n -s 0 -U -w /io/network_traffic.pcap >/dev/null 2>&1 &
TCPDUMP_PID=$!

# 2. Start FakeNet-NG Multi-Protocol Sinkhole
python3 /io/_fakenet_daemon.py /io/fakenet_events.json "{ports_csv}" >/dev/null 2>&1 &
FAKENET_PID=$!
sleep 0.4

echo "[*] Air-Gapped Container (--network none) + FakeNet-NG Active on ports: {ports_csv}"
echo "[*] Executing target inside isolated container namespace..."
cd /sandbox/drop_watch
date +%s.%N > /io/t0_epoch.txt

# Background RWX anonymous memory scanner during execution
(
  sleep 1.2
  for pmap in /proc/[0-9]*/maps; do
    pid_num=$(echo "$pmap" | cut -d/ -f3)
    [ "$pid_num" = "$$" ] && continue
    grep "rwxp 00000000" "$pmap" 2>/dev/null | head -n 5 >> /io/rwx_segments.txt
  done
) &

{exec_cmd}

sleep 0.4
kill -INT "$TCPDUMP_PID" >/dev/null 2>&1 || true
kill "$FAKENET_PID" >/dev/null 2>&1 || true
sleep 0.2

# Collect any newly dropped/created files inside /sandbox/drop_watch, /sandbox/run, or /tmp
mkdir -p /io/dropped_collected
find /sandbox/drop_watch /sandbox/run /tmp -maxdepth 3 -type f -newer /tmp/_baseline_marker 2>/dev/null | while read -r df; do
  bn=$(basename "$df")
  [ "$bn" = "{fname}" ] && continue
  [ "$bn" = "_baseline_marker" ] && continue
  cp -f "$df" "/io/dropped_collected/$bn" 2>/dev/null || true
done
chmod -R a+r /io 2>/dev/null || true
""")
    os.chmod(inner_entry, 0o755)

    container_stdout = ""
    ran_in_container = False
    if shutil.which("docker"):
        docker_cmd = [
            "docker", "run", "--rm",
            "--network", "none",
            "--cap-add", "NET_ADMIN",
            "--cap-add", "NET_RAW",
            "--cap-add", "SYS_PTRACE",
            "--pids-limit", "128",
            "--memory", "1024m",
            "-v", f"{sandbox_io}:/io",
        ]
        if os.path.isfile("/usr/bin/strace"):
            docker_cmd.extend(["-v", "/usr/bin/strace:/usr/bin/strace:ro"])
        docker_cmd.extend([EPHEMERAL_IMAGE, "/bin/bash", "/io/_container_entry.sh"])

        try:
            proc = subprocess.run(docker_cmd, capture_output=True, text=True, timeout=22)
            container_stdout = (proc.stdout or "") + ("\n" + proc.stderr if proc.stderr else "")
            ran_in_container = True
        except Exception as e:
            container_stdout = f"[!] Container execution warning: {e}"

    # Copy & sanitize strace log + PCAP into work_dir
    pcap_src = os.path.join(sandbox_io, "network_traffic.pcap")
    pcap_dst = os.path.join(work_dir, "network_traffic.pcap")
    has_pcap = False
    pcap_size = 0
    if os.path.isfile(pcap_src) and os.path.getsize(pcap_src) > 24:
        shutil.copy2(pcap_src, pcap_dst)
        has_pcap = True
        pcap_size = os.path.getsize(pcap_dst)

    strace_src = os.path.join(sandbox_io, "strace_raw.log")
    strace_dst = os.path.join(work_dir, "strace_audit.log")
    if os.path.isfile(strace_src):
        shutil.copy2(strace_src, strace_dst)
        if sed_sanitize_expr:
            subprocess.run(["sed", "-i", "-E", sed_sanitize_expr, strace_dst], capture_output=True, timeout=5)

    # Parse t0 epoch
    t0_epoch = None
    t0_file = os.path.join(sandbox_io, "t0_epoch.txt")
    if os.path.isfile(t0_file):
        try:
            t0_epoch = float(open(t0_file, "r").read().strip())
        except Exception:
            pass

    # Parse FakeNet events + tshark summary
    fakenet_events = {"dns_queries": [], "http_requests": [], "tcp_connections": []}
    fn_path = os.path.join(sandbox_io, "fakenet_events.json")
    if os.path.isfile(fn_path):
        try:
            fakenet_events = json.load(open(fn_path, "r", encoding="utf-8"))
        except Exception:
            pass

    pcap_packets_summary: List[str] = []
    if has_pcap and shutil.which("tshark"):
        try:
            ts_proc = subprocess.run(
                ["tshark", "-r", pcap_dst, "-c", "40"],
                capture_output=True, text=True, timeout=6
            )
            pcap_packets_summary = [ln.strip() for ln in (ts_proc.stdout or "").splitlines() if ln.strip()][:40]
        except Exception:
            pass

    # Parse Dropped Files & RWX Memory Hits
    dropped_list: List[Dict[str, Any]] = []
    drop_col_dir = os.path.join(sandbox_io, "dropped_collected")
    if os.path.isdir(drop_col_dir):
        for fn in sorted(os.listdir(drop_col_dir))[:20]:
            src_df = os.path.join(drop_col_dir, fn)
            if not os.path.isfile(src_df) or os.path.getsize(src_df) == 0:
                continue
            safe_df_name = re.sub(r"[^A-Za-z0-9._-]", "_", fn)
            dst_df = os.path.join(dropped_out_dir, safe_df_name)
            shutil.copy2(src_df, dst_df)
            raw_b = open(dst_df, "rb").read(8 * 1024 * 1024)
            magic_d = "data"
            try:
                magic_d = subprocess.run(["file", "-b", dst_df], capture_output=True, text=True, timeout=4).stdout.strip()[:90]
            except Exception:
                pass
            dropped_list.append({
                "filename": safe_df_name,
                "size_bytes": os.path.getsize(dst_df),
                "sha256": hashlib.sha256(raw_b).hexdigest(),
                "entropy": _entropy_bytes(raw_b[:262144]),
                "magic": magic_d,
            })

    rwx_segments: List[str] = []
    rwx_file = os.path.join(sandbox_io, "rwx_segments.txt")
    if os.path.isfile(rwx_file):
        rwx_segments = [ln.strip() for ln in open(rwx_file, "r", errors="ignore").read().splitlines() if ln.strip()][:15]

    # Build Hierarchical Process Tree (PID -> PPID) & Video-Synced Timeline from `strace -f -ttt`
    proc_tree, timeline_events = parse_strace_process_tree_and_timeline(strace_dst, fname, t0_epoch)

    # Clean temporary staging directory while keeping `network_traffic.pcap`, `strace_audit.log`, and `dropped_files/`
    shutil.rmtree(sandbox_io, ignore_errors=True)

    return {
        "isolated_container": ran_in_container,
        "network_mode": "airgapped_fakenet_lo",
        "container_console": container_stdout[:4000],
        "has_pcap": has_pcap,
        "pcap_filename": "network_traffic.pcap" if has_pcap else None,
        "pcap_size_bytes": pcap_size,
        "pcap_packets_summary": pcap_packets_summary,
        "fakenet": fakenet_events,
        "dropped_files": dropped_list,
        "rwx_memory_segments": rwx_segments,
        "process_tree": proc_tree,
        "timeline_events": timeline_events,
    }


# ===========================================================================
# 3. Strace `-f -ttt` Parser -> Process Tree & Video-Synchronized Timeline
# ===========================================================================

_STRACE_LINE_RE = re.compile(r"^(?:(\d+)\s+)?(\d+\.\d+)\s+([a-zA-Z0-9_]+)\((.*)$")


def parse_strace_process_tree_and_timeline(
    strace_path: str,
    root_filename: str,
    t0_epoch: Optional[float] = None,
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    if not os.path.isfile(strace_path):
        return [], []

    procs: Dict[int, Dict[str, Any]] = {}
    timeline: List[Dict[str, Any]] = []
    first_ts: Optional[float] = t0_epoch

    def ensure_proc(pid: int, ts_rel: float) -> Dict[str, Any]:
        if pid not in procs:
            procs[pid] = {
                "pid": pid,
                "ppid": None,
                "name": root_filename if len(procs) == 0 else f"child_{pid}",
                "cmdline": "",
                "start_sec": round(max(0.0, ts_rel), 2),
                "files_opened": [],
                "network_calls": [],
                "children": [],
            }
        return procs[pid]

    try:
        with open(strace_path, "r", errors="ignore") as sf:
            for raw_ln in sf:
                ln = raw_ln.strip()
                m = _STRACE_LINE_RE.match(ln)
                if not m:
                    continue
                pid_s, ts_s, syscall, rest = m.groups()
                pid = int(pid_s) if pid_s else 1000
                ts_val = float(ts_s)
                if first_ts is None:
                    first_ts = ts_val
                # Add +1.8s visual offset because X11 runner banner sleeps ~1.5s before Phase 2 detonation
                t_video = round(max(0.5, (ts_val - first_ts) + 1.8), 2)

                pnode = ensure_proc(pid, t_video)

                if syscall in ("clone", "clone3", "fork", "vfork") and ") = " in rest:
                    ret_part = rest.rsplit(") = ", 1)[-1].strip().split()[0]
                    if ret_part.isdigit() and int(ret_part) > 0:
                        child_pid = int(ret_part)
                        cnode = ensure_proc(child_pid, t_video)
                        cnode["ppid"] = pid
                        timeline.append({
                            "t_sec": t_video,
                            "pid": pid,
                            "type": "PROCESS_SPAWN",
                            "summary": f"Processo {pid} criou processo filho PID {child_pid} ({syscall})",
                        })

                elif syscall == "execve":
                    q = re.findall(r'"([^"]+)"', rest)
                    if q:
                        exe_path = q[0]
                        pnode["name"] = os.path.basename(exe_path) or exe_path
                        pnode["cmdline"] = " ".join(q[:6])[:160]
                        timeline.append({
                            "t_sec": t_video,
                            "pid": pid,
                            "type": "EXECVE",
                            "summary": f"[PID {pid}] Execução: {pnode['cmdline']}",
                        })

                elif syscall == "openat":
                    q = re.findall(r'"([^"]+)"', rest)
                    if q:
                        fpath = q[0]
                        if not fpath.startswith(("/lib", "/usr/lib", "/etc/ld.so", "/proc/self")):
                            if len(pnode["files_opened"]) < 15 and fpath not in pnode["files_opened"]:
                                pnode["files_opened"].append(fpath)
                            if any(k in fpath for k in ("/etc/passwd", "/etc/shadow", "autostart", ".ssh", "/tmp/", " drop", ".exe", ".dll", ".sh")):
                                timeline.append({
                                    "t_sec": t_video,
                                    "pid": pid,
                                    "type": "FILE_ACCESS",
                                    "summary": f"[PID {pid}] Acesso a arquivo sensível: {fpath}",
                                })

                elif syscall == "connect":
                    addr_m = re.search(r'sin_addr=inet_addr\("([^"]+)"\)', rest)
                    port_m = re.search(r'sin_port=htons\((\d+)\)', rest)
                    target_ep = f"{addr_m.group(1) if addr_m else 'socket'}:{port_m.group(1) if port_m else '*'}"
                    if target_ep not in pnode["network_calls"] and len(pnode["network_calls"]) < 15:
                        pnode["network_calls"].append(target_ep)
                    timeline.append({
                        "t_sec": t_video,
                        "pid": pid,
                        "type": "NETWORK_CONNECT",
                        "summary": f"[PID {pid}] Conexão de rede iniciada -> {target_ep}",
                    })

                elif syscall == "unlink":
                    q = re.findall(r'"([^"]+)"', rest)
                    if q:
                        timeline.append({
                            "t_sec": t_video,
                            "pid": pid,
                            "type": "FILE_DELETE",
                            "summary": f"[PID {pid}] Remoção de arquivo (unlink): {q[0]}",
                        })
    except Exception:
        pass

    # Assemble parent -> children hierarchy
    roots: List[Dict[str, Any]] = []
    for pid, node in procs.items():
        ppid = node.get("ppid")
        if ppid and ppid in procs and ppid != pid:
            procs[ppid]["children"].append(node)
        else:
            roots.append(node)

    return roots[:30], timeline[:80]
