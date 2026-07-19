"""
PacketRadar — ICMP capture & monitoring dashboard
==================================================

A small Flask app for security analysts / engineers to watch ICMP
(ping) traffic aimed at a website or IP they are authorized to monitor,
and to block/allow the source addresses that show up.

IMPORTANT — READ BEFORE RUNNING
--------------------------------
1. Capturing raw packets requires elevated privileges:
   - Linux/macOS : run with `sudo python3 app.py`
   - Windows     : install Npcap (https://npcap.com) and run the
                   terminal "as Administrator"
2. Blocking an IP shells out to the OS firewall:
   - Linux   -> iptables
   - Windows -> netsh advfirewall
   - macOS   -> pf (best-effort; pf must already be enabled)
   This also needs root/Administrator rights.
3. Only monitor hosts/networks you own or are explicitly authorized
   to test.
4. On cloud instances (EC2, etc.) behind 1:1 NAT, the public IP is
   never actually seen on the network interface — this app also
   filters on the local machine's private IP to handle that.

Install:
    pip install flask scapy

Run:
    sudo python3 app.py
    open http://127.0.0.1:5000
"""

import ipaddress
import platform
import socket
import subprocess
import threading
import time
from collections import deque
from urllib.parse import urlparse

from flask import Flask, jsonify, request, render_template

try:
    from scapy.all import AsyncSniffer, IP, ICMP, conf
    SCAPY_AVAILABLE = True
except Exception:  # pragma: no cover
    SCAPY_AVAILABLE = False

app = Flask(__name__)

STATE_LOCK = threading.Lock()

state = {
    "capturing": False,
    "target_input": None,
    "target_ip": None,
    "local_ip": None,
    "iface": None,
    "sniffer": None,
    "last_error": None,
}

packets = deque(maxlen=5000)
next_id = {"value": 1}
blocked_ips = set()

ICMP_TYPE_NAMES = {
    0: "Echo Reply",
    3: "Dest Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
    13: "Timestamp",
    14: "Timestamp Reply",
}


def resolve_target(raw: str) -> str:
    raw = raw.strip()
    if not raw:
        raise ValueError("Please enter a URL or IP address.")

    candidate = raw
    if "://" in raw:
        candidate = urlparse(raw).hostname or ""
    else:
        candidate = raw.split("/")[0].split(":")[0]

    if not candidate:
        raise ValueError("Couldn't parse a host from that input.")

    try:
        ipaddress.ip_address(candidate)
        return candidate
    except ValueError:
        pass

    try:
        return socket.gethostbyname(candidate)
    except socket.gaierror as exc:
        raise ValueError(f"Couldn't resolve '{candidate}': {exc}") from exc


def get_local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


def is_root() -> bool:
    try:
        return hasattr(__import__("os"), "geteuid") and __import__("os").geteuid() == 0
    except Exception:
        return False


def is_valid_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def packet_callback(pkt):
    if IP not in pkt or ICMP not in pkt:
        return
    src = pkt[IP].src
    dst = pkt[IP].dst
    with STATE_LOCK:
        is_blocked = src in blocked_ips or dst in blocked_ips
        entry = {
            "id": next_id["value"],
            "time": time.time(),
            "src": src,
            "dst": dst,
            "type": ICMP_TYPE_NAMES.get(int(pkt[ICMP].type), f"Type {pkt[ICMP].type}"),
            "blocked": is_blocked,
        }
        next_id["value"] += 1
        packets.append(entry)
    print(f"[capture] {src} -> {dst} ({entry['type']})", flush=True)


def firewall_block(ip: str) -> str:
    system = platform.system()
    try:
        if system == "Linux":
            subprocess.run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"],
                            check=True, capture_output=True, timeout=5)
            return "Blocked via iptables"
        if system == "Windows":
            rule_name = f"PacketRadar-Block-{ip}"
            subprocess.run(["netsh", "advfirewall", "firewall", "add", "rule",
                             f"name={rule_name}", "dir=in", "action=block", f"remoteip={ip}"],
                            check=True, capture_output=True, timeout=5)
            return "Blocked via Windows Firewall"
        if system == "Darwin":
            return "Tracked in-app (configure pf manually on macOS)"
        return "Tracked in-app (unsupported OS)"
    except FileNotFoundError:
        return "Tracked in-app (firewall command not found)"
    except subprocess.CalledProcessError as exc:
        return f"Tracked in-app (firewall command failed: {exc})"
    except Exception as exc:
        return f"Tracked in-app (error: {exc})"


def firewall_unblock(ip: str) -> str:
    system = platform.system()
    try:
        if system == "Linux":
            subprocess.run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                            check=True, capture_output=True, timeout=5)
            return "Unblocked via iptables"
        if system == "Windows":
            rule_name = f"PacketRadar-Block-{ip}"
            subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                            check=True, capture_output=True, timeout=5)
            return "Unblocked via Windows Firewall"
        return "Removed from in-app list"
    except Exception as exc:
        return f"Removed from in-app list (firewall cleanup error: {exc})"


@app.route("/")
def index():
    return render_template("index.html", scapy_available=SCAPY_AVAILABLE)


@app.route("/api/start", methods=["POST"])
def api_start():
    if not SCAPY_AVAILABLE:
        return jsonify(ok=False, error="scapy is not installed on the server. Run: pip install scapy"), 500

    if not is_root():
        return jsonify(
            ok=False,
            error="Server isn't running as root/Administrator. Raw ICMP capture needs elevated "
                  "privileges — stop the process and restart it with 'sudo'.",
        ), 403

    data = request.get_json(silent=True) or {}
    raw_target = data.get("target", "")

    with STATE_LOCK:
        if state["capturing"]:
            return jsonify(ok=False, error="Capture already running. Stop it first."), 400

    try:
        target_ip = resolve_target(raw_target)
    except ValueError as exc:
        return jsonify(ok=False, error=str(exc)), 400

    local_ip = get_local_ip()

    if local_ip and local_ip != target_ip:
        bpf_filter = f"icmp and (host {target_ip} or host {local_ip})"
    else:
        bpf_filter = f"icmp and host {target_ip}"

    try:
        iface = conf.iface
    except Exception:
        iface = None

    print(f"[start] filter='{bpf_filter}' iface={iface} local_ip={local_ip} target_ip={target_ip}", flush=True)

    try:
        sniffer = AsyncSniffer(filter=bpf_filter, prn=packet_callback, store=False)
        sniffer.start()
    except PermissionError:
        return jsonify(
            ok=False,
            error="Permission denied opening a raw socket. Run the server as root/Administrator.",
        ), 403
    except Exception as exc:
        return jsonify(ok=False, error=f"Couldn't start capture: {exc}"), 500

    # AsyncSniffer runs on a background thread — if it fails (bad iface,
    # permissions, etc.) the exception happens THERE and never reaches the
    # try/except above. Give it a moment, then check the thread is still
    # alive; if not, surface the real reason instead of reporting success.
    time.sleep(0.5)
    thread_alive = bool(sniffer.thread and sniffer.thread.is_alive())

    if not thread_alive:
        error_detail = "unknown reason"
        try:
            sniffer.join(timeout=0.1)
        except Exception as exc:
            error_detail = str(exc)
        try:
            sniffer.stop()
        except Exception:
            pass
        return jsonify(
            ok=False,
            error=f"Capture thread exited immediately ({error_detail}). This almost always means "
                  f"the process isn't running as root, or no working network interface was found. "
                  f"Try: sudo tcpdump -i any icmp -n  to confirm packets reach this box at all.",
        ), 500

    with STATE_LOCK:
        state.update(
            capturing=True,
            target_input=raw_target,
            target_ip=target_ip,
            local_ip=local_ip,
            iface=str(iface) if iface else None,
            sniffer=sniffer,
            last_error=None,
        )

    return jsonify(ok=True, target_ip=target_ip, local_ip=local_ip, iface=str(iface) if iface else None)


@app.route("/api/stop", methods=["POST"])
def api_stop():
    with STATE_LOCK:
        sniffer = state["sniffer"]
        was_capturing = state["capturing"]
        state["capturing"] = False
        state["sniffer"] = None

    if sniffer is not None:
        try:
            sniffer.stop()
        except Exception:
            pass

    return jsonify(ok=True, was_capturing=was_capturing)


@app.route("/api/status")
def api_status():
    with STATE_LOCK:
        return jsonify(
            capturing=state["capturing"],
            target_input=state["target_input"],
            target_ip=state["target_ip"],
            local_ip=state["local_ip"],
            iface=state["iface"],
            scapy_available=SCAPY_AVAILABLE,
            running_as_root=is_root(),
            total_packets=len(packets),
        )


@app.route("/api/packets")
def api_packets():
    since = request.args.get("since", default=0, type=int)
    with STATE_LOCK:
        new_items = [p for p in packets if p["id"] > since]
        capturing = state["capturing"]
    return jsonify(packets=new_items, capturing=capturing)


@app.route("/api/stats")
def api_stats():
    window_seconds = 60
    now = time.time()
    buckets = [0] * window_seconds

    with STATE_LOCK:
        snapshot = list(packets)

    for p in snapshot:
        age = now - p["time"]
        if 0 <= age < window_seconds:
            idx = window_seconds - 1 - int(age)
            buckets[idx] += 1

    labels = [str(-(window_seconds - 1 - i)) for i in range(window_seconds)]
    return jsonify(labels=labels, counts=buckets)


@app.route("/api/blocked")
def api_blocked():
    with STATE_LOCK:
        return jsonify(blocked=sorted(blocked_ips))


@app.route("/api/block", methods=["POST"])
def api_block():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip", "").strip()
    if not is_valid_ip(ip):
        return jsonify(ok=False, error="That doesn't look like a valid IP address."), 400

    with STATE_LOCK:
        blocked_ips.add(ip)
        for p in packets:
            if p["src"] == ip or p["dst"] == ip:
                p["blocked"] = True

    status = firewall_block(ip)
    return jsonify(ok=True, ip=ip, status=status)


@app.route("/api/allow", methods=["POST"])
def api_allow():
    data = request.get_json(silent=True) or {}
    ip = data.get("ip", "").strip()
    if not is_valid_ip(ip):
        return jsonify(ok=False, error="That doesn't look like a valid IP address."), 400

    with STATE_LOCK:
        blocked_ips.discard(ip)
        for p in packets:
            if p["src"] == ip or p["dst"] == ip:
                p["blocked"] = False

    status = firewall_unblock(ip)
    return jsonify(ok=True, ip=ip, status=status)


if __name__ == "__main__":
    if not is_root():
        print("=" * 70)
        print("WARNING: not running as root. Raw ICMP capture will fail.")
        print("Restart with: sudo venv/bin/python app.py")
        print("=" * 70)
    app.run(host="0.0.0.0", port=5000, debug=True, use_reloader=False)
