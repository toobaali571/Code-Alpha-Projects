from flask import Flask, render_template, request, jsonify
from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, get_if_list, AsyncSniffer
from collections import deque, defaultdict
from threading import Lock
from datetime import datetime, timedelta
import subprocess
import platform
import time

app = Flask(__name__)

lock = Lock()
packets = deque(maxlen=500)
alerts = deque(maxlen=200)
blocked_ips = set()
sniffer = None
capture_state = {"running": False, "interface": None, "packet_count": 0, "alert_count": 0}

# Basic teaching/demo thresholds. Tune these for the network being monitored.
WINDOW_SECONDS = 10
PORT_SCAN_THRESHOLD = 12       # distinct destination ports per source in 10 seconds
SYN_THRESHOLD = 25             # TCP SYN packets per source in 10 seconds
ICMP_THRESHOLD = 30             # ICMP packets per source in 10 seconds
events = defaultdict(deque)


def add_alert(src, kind, severity, detail):
    alert = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "source": str(src),
        "type": kind,
        "severity": severity,
        "detail": detail
    }
    with lock:
        alerts.appendleft(alert)
        capture_state["alert_count"] += 1


def update_window(key, value=None):
    now = time.time()
    q = events[key]
    q.append((now, value))
    while q and now - q[0][0] > WINDOW_SECONDS:
        q.popleft()
    return list(q)


def inspect_packet(pkt):
    now = datetime.now().strftime("%H:%M:%S")
    src = dst = "N/A"
    protocol = "Other"
    sport = dport = "-"
    flags = ""

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    elif ARP in pkt:
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst

    if TCP in pkt:
        protocol = "TCP"
        sport, dport = pkt[TCP].sport, pkt[TCP].dport
        flags = str(pkt[TCP].flags)
        # SYN scan / burst heuristic: SYN set, ACK not set.
        if "S" in flags and "A" not in flags:
            syn_events = update_window(("syn", src))
            if len(syn_events) == SYN_THRESHOLD:
                add_alert(src, "Possible SYN scan / connection burst", "High",
                          f"{len(syn_events)} TCP SYN packets in {WINDOW_SECONDS}s.")
            port_events = update_window(("ports", src), int(dport))
            unique_ports = {v for _, v in port_events}
            if len(unique_ports) == PORT_SCAN_THRESHOLD:
                add_alert(src, "Possible TCP port scan", "High",
                          f"Probed {len(unique_ports)} distinct destination ports in {WINDOW_SECONDS}s.")
    elif UDP in pkt:
        protocol = "UDP"
        sport, dport = pkt[UDP].sport, pkt[UDP].dport
        port_events = update_window(("udp_ports", src), int(dport))
        if len({v for _, v in port_events}) == PORT_SCAN_THRESHOLD:
            add_alert(src, "Possible UDP port scan", "Medium",
                      f"Probed {len({v for _, v in port_events})} distinct UDP ports in {WINDOW_SECONDS}s.")
    elif ICMP in pkt:
        protocol = "ICMP"
        icmp_events = update_window(("icmp", src))
        if len(icmp_events) == ICMP_THRESHOLD:
            add_alert(src, "Possible ICMP flood", "Medium",
                      f"{len(icmp_events)} ICMP packets in {WINDOW_SECONDS}s.")
    elif ARP in pkt:
        protocol = "ARP"

    suspicious_ports = {23: "Telnet", 2323: "Alternate Telnet", 4444: "Common remote-control/test port"}
    try:
        dest_port = int(dport)
    except (ValueError, TypeError):
        dest_port = -1
    if dest_port in suspicious_ports:
        add_alert(src, "Traffic to flagged service port", "Low",
                  f"Connection attempt to destination port {dest_port} ({suspicious_ports[dest_port]}).")

    item = {
        "time": now, "source": str(src), "destination": str(dst),
        "protocol": protocol, "source_port": str(sport),
        "destination_port": str(dport), "flags": flags,
        "length": len(pkt)
    }
    with lock:
        packets.appendleft(item)
        capture_state["packet_count"] += 1


def packet_callback(pkt):
    try:
        inspect_packet(pkt)
    except Exception as exc:
        add_alert("Local sensor", "Packet processing error", "Low", str(exc))


@app.route("/")
def index():
    try:
        interfaces = get_if_list()
    except Exception:
        interfaces = []
    return render_template("index.html", interfaces=interfaces)


@app.get("/api/status")
def status():
    with lock:
        return jsonify({
            **capture_state,
            "packets": list(packets),
            "alerts": list(alerts),
            "blocked_ips": sorted(blocked_ips)
        })


@app.post("/api/start")
def start_capture():
    global sniffer
    interface = (request.json or {}).get("interface")
    if not interface:
        return jsonify(ok=False, message="Select a network interface."), 400
    with lock:
        if capture_state["running"]:
            return jsonify(ok=False, message="Monitoring is already running."), 400
        packets.clear()
        alerts.clear()
        events.clear()
        capture_state.update(running=True, interface=interface, packet_count=0, alert_count=0)
    try:
        sniffer = AsyncSniffer(iface=interface, prn=packet_callback, store=False)
        sniffer.start()
        return jsonify(ok=True, message=f"Monitoring started on {interface}.")
    except Exception as exc:
        with lock:
            capture_state["running"] = False
        return jsonify(ok=False, message=f"Could not start capture: {exc}"), 500


@app.post("/api/stop")
def stop_capture():
    global sniffer
    try:
        if sniffer and sniffer.running:
            sniffer.stop()
    except Exception as exc:
        return jsonify(ok=False, message=str(exc)), 500
    with lock:
        capture_state["running"] = False
    return jsonify(ok=True, message="Monitoring stopped.")


@app.post("/api/clear")
def clear_data():
    with lock:
        packets.clear()
        alerts.clear()
        capture_state["packet_count"] = 0
        capture_state["alert_count"] = 0
    return jsonify(ok=True, message="Packets and alerts cleared.")


def firewall_command(action, ip):
    system = platform.system().lower()
    if system == "linux":
        if action == "block":
            cmd = ["iptables", "-I", "INPUT", "1", "-s", ip, "-j", "DROP"]
        else:
            cmd = ["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"]
    elif system == "windows":
        name = "NetworkIDS_" + ip.replace(".", "_").replace(":", "_")
        if action == "block":
            cmd = ["netsh", "advfirewall", "firewall", "add", "rule",
                   f"name={name}", "dir=in", "action=block", f"remoteip={ip}"]
        else:
            cmd = ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]
    else:
        raise RuntimeError("Manual firewall response is supported on Linux and Windows only.")
    subprocess.run(cmd, check=True, capture_output=True, text=True)


@app.post("/api/respond")
def respond():
    data = request.json or {}
    ip = data.get("ip", "").strip()
    action = data.get("action")
    # Basic validation: accept IP literals only.
    import ipaddress
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return jsonify(ok=False, message="Enter a valid IPv4 or IPv6 address."), 400
    if ip in {"127.0.0.1", "::1", "0.0.0.0", "::"}:
        return jsonify(ok=False, message="Refusing to block a loopback or unspecified address."), 400
    if action not in {"block", "unblock"}:
        return jsonify(ok=False, message="Unknown response action."), 400
    try:
        firewall_command(action, ip)
        with lock:
            if action == "block":
                blocked_ips.add(ip)
            else:
                blocked_ips.discard(ip)
        return jsonify(ok=True, message=f"{ip} {action} rule applied.")
    except FileNotFoundError:
        return jsonify(ok=False, message="Firewall utility not found. Check that iptables/netsh is installed."), 500
    except subprocess.CalledProcessError as exc:
        detail = (exc.stderr or exc.stdout or "Permission denied").strip()
        return jsonify(ok=False, message=f"Firewall action failed: {detail}"), 500
    except Exception as exc:
        return jsonify(ok=False, message=str(exc)), 500


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False, threaded=True)
