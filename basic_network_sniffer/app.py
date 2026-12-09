from flask import Flask, render_template, request, jsonify
from scapy.all import (
    AsyncSniffer, IP, IPv6, TCP, UDP, ICMP, ARP, Raw,
    get_if_list, conf
)
from collections import deque
from threading import Lock
from datetime import datetime
import binascii
import logging
import platform
import traceback

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

packets = deque(maxlen=500)
lock = Lock()
sniffer = None
capture_state = {
    "running": False, "interface": None, "count": 0,
    "error": None, "last_packet_time": None
}


def list_interfaces():
    """Return Scapy interface objects as displayable name/description pairs."""
    results = []
    for iface in get_if_list():
        results.append({"name": str(iface), "description": str(iface)})
    return results


def packet_summary(pkt):
    timestamp = datetime.now().strftime("%H:%M:%S")
    src = dst = "N/A"
    protocol = "Other"
    src_port = dst_port = "-"
    payload_preview = ""

    if IP in pkt:
        src, dst = pkt[IP].src, pkt[IP].dst
    elif IPv6 in pkt:
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    elif ARP in pkt:
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst

    if TCP in pkt:
        protocol = "TCP"
        src_port, dst_port = pkt[TCP].sport, pkt[TCP].dport
    elif UDP in pkt:
        protocol = "UDP"
        src_port, dst_port = pkt[UDP].sport, pkt[UDP].dport
    elif ICMP in pkt:
        protocol = "ICMP"
    elif ARP in pkt:
        protocol = "ARP"

    if Raw in pkt:
        raw = bytes(pkt[Raw].load[:64])
        payload_preview = binascii.hexlify(raw).decode("ascii")
        if len(pkt[Raw].load) > 64:
            payload_preview += "..."

    return {
        "time": timestamp, "source": str(src), "destination": str(dst),
        "protocol": protocol, "source_port": str(src_port),
        "destination_port": str(dst_port), "length": len(pkt),
        "payload": payload_preview or "(no raw payload)"
    }


def packet_callback(pkt):
    item = packet_summary(pkt)
    with lock:
        packets.appendleft(item)
        capture_state["count"] += 1
        capture_state["last_packet_time"] = item["time"]


def on_capture_error(exc):
    logging.exception("Packet capture failed", exc_info=exc)
    with lock:
        capture_state["error"] = f"{type(exc).__name__}: {exc}"
        capture_state["running"] = False


@app.route("/")
def index():
    try:
        interfaces = list_interfaces()
    except Exception as exc:
        interfaces = []
        logging.exception("Could not enumerate interfaces")
    return render_template("index.html", interfaces=interfaces)


@app.get("/api/interfaces")
def api_interfaces():
    try:
        return jsonify(interfaces=list_interfaces(), default=str(conf.iface))
    except Exception as exc:
        return jsonify(error=str(exc), interfaces=[]), 500


@app.get("/api/status")
def status():
    with lock:
        return jsonify({
            **capture_state,
            "packets": list(packets),
            "platform": platform.system()
        })


@app.post("/api/start")
def start_capture():
    global sniffer
    data = request.get_json(silent=True) or {}
    interface = data.get("interface")

    if not interface:
        return jsonify(ok=False, message="Select a network interface."), 400

    with lock:
        if capture_state["running"]:
            return jsonify(ok=False, message="Capture is already running."), 400
        packets.clear()
        capture_state.update(
            running=False, interface=interface, count=0,
            error=None, last_packet_time=None
        )

    try:
        # AsyncSniffer starts capture in a managed background thread and reports
        # startup errors to this request rather than silently losing them.
        sniffer = AsyncSniffer(
            iface=interface,
            prn=packet_callback,
            store=False,
            promisc=True
        )
        sniffer.start()
        with lock:
            capture_state["running"] = True
        logging.info("Capture started on interface %s", interface)
        return jsonify(ok=True, message=f"Capture started on {interface}.")
    except Exception as exc:
        logging.exception("Unable to start packet capture")
        with lock:
            capture_state["running"] = False
            capture_state["error"] = f"{type(exc).__name__}: {exc}"
        return jsonify(ok=False, message=f"Capture could not start: {type(exc).__name__}: {exc}"), 500


@app.post("/api/stop")
def stop_capture():
    global sniffer
    try:
        if sniffer and sniffer.running:
            sniffer.stop()
    except Exception as exc:
        logging.exception("Error stopping capture")
        with lock:
            capture_state["error"] = f"Stop error: {exc}"
    with lock:
        capture_state["running"] = False
    return jsonify(ok=True, message="Capture stopped.")


@app.post("/api/clear")
def clear_packets():
    with lock:
        packets.clear()
        capture_state["count"] = 0
        capture_state["last_packet_time"] = None
    return jsonify(ok=True, message="Packet list cleared.")


if __name__ == "__main__":
    # Local-only dashboard. Run this script elevated for packet capture.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
