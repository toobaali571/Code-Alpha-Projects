# Network Intrusion Detection System (NIDS) — Flask Dashboard

A small educational network IDS with a browser frontend. Scapy captures packets, Python applies simple threshold/signature-style heuristics, and Flask serves live alerts and traffic summaries.

## Detection rules included
- Possible TCP SYN scan / burst: 25 SYN-without-ACK packets from one source in 10 seconds.
- Possible TCP port scan: 12 distinct destination TCP ports from one source in 10 seconds.
- Possible UDP port scan: 12 distinct destination UDP ports from one source in 10 seconds.
- Possible ICMP flood: 30 ICMP packets from one source in 10 seconds.
- Traffic to flagged destination ports: 23, 2323, and 4444.

These are demonstration thresholds. They can generate false positives and should be tuned for the monitored network. An alert is an indicator, not proof of compromise.

## Response mechanism
The dashboard includes manual block/unblock actions. On Linux it uses `iptables`; on Windows it uses `netsh advfirewall`. Run with administrator/root privileges. The user must confirm a block action in the UI. The program does not automatically block detected sources.

## Requirements
- Python 3.10+
- Scapy
- Flask
- Npcap on Windows or libpcap on Linux
- Administrator/root privileges for packet capture and firewall changes
## Screenshots

### Screenshot 1
![Screenshot 1](screenshots/screenshot1.png)

### Screenshot 2
![Screenshot 2](screenshots/screenshot2.png)

## Windows setup
Install Npcap from https://npcap.com/, then open PowerShell as Administrator:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

Open http://127.0.0.1:5001.

## Kali Linux setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
sudo .venv/bin/python app.py
```

Open http://127.0.0.1:5001.

## Safe test idea
On an isolated lab network you control, generate a small number of connection attempts to different test ports on a lab host and observe whether the port-scan threshold is reached. Do not scan or monitor networks without permission.

## Limitations
- This is a basic educational IDS, not a production-grade Snort/Suricata deployment.
- Heuristics inspect packet metadata and TCP flags; they do not perform deep payload inspection.
- Encrypted HTTPS/TLS application data remains encrypted.
- Firewall commands depend on host firewall configuration and privileges.
- The in-memory dashboard retains only recent packet/alert records and does not persist logs.
