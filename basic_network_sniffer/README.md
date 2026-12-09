# Basic Network Sniffer — Fixed Version

## What changed
- Uses Scapy `AsyncSniffer` rather than a custom `sniff()` thread.
- Displays capture startup errors in the dashboard.
- Logs capture errors in the terminal.
- Uses promiscuous capture mode.
- Shows discovered interfaces and capture status.
- Adds practical Windows/Linux setup notes.

## Windows setup
1. Install Npcap from https://npcap.com/ (enable WinPcap API-compatible mode if offered).
2. Open PowerShell as Administrator.
3. From this project folder:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python app.py
```

4. Open http://127.0.0.1:5000.
5. Select the active Wi-Fi/Ethernet interface, start capture, then open a website or run `ping 1.1.1.1`.

If using Windows, `get_if_list()` may show adapter IDs rather than friendly names. Try each likely active interface. Make sure Npcap service is installed/running.

## Kali Linux setup
```bash
sudo apt update
sudo apt install -y libpcap-dev
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
sudo .venv/bin/python app.py
```
Open http://127.0.0.1:5000. Select the active interface, commonly `eth0`, `wlan0`, or a VM adapter name. Confirm with `ip -br addr`.

## If no packets appear
- Ensure the selected interface is the one carrying traffic.
- Run the application elevated (Administrator/root).
- Generate traffic after starting capture: `ping 1.1.1.1` or open a website.
- In a VM, use the connected NAT/bridged adapter, not a disconnected host-only adapter.
- If the app displays a capture error, use the exact message shown in the dashboard or terminal to diagnose Npcap/libpcap/permissions.

## Notes
- HTTPS/TLS content is encrypted; only metadata and limited raw bytes are displayed.
- This tool captures traffic visible to the selected host interface. It does not automatically capture every device's unicast traffic on a switched network.
- Only capture traffic on networks/devices you are authorized to monitor.
## Screenshots

### Screenshot 1
![Screenshot 1](screenshots/screenshot1.png)

### Screenshot 2
![Screenshot 2](screenshots/screenshot2.png)
