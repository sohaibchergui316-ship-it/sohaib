# Dual-Layer DDoS Detector

A defensive traffic monitor with live packet capture, offline PCAP replay, and
a synthetic simulator. The simulator does not send or capture network traffic.

## Setup

Use Python 3.10 or newer:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Run

```powershell
# Safe synthetic demo
python ddos_detector.py simulate --scenario distributed

# Replay a capture file
python ddos_detector.py pcap capture.pcap

# Capture traffic on an interface (requires appropriate privileges)
python ddos_detector.py sniff --iface Ethernet
```

Open `index.html` directly for the in-browser synthetic simulator. To regenerate
the page and copy the detector into a separate folder:

```powershell
python ddos_detector.py web --out site
```

Use live capture only on networks you administer or are explicitly authorized
to monitor.
