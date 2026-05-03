
sudo ../venv/bin/uvicorn main:app --reload --host 0.0.0.0 --port 8000
# NetSight — Network Traffic Monitor

A Wireshark-inspired network traffic monitoring platform built with
**FastAPI** + **Scapy** (backend) and plain **HTML/CSS/JS** (frontend).

---

## Directory Structure

```
netmon/
├── backend/
│   ├── main.py                  ← FastAPI app entry point
│   ├── requirements.txt         ← Python dependencies
│   ├── routes/
│   │   ├── __init__.py
│   │   └── capture.py           ← API endpoints (/start, /stop, /packets, /stats)
│   └── services/
│       ├── __init__.py
│       └── sniffer.py           ← Scapy sniffer logic + port mapping
├── frontend/
│   ├── index.html               ← Main UI
│   ├── style.css                ← Dark theme styles
│   └── app.js                   ← Fetch/poll logic, rendering, filters
└── dataset/
    └── sample_traffic.csv       ← Sample dataset for reference/testing
```

---

## Setup & Run

### 1. Install Python dependencies

```bash
cd backend
pip install -r requirements.txt
```

### 2. Start the backend (requires root for raw sockets)

```bash
sudo uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

> **Linux:** `sudo` is required because Scapy needs raw socket access.  
> **Windows:** Run your terminal as Administrator.

### 3. Open the frontend

Simply open `frontend/index.html` in your browser:

```bash
xdg-open frontend/index.html    # Linux
open frontend/index.html        # macOS
start frontend/index.html       # Windows
```

---

## API Endpoints

| Method | Path        | Description                        |
|--------|-------------|------------------------------------|
| POST   | `/start`    | Start packet capture               |
| POST   | `/stop`     | Stop packet capture                |
| GET    | `/packets`  | Return all captured packets (JSON) |
| GET    | `/stats`    | Return aggregate statistics        |

---

## Features

- **Live packet capture** using Scapy raw sockets (extra marks ✓)
- **Protocol detection** — TCP / UDP / ICMP
- **Service mapping** — 30+ port → service name mappings
- **Filter** by protocol, source IP, destination IP
- **Statistics** — totals, per-protocol counts, avg size, top service
- **Event log** — timestamped capture events
- **Wireshark-inspired UI** — dark terminal aesthetic, color-coded protocols