"""
NetSight — Capture API Routes
Endpoints: POST /start, POST /stop, GET /packets, GET /stats
"""

from fastapi import APIRouter, HTTPException
from services.sniffer import PacketSniffer

router = APIRouter()

# Single shared sniffer instance
sniffer = PacketSniffer()


@router.post("/start", summary="Start packet capture")
def start_capture():
    """Start sniffing network packets in a background thread."""
    if sniffer.running:
        raise HTTPException(status_code=409, detail="Capture already running")
    sniffer.start()
    return {"status": "started"}


@router.post("/stop", summary="Stop packet capture")
def stop_capture():
    """Stop the background sniffer thread."""
    if not sniffer.running:
        raise HTTPException(status_code=409, detail="Capture is not running")
    sniffer.stop()
    return {"status": "stopped", "packets_captured": len(sniffer.packets)}


@router.get("/packets", summary="Get all captured packets")
def get_packets():
    """Return the full list of captured packets as JSON."""
    return {
        "status": "capturing" if sniffer.running else "idle",
        "count": len(sniffer.packets),
        "packets": sniffer.packets,
    }


@router.get("/stats", summary="Get capture statistics")
def get_stats():
    """Return aggregate statistics from captured packets."""
    return sniffer.get_stats()