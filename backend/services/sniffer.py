"""
NetSight — Packet Sniffer Service
Uses Scapy to sniff live network traffic in a background thread.
Requires root/admin privileges for raw socket access.
"""

import threading
import datetime
from typing import List, Dict, Any

from scapy.all import sniff, IP, TCP, UDP, ICMP, conf

# Suppress Scapy verbose output
conf.verb = 0

# ── Port → Service name mapping ─────────────────────────────────────────────
PORT_SERVICES: Dict[int, str] = {
    20:   "FTP-Data",
    21:   "FTP",
    22:   "SSH",
    23:   "Telnet",
    25:   "SMTP",
    53:   "DNS",
    67:   "DHCP",
    68:   "DHCP",
    80:   "HTTP",
    110:  "POP3",
    123:  "NTP",
    143:  "IMAP",
    161:  "SNMP",
    194:  "IRC",
    443:  "HTTPS",
    445:  "SMB",
    465:  "SMTPS",
    514:  "Syslog",
    587:  "SMTP-TLS",
    636:  "LDAPS",
    993:  "IMAPS",
    995:  "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    6881: "BitTorrent",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    27017:"MongoDB",
}


def resolve_service(port: int) -> str:
    """Map a port number to a known service name."""
    return PORT_SERVICES.get(port, "—")


class PacketSniffer:
    """Thread-safe packet sniffer backed by Scapy."""

    def __init__(self):
        self.packets: List[Dict[str, Any]] = []
        self.running: bool = False
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._packet_count = 0

    # ── Lifecycle ────────────────────────────────────────────────────────────

    def start(self):
        """Start sniffing in a daemon background thread."""
        self.running = True
        self.packets = []
        self._packet_count = 0
        self._thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self._thread.start()

    def stop(self):
        """Signal the sniffer to stop."""
        self.running = False
        # Scapy's sniff() will exit once stop_filter returns True

    # ── Internal ─────────────────────────────────────────────────────────────

    def _stop_filter(self, pkt) -> bool:
        """Called by Scapy after each packet; returns True to stop sniffing."""
        return not self.running

    def _sniff_loop(self):
        """Run Scapy sniff in a blocking loop until self.running is False."""
        sniff(
            prn=self._process_packet,
            store=False,
            stop_filter=self._stop_filter,
            filter="ip",          # Only IP traffic
        )

    def _process_packet(self, pkt):
        """Parse a raw Scapy packet into a serialisable dict and store it."""
        if not pkt.haslayer(IP):
            return

        ip_layer = pkt[IP]

        # Time
        now = datetime.datetime.now()
        time_str = now.strftime("%H:%M:%S.%f")[:-3]  # HH:MM:SS.mmm

        # Protocol & ports
        protocol  = "OTHER"
        src_port  = None
        dst_port  = None
        info      = ""

        if pkt.haslayer(TCP):
            tcp = pkt[TCP]
            protocol = "TCP"
            src_port = tcp.sport
            dst_port = tcp.dport
            flags = str(tcp.flags)
            info  = f"Flags: {flags} Seq={tcp.seq} Ack={tcp.ack}"

        elif pkt.haslayer(UDP):
            udp = pkt[UDP]
            protocol = "UDP"
            src_port = udp.sport
            dst_port = udp.dport
            info = f"Len={udp.len}"

        elif pkt.haslayer(ICMP):
            icmp = pkt[ICMP]
            protocol = "ICMP"
            info = f"Type={icmp.type} Code={icmp.code}"

        # Service resolution (prefer destination port)
        service = resolve_service(dst_port) if dst_port else "—"
        if service == "—" and src_port:
            service = resolve_service(src_port)

        packet_record = {
            "id":       self._packet_count,
            "time":     time_str,
            "src_ip":   ip_layer.src,
            "dst_ip":   ip_layer.dst,
            "protocol": protocol,
            "src_port": src_port,
            "dst_port": dst_port,
            "service":  service,
            "size":     len(pkt),
            "info":     info,
        }

        with self._lock:
            self._packet_count += 1
            self.packets.append(packet_record)

    # ── Statistics ───────────────────────────────────────────────────────────

    def get_stats(self) -> Dict[str, Any]:
        """Compute aggregate statistics from captured packets."""
        with self._lock:
            pkts = list(self.packets)

        total = len(pkts)
        if total == 0:
            return {
                "total_packets":   0,
                "tcp_count":       0,
                "udp_count":       0,
                "icmp_count":      0,
                "other_count":     0,
                "avg_packet_size": 0,
                "top_services":    [],
                "top_src_ips":     [],
                "top_dst_ips":     [],
            }

        tcp_count  = sum(1 for p in pkts if p["protocol"] == "TCP")
        udp_count  = sum(1 for p in pkts if p["protocol"] == "UDP")
        icmp_count = sum(1 for p in pkts if p["protocol"] == "ICMP")
        other      = total - tcp_count - udp_count - icmp_count
        avg_size   = sum(p["size"] for p in pkts) // total

        # Top services
        svc_counts: Dict[str, int] = {}
        for p in pkts:
            s = p.get("service", "—")
            if s and s != "—":
                svc_counts[s] = svc_counts.get(s, 0) + 1
        top_services = sorted(svc_counts.items(), key=lambda x: -x[1])[:5]

        # Top source IPs
        src_counts: Dict[str, int] = {}
        for p in pkts:
            src_counts[p["src_ip"]] = src_counts.get(p["src_ip"], 0) + 1
        top_src = sorted(src_counts.items(), key=lambda x: -x[1])[:5]

        # Top destination IPs
        dst_counts: Dict[str, int] = {}
        for p in pkts:
            dst_counts[p["dst_ip"]] = dst_counts.get(p["dst_ip"], 0) + 1
        top_dst = sorted(dst_counts.items(), key=lambda x: -x[1])[:5]

        return {
            "total_packets":   total,
            "tcp_count":       tcp_count,
            "udp_count":       udp_count,
            "icmp_count":      icmp_count,
            "other_count":     other,
            "avg_packet_size": avg_size,
            "top_services":    [{"name": k, "count": v} for k, v in top_services],
            "top_src_ips":     [{"ip": k, "count": v} for k, v in top_src],
            "top_dst_ips":     [{"ip": k, "count": v} for k, v in top_dst],
        }