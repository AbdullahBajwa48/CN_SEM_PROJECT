/**
 * NetSight — Frontend Logic
 * Polls FastAPI backend for packet data and updates UI
 */

const API_BASE = "http://127.0.0.1:8000";

let allPackets    = [];
let filteredPkts  = [];
let pollInterval  = null;
let isCapturing   = false;
let selectedRow   = null;

/* =============================================
   CONTROL FUNCTIONS
   ============================================= */

async function startMonitoring() {
  try {
    const res = await fetch(`${API_BASE}/start`, { method: "POST" });
    if (!res.ok) throw new Error(await res.text());
    isCapturing = true;
    setStatus(true);
    document.getElementById("startBtn").disabled = true;
    document.getElementById("stopBtn").disabled  = false;
    addLog("Capture started.", "start");
    allPackets = [];
    filteredPkts = [];
    renderTable([]);
    updateStats([]);
    pollInterval = setInterval(fetchPackets, 1000);
  } catch (e) {
    addLog("Error starting capture: " + e.message, "warn");
  }
}

async function stopMonitoring() {
  try {
    clearInterval(pollInterval);
    pollInterval = null;
    const res = await fetch(`${API_BASE}/stop`, { method: "POST" });
    if (!res.ok) throw new Error(await res.text());
    isCapturing = false;
    setStatus(false);
    document.getElementById("startBtn").disabled = false;
    document.getElementById("stopBtn").disabled  = true;
    addLog(`Capture stopped. ${allPackets.length} packets recorded.`, "stop");
  } catch (e) {
    addLog("Error stopping capture: " + e.message, "warn");
  }
}

async function fetchPackets() {
  try {
    const res = await fetch(`${API_BASE}/packets`);
    if (!res.ok) return;
    const data = await res.json();
    if (data.packets.length !== allPackets.length) {
      allPackets = data.packets;
      applyFilter();
    }
  } catch (e) {
    addLog("Connection lost. Retrying...", "warn");
  }
}

function clearPackets() {
  allPackets   = [];
  filteredPkts = [];
  renderTable([]);
  updateStats([]);
  document.getElementById("packetCount").textContent   = "0 packets";
  document.getElementById("headerPacketCount").textContent = "0";
  addLog("Display cleared.", "info");
}

/* =============================================
   FILTER
   ============================================= */

function applyFilter() {
  const proto = document.getElementById("filterProto").value.toUpperCase();
  const src   = document.getElementById("filterSrc").value.trim();
  const dst   = document.getElementById("filterDst").value.trim();

  filteredPkts = allPackets.filter(p => {
    if (proto && p.protocol !== proto) return false;
    if (src   && !p.src_ip.includes(src)) return false;
    if (dst   && !p.dst_ip.includes(dst)) return false;
    return true;
  });

  renderTable(filteredPkts);
  updateStats(filteredPkts);
}

function resetFilter() {
  document.getElementById("filterProto").value = "";
  document.getElementById("filterSrc").value   = "";
  document.getElementById("filterDst").value   = "";
  filteredPkts = [...allPackets];
  renderTable(filteredPkts);
  updateStats(filteredPkts);
}

/* =============================================
   RENDER TABLE
   ============================================= */

function renderTable(packets) {
  const tbody = document.getElementById("packetBody");
  const count = packets.length;

  document.getElementById("packetCount").textContent = `${count} packet${count !== 1 ? "s" : ""}`;
  document.getElementById("headerPacketCount").textContent = count;

  if (count === 0) {
    tbody.innerHTML = `
      <tr class="empty-row">
        <td colspan="10">
          <div class="empty-state">
            <svg width="40" height="40" viewBox="0 0 40 40" fill="none">
              <circle cx="20" cy="20" r="18" stroke="var(--border)" stroke-width="1.5"/>
              <path d="M12 20h16M20 12v16" stroke="var(--text-dim)" stroke-width="1.5"/>
            </svg>
            <p>${isCapturing ? "Waiting for packets…" : "No packets captured. Press <strong>Start Capture</strong> to begin."}</p>
          </div>
        </td>
      </tr>`;
    return;
  }

  // Only render last 500 rows for performance
  const visible = packets.slice(-500);
  const rows = visible.map((p, i) => {
    const proto = (p.protocol || "OTHER").toUpperCase();
    const protoClass = proto === "TCP" ? "tcp" : proto === "UDP" ? "udp" : proto === "ICMP" ? "icmp" : "other";
    return `
      <tr class="proto-${protoClass.toLowerCase()}" onclick="selectRow(this, ${packets.length - visible.length + i})">
        <td class="col-no-val">${packets.length - visible.length + i + 1}</td>
        <td class="col-time-val">${escHtml(p.time || "--")}</td>
        <td title="${escHtml(p.src_ip)}">${escHtml(p.src_ip)}</td>
        <td title="${escHtml(p.dst_ip)}">${escHtml(p.dst_ip)}</td>
        <td><span class="proto-badge ${protoClass}">${proto}</span></td>
        <td>${p.src_port ?? "—"}</td>
        <td>${p.dst_port ?? "—"}</td>
        <td class="service-val">${escHtml(p.service || "—")}</td>
        <td class="size-val">${p.size ?? "—"}</td>
        <td class="info-val" title="${escHtml(p.info || "")}">${escHtml(p.info || "")}</td>
      </tr>`;
  }).join("");

  tbody.innerHTML = rows;

  // Auto-scroll to bottom
  const wrap = document.querySelector(".table-wrap");
  wrap.scrollTop = wrap.scrollHeight;
}

function selectRow(tr, idx) {
  if (selectedRow) selectedRow.classList.remove("selected");
  tr.classList.add("selected");
  selectedRow = tr;
}

/* =============================================
   STATISTICS
   ============================================= */

function updateStats(packets) {
  const total = packets.length;
  let tcp = 0, udp = 0, icmp = 0, totalSize = 0;
  const services = {};

  packets.forEach(p => {
    const proto = (p.protocol || "").toUpperCase();
    if (proto === "TCP")       tcp++;
    else if (proto === "UDP")  udp++;
    else if (proto === "ICMP") icmp++;

    totalSize += p.size || 0;

    if (p.service && p.service !== "—") {
      services[p.service] = (services[p.service] || 0) + 1;
    }
  });

  const avgSize = total > 0 ? Math.round(totalSize / total) : 0;
  let topService = "—";
  if (Object.keys(services).length > 0) {
    topService = Object.entries(services).sort((a, b) => b[1] - a[1])[0][0];
  }

  document.getElementById("statTotal").textContent    = total;
  document.getElementById("statTCP").textContent      = tcp;
  document.getElementById("statUDP").textContent      = udp;
  document.getElementById("statICMP").textContent     = icmp;
  document.getElementById("statAvgSize").textContent  = avgSize;
  document.getElementById("statTopService").textContent = topService;

  // Protocol distribution bar
  if (total > 0) {
    const tcpPct  = ((tcp  / total) * 100).toFixed(1);
    const udpPct  = ((udp  / total) * 100).toFixed(1);
    const icmpPct = ((icmp / total) * 100).toFixed(1);
    document.getElementById("tcpSeg").style.width  = tcpPct  + "%";
    document.getElementById("udpSeg").style.width  = udpPct  + "%";
    document.getElementById("icmpSeg").style.width = icmpPct + "%";
  } else {
    ["tcpSeg","udpSeg","icmpSeg"].forEach(id => {
      document.getElementById(id).style.width = "0%";
    });
  }
}

/* =============================================
   LOG
   ============================================= */

function addLog(msg, type = "info") {
  const body = document.getElementById("logBody");
  const now  = new Date();
  const ts   = now.toTimeString().slice(0, 8);
  const entry = document.createElement("div");
  entry.className = `log-entry ${type}`;
  entry.innerHTML = `<span class="log-ts">${ts}</span><span class="log-msg">${escHtml(msg)}</span>`;
  body.appendChild(entry);
  body.scrollTop = body.scrollHeight;
  // Keep log capped at 200 entries
  while (body.children.length > 200) body.removeChild(body.firstChild);
}

function clearLog() {
  document.getElementById("logBody").innerHTML = "";
  addLog("Log cleared.", "info");
}

/* =============================================
   STATUS
   ============================================= */

function setStatus(active) {
  const badge = document.getElementById("statusBadge");
  const text  = document.getElementById("statusText");
  if (active) {
    badge.classList.add("active");
    text.textContent = "CAPTURING";
  } else {
    badge.classList.remove("active");
    text.textContent = "IDLE";
  }
}

/* =============================================
   UTILITY
   ============================================= */

function escHtml(str) {
  if (!str) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}