/* SentinelLite Cinematic Terminal Operations Console Controller */

(() => {
  const MAX_PACKET_LOG = 200;

  const state = {
    packets: [],
    devices: [],
    externalNodes: [],
    alerts: [],
    expandedAlertIds: new Set(),
    alertTimelines: new Map(),
    newAlertIds: new Set(),
    highlightMode: "alerts",
    viewMode: "all",
    focusedDeviceIp: null,
    historyExpandedIds: new Set(),
    alertFilter: "open",
    soundEnabled: false,
    selectedNode: null,
    selectedApp: null,
    showAllDevices: false,
    socketPacketsReceived: 0,
    bootStarted: false,
    bootDone: false,
    liteMode: false,
    tweenTargets: { pps: 0, total: 0, rx: 0, alerts: 0, health: 100 },
    tweenDisplay: { pps: 0, total: 0, rx: 0, alerts: 0, health: 100 },
    stats: {
      pps: 0,
      bps: 0,
      total_packets: 0,
      protocols: {},
      open_alerts: 0,
      alerted_ips: [],
      uptime: 0,
      status: "connecting",
      error: null,
      iface: "--",
      local_ip: "",
      gateway_ip: "",
      history: [],
      detector_count: 5,
      npcap_loaded: true,
      top_talkers: [],
      app_activity: [],
      health: { score: 100, reasons: ["No active threats or anomalies detected"] },
      threat: { status: "SECURE", summary: "Initializing live packet inspection..." },
    },
  };

  // DOM refs
  const elBootOverlay = document.getElementById("boot-overlay");
  const elBootLines = document.getElementById("boot-lines");
  const elAlertFlash = document.getElementById("alert-flash");
  const elLiteBadge = document.getElementById("lite-badge");

  const elIface = document.getElementById("iface-name");
  const elStatusDot = document.getElementById("status-dot");
  const elStatusText = document.getElementById("status-text");
  const elThreatIntelLine = document.getElementById("threat-intel-line");
  const elPps = document.getElementById("stat-pps");
  const elTotal = document.getElementById("stat-total");
  const elSocketRx = document.getElementById("stat-socket-rx");
  const elOpenAlerts = document.getElementById("stat-alerts");
  const elDevicesStat = document.getElementById("stat-devices");
  const elUptime = document.getElementById("stat-uptime");
  const elHighlightToggle = document.getElementById("highlight-toggle-btn");
  const elSoundToggle = document.getElementById("sound-toggle");
  const elAdminBanner = document.getElementById("admin-banner");
  const elErrorBanner = document.getElementById("error-banner");
  const elErrorText = document.getElementById("error-text");

  const elThreatStatus = document.getElementById("threat-status");
  const elThreatSummary = document.getElementById("threat-summary");
  const elHealthCanvas = document.getElementById("health-gauge");
  const elHealthNum = document.getElementById("health-score-num");
  const elHealthReasons = document.getElementById("health-reasons");

  const elPacketLog = document.getElementById("packet-log");
  const elPacketTag = document.getElementById("packet-count-tag");
  const elPacketFilterBar = document.getElementById("packet-filter-bar");
  const elPacketFilterName = document.getElementById("packet-filter-name");
  const elPacketFilterBack = document.getElementById("packet-filter-back");
  const elDeviceSelectorList = document.getElementById("device-selector-list");
  const elSelectorCountTag = document.getElementById("selector-count-tag");
  const elViewAllBtn = document.getElementById("view-all-btn");
  const elViewSelectedBtn = document.getElementById("view-selected-btn");
  const elDeviceSummaryBar = document.getElementById("device-summary-bar");
  const elAppList = document.getElementById("app-list");
  const elAppsTag = document.getElementById("apps-count-tag");
  const elTopTalkers = document.getElementById("top-talkers");

  const elAlertFeed = document.getElementById("alert-feed");
  const elUnackedBadge = document.getElementById("unacked-badge");
  const elAckAllBtn = document.getElementById("ack-all-btn");
  const elStickyBanner = document.getElementById("sticky-critical-banner");
  const elStickyText = document.getElementById("sticky-critical-text");
  const elStickyAckAll = document.getElementById("sticky-ack-all");
  const elFilterOpen = document.getElementById("filter-open");
  const elFilterAll = document.getElementById("filter-all");

  // Modals
  const elHistoryBtn = document.getElementById("history-btn");
  const elHistoryModal = document.getElementById("history-modal");
  const elHistoryClose = document.getElementById("history-close-btn");
  const elHistSev = document.getElementById("hist-sev");
  const elHistType = document.getElementById("hist-type");
  const elHistStatus = document.getElementById("hist-status");
  const elHistSearch = document.getElementById("hist-search");
  const elHistAckAll = document.getElementById("hist-ack-all");
  const elHistoryWrap = document.getElementById("history-table-wrap");

  const elChartCanvas = document.getElementById("pps-chart");
  const elChartReadout = document.getElementById("chart-readout");
  const elProtoBars = document.getElementById("proto-bars");
  const elProtoTotalTag = document.getElementById("proto-total-tag");
  const elDeviceTbody = document.getElementById("device-tbody");
  const elDeviceCountTag = document.getElementById("device-count-tag");
  const elDeviceShowAll = document.getElementById("device-show-all");

  const elTooltip = document.getElementById("node-tooltip");
  const elResetZoomBtn = document.getElementById("reset-zoom-btn");
  const elInspector = document.getElementById("node-inspector");
  const elInspTitle = document.getElementById("insp-title");
  const elInspBody = document.getElementById("insp-body");
  const elInspClose = document.getElementById("insp-close");

  let audioCtx = null;

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatRate(bps) {
    const n = Number(bps || 0);
    if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB/s`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB/s`;
    return `${Math.round(n)} B/s`;
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const h = String(Math.floor(s / 3600)).padStart(2, "0");
    const m = String(Math.floor((s % 3600) / 60)).padStart(2, "0");
    const r = String(s % 60).padStart(2, "0");
    return `${h}:${m}:${r}`;
  }

  function playAlertBeep(severity) {
    if (!state.soundEnabled) return;
    if (severity !== "HIGH" && severity !== "CRITICAL") return;
    try {
      const Ctx = window.AudioContext || window.webkitAudioContext;
      if (!Ctx) return;
      if (!audioCtx) audioCtx = new Ctx();
      const osc = audioCtx.createOscillator();
      const gain = audioCtx.createGain();
      osc.type = "square";
      osc.frequency.value = severity === "CRITICAL" ? 880 : 660;
      gain.gain.setValueAtTime(0.06, audioCtx.currentTime);
      gain.gain.exponentialRampToValueAtTime(0.001, audioCtx.currentTime + 0.16);
      osc.connect(gain);
      gain.connect(audioCtx.destination);
      osc.start();
      osc.stop(audioCtx.currentTime + 0.16);
    } catch (_e) {
      // Ignore audio autoplay blocks
    }
  }

  function triggerAlertFlash() {
    elAlertFlash.classList.add("active");
    setTimeout(() => elAlertFlash.classList.remove("active"), 300);
  }

  // 1. Boot Sequence (~3 seconds using real interface & detector count)
  function runBootSequence(stats) {
    if (state.bootStarted) return;
    state.bootStarted = true;
    const iface = stats?.iface && stats.iface !== "--" ? stats.iface : "auto";
    const detCount = stats?.detector_count || 5;
    const npcapOk = stats?.npcap_loaded !== false ? "OK" : "MISSING";

    const lines = [
      `loading npcap driver... ${npcapOk}`,
      `interface ${iface} bound... OK`,
      `starting detectors [${detCount}/${detCount}]... OK`,
      `network armed`,
    ];

    let lineIdx = 0;
    let charIdx = 0;
    let currentText = "";

    const timer = setInterval(() => {
      if (lineIdx >= lines.length) {
        clearInterval(timer);
        setTimeout(() => {
          elBootOverlay.classList.add("fade-out");
          state.bootDone = true;
          setTimeout(() => elBootOverlay.classList.add("hidden"), 450);
        }, 450);
        return;
      }
      const targetLine = lines[lineIdx];
      charIdx += 2;
      if (charIdx >= targetLine.length) {
        currentText += targetLine + "\n";
        lineIdx += 1;
        charIdx = 0;
        elBootLines.textContent = currentText;
      } else {
        elBootLines.textContent = currentText + targetLine.slice(0, charIdx);
      }
    }, 42);
  }

  // Fallback so boot still runs if socket takes > 400ms
  setTimeout(() => {
    if (!state.bootStarted) runBootSequence(state.stats);
  }, 400);

  // 2. Faint Background Matrix Rain (20fps, <6% opacity, stops on hidden tab or LITE MODE)
  const bgRain = (() => {
    const canvas = document.getElementById("bg-rain");
    const ctx = canvas.getContext("2d");
    const chars = "01ABCDEF9876543210";
    let cols = 0;
    let drops = [];
    let w = 0;
    let h = 0;

    function resize() {
      w = window.innerWidth;
      h = window.innerHeight;
      canvas.width = w;
      canvas.height = h;
      cols = Math.floor(w / 18);
      drops = Array.from({ length: cols }, () => Math.floor(Math.random() * (h / 18)));
    }
    resize();
    window.addEventListener("resize", resize);

    const interval = setInterval(() => {
      if (document.hidden || state.liteMode) return;
      ctx.fillStyle = "rgba(0, 0, 0, 0.14)";
      ctx.fillRect(0, 0, w, h);
      ctx.fillStyle = "#00ff41";
      ctx.font = "12px Consolas, monospace";
      for (let i = 0; i < cols; i++) {
        const ch = chars[Math.floor(Math.random() * chars.length)];
        ctx.fillText(ch, i * 18, drops[i] * 18);
        if (drops[i] * 18 > h && Math.random() > 0.975) {
          drops[i] = 0;
        }
        drops[i] += 1;
      }
    }, 50); // 20fps cap

    return {
      disable() {
        clearInterval(interval);
        ctx.clearRect(0, 0, w, h);
        canvas.classList.add("hidden");
      },
    };
  })();

  // 3. Smooth Number Tweening Loop (paused when hidden)
  function tweenLoop() {
    if (!document.hidden) {
      const keys = ["pps", "total", "rx", "alerts", "health"];
      let changed = false;
      keys.forEach((k) => {
        const target = state.tweenTargets[k];
        const cur = state.tweenDisplay[k];
        if (Math.abs(target - cur) > 0.4) {
          state.tweenDisplay[k] = cur + (target - cur) * 0.25;
          changed = true;
        } else if (cur !== target) {
          state.tweenDisplay[k] = target;
          changed = true;
        }
      });
      if (changed) {
        elPps.textContent = Math.round(state.tweenDisplay.pps).toLocaleString();
        elTotal.textContent = Math.round(state.tweenDisplay.total).toLocaleString();
        elSocketRx.textContent = Math.round(state.tweenDisplay.rx).toLocaleString();
        elOpenAlerts.textContent = Math.round(state.tweenDisplay.alerts).toLocaleString();
        const hScore = Math.round(state.tweenDisplay.health);
        elHealthNum.textContent = String(hScore);
        drawHealthGauge(hScore);
      }
    }
    requestAnimationFrame(tweenLoop);
  }
  requestAnimationFrame(tweenLoop);

  function drawHealthGauge(score) {
    const ctx = elHealthCanvas.getContext("2d");
    const size = 44;
    ctx.clearRect(0, 0, size, size);
    const cx = 22;
    const cy = 22;
    const r = 17;

    ctx.strokeStyle = "#082910";
    ctx.lineWidth = 4;
    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    ctx.stroke();

    const color = score >= 80 ? "#00ff41" : (score >= 50 ? "#ffb000" : "#ff3b3b");
    elHealthNum.style.color = color;
    ctx.strokeStyle = color;
    ctx.lineWidth = 4;
    ctx.beginPath();
    ctx.arc(cx, cy, r, -Math.PI / 2, -Math.PI / 2 + (Math.PI * 2) * (score / 100));
    ctx.stroke();
  }

  // 4. Initialize Canvas Network Map
  const networkMap = new NetworkMap(document.getElementById("network-map"), {
    onSelectNode: (node) => {
      if (!node) closeInspector();
      else openInspectorForNode(node);
    },
    onHoverNode: (node, cx, cy) => {
      if (!node) {
        elTooltip.classList.add("hidden");
        return;
      }
      renderTooltip(node, cx, cy);
    },
    onLowFps: () => {
      state.liteMode = true;
      elLiteBadge.classList.remove("hidden");
      bgRain.disable();
    },
    onZoomChange: (isZoomed) => {
      elResetZoomBtn.classList.toggle("hidden", !isZoomed);
    },
  });

  elResetZoomBtn.addEventListener("click", () => {
    networkMap.resetZoom();
    closeInspector();
  });

  function renderTooltip(node, clientX, clientY) {
    const data = node.data || {};
    const wrapRect = document.querySelector(".map-canvas-wrap").getBoundingClientRect();
    const x = Math.min(wrapRect.width - 210, Math.max(8, clientX - wrapRect.left + 12));
    const y = Math.min(wrapRect.height - 120, Math.max(8, clientY - wrapRect.top + 12));
    elTooltip.style.left = `${x}px`;
    elTooltip.style.top = `${y}px`;

    if (node.kind === "external") {
      elTooltip.innerHTML = `
        <div style="color:#00ff41;font-weight:700;">${escapeHtml(data.domain || data.id)}</div>
        <div>IP: ${escapeHtml(data.ip || "-")}</div>
        <div>TRAFFIC: ${formatBytes(data.bytes || 0)} (${Number(data.packets || 0)} pkts)</div>
      `;
    } else {
      const fresh = state.devices.find((d) => d.ip === (data.ip || node.id)) || data;
      const protos = fresh.protocols || {};
      const mix = Object.entries(protos)
        .sort((a, b) => b[1] - a[1])
        .slice(0, 4)
        .map(([k, v]) => `${k}:${v}`)
        .join(" ");
      elTooltip.innerHTML = `
        <div style="color:#00ff41;font-weight:700;">${escapeHtml(fresh.ip)}</div>
        <div>VENDOR: ${escapeHtml(fresh.vendor || "Unknown")}</div>
        <div>HOST: ${escapeHtml(fresh.hostname || "-")}</div>
        <div>IN / OUT: ${formatBytes(fresh.bytes_in)} / ${formatBytes(fresh.bytes_out)}</div>
        <div>MIX: ${escapeHtml(mix || "-")}</div>
      `;
    }
    elTooltip.classList.remove("hidden");
  }

  function closeInspector() {
    state.selectedNode = null;
    networkMap.selectedNodeId = null;
    elInspector.classList.add("hidden");
  }
  elInspClose.addEventListener("click", closeInspector);

  function openInspectorForNode(node) {
    state.selectedNode = node;
    elInspector.classList.remove("hidden");
    renderInspector();
  }

  function renderInspector() {
    if (!state.selectedNode) return;
    const node = state.selectedNode;
    const data = node.data || {};
    const ip = data.ip || node.id;

    elInspTitle.textContent = node.kind === "external" ? `EXTERNAL // ${data.domain || ip}` : `NODE // ${ip}`;

    let html = "";
    if (node.kind === "external") {
      const ipsList = (data.ips || []).slice(0, 6);
      html += `
        <div>
          <div class="insp-section-title">NODE INFO</div>
          <div class="insp-kv"><span class="insp-k">IP</span><span class="insp-v">${escapeHtml(data.ip || "-")}</span></div>
          <div class="insp-kv"><span class="insp-k">MAC</span><span class="insp-v">-</span></div>
          <div class="insp-kv"><span class="insp-k">VENDOR</span><span class="insp-v">${escapeHtml(data.domain || "OTHER")}</span></div>
          <div class="insp-kv"><span class="insp-k">TOTAL TRAFFIC</span><span class="insp-v">${formatBytes(data.bytes || 0)}</span></div>
        </div>
        <div>
          <div class="insp-section-title">TOP DESTINATIONS</div>
          ${ipsList.length === 0
            ? `<div class="insp-k">No endpoints recorded.</div>`
            : ipsList.map((eip) => `<div class="insp-kv"><span class="insp-k">${escapeHtml(eip)}</span></div>`).join("")}
        </div>
      `;
    } else {
      const fresh = state.devices.find((d) => d.ip === ip) || data;
      const totalBytes = Number(fresh.bytes_in || 0) + Number(fresh.bytes_out || 0);
      html += `
        <div>
          <div class="insp-section-title">NODE INFO</div>
          <div class="insp-kv"><span class="insp-k">IP</span><span class="insp-v">${escapeHtml(fresh.ip)}</span></div>
          <div class="insp-kv"><span class="insp-k">MAC</span><span class="insp-v">${escapeHtml(fresh.mac || "-")}</span></div>
          <div class="insp-kv"><span class="insp-k">VENDOR</span><span class="insp-v">${escapeHtml(fresh.vendor || "Unknown")}</span></div>
          <div class="insp-kv"><span class="insp-k">STATUS</span><span class="insp-v">${fresh.is_idle ? "IDLE" : "ACTIVE"}</span></div>
          <div class="insp-kv"><span class="insp-k">TOTAL TRAFFIC</span><span class="insp-v">${formatBytes(totalBytes)}</span></div>
        </div>
      `;

      const dests = fresh.top_destinations || [];
      html += `<div><div class="insp-section-title">TOP DESTINATIONS</div>`;
      if (dests.length === 0) {
        html += `<div class="insp-k">No outbound destinations yet.</div>`;
      } else {
        dests.forEach((d) => {
          html += `<div class="insp-kv"><span class="insp-k">${escapeHtml(d.target)}</span><span class="insp-v">${formatBytes(d.bytes)}</span></div>`;
        });
      }
      html += `</div>`;
    }

    elInspBody.innerHTML = html;
  }

  function renderTopBar() {
    const s = state.stats;
    elIface.textContent = s.iface || "--";
    if (elThreatIntelLine && s.threat_intel) {
      const ti = s.threat_intel;
      const upd = (ti.last_updated || "--").split(" ").pop();
      elThreatIntelLine.textContent = `${ti.feeds_loaded}/${ti.total_feeds} FEEDS (${Number(ti.total_entries || 0).toLocaleString()}) @ ${upd}`;
    }
    state.tweenTargets.pps = Number(s.pps || 0);
    state.tweenTargets.total = Number(s.total_packets || 0);
    state.tweenTargets.rx = Number(state.socketPacketsReceived || 0);
    state.tweenTargets.alerts = Number(s.open_alerts || 0);
    elOpenAlerts.classList.toggle("alert-hot", (s.open_alerts || 0) > 0);
    if (elDevicesStat) {
      const disc = s.device_discovered ?? state.devices.length;
      const act = s.device_active ?? state.devices.filter((d) => !d.is_idle).length;
      elDevicesStat.textContent = `${disc} discovered, ${act} active`;
    }
    elUptime.textContent = formatUptime(s.uptime);

    elStatusDot.className = "status-dot";
    if (s.status === "running") {
      elStatusDot.classList.add("live");
      elStatusText.textContent = "LIVE";
    } else if (s.status === "error") {
      elStatusDot.classList.add("error");
      elStatusText.textContent = "ERROR";
    } else {
      elStatusText.textContent = (s.status || "INIT").toUpperCase();
    }

    if (elAdminBanner) {
      elAdminBanner.classList.toggle("hidden", s.is_admin !== false);
    }

    if (s.error) {
      elErrorBanner.classList.remove("hidden");
      elErrorText.textContent = s.error;
    } else if ((s.uptime || 0) >= 10 && (s.total_packets || 0) === 0) {
      const ifaces = (s.interfaces || [])
        .map((i) => `#${i.index} ${i.name} (${i.ip || "-"})`)
        .join(", ");
      elErrorBanner.classList.remove("hidden");
      elErrorText.textContent =
        `No packets captured. Check Npcap, Administrator rights, interface` +
        (ifaces ? ` | Available interfaces: ${ifaces}` : "");
    } else {
      elErrorBanner.classList.add("hidden");
    }

    // Threat Status & Health Score
    const threat = s.threat || { status: "SECURE", summary: "" };
    elThreatStatus.textContent = threat.status || "SECURE";
    elThreatStatus.className = "threat-level";
    if (threat.status === "UNDER ATTACK") elThreatStatus.classList.add("attack");
    else if (threat.status === "SUSPICIOUS") elThreatStatus.classList.add("suspicious");
    else elThreatStatus.classList.add("secure");
    elThreatSummary.textContent = threat.summary || "";

    const health = s.health || { score: 100, reasons: [] };
    state.tweenTargets.health = Number(health.score ?? 100);
    elHealthReasons.textContent = (health.reasons || []).join(" | ");
  }

  function truncateAddr(addr, maxLen = 17) {
    const s = String(addr || "");
    if (s.length <= maxLen) return s;
    return `${s.slice(0, maxLen - 2)}..`;
  }

  function createPacketRow(pkt) {
    const row = document.createElement("div");
    row.className = `pkt-row${pkt.alert ? " pkt-alert" : ""}`;
    const srcShort = truncateAddr(pkt.src, 17);
    const dstRaw = pkt.dns || pkt.dst;
    const dstShort = truncateAddr(dstRaw, 17);

    row.innerHTML = `
      <span class="pkt-time">${escapeHtml(pkt.t)}</span>
      <span class="pkt-proto proto-${escapeHtml(pkt.proto)}">${escapeHtml(pkt.proto)}</span>
      <span class="pkt-flow" title="${escapeHtml(pkt.src)}">${escapeHtml(srcShort)}</span>
      <span class="pkt-flow" title="${escapeHtml(dstRaw)}">${escapeHtml(dstShort)}</span>
      <span class="pkt-size">${Number(pkt.size || 0)}</span>
    `;
    return row;
  }

  function packetMatchesFocused(pkt) {
    if (state.viewMode !== "selected" || !state.focusedDeviceIp) return true;
    return pkt.src === state.focusedDeviceIp || pkt.dst === state.focusedDeviceIp;
  }

  function renderPacketLog() {
    if (!elPacketLog) return;
    elPacketLog.innerHTML = "";
    const filtered = state.packets.filter(packetMatchesFocused).slice(0, MAX_PACKET_LOG);
    const frag = document.createDocumentFragment();
    filtered.forEach((p) => frag.appendChild(createPacketRow(p)));
    elPacketLog.appendChild(frag);
    elPacketTag.textContent = state.viewMode === "selected"
      ? `${filtered.length} MATCHED`
      : `LAST ${filtered.length}`;
  }

  function prependPackets(newPackets) {
    if (!newPackets || newPackets.length === 0) return;
    state.socketPacketsReceived += newPackets.length;
    state.tweenTargets.rx = state.socketPacketsReceived;

    const frag = document.createDocumentFragment();
    for (let i = newPackets.length - 1; i >= 0; i--) {
      const p = newPackets[i];
      state.packets.unshift(p);
      if (packetMatchesFocused(p)) {
        frag.appendChild(createPacketRow(p));
      }
      networkMap.spawnPacket(p);
    }

    if (frag.childNodes.length > 0) {
      elPacketLog.insertBefore(frag, elPacketLog.firstChild);
    }
    while (state.packets.length > MAX_PACKET_LOG) state.packets.pop();
    while (elPacketLog.children.length > MAX_PACKET_LOG) elPacketLog.removeChild(elPacketLog.lastChild);
    elPacketTag.textContent = state.viewMode === "selected"
      ? `${elPacketLog.children.length} MATCHED`
      : `LAST ${elPacketLog.children.length}`;
  }

  function renderInitialPackets(packets) {
    state.packets = (packets || []).slice(0, MAX_PACKET_LOG);
    renderPacketLog();
  }

  function renderAppActivity() {
    const apps = state.stats.app_activity || [];
    elAppsTag.textContent = `${apps.length} APPS`;
    if (apps.length === 0) {
      elAppList.innerHTML = `<div class="empty-state">NO ACTIVE EXTERNAL APP SOCKETS.</div>`;
      return;
    }

    elAppList.innerHTML = apps
      .map((a) => {
        const active = state.selectedApp === a.name ? " active" : "";
        const flagged = a.flagged ? " flagged" : "";
        const flagTag = a.flagged ? `<span class="app-flag">${escapeHtml(a.flag_reason)}</span>` : "";
        return `
          <div class="app-row${active}${flagged}" data-app="${escapeHtml(a.name)}">
            <div class="app-top">
              <span class="app-name">${escapeHtml(a.name)}</span>
              ${flagTag}
              <span class="panel-tag">${a.connections} CONN</span>
            </div>
            <div class="app-sub">
              <span>${escapeHtml(a.top_domain)}</span>
              <span>${a.bytes > 0 ? formatBytes(a.bytes) : "-"}</span>
            </div>
          </div>
        `;
      })
      .join("");

    elAppList.querySelectorAll(".app-row[data-app]").forEach((row) => {
      row.addEventListener("click", () => {
        const name = row.dataset.app;
        if (state.selectedApp === name) {
          state.selectedApp = null;
          networkMap.setHighlightedIps([]);
        } else {
          state.selectedApp = name;
          const match = apps.find((x) => x.name === name);
          networkMap.setHighlightedIps(match ? match.remote_ips : []);
        }
        renderAppActivity();
      });
    });
  }

  function renderTopTalkers() {
    const talkers = state.stats.top_talkers || [];
    if (talkers.length === 0) {
      elTopTalkers.innerHTML = `<div class="empty-state">MEASURING 60S BANDWIDTH...</div>`;
      return;
    }
    const maxBytes = Math.max(1, ...talkers.map((t) => Number(t.bytes || 0)));
    elTopTalkers.innerHTML = talkers
      .map((t) => {
        const pct = Math.max(4, Math.round((t.bytes / maxBytes) * 100));
        return `
          <div class="talker-row">
            <div class="talker-head">
              <span>${escapeHtml(t.label)}</span>
              <span>${formatBytes(t.bytes)}</span>
            </div>
            <div class="talker-track">
              <div class="talker-fill" style="width:${pct}%;"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  async function fetchAlertTimeline(alert) {
    if (state.alertTimelines.has(alert.id)) return;
    try {
      const targetIp = alert.src || alert.dst;
      const before = alert.created_at || (Date.now() / 1000);
      const resp = await fetch(`/api/node/${encodeURIComponent(targetIp)}/timeline?before=${before}&window=30`);
      if (!resp.ok) return;
      const data = await resp.json();
      state.alertTimelines.set(alert.id, data.packets || []);
      renderAlerts();
    } catch (_e) {
      // Ignore transient errors
    }
  }

  function updateAlertChrome() {
    const unacked = state.alerts.filter((a) => !a.acknowledged && a.status !== "resolved");
    const count = unacked.length;
    document.title = count > 0
      ? `(${count}) SENTINELLITE // LIVE NETWORK CONSOLE`
      : "SENTINELLITE // LIVE NETWORK CONSOLE";

    if (count > 0) {
      elUnackedBadge.textContent = String(count);
      elUnackedBadge.classList.remove("hidden");
    } else {
      elUnackedBadge.classList.add("hidden");
    }

    const critUnacked = unacked.filter((a) => a.severity === "HIGH" || a.severity === "CRITICAL");
    if (critUnacked.length > 0) {
      const top = critUnacked[0];
      elStickyText.textContent = `[${top.severity}] ${top.type}: ${top.what_happened} (${top.src} -> ${top.dst})`;
      elStickyBanner.classList.remove("hidden");
    } else {
      elStickyBanner.classList.add("hidden");
    }
  }

  async function acknowledgeAlert(alertId) {
    try {
      const resp = await fetch(`/api/alerts/${alertId}/acknowledge`, { method: "POST" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.alert) {
        const idx = state.alerts.findIndex((x) => x.id === data.alert.id);
        if (idx >= 0) state.alerts[idx] = data.alert;
      }
      updateAlertChrome();
      renderAlerts();
      if (!elHistoryModal.classList.contains("hidden")) loadHistory();
    } catch (_e) {}
  }

  async function acknowledgeAllAlerts() {
    try {
      const resp = await fetch("/api/alerts/acknowledge_all", { method: "POST" });
      if (!resp.ok) return;
      state.alerts.forEach((a) => {
        a.acknowledged = 1;
        if (a.status === "open") a.status = "acknowledged";
      });
      updateAlertChrome();
      renderAlerts();
      if (!elHistoryModal.classList.contains("hidden")) loadHistory();
    } catch (_e) {}
  }

  async function saveAlertNote(alertId, notes) {
    try {
      const resp = await fetch(`/api/alerts/${alertId}/notes`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ notes }),
      });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.alert) {
        const idx = state.alerts.findIndex((x) => x.id === data.alert.id);
        if (idx >= 0) state.alerts[idx] = data.alert;
      }
    } catch (_e) {}
  }

  function renderAlerts() {
    updateAlertChrome();
    const filtered = state.alertFilter === "open"
      ? state.alerts.filter((a) => a.status !== "resolved")
      : state.alerts;

    if (filtered.length === 0) {
      elAlertFeed.innerHTML = `<div class="empty-state">NO ${state.alertFilter === "open" ? "OPEN " : ""}ALERTS. MONITORING LIVE TRAFFIC...</div>`;
      return;
    }

    const frag = document.createDocumentFragment();
    filtered.forEach((a) => {
      const expanded = state.expandedAlertIds.has(a.id);
      const isNew = state.newAlertIds.has(a.id);
      const isUnacked = !a.acknowledged && a.status !== "resolved";
      const card = document.createElement("div");
      card.className = `alert-card sev-${a.severity}${a.status === "resolved" ? " resolved" : ""}${isUnacked ? " unacked" : ""}${isNew ? " slide-in" : ""}`;
      card.dataset.alertId = String(a.id);

      const mitreHtml = a.mitre_id
        ? `<a class="mitre-tag" href="${escapeHtml(a.mitre_url)}" target="_blank" rel="noopener">${escapeHtml(a.mitre_id)} ${escapeHtml(a.mitre_name)}</a>`
        : "";

      let detailsHtml = "";
      if (expanded) {
        const tl = state.alertTimelines.get(a.id);
        const tlHtml = tl === undefined
          ? `<div class="insp-k">Loading 30s pre-alert packet timeline...</div>`
          : (tl.length === 0
            ? `<div class="insp-k">No packets recorded in the 30s prior.</div>`
            : tl.slice(-12).map((p) => `<div>${escapeHtml(p.t)} ${escapeHtml(p.proto)} ${escapeHtml(p.src)} -> ${escapeHtml(p.dst)} (${p.size}B)</div>`).join(""));

        const pcapBtn = a.pcap_file
          ? `<a class="btn-mini" href="/api/evidence/${a.id}.pcap">DOWNLOAD PCAP</a>`
          : "";

        detailsHtml = `
          <div class="alert-details">
            <div>
              <div class="alert-block-label">WHAT HAPPENED</div>
              <div class="alert-block-text">${escapeHtml(a.what_happened)}</div>
            </div>
            <div>
              <div class="alert-block-label">WHY IT MATTERS</div>
              <div class="alert-block-text">${escapeHtml(a.why_it_matters)}</div>
            </div>
            <div>
              <div class="alert-block-label">WHAT TO DO NOW</div>
              <div class="alert-block-text">${escapeHtml(a.recommended_action)}</div>
            </div>
            <div>
              <div class="alert-block-label">TECHNICAL DETAILS</div>
              <div class="alert-block-text">${escapeHtml(a.details)}</div>
            </div>
            <div>
              <div class="alert-block-label">30S PRE-ALERT TIMELINE</div>
              <div class="alert-timeline">${tlHtml}</div>
            </div>
            <div>
              <div class="alert-block-label">ANALYST NOTES</div>
              <textarea class="alert-notes-input" data-id="${a.id}" placeholder="Add note...">${escapeHtml(a.notes || "")}</textarea>
            </div>
            <div class="alert-actions" style="gap:4px;flex-wrap:wrap;">
              <button class="btn-mini save-note-btn" data-id="${a.id}" type="button">SAVE NOTE</button>
              ${pcapBtn}
              ${isUnacked ? `<button class="btn-mini ack-btn" data-id="${a.id}" type="button">ACKNOWLEDGE</button>` : ""}
              ${a.status !== "resolved"
                ? `<button class="btn-mini resolve-btn" data-id="${a.id}" type="button">MARK RESOLVED</button>`
                : `<span class="panel-tag">RESOLVED</span>`
              }
            </div>
          </div>
        `;
      }

      card.innerHTML = `
        <div class="alert-top">
          ${isUnacked ? `<span class="unacked-dot"></span>` : ""}
          <span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span>
          <span class="alert-type">${escapeHtml(a.type)}</span>
          <span class="alert-time">${escapeHtml((a.time || "").split(" ").pop())}</span>
        </div>
        <div class="alert-flow">${escapeHtml(a.src)} -> ${escapeHtml(a.dst)}</div>
        ${mitreHtml}
        ${detailsHtml}
      `;

      if (isNew) {
        state.newAlertIds.delete(a.id);
        const titleEl = card.querySelector(".alert-type");
        const full = a.type;
        let step = 0;
        const tw = setInterval(() => {
          step += 2;
          if (step >= full.length) {
            titleEl.textContent = full;
            clearInterval(tw);
          } else {
            titleEl.textContent = full.slice(0, step) + "_";
          }
        }, 25);
      }

      card.addEventListener("click", (ev) => {
        if (ev.target.closest("a") || ev.target.closest("textarea")) {
          ev.stopPropagation();
          return;
        }
        const ackBtn = ev.target.closest(".ack-btn");
        if (ackBtn) {
          ev.stopPropagation();
          acknowledgeAlert(Number(ackBtn.dataset.id));
          return;
        }
        const resBtn = ev.target.closest(".resolve-btn");
        if (resBtn) {
          ev.stopPropagation();
          resolveAlert(Number(resBtn.dataset.id));
          return;
        }
        const noteBtn = ev.target.closest(".save-note-btn");
        if (noteBtn) {
          ev.stopPropagation();
          const ta = card.querySelector(`.alert-notes-input[data-id="${noteBtn.dataset.id}"]`);
          saveAlertNote(Number(noteBtn.dataset.id), ta ? ta.value : "");
          noteBtn.textContent = "SAVED";
          setTimeout(() => { noteBtn.textContent = "SAVE NOTE"; }, 1200);
          return;
        }
        if (state.expandedAlertIds.has(a.id)) {
          state.expandedAlertIds.delete(a.id);
        } else {
          state.expandedAlertIds.add(a.id);
          networkMap.focusNodeByIp(a.src || a.dst);
          fetchAlertTimeline(a);
        }
        renderAlerts();
      });

      frag.appendChild(card);
    });

    elAlertFeed.innerHTML = "";
    elAlertFeed.appendChild(frag);
  }

  async function resolveAlert(alertId) {
    try {
      const resp = await fetch(`/api/alerts/${alertId}/resolve`, { method: "POST" });
      if (!resp.ok) return;
      const data = await resp.json();
      if (data.alert) {
        const idx = state.alerts.findIndex((x) => x.id === data.alert.id);
        if (idx >= 0) state.alerts[idx] = data.alert;
      }
      if (typeof data.open_alerts === "number") {
        state.stats.open_alerts = data.open_alerts;
        renderTopBar();
      }
      renderAlerts();
    } catch (_e) {
      // Ignore transient network errors
    }
  }

  function renderProtocols() {
    const protos = state.stats.protocols || {};
    const order = ["HTTPS", "HTTP", "DNS", "TCP", "UDP", "ARP", "ICMP"];
    const total = Object.values(protos).reduce((acc, v) => acc + Number(v || 0), 0);
    elProtoTotalTag.textContent = `${total.toLocaleString()} PKTS`;

    const colorMap = {
      HTTPS: "#0a8f2a",
      HTTP: "#ffb000",
      DNS: "#22ffaa",
      ARP: "#ffffff",
      ICMP: "#ffe600",
      TCP: "#00ff41",
      UDP: "#00ff41",
    };

    elProtoBars.innerHTML = order
      .map((name) => {
        const cnt = Number(protos[name] || 0);
        const pct = total > 0 ? Math.round((cnt / total) * 100) : 0;
        const fill = colorMap[name] || "#00ff41";
        return `
          <div class="proto-bar-row">
            <span style="color:${fill};font-weight:700;">${name}</span>
            <div class="proto-track">
              <div class="proto-fill" style="width:${pct}%;background:${fill};"></div>
            </div>
            <span class="align-right">${cnt.toLocaleString()}</span>
          </div>
        `;
      })
      .join("");
  }

  function selectDevice(ip) {
    if (!ip) return;
    state.focusedDeviceIp = ip;
    state.viewMode = "selected";
    if (elViewAllBtn) elViewAllBtn.classList.remove("active");
    if (elViewSelectedBtn) elViewSelectedBtn.classList.add("active");

    const dev = state.devices.find((d) => d.ip === ip);
    const label = dev ? (dev.display_name || dev.hostname || dev.ip) : ip;
    if (elPacketFilterBar && elPacketFilterName) {
      elPacketFilterName.textContent = `${label} (${ip})`;
      elPacketFilterBar.classList.remove("hidden");
    }

    networkMap.setViewMode("selected", ip);
    renderPacketLog();
    renderDeviceSummaryBar();
    renderDeviceSelector();
    renderDeviceTable();
  }

  function clearDeviceSelection() {
    state.viewMode = "all";
    if (elViewAllBtn) elViewAllBtn.classList.add("active");
    if (elViewSelectedBtn) elViewSelectedBtn.classList.remove("active");
    if (elPacketFilterBar) elPacketFilterBar.classList.add("hidden");
    if (elDeviceSummaryBar) elDeviceSummaryBar.classList.add("hidden");

    networkMap.setViewMode("all", null);
    renderPacketLog();
    renderDeviceSelector();
    renderDeviceTable();
  }

  function renderDeviceSummaryBar() {
    if (!elDeviceSummaryBar) return;
    if (state.viewMode !== "selected" || !state.focusedDeviceIp) {
      elDeviceSummaryBar.classList.add("hidden");
      return;
    }
    const ip = state.focusedDeviceIp;
    const dev = state.devices.find((d) => d.ip === ip);
    if (!dev) {
      elDeviceSummaryBar.classList.add("hidden");
      return;
    }

    const devAlerts = (state.alerts || []).filter(
      (a) => a.status !== "resolved" && (a.src === ip || (a.dst || "").includes(ip))
    );
    const mitres = Array.from(new Set(devAlerts.map((a) => a.mitre_id).filter(Boolean))).join(", ");

    elDeviceSummaryBar.classList.remove("hidden");
    elDeviceSummaryBar.innerHTML = `
      <div class="dsb-group">
        <span class="dsb-item"><strong>${escapeHtml(dev.display_name || dev.ip)}</strong> (${escapeHtml(dev.ip)})</span>
        <span class="dsb-item">IN/OUT: <strong>${formatBytes(dev.bytes_in)} / ${formatBytes(dev.bytes_out)}</strong></span>
        <span class="dsb-item">TOP 5: <strong>${escapeHtml(topDests)}</strong></span>
        <span class="dsb-item">PROTOS: <strong>${escapeHtml(protoMix)}</strong></span>
        <span class="dsb-item">OPEN ALERTS: <strong style="color:${devAlerts.length ? "#ff3b3b" : "#00ff41"};">${devAlerts.length}</strong>${mitres ? ` (${escapeHtml(mitres)})` : ""}</span>
      </div>
    `;
  }

  function renderDeviceSelector() {
    if (!elDeviceSelectorList) return;
    const devs = state.devices || [];
    const alerted = new Set(state.stats.alerted_ips || []);
    elSelectorCountTag.textContent = `${devs.length} DEVICES`;

    if (devs.length === 0) {
      elDeviceSelectorList.innerHTML = `<div class="empty-state">DISCOVERING LAN DEVICES...</div>`;
      return;
    }

    elDeviceSelectorList.innerHTML = devs
      .map((d) => {
        const isSelected = state.viewMode === "selected" && state.focusedDeviceIp === d.ip;
        const isAlert = alerted.has(d.ip);
        let badge = `<span class="tag-badge">ACTIVE</span>`;
        if (isAlert) badge = `<span class="tag-badge alert">ALERT</span>`;
        else if (d.is_gateway) badge = `<span class="tag-badge gw">ROUTER</span>`;
        else if (d.is_local) badge = `<span class="tag-badge">THIS PC</span>`;
        else if (d.is_idle) badge = `<span class="tag-badge idle">IDLE</span>`;

        const name = d.is_gateway
          ? (d.hostname || "ROUTER / GATEWAY")
          : (d.is_local
            ? "THIS PC (you)"
            : (d.hostname || (d.vendor && d.vendor !== "Unknown" ? d.vendor : d.ip)));
        const rateStr = `${formatRate(d.rate_in_bps)} / ${formatRate(d.rate_out_bps)}`;

        return `
          <div class="dev-sel-row${isSelected ? " selected" : ""}${d.is_idle ? " idle" : ""}" data-ip="${escapeHtml(d.ip)}">
            <div class="dev-sel-top">
              <span class="dev-sel-name" title="${escapeHtml(name)}">${escapeHtml(name)}</span>
              ${badge}
            </div>
            <div class="dev-sel-meta">
              <span>${escapeHtml(d.ip)} // ${escapeHtml(d.mac)}</span>
              <span>${escapeHtml(d.vendor)}</span>
            </div>
            <div class="dev-sel-actions">
              <span style="font-size:8px;color:#b7ffc8;">RATE: ${escapeHtml(rateStr)}</span>
            </div>
          </div>
        `;
      })
      .join("");

    elDeviceSelectorList.querySelectorAll(".dev-sel-row[data-ip]").forEach((row) => {
      row.addEventListener("click", () => selectDevice(row.dataset.ip));
    });
  }

  function renderDeviceTable() {
    const alerted = new Set(state.stats.alerted_ips || []);
    const allDevs = state.devices;
    const visibleDevs = state.showAllDevices ? allDevs : allDevs.slice(0, 12);
    elDeviceCountTag.textContent = state.showAllDevices
      ? `${allDevs.length} NODES`
      : `${visibleDevs.length} / ${allDevs.length} NODES`;

    if (allDevs.length === 0) {
      elDeviceTbody.innerHTML = `<tr><td colspan="8" style="color:#5fb878;">Waiting for ARP or private IPv4 traffic...</td></tr>`;
      return;
    }

    elDeviceTbody.innerHTML = visibleDevs
      .map((d) => {
        const isAlert = alerted.has(d.ip);
        let badge = `<span class="tag-badge">ACTIVE</span>`;
        if (isAlert) badge = `<span class="tag-badge alert">ALERT</span>`;
        else if (d.is_gateway) badge = `<span class="tag-badge gw">ROUTER</span>`;
        else if (d.is_local) badge = `<span class="tag-badge">THIS PC</span>`;
        else if (d.is_idle) badge = `<span class="tag-badge idle">IDLE</span>`;

        return `
          <tr data-ip="${escapeHtml(d.ip)}" class="${d.is_idle ? "row-idle" : ""}">
            <td>${escapeHtml(d.ip)}</td>
            <td>${escapeHtml(d.mac)}</td>
            <td>${escapeHtml(d.vendor)}</td>
            <td>${escapeHtml(d.hostname || "-")}</td>
            <td>${escapeHtml(d.first_seen_str)}</td>
            <td>${escapeHtml(d.last_seen_str)}</td>
            <td>${formatBytes(d.bytes_in)} / ${formatBytes(d.bytes_out)}</td>
            <td>${badge}</td>
          </tr>
        `;
      })
      .join("");

    elDeviceTbody.querySelectorAll("tr[data-ip]").forEach((tr) => {
      tr.addEventListener("click", () => {
        const ip = tr.dataset.ip;
        selectDevice(ip);
        const node = networkMap.nodes.get(ip);
        if (node) {
          networkMap.selectedNodeId = node.id;
          openInspectorForNode(node);
        }
      });
    });
  }

  function drawPpsChart() {
    const canvas = elChartCanvas;
    const rect = canvas.parentElement.getBoundingClientRect();
    const w = Math.max(180, Math.floor(rect.width - 8));
    const h = Math.max(70, Math.floor(rect.height - 8));
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    canvas.width = w * dpr;
    canvas.height = h * dpr;
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;

    const ctx = canvas.getContext("2d");
    ctx.save();
    ctx.scale(dpr, dpr);

    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, w, h);

    const history = state.stats.history || [];
    const maxVal = Math.max(10, ...history.map((pt) => Number(pt.pps || 0)));

    ctx.strokeStyle = "#07260d";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const gy = Math.floor((h / 4) * i) + 0.5;
      ctx.beginPath();
      ctx.moveTo(0, gy);
      ctx.lineTo(w, gy);
      ctx.stroke();
    }

    ctx.fillStyle = "#5fb878";
    ctx.font = "9px 'JetBrains Mono', Consolas, monospace";
    ctx.fillText(`${maxVal} PPS`, 4, 10);

    if (history.length >= 2) {
      const padTop = 14;
      const padBottom = 5;
      const plotH = Math.max(20, h - padTop - padBottom);
      const count = history.length;

      ctx.strokeStyle = "#00ff41";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      history.forEach((pt, idx) => {
        const x = (idx / (count - 1)) * (w - 4) + 2;
        const y = padTop + plotH - (Number(pt.pps || 0) / maxVal) * plotH;
        if (idx === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.stroke();
    }

    ctx.restore();

    const kbps = ((Number(state.stats.bps || 0)) / 1024).toFixed(1);
    elChartReadout.textContent = `${state.stats.pps || 0} PPS // ${kbps} KB/S`;
  }

  async function refreshDevices() {
    try {
      const resp = await fetch("/api/devices");
      if (!resp.ok) return;
      const data = await resp.json();
      state.devices = data.devices || [];
      state.externalNodes = data.external_nodes || [];
      networkMap.setState({
        devices: state.devices,
        externalNodes: state.externalNodes,
        gatewayIp: state.stats.gateway_ip,
        localIp: state.stats.local_ip,
        alertedIps: state.stats.alerted_ips,
      });
      renderDeviceSelector();
      renderDeviceTable();
      renderDeviceSummaryBar();
      renderInspector();
    } catch (_e) {
      // Ignore transient polling failures
    }
  }

  async function loadHistory() {
    const params = new URLSearchParams();
    if (elHistSev.value) params.set("severity", elHistSev.value);
    if (elHistType.value) params.set("type", elHistType.value);
    if (elHistStatus.value) params.set("status", elHistStatus.value);
    if (elHistSearch.value.trim()) params.set("search", elHistSearch.value.trim());
    params.set("limit", "500");

    try {
      const resp = await fetch(`/api/alerts?${params.toString()}`);
      if (!resp.ok) return;
      const data = await resp.json();
      renderHistoryTable(data.alerts || []);
    } catch (_e) {}
  }

  function renderHistoryTable(rows) {
    if (rows.length === 0) {
      elHistoryWrap.innerHTML = `<div class="empty-state">NO MATCHING ALERTS IN HISTORY.</div>`;
      return;
    }

    let html = `<table class="device-table"><thead><tr>
      <th>TIME</th><th>SEVERITY</th><th>TYPE</th><th>MITRE</th><th>SOURCE</th><th>DESTINATION</th><th>STATUS</th>
    </tr></thead><tbody>`;

    rows.forEach((a) => {
      const exp = state.historyExpandedIds.has(a.id);
      const mitre = a.mitre_id ? `<a class="mitre-tag" href="${escapeHtml(a.mitre_url)}" target="_blank">${escapeHtml(a.mitre_id)}</a>` : "-";
      html += `
        <tr class="hist-row" data-id="${a.id}">
          <td>${escapeHtml(a.time)}</td>
          <td><span class="sev-badge sev-${escapeHtml(a.severity)}">${escapeHtml(a.severity)}</span></td>
          <td>${escapeHtml(a.type)}</td>
          <td>${mitre}</td>
          <td>${escapeHtml(a.src)}</td>
          <td>${escapeHtml(a.dst)}</td>
          <td>${escapeHtml(a.status.toUpperCase())}</td>
        </tr>
      `;
      if (exp) {
        html += `
          <tr><td colspan="7" class="hist-row-details">
            <div><strong>WHAT HAPPENED:</strong> ${escapeHtml(a.what_happened)}</div>
            <div style="margin-top:3px;"><strong>WHY IT MATTERS:</strong> ${escapeHtml(a.why_it_matters)}</div>
            <div style="margin-top:3px;"><strong>WHAT TO DO:</strong> ${escapeHtml(a.recommended_action)}</div>
            <div style="margin-top:3px;"><strong>NOTES:</strong> ${escapeHtml(a.notes || "-")}</div>
            ${a.pcap_file ? `<div style="margin-top:6px;"><a class="btn-mini" href="/api/evidence/${a.id}.pcap">DOWNLOAD PCAP</a></div>` : ""}
          </td></tr>
        `;
      }
    });

    html += `</tbody></table>`;
    elHistoryWrap.innerHTML = html;

    elHistoryWrap.querySelectorAll("tr.hist-row").forEach((tr) => {
      tr.addEventListener("click", (ev) => {
        if (ev.target.closest("a")) return;
        const id = Number(tr.dataset.id);
        if (state.historyExpandedIds.has(id)) state.historyExpandedIds.delete(id);
        else state.historyExpandedIds.add(id);
        renderHistoryTable(rows);
      });
    });
  }

  // UI Event Bindings
  elAckAllBtn.addEventListener("click", acknowledgeAllAlerts);
  elStickyAckAll.addEventListener("click", acknowledgeAllAlerts);

  if (elPacketFilterBack) {
    elPacketFilterBack.addEventListener("click", clearDeviceSelection);
  }
  if (elViewAllBtn) {
    elViewAllBtn.addEventListener("click", clearDeviceSelection);
  }
  if (elViewSelectedBtn) {
    elViewSelectedBtn.addEventListener("click", () => {
      const targetIp = state.focusedDeviceIp || state.stats.local_ip || (state.devices[0] && state.devices[0].ip);
      if (targetIp) selectDevice(targetIp);
    });
  }

  if (elHighlightToggle) {
    elHighlightToggle.addEventListener("click", () => {
      state.highlightMode = state.highlightMode === "alerts" ? "all" : "alerts";
      elHighlightToggle.textContent = state.highlightMode === "all" ? "HIGHLIGHT: ALL" : "HIGHLIGHT: ALERTS ONLY";
      elHighlightToggle.classList.toggle("active", state.highlightMode === "alerts");
      networkMap.setHighlightMode(state.highlightMode);
    });
  }

  elHistoryBtn.addEventListener("click", () => {
    elHistoryModal.classList.remove("hidden");
    loadHistory();
  });
  elHistoryClose.addEventListener("click", () => elHistoryModal.classList.add("hidden"));
  elHistAckAll.addEventListener("click", acknowledgeAllAlerts);
  [elHistSev, elHistType, elHistStatus].forEach((el) => el.addEventListener("change", loadHistory));
  elHistSearch.addEventListener("input", loadHistory);

  elSoundToggle.addEventListener("click", () => {
    state.soundEnabled = !state.soundEnabled;
    elSoundToggle.textContent = state.soundEnabled ? "SOUND: ON" : "SOUND: OFF";
    elSoundToggle.classList.toggle("active", state.soundEnabled);
  });

  elFilterOpen.addEventListener("click", () => {
    state.alertFilter = "open";
    elFilterOpen.classList.add("active");
    elFilterAll.classList.remove("active");
    renderAlerts();
  });

  elFilterAll.addEventListener("click", () => {
    state.alertFilter = "all";
    elFilterAll.classList.add("active");
    elFilterOpen.classList.remove("active");
    renderAlerts();
  });

  if (elDeviceShowAll) {
    elDeviceShowAll.addEventListener("click", () => {
      state.showAllDevices = !state.showAllDevices;
      elDeviceShowAll.classList.toggle("active", state.showAllDevices);
      elDeviceShowAll.textContent = state.showAllDevices ? "TOP 12" : "SHOW ALL";
      renderDeviceTable();
    });
  }

  window.addEventListener("resize", drawPpsChart);

  // SocketIO connection
  const socket = io({ transports: ["websocket", "polling"] });

  socket.on("init_state", (payload) => {
    state.stats = payload.stats || state.stats;
    state.devices = payload.devices || [];
    state.externalNodes = payload.external_nodes || [];
    state.alerts = payload.alerts || [];

    runBootSequence(state.stats);

    networkMap.setState({
      devices: state.devices,
      externalNodes: state.externalNodes,
      gatewayIp: state.stats.gateway_ip,
      localIp: state.stats.local_ip,
      alertedIps: state.stats.alerted_ips,
    });

    renderTopBar();
    renderInitialPackets(payload.packets || []);
    renderAlerts();
    renderAppActivity();
    renderTopTalkers();
    renderProtocols();
    renderDeviceSelector();
    renderDeviceTable();
    renderDeviceSummaryBar();
    drawPpsChart();
  });

  socket.on("packet_batch", (payload) => {
    if (payload && Array.isArray(payload.packets)) {
      prependPackets(payload.packets);
    }
  });

  socket.on("stats_update", (stats) => {
    state.stats = stats;
    renderTopBar();
    renderAppActivity();
    renderTopTalkers();
    renderProtocols();
    drawPpsChart();
    refreshDevices();
  });

  socket.on("new_device", (device) => {
    if (!device) return;
    const idx = state.devices.findIndex((d) => d.ip === device.ip);
    if (idx >= 0) state.devices[idx] = device;
    else state.devices.push(device);
    networkMap.markNewDevice(device);
    networkMap.setState({
      devices: state.devices,
      externalNodes: state.externalNodes,
      gatewayIp: state.stats.gateway_ip,
      localIp: state.stats.local_ip,
      alertedIps: state.stats.alerted_ips,
    });
    renderDeviceSelector();
    renderDeviceTable();
    renderDeviceSummaryBar();
  });

  socket.on("new_alert", (alert) => {
    if (!alert) return;
    state.alerts.unshift(alert);
    state.newAlertIds.add(alert.id);
    state.stats.open_alerts = (state.stats.open_alerts || 0) + 1;

    const alertedSet = new Set(state.stats.alerted_ips || []);
    if (alert.src) alertedSet.add(alert.src);
    if (alert.dst) alertedSet.add(alert.dst);
    state.stats.alerted_ips = Array.from(alertedSet);

    networkMap.setState({ alertedIps: state.stats.alerted_ips });
    if (alert.severity === "HIGH" || alert.severity === "CRITICAL") {
      networkMap.triggerTargetLock(alert.src || alert.dst);
    }

    triggerAlertFlash();
    playAlertBeep(alert.severity);
    renderTopBar();
    renderAlerts();
    renderDeviceTable();
    renderInspector();
  });

  socket.on("alert_resolved", (updated) => {
    if (!updated) return;
    const idx = state.alerts.findIndex((a) => a.id === updated.id);
    if (idx >= 0) state.alerts[idx] = updated;
    renderAlerts();
    renderInspector();
  });

  socket.on("alert_updated", (updated) => {
    if (!updated) return;
    const idx = state.alerts.findIndex((a) => a.id === updated.id);
    if (idx >= 0) state.alerts[idx] = updated;
    renderAlerts();
  });

  socket.on("alerts_acknowledged_all", () => {
    state.alerts.forEach((a) => {
      a.acknowledged = 1;
      if (a.status === "open") a.status = "acknowledged";
    });
    renderAlerts();
  });

  socket.on("sniffer_status", (info) => {
    if (!info) return;
    state.stats.status = info.status || state.stats.status;
    state.stats.error = info.error || state.stats.error;
    renderTopBar();
  });
})();
