/* SentinelLite Cinematic 60fps HTML5 Canvas Network Map (<25 nodes) */

class NetworkMap {
  constructor(canvas, { onSelectNode, onHoverNode, onLowFps, onZoomChange }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onSelectNode = onSelectNode;
    this.onHoverNode = onHoverNode;
    this.onLowFps = onLowFps;
    this.onZoomChange = onZoomChange;

    this.width = 0;
    this.height = 0;
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);

    this.devices = [];
    this.externalNodes = [];
    this.gatewayIp = "";
    this.localIp = "";
    this.alertedIps = new Set();
    this.highlightedIps = new Set();

    this.nodes = new Map();
    this.ipToExternalId = new Map();
    this.topTrafficIds = new Set();

    // Flow aggregation: 1 particle per aggregated flow every 150ms, max 80 particles
    this.pendingFlows = new Map();
    this.particles = [];
    this.MAX_PARTICLES = 80;
    this.FLOW_FLUSH_MS = 150;
    this.lastFlowFlush = performance.now();

    this.selectedNodeId = null;
    this.hoveredNodeId = null;
    this.highlightMode = "alerts"; // "alerts" (ALERTS ONLY default) | "all" (ALL)
    this.viewMode = "all"; // "all" (ALL DEVICES) | "selected" (SELECTED DEVICE)
    this.focusedDeviceIp = null;
    this.deviceConnections = new Map(); // localIp -> Map<extKey, { id, ip, ips, domain, bytes, last_seen }>

    this.STALE_TIMEOUT_MS = 15000;
    this.STALE_FADE_MS = 2000;

    // Radar sweep: 1 full rotation per 6000ms
    this.prevSweepAngle = 0;

    // Camera zoom/pan (for clicking an alert to zoom onto involved node)
    this.camScale = 1;
    this.targetCamScale = 1;
    this.camOffsetX = 0;
    this.camOffsetY = 0;
    this.targetCamOffsetX = 0;
    this.targetCamOffsetY = 0;

    // Performance & LITE MODE
    this.liteMode = false;
    this._fpsFrames = 0;
    this._fpsLastCheck = performance.now();
    this._lowFpsStreak = 0;
    this.currentFps = 60;
    this._paused = false;

    this.PROTO_COLORS = {
      HTTPS: "#00ff66",
      HTTP: "#ff9900",
      DNS: "#00ffd5",
      ARP: "#ffffff",
      ICMP: "#ffee00",
      TCP: "#39ff14",
      UDP: "#00e5ff",
      OTHER: "#39ff14",
    };

    this._bindEvents();
    this.resize();
    this._rafId = requestAnimationFrame((ts) => this._frame(ts));
  }

  _bindEvents() {
    window.addEventListener("resize", () => this.resize());
    if (typeof ResizeObserver !== "undefined" && this.canvas.parentElement) {
      this._ro = new ResizeObserver(() => this.resize());
      this._ro.observe(this.canvas.parentElement);
    }
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        this._paused = true;
      } else {
        this._paused = false;
        this._fpsLastCheck = performance.now();
        this._fpsFrames = 0;
        this._rafId = requestAnimationFrame((ts) => this._frame(ts));
      }
    });
    this.canvas.addEventListener("click", (ev) => this._handleClick(ev));
    this.canvas.addEventListener("mousemove", (ev) => this._handleMouseMove(ev));
    this.canvas.addEventListener("mouseleave", () => {
      this.hoveredNodeId = null;
      if (this.onHoverNode) this.onHoverNode(null, 0, 0);
    });
  }

  resize() {
    const parent = this.canvas.parentElement;
    const cw = parent ? parent.clientWidth : window.innerWidth;
    const ch = parent ? parent.clientHeight : window.innerHeight;
    this.width = Math.max(300, Math.floor(cw));
    this.height = Math.max(220, Math.floor(ch));
    this.dpr = Math.min(window.devicePixelRatio || 1, 2);

    this.canvas.width = Math.floor(this.width * this.dpr);
    this.canvas.height = Math.floor(this.height * this.dpr);
    this.canvas.style.width = `${this.width}px`;
    this.canvas.style.height = `${this.height}px`;
    this._layoutNodes();
  }

  _isPrivateIpv4(ip) {
    if (!ip || ip.includes(":")) return false;
    if (ip === "255.255.255.255" || ip.endsWith(".255")) return false;
    if (ip.startsWith("10.") || ip.startsWith("192.168.")) return true;
    if (ip.startsWith("172.")) {
      const p = Number(ip.split(".")[1]);
      return p >= 16 && p <= 31;
    }
    return false;
  }

  _isIgnoredMapIp(ip) {
    if (!ip || ip.includes(":")) return true;
    if (ip === "0.0.0.0" || ip === "255.255.255.255" || ip.endsWith(".255")) return true;
    if (ip.startsWith("127.") || ip.startsWith("169.254.")) return true;
    const first = Number(ip.split(".")[0]);
    return first >= 224 && first <= 239;
  }

  _guessOrg(ip, dnsName) {
    const d = (dnsName || "").toLowerCase();
    if (d.includes("google") || d.includes("1e100") || d.includes("gstatic") || d.includes("youtube")) return "Google";
    if (d.includes("microsoft") || d.includes("azure") || d.includes("office") || d.includes("live.com")) return "Microsoft";
    if (d.includes("cloudflare")) return "Cloudflare";
    if (d.includes("amazon") || d.includes("aws") || d.includes("cloudfront")) return "Amazon";
    if (d.includes("facebook") || d.includes("fbcdn") || d.includes("meta") || d.includes("instagram")) return "Meta";
    if (d.includes("apple") || d.includes("icloud")) return "Apple";
    if (ip.startsWith("172.217.") || ip.startsWith("142.250.") || ip.startsWith("8.8.")) return "Google";
    if (ip.startsWith("1.1.1.") || ip.startsWith("104.16.") || ip.startsWith("172.64.")) return "Cloudflare";
    if (ip.startsWith("13.") || ip.startsWith("20.") || ip.startsWith("40.") || ip.startsWith("52.96.")) return "Microsoft";
    if (ip.startsWith("3.") || ip.startsWith("52.") || ip.startsWith("54.") || ip.startsWith("18.")) return "Amazon";
    if (ip.startsWith("157.240.") || ip.startsWith("31.13.")) return "Meta";
    if (ip.startsWith("17.")) return "Apple";
    return "OTHER";
  }

  setState({ devices, externalNodes, gatewayIp, localIp, alertedIps }) {
    if (devices) this.devices = devices.filter((d) => this._isPrivateIpv4(d.ip));
    if (externalNodes) this.externalNodes = externalNodes.slice(0, 8);
    if (gatewayIp !== undefined) this.gatewayIp = gatewayIp || "";
    if (localIp !== undefined) this.localIp = localIp || "";
    if (alertedIps) this.alertedIps = new Set(alertedIps);
    this._layoutNodes();
  }

  setHighlightMode(mode) {
    this.highlightMode = mode === "all" ? "all" : "alerts";
  }

  setViewMode(mode, deviceIp) {
    const nextMode = mode === "selected" ? "selected" : "all";
    const nextIp = deviceIp !== undefined ? deviceIp : this.focusedDeviceIp;
    const changed = nextMode !== this.viewMode || nextIp !== this.focusedDeviceIp;
    this.viewMode = nextMode;
    this.focusedDeviceIp = nextIp;
    if (changed) {
      this.particles = [];
      this.pendingFlows.clear();
      this.resetZoom();
    }
    this._layoutNodes();
  }

  setHighlightedIps(ips) {
    this.highlightedIps = new Set(ips || []);
  }

  markNewDevice(device) {
    if (!device || !this._isPrivateIpv4(device.ip)) return;
    if (device.is_idle || !device.has_traffic) return;
    const existing = this.nodes.get(device.ip);
    if (existing) existing.pulseUntil = performance.now() + 8000;
  }

  triggerTargetLock(ip) {
    const node = this._findNodeByIp(ip);
    if (node) {
      node.lockedUntil = performance.now() + 5000;
    }
  }

  focusNodeByIp(ip) {
    const node = this._findNodeByIp(ip);
    if (!node) return null;
    this.selectedNodeId = node.id;
    this.targetCamScale = 1.65;
    this.targetCamOffsetX = this.width * 0.5 - node.targetX * 1.65;
    this.targetCamOffsetY = this.height * 0.5 - node.targetY * 1.65;
    if (this.onZoomChange) this.onZoomChange(true);
    return node;
  }

  resetZoom() {
    this.targetCamScale = 1;
    this.targetCamOffsetX = 0;
    this.targetCamOffsetY = 0;
    if (this.onZoomChange) this.onZoomChange(false);
  }

  _findNodeByIp(ip) {
    if (!ip) return null;
    if (this.nodes.has(ip)) return this.nodes.get(ip);
    if (this.ipToExternalId.has(ip)) return this.nodes.get(this.ipToExternalId.get(ip)) || null;
    return null;
  }

  _layoutNodes() {
    const w = this.width;
    const h = this.height;
    const now = performance.now();

    if (this.viewMode === "selected" && this.focusedDeviceIp) {
      this._layoutSelectedDevice(w, h, now);
      return;
    }

    const cx = w * 0.42;
    const cy = h * 0.50;
    const innerRadius = Math.max(72, Math.min(w * 0.22, h * 0.32));
    const outerRadius = Math.max(140, Math.min(w * 0.46, h * 0.42));

    const activeIds = new Set();

    const gwDevice = this.devices.find((d) => d.is_gateway || (this.gatewayIp && d.ip === this.gatewayIp));
    const gwId = gwDevice ? gwDevice.ip : (this.gatewayIp || "ROUTER");
    activeIds.add(gwId);

    const gwNode = this._upsertNode(gwId, "gateway", cx, cy, gwDevice || {
      ip: gwId,
      vendor: "Router / Gateway",
      hostname: "ROUTER",
      mac: "-",
      bytes_in: 0,
      bytes_out: 0,
      is_gateway: true,
      top_destinations: [],
      protocols: {},
    }, now);
    gwNode.targetX = cx;
    gwNode.targetY = cy;

    const others = this.devices
      .filter((d) => d.ip !== gwId && this._isPrivateIpv4(d.ip))
      .sort((a, b) => {
        if (a.ip === this.localIp) return -1;
        if (b.ip === this.localIp) return 1;
        return (b.bytes_in + b.bytes_out) - (a.bytes_in + a.bytes_out);
      })
      .slice(0, 24);

    const lanCount = others.length;
    others.forEach((dev, idx) => {
      activeIds.add(dev.ip);
      const angle = lanCount === 1
        ? Math.PI
        : (-Math.PI * 0.85) + (idx / lanCount) * (Math.PI * 2);
      const tx = cx + Math.cos(angle) * innerRadius;
      const ty = cy + Math.sin(angle) * innerRadius;
      const node = this._upsertNode(dev.ip, "local", tx, ty, dev, now);
      node.targetX = tx;
      node.targetY = ty;
    });

    this.ipToExternalId.clear();
    const nowWallMs = Date.now();
    const extList = this.externalNodes
      .filter((ext) => {
        if (!ext.last_seen) return true;
        return (nowWallMs - ext.last_seen * 1000) < (this.STALE_TIMEOUT_MS + this.STALE_FADE_MS);
      })
      .slice(0, 8);

    if (extList.length > 0) {
      const startAngle = -Math.PI * 0.38;
      const endAngle = Math.PI * 0.38;
      extList.forEach((ext, idx) => {
        const nodeId = `ext:${ext.id}`;
        activeIds.add(nodeId);
        if (Array.isArray(ext.ips)) {
          ext.ips.forEach((eip) => this.ipToExternalId.set(eip, nodeId));
        }
        if (ext.ip) this.ipToExternalId.set(ext.ip, nodeId);
        if (ext.domain) this.ipToExternalId.set(ext.domain, nodeId);

        const t = extList.length === 1 ? 0.5 : idx / (extList.length - 1);
        const angle = startAngle + t * (endAngle - startAngle);
        const tx = Math.min(w - 86, cx + Math.cos(angle) * outerRadius);
        const ty = Math.max(32, Math.min(h - 24, cy + Math.sin(angle) * outerRadius));
        const node = this._upsertNode(nodeId, "external", tx, ty, ext, now);
        node.targetX = tx;
        node.targetY = ty;
      });
    }

    for (const id of Array.from(this.nodes.keys())) {
      if (!activeIds.has(id)) {
        const existing = this.nodes.get(id);
        // Let fading external nodes finish their 2s fade-out before deletion
        if (existing && existing.kind === "external" && existing.fadeAlpha > 0.02) {
          continue;
        }
        this.nodes.delete(id);
      }
    }

    const ranked = Array.from(this.nodes.values())
      .map((n) => ({
        id: n.id,
        bytes: n.kind === "external"
          ? Number(n.data?.bytes || 0)
          : Number((n.data?.bytes_in || 0) + (n.data?.bytes_out || 0)),
      }))
      .sort((a, b) => b.bytes - a.bytes)
      .slice(0, 8);

    this.topTrafficIds = new Set(ranked.map((r) => r.id));
    if (this.localIp && this.nodes.has(this.localIp)) this.topTrafficIds.add(this.localIp);
    if (this.nodes.has(gwId)) this.topTrafficIds.add(gwId);
  }

  _layoutSelectedDevice(w, h, now) {
    const cx = w * 0.50;
    const cy = h * 0.50;
    const ringRadius = Math.max(120, Math.min(w * 0.34, h * 0.36));
    const activeIds = new Set();

    const dev = this.devices.find((d) => d.ip === this.focusedDeviceIp) || {
      ip: this.focusedDeviceIp,
      vendor: "Unknown",
      hostname: "",
      display_name: this.focusedDeviceIp,
      mac: "-",
      bytes_in: 0,
      bytes_out: 0,
      is_local: this.focusedDeviceIp === this.localIp,
      is_gateway: this.focusedDeviceIp === this.gatewayIp,
      is_idle: false,
      has_traffic: true,
      top_destinations: [],
      protocols: {},
    };

    activeIds.add(dev.ip);
    const centerNode = this._upsertNode(dev.ip, dev.is_gateway ? "gateway" : "local", cx, cy, dev, now);
    centerNode.targetX = cx;
    centerNode.targetY = cy;

    this.ipToExternalId.clear();
    const connsMap = this.deviceConnections.get(dev.ip) || new Map();
    const nowWallSec = Date.now() / 1000;
    const activeConns = Array.from(connsMap.values())
      .filter((c) => !c.last_seen || (nowWallSec - c.last_seen) < 17.0)
      .sort((a, b) => (b.bytes || 0) - (a.bytes || 0))
      .slice(0, 12);

    if (activeConns.length > 0) {
      activeConns.forEach((ext, idx) => {
        const nodeId = `ext:${ext.id}`;
        activeIds.add(nodeId);
        if (Array.isArray(ext.ips)) {
          ext.ips.forEach((eip) => this.ipToExternalId.set(eip, nodeId));
        }
        if (ext.ip) this.ipToExternalId.set(ext.ip, nodeId);
        if (ext.domain) this.ipToExternalId.set(ext.domain, nodeId);

        const angle = (-Math.PI / 2) + (idx / activeConns.length) * (Math.PI * 2);
        const tx = Math.max(80, Math.min(w - 86, cx + Math.cos(angle) * ringRadius));
        const ty = Math.max(32, Math.min(h - 28, cy + Math.sin(angle) * ringRadius));
        const node = this._upsertNode(nodeId, "external", tx, ty, ext, now);
        node.targetX = tx;
        node.targetY = ty;
      });
    }

    for (const id of Array.from(this.nodes.keys())) {
      if (!activeIds.has(id)) {
        const existing = this.nodes.get(id);
        if (existing && existing.kind === "external" && existing.fadeAlpha > 0.02) {
          continue;
        }
        this.nodes.delete(id);
      }
    }

    this.topTrafficIds = new Set(Array.from(this.nodes.keys()));
  }

  _upsertNode(id, kind, x, y, data, now) {
    let node = this.nodes.get(id);
    const isSweepIdle = kind === "local" && data && (data.is_idle || !data.has_traffic);
    if (!node) {
      let initialActive = now;
      if (kind === "external" && data && data.last_seen) {
        const ageMs = Math.max(0, Date.now() - data.last_seen * 1000);
        initialActive = now - ageMs;
      } else if (isSweepIdle) {
        initialActive = 0;
      }
      node = {
        id,
        kind,
        x,
        y,
        targetX: x,
        targetY: y,
        pulse: 0,
        pulseColor: "#00ff41",
        radarFlash: 0,
        radarLabelUntil: 0,
        pulseUntil: (data && data.is_new && !isSweepIdle) ? (now + 8000) : 0,
        lockedUntil: 0,
        lastActiveAt: initialActive,
        fadeAlpha: 1,
        data,
      };
      this.nodes.set(id, node);
    } else {
      node.kind = kind;
      node.data = data;
      if (kind === "external" && data && data.last_seen) {
        const ageMs = Math.max(0, Date.now() - data.last_seen * 1000);
        const serverActive = now - ageMs;
        if (serverActive > node.lastActiveAt) {
          node.lastActiveAt = serverActive;
        }
      }
    }
    return node;
  }

  _resolveEndpointNode(ip, dnsName, mac) {
    if (this._isIgnoredMapIp(ip)) return null;

    if (this._isPrivateIpv4(ip)) {
      if (this.nodes.has(ip)) return this.nodes.get(ip);
      const localCount = Array.from(this.nodes.values()).filter((n) => n.kind === "local").length;
      if (localCount < 12 && !this.devices.some((d) => d.ip === ip)) {
        this.devices.push({
          ip,
          mac: mac || "-",
          vendor: "Unknown",
          hostname: "",
          bytes_in: 0,
          bytes_out: 0,
          packets_in: 0,
          packets_out: 0,
          is_new: ip !== this.localIp && ip !== this.gatewayIp,
          is_local: ip === this.localIp,
          is_gateway: ip === this.gatewayIp,
          top_destinations: [],
          protocols: {},
        });
        this._layoutNodes();
      }
      return this.nodes.get(ip) || this.nodes.get(this.gatewayIp) || null;
    }

    if (this.ipToExternalId.has(ip)) {
      return this.nodes.get(this.ipToExternalId.get(ip)) || null;
    }
    const org = this._guessOrg(ip, dnsName);
    const orgNodeId = `ext:${org}`;
    if (this.nodes.has(orgNodeId)) {
      this.ipToExternalId.set(ip, orgNodeId);
      return this.nodes.get(orgNodeId);
    }
    return this.nodes.get("ext:OTHER") || Array.from(this.nodes.values()).find((n) => n.kind === "external") || null;
  }

  _recordDeviceConnection(localIp, remoteIp, dnsName, size) {
    if (!this._isPrivateIpv4(localIp) || !remoteIp || this._isIgnoredMapIp(remoteIp)) return;
    let map = this.deviceConnections.get(localIp);
    if (!map) {
      map = new Map();
      this.deviceConnections.set(localIp, map);
    }
    const org = this._isPrivateIpv4(remoteIp) ? remoteIp : this._guessOrg(remoteIp, dnsName);
    const label = (org === "OTHER" && dnsName) ? dnsName : (org === "OTHER" ? remoteIp : org);
    const existing = map.get(label);
    const nowSec = Date.now() / 1000;
    if (existing) {
      existing.bytes += Number(size || 0);
      existing.packets += 1;
      existing.last_seen = nowSec;
      if (!existing.ips.includes(remoteIp)) existing.ips.push(remoteIp);
    } else {
      map.set(label, {
        id: label,
        ip: remoteIp,
        ips: [remoteIp],
        domain: label,
        bytes: Number(size || 0),
        packets: 1,
        last_seen: nowSec,
      });
    }
  }

  spawnPacket(pkt) {
    if (this._isPrivateIpv4(pkt.src) && !this._isPrivateIpv4(pkt.dst)) {
      this._recordDeviceConnection(pkt.src, pkt.dst, pkt.dns, pkt.size);
    } else if (this._isPrivateIpv4(pkt.dst) && !this._isPrivateIpv4(pkt.src)) {
      this._recordDeviceConnection(pkt.dst, pkt.src, pkt.dns, pkt.size);
    }

    if (this.viewMode === "selected" && this.focusedDeviceIp) {
      if (pkt.src !== this.focusedDeviceIp && pkt.dst !== this.focusedDeviceIp) {
        return;
      }
      const isOutbound = pkt.src === this.focusedDeviceIp;
      const remoteIp = isOutbound ? pkt.dst : pkt.src;
      const centerNode = this.nodes.get(this.focusedDeviceIp);
      if (!centerNode || this._isIgnoredMapIp(remoteIp)) return;

      let remoteNode = this._findNodeByIp(remoteIp);
      if (!remoteNode) {
        this._layoutNodes();
        remoteNode = this._findNodeByIp(remoteIp);
      }
      if (!remoteNode || remoteNode === centerNode) return;

      const now = performance.now();
      centerNode.lastActiveAt = now;
      remoteNode.lastActiveAt = now;
      centerNode.fadeAlpha = 1;
      remoteNode.fadeAlpha = 1;

      const srcNode = isOutbound ? centerNode : remoteNode;
      const dstNode = isOutbound ? remoteNode : centerNode;
      const flowKey = `${srcNode.id}->${dstNode.id}`;
      const hasAlert = Boolean(this.alertedIps.has(pkt.src) || this.alertedIps.has(pkt.dst));
      const existing = this.pendingFlows.get(flowKey);
      if (existing) {
        existing.proto = pkt.proto || existing.proto;
        existing.alert = existing.alert || hasAlert;
      } else {
        this.pendingFlows.set(flowKey, {
          srcId: srcNode.id,
          dstId: dstNode.id,
          proto: pkt.proto || "TCP",
          alert: hasAlert,
        });
      }
      return;
    }

    const srcNode = this._resolveEndpointNode(pkt.src, "", pkt.mac);
    const dstNode = this._resolveEndpointNode(pkt.dst, pkt.dns, "");
    if (!srcNode || !dstNode || srcNode === dstNode) return;

    const now = performance.now();
    srcNode.lastActiveAt = now;
    dstNode.lastActiveAt = now;
    srcNode.fadeAlpha = 1;
    dstNode.fadeAlpha = 1;
    if (srcNode.kind === "local" && srcNode.data) {
      srcNode.data.is_idle = false;
      srcNode.data.has_traffic = true;
    }
    if (dstNode.kind === "local" && dstNode.data) {
      dstNode.data.is_idle = false;
      dstNode.data.has_traffic = true;
    }

    const flowKey = `${srcNode.id}->${dstNode.id}`;
    const hasAlert = Boolean(this.alertedIps.has(pkt.src) || this.alertedIps.has(pkt.dst));

    const existing = this.pendingFlows.get(flowKey);
    if (existing) {
      existing.proto = pkt.proto || existing.proto;
      existing.alert = existing.alert || hasAlert;
    } else {
      this.pendingFlows.set(flowKey, {
        srcId: srcNode.id,
        dstId: dstNode.id,
        proto: pkt.proto || "TCP",
        alert: hasAlert,
      });
    }
  }

  _flushFlows(now) {
    if (now - this.lastFlowFlush < this.FLOW_FLUSH_MS) return;
    this.lastFlowFlush = now;
    if (this.pendingFlows.size === 0) return;

    const gwNode = this.nodes.get(this.gatewayIp) || this.nodes.get("ROUTER");
    const gwId = gwNode ? gwNode.id : null;

    for (const flow of this.pendingFlows.values()) {
      if (this.particles.length >= this.MAX_PARTICLES) {
        this.particles.shift();
      }
      const color = flow.alert
        ? "#ff3b3b"
        : (this.PROTO_COLORS[flow.proto] || "#00ff41");

      const viaRouter = gwId && flow.srcId !== gwId && flow.dstId !== gwId;
      const srcNode = this.nodes.get(flow.srcId);
      if (srcNode) {
        srcNode.pulse = 1.0;
        srcNode.pulseColor = color;
      }
      this.particles.push({
        srcId: flow.srcId,
        midId: viaRouter ? gwId : null,
        dstId: flow.dstId,
        progress: 0,
        speed: 0.022,
        color,
        alert: Boolean(flow.alert),
      });
    }
    this.pendingFlows.clear();
  }

  _hitTest(ev) {
    const rect = this.canvas.getBoundingClientRect();
    const mx = (ev.clientX - rect.left - this.camOffsetX) / this.camScale;
    const my = (ev.clientY - rect.top - this.camOffsetY) / this.camScale;
    let closest = null;
    let bestDist = 20 / this.camScale;
    for (const node of this.nodes.values()) {
      const dist = Math.hypot(mx - node.x, my - node.y);
      if (dist <= bestDist) {
        bestDist = dist;
        closest = node;
      }
    }
    return closest;
  }

  _handleMouseMove(ev) {
    const hit = this._hitTest(ev);
    this.hoveredNodeId = hit ? hit.id : null;
    this.canvas.style.cursor = hit ? "pointer" : "crosshair";
    if (this.onHoverNode) {
      this.onHoverNode(hit, ev.clientX, ev.clientY);
    }
  }

  _handleClick(ev) {
    const hit = this._hitTest(ev);
    if (hit) {
      this.selectedNodeId = hit.id;
      if (this.onSelectNode) this.onSelectNode(hit);
    } else {
      this.selectedNodeId = null;
      this.resetZoom();
      if (this.onSelectNode) this.onSelectNode(null);
    }
  }

  _frame(now) {
    if (this._paused) return;

    // FPS monitor & automatic LITE MODE guard (<40fps for 2s)
    this._fpsFrames += 1;
    if (now - this._fpsLastCheck >= 1000) {
      this.currentFps = this._fpsFrames;
      this._fpsFrames = 0;
      this._fpsLastCheck = now;
      if (!this.liteMode && this.currentFps < 40) {
        this._lowFpsStreak += 1;
        if (this._lowFpsStreak >= 2) {
          this.liteMode = true;
          if (this.onLowFps) this.onLowFps(this.currentFps);
        }
      } else {
        this._lowFpsStreak = 0;
      }
    }

    this._flushFlows(now);
    this._update(now);
    this._draw(now);
    this._rafId = requestAnimationFrame((ts) => this._frame(ts));
  }

  _update(now) {
    // Smooth camera zoom/pan
    this.camScale += (this.targetCamScale - this.camScale) * 0.14;
    this.camOffsetX += (this.targetCamOffsetX - this.camOffsetX) * 0.14;
    this.camOffsetY += (this.targetCamOffsetY - this.camOffsetY) * 0.14;

    for (const [id, node] of Array.from(this.nodes.entries())) {
      node.x += (node.targetX - node.x) * 0.16;
      node.y += (node.targetY - node.y) * 0.16;
      if (node.pulse > 0) node.pulse = Math.max(0, node.pulse - 0.06);
      if (node.radarFlash > 0) node.radarFlash = Math.max(0, node.radarFlash - 0.045);

      if (node.kind === "external") {
        const age = now - (node.lastActiveAt || 0);
        if (age >= this.STALE_TIMEOUT_MS + this.STALE_FADE_MS) {
          this.nodes.delete(id);
          for (const [eip, extId] of this.ipToExternalId.entries()) {
            if (extId === id) this.ipToExternalId.delete(eip);
          }
          if (this.selectedNodeId === id) this.selectedNodeId = null;
          if (this.hoveredNodeId === id) this.hoveredNodeId = null;
        } else if (age > this.STALE_TIMEOUT_MS) {
          node.fadeAlpha = Math.max(0, 1 - (age - this.STALE_TIMEOUT_MS) / this.STALE_FADE_MS);
        } else {
          node.fadeAlpha = 1;
        }
      } else {
        node.fadeAlpha = 1;
      }
    }

    for (let i = this.particles.length - 1; i >= 0; i--) {
      const p = this.particles[i];
      p.progress += p.speed;
      if (p.progress >= 1) {
        const dst = this.nodes.get(p.dstId);
        if (dst) {
          dst.pulse = 1.0;
          dst.pulseColor = p.color;
        }
        this.particles.splice(i, 1);
      }
    }

    // Radar sweep angle (1 full rotation per 6000ms)
    const sweepAngle = ((now % 6000) / 6000) * Math.PI * 2;
    const gwNode = this.nodes.get(this.gatewayIp) || this.nodes.get("ROUTER");
    const centerNode = (this.viewMode === "selected" && this.focusedDeviceIp)
      ? (this.nodes.get(this.focusedDeviceIp) || gwNode)
      : gwNode;
    if (centerNode) {
      for (const node of this.nodes.values()) {
        if (node === centerNode) continue;
        let a = Math.atan2(node.y - centerNode.y, node.x - centerNode.x);
        if (a < 0) a += Math.PI * 2;
        const crossed = this.prevSweepAngle <= sweepAngle
          ? (a >= this.prevSweepAngle && a <= sweepAngle)
          : (a >= this.prevSweepAngle || a <= sweepAngle);
        if (crossed) {
          node.radarFlash = 1.0;
          node.radarLabelUntil = now + 1200;
        }
      }
    }
    this.prevSweepAngle = sweepAngle;
  }

  _getNodeLabel(node) {
    if (node.kind === "gateway") return "ROUTER";
    const ip = node.data?.ip || node.id;
    if (this.localIp && ip === this.localIp) return "THIS PC (you)";
    if (node.kind === "external") return node.data?.domain || node.data?.id || "OTHER";
    const name = node.data?.hostname || (node.data?.vendor && node.data.vendor !== "Unknown" ? node.data.vendor : "");
    if (name) return name.length > 16 ? name.slice(0, 14) + ".." : name;
    return ip;
  }

  _nodeIsAppHighlighted(node) {
    if (this.highlightedIps.size === 0) return false;
    const ip = node.data?.ip || node.id;
    if (this.highlightedIps.has(ip)) return true;
    if (Array.isArray(node.data?.ips)) {
      return node.data.ips.some((eip) => this.highlightedIps.has(eip));
    }
    return false;
  }

  _draw(now) {
    const ctx = this.ctx;
    ctx.save();
    ctx.scale(this.dpr, this.dpr);

    ctx.fillStyle = "#000000";
    ctx.fillRect(0, 0, this.width, this.height);

    ctx.translate(this.camOffsetX, this.camOffsetY);
    ctx.scale(this.camScale, this.camScale);

    // Dark coordinate grid
    ctx.strokeStyle = "#041607";
    ctx.lineWidth = 1;
    const step = 52;
    for (let x = step; x < this.width; x += step) {
      ctx.beginPath();
      ctx.moveTo(x + 0.5, 0);
      ctx.lineTo(x + 0.5, this.height);
      ctx.stroke();
    }
    for (let y = step; y < this.height; y += step) {
      ctx.beginPath();
      ctx.moveTo(0, y + 0.5);
      ctx.lineTo(this.width, y + 0.5);
      ctx.stroke();
    }

    const gwNode = this.nodes.get(this.gatewayIp) || this.nodes.get("ROUTER");
    const centerNode = (this.viewMode === "selected" && this.focusedDeviceIp)
      ? (this.nodes.get(this.focusedDeviceIp) || gwNode)
      : gwNode;

    // Concentric range rings + rotating radar sweep
    if (centerNode) {
      const innerR = Math.max(72, Math.min(this.width * 0.22, this.height * 0.32));
      const outerR = Math.max(140, Math.min(this.width * 0.46, this.height * 0.42));

      ctx.strokeStyle = "#06220c";
      [innerR * 0.5, innerR, outerR].forEach((r) => {
        ctx.beginPath();
        ctx.arc(centerNode.x, centerNode.y, r, 0, Math.PI * 2);
        ctx.stroke();
      });

      // Faint radar sweep line + trailing sector
      const sweepAngle = this.prevSweepAngle;
      const sweepLen = outerR + 30;
      ctx.strokeStyle = "rgba(0, 255, 65, 0.22)";
      ctx.lineWidth = 1.5;
      ctx.beginPath();
      ctx.moveTo(centerNode.x, centerNode.y);
      ctx.lineTo(
        centerNode.x + Math.cos(sweepAngle) * sweepLen,
        centerNode.y + Math.sin(sweepAngle) * sweepLen
      );
      ctx.stroke();

      ctx.fillStyle = "rgba(0, 255, 65, 0.035)";
      ctx.beginPath();
      ctx.moveTo(centerNode.x, centerNode.y);
      ctx.arc(centerNode.x, centerNode.y, sweepLen, sweepAngle - 0.35, sweepAngle);
      ctx.closePath();
      ctx.fill();
    }

    // Faint edges ONLY between center node and each node
    ctx.lineWidth = 1;
    if (centerNode) {
      for (const node of this.nodes.values()) {
        if (node === centerNode) continue;
        const ip = node.data?.ip || node.id;
        const isAlert = this.alertedIps.has(ip);
        const isAppHl = this._nodeIsAppHighlighted(node);
        ctx.strokeStyle = isAlert
          ? "rgba(255, 59, 59, 0.55)"
          : (isAppHl ? "rgba(34, 255, 170, 0.55)" : "#0a2e12");
        ctx.beginPath();
        ctx.moveTo(centerNode.x, centerNode.y);
        ctx.lineTo(node.x, node.y);
        ctx.stroke();
      }
    }

    // Particles with fading trails and shadowBlur glow (disabled in LITE MODE)
    for (const p of this.particles) {
      const src = this.nodes.get(p.srcId);
      const dst = this.nodes.get(p.dstId);
      if (!src || !dst) continue;

      const getPos = (prog) => {
        if (p.midId && this.nodes.has(p.midId)) {
          const mid = this.nodes.get(p.midId);
          if (prog < 0.5) {
            const t = prog * 2;
            return [src.x + (mid.x - src.x) * t, src.y + (mid.y - src.y) * t];
          }
          const t = (prog - 0.5) * 2;
          return [mid.x + (dst.x - mid.x) * t, mid.y + (dst.y - mid.y) * t];
        }
        return [src.x + (dst.x - src.x) * prog, src.y + (dst.y - src.y) * prog];
      };

      const [px, py] = getPos(p.progress);
      const isHighlighted = this.highlightMode === "all" || Boolean(p.alert);
      const particleAlpha = isHighlighted ? 1.0 : 0.30;
      const particleRadius = isHighlighted ? (p.alert ? 4.2 : 3.4) : 2.2;

      if (!this.liteMode) {
        const [tx, ty] = getPos(Math.max(0, p.progress - 0.09));
        ctx.strokeStyle = p.color;
        ctx.globalAlpha = isHighlighted ? 0.60 : 0.18;
        ctx.lineWidth = isHighlighted ? (p.alert ? 2.4 : 2.0) : 1.0;
        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(px, py);
        ctx.stroke();
        ctx.shadowColor = p.color;
        ctx.shadowBlur = isHighlighted ? (p.alert ? 18 : 16) : 0;
      }

      ctx.globalAlpha = particleAlpha;
      ctx.fillStyle = p.color;
      ctx.beginPath();
      ctx.arc(px, py, particleRadius, 0, Math.PI * 2);
      ctx.fill();
      ctx.shadowBlur = 0;
      ctx.globalAlpha = 1;
    }

    // Draw nodes
    ctx.font = "9px 'JetBrains Mono', Consolas, monospace";
    ctx.textBaseline = "top";

    for (const node of this.nodes.values()) {
      const ip = node.data?.ip || node.id;
      const isAlerted = this.alertedIps.has(ip);
      const isSelected = this.selectedNodeId === node.id;
      const isHovered = this.hoveredNodeId === node.id;
      const isGateway = node.kind === "gateway";
      const isThisPc = Boolean(this.localIp && ip === this.localIp);
      const isFocusedCenter = this.viewMode === "selected" && this.focusedDeviceIp === ip;
      const isAppHl = this._nodeIsAppHighlighted(node);
      const isIdle = node.kind === "local" && !isGateway && !isThisPc && !isAlerted && !isFocusedCenter && (
        Boolean(node.data?.is_idle) ||
        !node.lastActiveAt ||
        (now - node.lastActiveAt > this.STALE_TIMEOUT_MS)
      );

      const radius = isFocusedCenter ? 11 : (isGateway ? 11 : (isThisPc ? 9 : 6));
      const baseColor = isAlerted
        ? "#ff3b3b"
        : (isIdle
          ? "#1d7a36"
          : (isAppHl ? "#22ffaa" : (isThisPc ? "#00ff41" : (isGateway ? "#22ffaa" : "#0a8f2a"))));

      ctx.save();
      ctx.globalAlpha = node.kind === "external" ? (node.fadeAlpha ?? 1) : (isIdle ? 0.65 : 1);

      // Router slow breathing glow
      if (isGateway && !this.liteMode) {
        const breath = 8 + Math.sin(now / 900) * 4;
        ctx.shadowColor = "#22ffaa";
        ctx.shadowBlur = breath;
      }

      // Radar flash ring (suppressed on idle devices)
      if (!isIdle && node.radarFlash > 0.05) {
        ctx.strokeStyle = `rgba(0, 255, 65, ${node.radarFlash * 0.75})`;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.arc(node.x, node.y, radius + 2 + (1 - node.radarFlash) * 8, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Departure / arrival ring pulse
      if (!isIdle && node.pulse > 0.02) {
        const pulseAlpha = (this.highlightMode === "all" || isAlerted) ? node.pulse * 0.85 : node.pulse * 0.30;
        ctx.save();
        ctx.globalAlpha *= pulseAlpha;
        ctx.strokeStyle = node.pulseColor || baseColor;
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.arc(node.x, node.y, radius + 2 + (1 - node.pulse) * 12, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      }

      // Single 8-second pulse ring for newly discovered active devices
      if (!isIdle && node.pulseUntil && now < node.pulseUntil) {
        const wave = ((now % 1000) / 1000);
        ctx.strokeStyle = `rgba(255, 176, 0, ${1 - wave})`;
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.arc(node.x, node.y, radius + 3 + wave * 12, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Open alert pulsing ring
      if (isAlerted) {
        const wave = ((now % 1100) / 1100);
        ctx.strokeStyle = `rgba(255, 59, 59, ${1 - wave})`;
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.arc(node.x, node.y, radius + 3 + wave * 12, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Selected / THIS PC / App-highlighted reticle
      if (isSelected || isThisPc || isAppHl) {
        ctx.strokeStyle = isSelected ? "#ffffff" : (isAppHl ? "#22ffaa" : "#00ff41");
        ctx.lineWidth = 1;
        ctx.strokeRect(node.x - radius - 4, node.y - radius - 4, (radius + 4) * 2, (radius + 4) * 2);
      }

      // Node core
      ctx.fillStyle = "#000000";
      ctx.strokeStyle = baseColor;
      ctx.lineWidth = isGateway || isThisPc ? 2 : 1.5;
      ctx.beginPath();
      ctx.arc(node.x, node.y, radius, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.shadowBlur = 0;

      ctx.fillStyle = baseColor;
      ctx.beginPath();
      ctx.arc(node.x, node.y, Math.max(2, radius * 0.38), 0, Math.PI * 2);
      ctx.fill();

      // TARGET LOCKED crosshair for 5s on HIGH/CRITICAL alert
      if (node.lockedUntil && now < node.lockedUntil) {
        const rLock = radius + 11;
        ctx.strokeStyle = "#ff3b3b";
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(node.x - rLock - 4, node.y);
        ctx.lineTo(node.x - rLock + 4, node.y);
        ctx.moveTo(node.x + rLock - 4, node.y);
        ctx.lineTo(node.x + rLock + 4, node.y);
        ctx.moveTo(node.x, node.y - rLock - 4);
        ctx.lineTo(node.x, node.y - rLock + 4);
        ctx.moveTo(node.x, node.y + rLock - 4);
        ctx.lineTo(node.x, node.y + rLock + 4);
        ctx.stroke();
        ctx.fillStyle = "#ff3b3b";
        ctx.textAlign = "center";
        ctx.fillText("TARGET LOCKED", node.x, node.y - rLock - 12);
      }

      // Label drawn for all local/gateway nodes, plus hovered, selected, radar-swept, app-highlighted, or top 8 external
      const showLabel =
        node.kind === "local" ||
        node.kind === "gateway" ||
        isHovered ||
        isSelected ||
        isAppHl ||
        this.topTrafficIds.has(node.id) ||
        (node.radarLabelUntil && now < node.radarLabelUntil);

      if (showLabel) {
        const label = this._getNodeLabel(node);
        ctx.fillStyle = isAlerted ? "#ff3b3b" : (isThisPc ? "#00ff41" : "#b7ffc8");
        if (node.kind === "external") {
          ctx.textAlign = "left";
          ctx.fillText(label, node.x + radius + 5, node.y - 4);
        } else {
          ctx.textAlign = "center";
          ctx.fillText(label, node.x, node.y + radius + 4);
        }
      }
      ctx.restore();
    }

    ctx.restore();
  }
}
