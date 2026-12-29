/* Real-Time Network Traffic Analyzer — Web Frontend Client */
(() => {
  "use strict";

  const VIEW_TITLES = {
    overview: "Overview",
    filters: "Filters",
    alerts: "Security Alerts",
    packets: "Packets",
    "ip-monitor": "IP Address Monitor",
    "traffic-graph": "Traffic Graph",
    statistics: "Network Statistics",
    "live-monitor": "Live Traffic Monitor",
    settings: "Settings",
  };

  const state = {
    activeView: "overview",
    snapshot: null,
    eventSource: null,
    trafficMetric: "pps",
    settingsDirty: false,
    filters: {
      protos: [],
      ip: "",
      port: "",
      q: "",
      limit: 120,
    },
    alertFilters: {
      severity: "all",
      type: "all",
      q: "",
    },
    hostFilters: {
      q: "",
      scope: "all",
      sort: "total_bytes",
    },
    quickPacketSearch: "",
    chartMeta: {
      overview: null,
      traffic: null,
    },
  };

  const $ = (id) => document.getElementById(id);

  function esc(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatBytes(num) {
    const n = Number(num || 0);
    if (n < 1024) return `${Math.round(n)} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MB`;
    return `${(n / (1024 * 1024 * 1024)).toFixed(2)} GB`;
  }

  function formatUptime(sec) {
    const s = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(s / 3600);
    const m = Math.floor((s % 3600) / 60);
    const r = s % 60;
    if (h > 0) return `${String(h).padStart(2, "0")}:${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
    return `${String(m).padStart(2, "0")}:${String(r).padStart(2, "0")}`;
  }

  function cssVar(name, fallback) {
    return getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;
  }

  function protoClass(proto) {
    const p = String(proto || "").toLowerCase();
    if (p === "tcp") return "tcp";
    if (p === "udp") return "udp";
    if (p === "icmp") return "icmp";
    return "other";
  }

  let toastTimer = null;
  function showToast(msg, kind = "info") {
    const el = $("toast");
    el.textContent = msg;
    el.className = `toast ${kind}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 2800);
  }

  // Theme
  function applyTheme(theme) {
    const t = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t);
    localStorage.setItem("netpulse_theme", t);
    $("themeToggleBtn").textContent = t === "dark" ? "Switch to Light Theme" : "Switch to Dark Theme";
    $("settingTheme").value = t;
    if (state.snapshot) renderCharts();
  }

  // API Helpers
  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
    return data;
  }

  function buildFilterQuery() {
    const params = new URLSearchParams();
    params.set("limit", String(state.filters.limit));
    if (state.filters.protos.length) params.set("proto", state.filters.protos.join(","));
    if (state.filters.ip) params.set("ip", state.filters.ip);
    if (state.filters.port) params.set("port", state.filters.port);
    if (state.filters.q) params.set("q", state.filters.q);
    return params.toString();
  }

  async function fetchStateOnce() {
    try {
      const res = await fetch(`/api/state?${buildFilterQuery()}`);
      if (!res.ok) return;
      state.snapshot = await res.json();
      renderAll();
    } catch (_) {
      // SSE reconnect will handle retry
    }
  }

  function connectStream() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    const es = new EventSource(`/api/stream?${buildFilterQuery()}`);
    state.eventSource = es;

    es.onopen = () => {
      $("connDot").className = "conn-dot";
      $("connText").textContent = "Connected";
    };

    es.onmessage = (event) => {
      try {
        state.snapshot = JSON.parse(event.data);
        renderAll();
      } catch (_) {
        // Ignore malformed frame
      }
    };

    es.onerror = () => {
      $("connDot").className = "conn-dot offline";
      $("connText").textContent = "Reconnecting…";
    };
  }

  // Navigation
  function switchView(view) {
    if (!VIEW_TITLES[view]) return;
    state.activeView = view;
    document.querySelectorAll(".view").forEach((el) => el.classList.remove("active"));
    const target = $(`view-${view}`);
    if (target) target.classList.add("active");

    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.view === view);
    });
    $("pageTitle").textContent = VIEW_TITLES[view];

    // Close mobile drawer
    $("sidebar").classList.remove("open");
    $("sidebarOverlay").classList.remove("open");

    if (state.snapshot) renderAll();
  }

  function renderFilterBanner() {
    const chips = [];
    if (state.filters.protos.length) chips.push(`Proto: ${state.filters.protos.join(", ")}`);
    if (state.filters.ip) chips.push(`IP: ${state.filters.ip}`);
    if (state.filters.port) chips.push(`Port: ${state.filters.port}`);
    if (state.filters.q) chips.push(`Search: ${state.filters.q}`);
    if (state.snapshot?.meta?.target_ip) chips.push(`Capture target: ${state.snapshot.meta.target_ip}`);

    const banner = $("activeFilterBanner");
    if (!chips.length) {
      banner.classList.add("hidden");
      return;
    }
    banner.classList.remove("hidden");
    $("activeFilterChips").innerHTML = chips.map((c) => `<span class="filter-chip">${esc(c)}</span>`).join("");
  }

  function renderProtoBars(containerId, protocols, totalPackets) {
    const el = $(containerId);
    const total = totalPackets || 1;
    el.innerHTML = protocols
      .map((item) => {
        const cls = protoClass(item.protocol);
        const pct = totalPackets ? item.pct.toFixed(1) : "0.0";
        return `
          <div class="bar-row">
            <div class="bar-meta">
              <span><strong>${esc(item.protocol)}</strong> <span class="muted">(${item.packets})</span></span>
              <span class="mono secondary">${pct}% · ${formatBytes(item.bytes)}</span>
            </div>
            <div class="bar-track">
              <div class="bar-fill ${cls}" style="width: ${totalPackets ? Math.min(100, (item.packets / total) * 100) : 0}%"></div>
            </div>
          </div>
        `;
      })
      .join("");
  }

  function renderAlertItems(alerts, showAckButton = true) {
    if (!alerts.length) {
      return `<div class="muted" style="padding: 18px 0; text-align: center;">No security alerts match the current criteria.</div>`;
    }
    return alerts
      .map((a) => {
        const sevCls = a.severity === "high" ? "badge-high" : a.severity === "medium" ? "badge-medium" : "badge-low";
        const countLabel = a.count > 1 ? `<span class="muted mono">×${a.count}</span>` : "";
        const ackBtn =
          showAckButton && !a.acknowledged
            ? `<button type="button" class="btn btn-sm ack-alert-btn" data-id="${a.id}">Ack</button>`
            : a.acknowledged
              ? `<span class="muted" style="font-size:11.5px;">Acked</span>`
              : "";
        return `
          <div class="alert-item ${a.acknowledged ? "acked" : ""}">
            <div style="min-width:0;">
              <div class="alert-head">
                <span class="badge ${sevCls}">${esc(a.severity.toUpperCase())}</span>
                <span class="badge badge-scope">${esc(a.type)}</span>
                <span class="mono muted" style="font-size:11.5px;">${esc(a.timestamp)}</span>
                ${countLabel}
              </div>
              <div class="alert-detail">${esc(a.detail)}</div>
            </div>
            <div style="flex-shrink:0;">${ackBtn}</div>
          </div>
        `;
      })
      .join("");
  }

  function renderOverview(snap) {
    const { kpis, meta, protocols, hosts, alerts } = snap;
    $("kpiPackets").textContent = kpis.total_packets.toLocaleString();
    $("kpiUptime").textContent = `${formatUptime(meta.uptime_seconds)} uptime`;
    $("kpiBytes").textContent = formatBytes(kpis.total_bytes);
    $("kpiAvgSize").textContent = `${kpis.avg_packet_size} B avg`;
    $("kpiPps").textContent = `${kpis.current_pps} pkt/s`;
    $("kpiBps").textContent = `${formatBytes(kpis.current_bps)}/s`;
    $("kpiHosts").textContent = kpis.unique_hosts;
    $("kpiAlerts").textContent = kpis.total_alerts;
    $("kpiAlertsMeta").textContent = `${kpis.active_alerts} unacknowledged`;

    renderProtoBars("overviewProtoBars", protocols, kpis.total_packets);

    const topHosts = hosts.slice(0, 6);
    const maxBytes = topHosts.length ? topHosts[0].total_bytes || 1 : 1;
    $("overviewTopIpsBody").innerHTML = topHosts.length
      ? topHosts
          .map((h) => {
            const pct = (h.total_bytes / maxBytes) * 100;
            return `
              <tr class="clickable host-filter-row" data-ip="${esc(h.ip)}">
                <td class="mono">${esc(h.ip)}</td>
                <td><span class="badge badge-scope">${esc(h.scope)}</span></td>
                <td class="num">${h.total_packets}</td>
                <td class="num">${formatBytes(h.total_bytes)}</td>
                <td>
                  <div class="mini-bar"><div class="bar-fill" style="width:${pct}%"></div></div>
                </td>
              </tr>
            `;
          })
          .join("")
      : `<tr><td colspan="5" class="empty-cell">Waiting for packets…</td></tr>`;

    $("overviewAlertsList").innerHTML = renderAlertItems(alerts.slice(0, 5), false);
  }

  function renderAlerts(snap) {
    const { kpis, alerts } = snap;
    $("alertTotalKpi").textContent = kpis.total_alerts;
    $("alertHighKpi").textContent = kpis.severity_counts.high;
    $("alertMedKpi").textContent = kpis.severity_counts.medium;
    $("alertLowKpi").textContent = kpis.severity_counts.low;

    const q = state.alertFilters.q.toLowerCase();
    const filtered = alerts.filter((a) => {
      if (state.alertFilters.severity !== "all" && a.severity !== state.alertFilters.severity) return false;
      if (state.alertFilters.type !== "all" && a.type !== state.alertFilters.type) return false;
      if (q && !`${a.detail} ${a.src_ip} ${a.dst_ip} ${a.type}`.toLowerCase().includes(q)) return false;
      return true;
    });
    $("fullAlertsList").innerHTML = renderAlertItems(filtered, true);
  }

  function renderPackets(snap) {
    const q = state.quickPacketSearch.toLowerCase();
    const list = q
      ? snap.packets.filter((p) =>
          `${p.src_ip} ${p.dst_ip} ${p.protocol} ${p.service} ${p.flags} ${p.summary}`.toLowerCase().includes(q)
        )
      : snap.packets;

    $("packetsCountLabel").textContent = `${list.length} packets shown (${snap.meta.buffered_packets} buffered)`;
    $("packetsTableBody").innerHTML = list.length
      ? list
          .map(
            (p) => `
          <tr class="clickable packet-row" data-id="${p.id}">
            <td class="num muted">${p.id}</td>
            <td class="mono muted">${esc(p.time)}</td>
            <td class="mono">${esc(p.src_ip)}</td>
            <td class="num muted">${p.sport ?? "-"}</td>
            <td class="mono">${esc(p.dst_ip)}</td>
            <td class="num muted">${p.dport ?? "-"}</td>
            <td><span class="badge badge-${protoClass(p.protocol)}">${esc(p.protocol)}</span></td>
            <td>${esc(p.service)}</td>
            <td class="center mono">${esc(p.flags)}</td>
            <td class="num">${formatBytes(p.size)}</td>
          </tr>
        `
          )
          .join("")
      : `<tr><td colspan="10" class="empty-cell">No packets match your filters.</td></tr>`;
  }

  function renderHosts(snap) {
    const q = state.hostFilters.q.toLowerCase();
    const scope = state.hostFilters.scope;
    const sortKey = state.hostFilters.sort;

    const list = snap.hosts
      .filter((h) => {
        if (scope !== "all" && h.scope !== scope) return false;
        if (q && !h.ip.toLowerCase().includes(q)) return false;
        return true;
      })
      .sort((a, b) => (b[sortKey] || 0) - (a[sortKey] || 0));

    $("hostCountLabel").textContent = `${list.length} active host${list.length === 1 ? "" : "s"}`;
    $("hostsTableBody").innerHTML = list.length
      ? list
          .map(
            (h) => `
          <tr>
            <td class="mono">${esc(h.ip)}</td>
            <td><span class="badge badge-scope">${esc(h.scope)}</span></td>
            <td class="num">${formatBytes(h.sent_bytes)} <span class="muted">(${h.sent_packets})</span></td>
            <td class="num">${formatBytes(h.recv_bytes)} <span class="muted">(${h.recv_packets})</span></td>
            <td class="num">${h.total_packets}</td>
            <td class="num">${h.peer_count}</td>
            <td><span class="badge badge-${protoClass(h.top_protocol)}">${esc(h.top_protocol)}</span></td>
            <td class="num">${h.alerts > 0 ? `<span class="badge badge-high">${h.alerts}</span>` : `<span class="muted">0</span>`}</td>
            <td class="mono muted">${esc(h.last_seen)}</td>
            <td><button type="button" class="btn btn-sm ip-filter-btn" data-ip="${esc(h.ip)}">Filter</button></td>
          </tr>
        `
          )
          .join("")
      : `<tr><td colspan="10" class="empty-cell">No hosts match the current filter.</td></tr>`;
  }

  function renderStatistics(snap) {
    const { kpis, meta, protocols, services, size_distribution, tcp_flags } = snap;
    $("statPeakPps").textContent = `${kpis.peak_pps} pkt/s`;
    $("statPeakBps").textContent = `${formatBytes(kpis.peak_bps)}/s`;
    $("statAvgSize").textContent = `${kpis.avg_packet_size} B`;
    const usagePct = meta.max_packets ? Math.min(100, (meta.buffered_packets / meta.max_packets) * 100) : 0;
    $("statBufferUsage").textContent = `${usagePct.toFixed(1)}%`;
    $("statBufferMeta").textContent = `${meta.buffered_packets.toLocaleString()} / ${meta.max_packets.toLocaleString()}`;

    $("statsProtoBody").innerHTML = protocols
      .map(
        (p) => `
        <tr>
          <td><span class="badge badge-${protoClass(p.protocol)}">${esc(p.protocol)}</span></td>
          <td class="num">${p.packets.toLocaleString()}</td>
          <td class="num">${formatBytes(p.bytes)}</td>
          <td class="num">${p.pct.toFixed(1)}%</td>
          <td class="num">${p.avg_size} B</td>
        </tr>
      `
      )
      .join("");

    const maxBucket = Math.max(1, ...size_distribution.map((b) => b.count));
    $("sizeDistBars").innerHTML = size_distribution
      .map(
        (b) => `
        <div class="bar-row">
          <div class="bar-meta">
            <span class="mono">${esc(b.bucket)}</span>
            <span class="mono secondary">${b.count} pkts</span>
          </div>
          <div class="bar-track"><div class="bar-fill" style="width:${(b.count / maxBucket) * 100}%"></div></div>
        </div>
      `
      )
      .join("");

    $("statsServicesBody").innerHTML = services.length
      ? services
          .map(
            (s) => `
          <tr>
            <td>${esc(s.service)}</td>
            <td class="num">${s.packets}</td>
            <td class="num">${formatBytes(s.bytes)}</td>
            <td class="num">${s.pct.toFixed(1)}%</td>
          </tr>
        `
          )
          .join("")
      : `<tr><td colspan="4" class="empty-cell">No services captured yet.</td></tr>`;

    const maxFlag = Math.max(1, ...tcp_flags.map((f) => f.count));
    $("tcpFlagsBars").innerHTML = tcp_flags.length
      ? tcp_flags
          .map(
            (f) => `
          <div class="bar-row">
            <div class="bar-meta">
              <span class="mono"><strong>${esc(f.flag)}</strong></span>
              <span class="mono secondary">${f.count} pkts</span>
            </div>
            <div class="bar-track"><div class="bar-fill tcp" style="width:${(f.count / maxFlag) * 100}%"></div></div>
          </div>
        `
          )
          .join("")
      : `<div class="muted" style="padding:14px 0;text-align:center;">No TCP packets captured yet.</div>`;
  }

  function renderLiveMonitor(snap) {
    $("liveRateSummary").textContent = `${snap.kpis.current_pps} pkt/s · ${formatBytes(snap.kpis.current_bps)}/s`;
    $("liveStatusMsg").textContent = snap.meta.status;

    const list = snap.packets.slice(0, 80);
    $("liveTableBody").innerHTML = list.length
      ? list
          .map(
            (p) => `
          <tr class="clickable packet-row" data-id="${p.id}">
            <td class="mono muted">${esc(p.time)}</td>
            <td class="mono">${esc(p.src_ip)}</td>
            <td class="mono">${esc(p.dst_ip)}</td>
            <td><span class="badge badge-${protoClass(p.protocol)}">${esc(p.protocol)}</span></td>
            <td>${esc(p.service)}</td>
            <td class="center mono">${esc(p.flags)}</td>
            <td class="num">${formatBytes(p.size)}</td>
          </tr>
        `
          )
          .join("")
      : `<tr><td colspan="7" class="empty-cell">Waiting for live packets…</td></tr>`;

    if ($("autoScrollToggle").checked) {
      $("liveStreamWrap").scrollTop = 0;
    }
  }

  function renderSettings(snap) {
    if (!state.settingsDirty) {
      const s = snap.settings;
      $("settingInterval").value = String(s.update_interval_ms);
      $("settingDemoRate").value = String(Math.round(s.demo_rate));
      $("settingDemoRateLabel").textContent = `${Math.round(s.demo_rate)}/s`;
      $("settingMaxPackets").value = String(s.max_packets);
      $("settingStoreRaw").checked = Boolean(s.store_raw_packets);
      $("settingPortScan").checked = Boolean(s.enable_port_scan);
      $("settingScanThreshold").value = String(s.port_scan_threshold);
      $("settingSynProbe").checked = Boolean(s.enable_syn_probe);
      $("settingCleartext").checked = Boolean(s.enable_cleartext);
      $("settingHighPort").checked = Boolean(s.enable_high_port);
    }

    const m = snap.meta;
    $("serverFilterStatus").textContent = m.target_ip
      ? `Currently dropping packets not matching ${m.target_ip}.`
      : "Currently monitoring all traffic.";

    const infoRows = [
      ["Capture Mode", m.mode],
      ["Interface", m.interface || "Default / N/A"],
      ["Target IP Filter", m.target_ip || "None (all traffic)"],
      ["BPF Filter", m.bpf_filter || "None"],
      ["Buffered Packets", `${m.buffered_packets.toLocaleString()} / ${m.max_packets.toLocaleString()}`],
      ["Raw PCAP Stored", m.raw_stored.toLocaleString()],
      ["Dropped (Cap)", m.dropped_for_cap.toLocaleString()],
      ["Status", m.status],
    ];
    $("runtimeInfoGrid").innerHTML = infoRows
      .map(([k, v]) => `<div class="kv-key">${esc(k)}</div><div class="kv-val">${esc(v)}</div>`)
      .join("");
  }

  // Canvas Charts
  function drawLineChart(canvasId, history, metric, storeKey) {
    const canvas = $(canvasId);
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const padL = 44;
    const padR = 12;
    const padT = 14;
    const padB = 26;
    const pw = w - padL - padR;
    const ph = h - padT - padB;

    const primary = metric === "bps" ? cssVar("--tcp", "#38bdf8") : cssVar("--primary", "#10b981");
    const gridColor = cssVar("--border-subtle", "#1c2633");
    const textMuted = cssVar("--text-muted", "#6c7f92");

    const series = history.length ? history : [{ time: "--:--:--", pps: 0, bps: 0 }];
    const values = series.map((pt) => (metric === "bps" ? pt.bps / 1024 : pt.pps));
    const maxVal = Math.max(metric === "bps" ? 4 : 10, ...values) * 1.18;

    ctx.clearRect(0, 0, w, h);

    ctx.strokeStyle = gridColor;
    ctx.lineWidth = 1;
    ctx.fillStyle = textMuted;
    ctx.font = '11px "JetBrains Mono", ui-monospace, monospace';
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";

    for (let i = 0; i <= 4; i++) {
      const y = padT + (ph * i) / 4;
      const val = maxVal * (1 - i / 4);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(w - padR, y);
      ctx.stroke();
      ctx.fillText(metric === "bps" ? val.toFixed(1) : String(Math.round(val)), padL - 7, y);
    }

    const stepX = series.length > 1 ? pw / (series.length - 1) : 0;
    const points = series.map((pt, idx) => ({
      x: series.length > 1 ? padL + idx * stepX : padL + pw / 2,
      y: padT + ph - (values[idx] / maxVal) * ph,
      pt,
    }));

    if (points.length > 1) {
      ctx.beginPath();
      points.forEach((p, idx) => (idx === 0 ? ctx.moveTo(p.x, p.y) : ctx.lineTo(p.x, p.y)));
      ctx.strokeStyle = primary;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.stroke();

      ctx.lineTo(points[points.length - 1].x, padT + ph);
      ctx.lineTo(points[0].x, padT + ph);
      ctx.closePath();
      ctx.globalAlpha = 0.14;
      ctx.fillStyle = primary;
      ctx.fill();
      ctx.globalAlpha = 1;
    } else {
      ctx.beginPath();
      ctx.arc(points[0].x, points[0].y, 3.5, 0, Math.PI * 2);
      ctx.fillStyle = primary;
      ctx.fill();
    }

    ctx.fillStyle = textMuted;
    ctx.textAlign = "left";
    ctx.fillText(series[0].time, padL, h - 10);
    ctx.textAlign = "right";
    ctx.fillText(series[series.length - 1].time, w - padR, h - 10);

    state.chartMeta[storeKey] = { points, padL, pw, w };
  }

  function bindLineTooltip(canvasId, tooltipId, storeKey) {
    const canvas = $(canvasId);
    const tip = $(tooltipId);
    if (!canvas || !tip) return;

    canvas.addEventListener("mousemove", (e) => {
      const meta = state.chartMeta[storeKey];
      if (!meta || !meta.points.length) {
        tip.classList.add("hidden");
        return;
      }
      const rect = canvas.getBoundingClientRect();
      const mx = e.clientX - rect.left;
      let nearest = meta.points[0];
      let best = Math.abs(mx - nearest.x);
      for (const p of meta.points) {
        const d = Math.abs(mx - p.x);
        if (d < best) {
          best = d;
          nearest = p;
        }
      }
      tip.classList.remove("hidden");
      tip.textContent = `${nearest.pt.time}  |  ${nearest.pt.pps} pkt/s  |  ${formatBytes(nearest.pt.bps)}/s`;
      const left = Math.min(rect.width - 210, Math.max(8, nearest.x - 70));
      tip.style.left = `${left}px`;
      tip.style.top = `${Math.max(4, nearest.y - 34)}px`;
    });

    canvas.addEventListener("mouseleave", () => tip.classList.add("hidden"));
  }

  function drawDonutChart(protocols, totalPackets) {
    const canvas = $("donutCanvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const cx = rect.width / 2;
    const cy = rect.height / 2;
    const r = Math.min(cx, cy) - 18;
    const thickness = 22;

    const colors = {
      TCP: cssVar("--tcp", "#38bdf8"),
      UDP: cssVar("--udp", "#10b981"),
      ICMP: cssVar("--icmp", "#f59e0b"),
      Other: cssVar("--other", "#94a3b8"),
    };

    ctx.clearRect(0, 0, rect.width, rect.height);
    if (!totalPackets) {
      ctx.beginPath();
      ctx.arc(cx, cy, r, 0, Math.PI * 2);
      ctx.strokeStyle = cssVar("--bg-hover", "#1c2735");
      ctx.lineWidth = thickness;
      ctx.stroke();
    } else {
      let angle = -Math.PI / 2;
      protocols.forEach((p) => {
        if (!p.packets) return;
        const slice = (p.packets / totalPackets) * Math.PI * 2;
        ctx.beginPath();
        ctx.arc(cx, cy, r, angle, angle + slice);
        ctx.strokeStyle = colors[p.protocol] || colors.Other;
        ctx.lineWidth = thickness;
        ctx.stroke();
        angle += slice;
      });
    }

    ctx.fillStyle = cssVar("--text", "#e6edf5");
    ctx.font = '600 18px "JetBrains Mono", ui-monospace, monospace';
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(totalPackets.toLocaleString(), cx, cy - 6);
    ctx.fillStyle = cssVar("--text-muted", "#6c7f92");
    ctx.font = '11.5px "Inter", sans-serif';
    ctx.fillText("packets", cx, cy + 14);

    $("donutLegend").innerHTML = protocols
      .map(
        (p) => `
        <div class="legend-item">
          <span><span class="legend-dot" style="background:${colors[p.protocol] || colors.Other}"></span>${esc(p.protocol)}</span>
          <span class="mono secondary">${p.pct.toFixed(1)}% (${p.packets})</span>
        </div>
      `
      )
      .join("");
  }

  function drawHostBarChart(hosts) {
    const canvas = $("hostBarCanvas");
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;

    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.scale(dpr, dpr);

    const w = rect.width;
    const h = rect.height;
    const top = hosts.slice(0, 6);
    ctx.clearRect(0, 0, w, h);

    if (!top.length) {
      ctx.fillStyle = cssVar("--text-muted", "#6c7f92");
      ctx.font = '12.5px "Inter", sans-serif';
      ctx.textAlign = "center";
      ctx.fillText("Waiting for host data…", w / 2, h / 2);
      return;
    }

    const labelW = 112;
    const padR = 12;
    const barArea = Math.max(40, w - labelW - padR);
    const rowH = Math.min(34, (h - 28) / top.length);
    const maxVal = Math.max(1, ...top.map((x) => x.total_bytes));

    const sentCol = cssVar("--primary", "#10b981");
    const recvCol = cssVar("--tcp", "#38bdf8");
    const textCol = cssVar("--text-secondary", "#9aaaba");

    ctx.font = '11px "JetBrains Mono", ui-monospace, monospace';
    ctx.textBaseline = "middle";

    top.forEach((host, idx) => {
      const y = 10 + idx * rowH;
      ctx.fillStyle = textCol;
      ctx.textAlign = "left";
      ctx.fillText(host.ip, 2, y + 10);

      const sentW = (host.sent_bytes / maxVal) * barArea;
      const recvW = (host.recv_bytes / maxVal) * barArea;
      ctx.fillStyle = sentCol;
      ctx.fillRect(labelW, y + 4, sentW, 12);
      ctx.fillStyle = recvCol;
      ctx.fillRect(labelW + sentW, y + 4, recvW, 12);
    });

    // Legend
    ctx.fillStyle = sentCol;
    ctx.fillRect(labelW, h - 14, 10, 8);
    ctx.fillStyle = textCol;
    ctx.fillText("Sent", labelW + 14, h - 10);
    ctx.fillStyle = recvCol;
    ctx.fillRect(labelW + 58, h - 14, 10, 8);
    ctx.fillStyle = textCol;
    ctx.fillText("Received", labelW + 72, h - 10);
  }

  function renderCharts() {
    if (!state.snapshot) return;
    if (state.activeView === "overview") {
      drawLineChart("overviewLineCanvas", state.snapshot.history, "pps", "overview");
    }
    if (state.activeView === "traffic-graph") {
      drawLineChart("trafficMainCanvas", state.snapshot.history, state.trafficMetric, "traffic");
      drawDonutChart(state.snapshot.protocols, state.snapshot.kpis.total_packets);
      drawHostBarChart(state.snapshot.hosts);
    }
  }

  function renderAll() {
    const snap = state.snapshot;
    if (!snap) return;

    const { meta, kpis } = snap;
    $("serverClock").textContent = meta.server_time;
    const chip = $("modeChip");
    chip.textContent = meta.paused ? "PAUSED" : meta.mode;
    chip.className = meta.paused ? "mode-chip paused" : "mode-chip";

    $("pauseBtn").textContent = meta.paused ? "Resume" : "Pause";
    $("livePauseBtn").textContent = meta.paused ? "Resume Stream" : "Pause Stream";
    $("connDot").className = meta.paused ? "conn-dot paused" : "conn-dot";

    const badge = $("navAlertBadge");
    if (kpis.active_alerts > 0) {
      badge.textContent = kpis.active_alerts > 99 ? "99+" : String(kpis.active_alerts);
      badge.classList.remove("hidden");
    } else {
      badge.classList.add("hidden");
    }

    renderFilterBanner();

    if (state.activeView === "overview") renderOverview(snap);
    else if (state.activeView === "alerts") renderAlerts(snap);
    else if (state.activeView === "packets") renderPackets(snap);
    else if (state.activeView === "ip-monitor") renderHosts(snap);
    else if (state.activeView === "statistics") renderStatistics(snap);
    else if (state.activeView === "live-monitor") renderLiveMonitor(snap);
    else if (state.activeView === "settings") renderSettings(snap);

    renderCharts();
  }

  // Packet Inspector Drawer
  function openPacketInspector(packetId) {
    const pkt = state.snapshot?.packets?.find((p) => String(p.id) === String(packetId));
    if (!pkt) return;

    const rows = [
      ["Packet ID", `#${pkt.id}`],
      ["Date / Time", `${pkt.date} ${pkt.time}`],
      ["Source", `${pkt.src_ip}${pkt.sport != null ? ":" + pkt.sport : ""}`],
      ["Destination", `${pkt.dst_ip}${pkt.dport != null ? ":" + pkt.dport : ""}`],
      ["Protocol", pkt.protocol],
      ["Service", pkt.service],
      ["TCP Flags", pkt.flags],
      ["Size", `${pkt.size} bytes (${formatBytes(pkt.size)})`],
    ];

    $("drawerBody").innerHTML = `
      <div class="kv-grid">
        ${rows.map(([k, v]) => `<div class="kv-key">${esc(k)}</div><div class="kv-val">${esc(v)}</div>`).join("")}
      </div>
      <div>
        <div class="kv-key" style="margin-bottom:6px;">Scapy Summary</div>
        <div class="summary-box">${esc(pkt.summary)}</div>
      </div>
      <div style="display:flex;gap:8px;flex-wrap:wrap;">
        <button type="button" class="btn btn-sm drawer-filter-ip" data-ip="${esc(pkt.src_ip)}">Filter Src ${esc(pkt.src_ip)}</button>
        <button type="button" class="btn btn-sm drawer-filter-ip" data-ip="${esc(pkt.dst_ip)}">Filter Dst ${esc(pkt.dst_ip)}</button>
      </div>
    `;

    $("drawerBackdrop").classList.remove("hidden");
    $("packetDrawer").classList.remove("hidden");
  }

  function closePacketInspector() {
    $("drawerBackdrop").classList.add("hidden");
    $("packetDrawer").classList.add("hidden");
  }

  function applyIpFilter(ip) {
    state.filters.ip = ip;
    $("filterIpInput").value = ip;
    connectStream();
    fetchStateOnce();
    showToast(`Filtered packets to ${ip}`, "success");
    switchView("packets");
  }

  function clearAllFilters() {
    state.filters = { protos: [], ip: "", port: "", q: "", limit: 120 };
    document.querySelectorAll(".filter-proto").forEach((cb) => (cb.checked = false));
    $("filterIpInput").value = "";
    $("filterPortInput").value = "";
    $("filterSearchInput").value = "";
    $("filterLimitSelect").value = "120";
    $("quickPacketSearch").value = "";
    state.quickPacketSearch = "";
    connectStream();
    fetchStateOnce();
    showToast("Filters cleared", "info");
  }

  function downloadFile(url) {
    const a = document.createElement("a");
    a.href = url;
    a.download = "";
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  // Event Wiring
  function initEvents() {
    document.querySelectorAll(".nav-btn").forEach((btn) => {
      btn.addEventListener("click", () => switchView(btn.dataset.view));
    });

    document.addEventListener("click", (e) => {
      const gotoBtn = e.target.closest("[data-goto]");
      if (gotoBtn) {
        switchView(gotoBtn.dataset.goto);
        return;
      }

      const pktRow = e.target.closest(".packet-row");
      if (pktRow) {
        openPacketInspector(pktRow.dataset.id);
        return;
      }

      const ipBtn = e.target.closest(".ip-filter-btn, .drawer-filter-ip, .host-filter-row");
      if (ipBtn && ipBtn.dataset.ip) {
        closePacketInspector();
        applyIpFilter(ipBtn.dataset.ip);
        return;
      }

      const ackBtn = e.target.closest(".ack-alert-btn");
      if (ackBtn) {
        apiPost("/api/control", { action: "ack_alert", id: Number(ackBtn.dataset.id) })
          .then(() => {
            showToast("Alert acknowledged", "success");
            fetchStateOnce();
          })
          .catch((err) => showToast(err.message, "error"));
      }
    });

    // Mobile drawer
    $("menuBtn").addEventListener("click", () => {
      $("sidebar").classList.toggle("open");
      $("sidebarOverlay").classList.toggle("open");
    });
    $("sidebarOverlay").addEventListener("click", () => {
      $("sidebar").classList.remove("open");
      $("sidebarOverlay").classList.remove("open");
    });

    // Topbar & live controls
    const togglePause = () =>
      apiPost("/api/control", { action: "toggle_pause" })
        .then((res) => {
          showToast(res.paused ? "Capture paused" : "Capture resumed", "info");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));

    $("pauseBtn").addEventListener("click", togglePause);
    $("livePauseBtn").addEventListener("click", togglePause);

    const doReset = () =>
      apiPost("/api/control", { action: "reset" })
        .then(() => {
          showToast("Session counters reset", "success");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));

    $("resetBtn").addEventListener("click", doReset);
    $("settingsResetBtn").addEventListener("click", doReset);

    // Exports
    const exportCsv = () => downloadFile("/api/export/csv");
    const exportPcap = () => downloadFile("/api/export/pcap");
    $("exportCsvTopBtn").addEventListener("click", exportCsv);
    $("exportCsvBtn").addEventListener("click", exportCsv);
    $("settingsExportCsv").addEventListener("click", exportCsv);
    $("exportPcapBtn").addEventListener("click", exportPcap);
    $("settingsExportPcap").addEventListener("click", exportPcap);

    // Theme
    $("themeToggleBtn").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });
    $("settingTheme").addEventListener("change", (e) => applyTheme(e.target.value));

    // Filters view
    $("applyFiltersBtn").addEventListener("click", () => {
      state.filters.protos = [...document.querySelectorAll(".filter-proto:checked")].map((cb) => cb.value);
      state.filters.ip = $("filterIpInput").value.trim();
      state.filters.port = $("filterPortInput").value.trim();
      state.filters.q = $("filterSearchInput").value.trim();
      state.filters.limit = Number($("filterLimitSelect").value) || 120;
      connectStream();
      fetchStateOnce();
      showToast("Filters applied", "success");
    });

    $("resetFiltersBtn").addEventListener("click", clearAllFilters);
    $("clearFiltersQuickBtn").addEventListener("click", clearAllFilters);

    $("applyTargetIpBtn").addEventListener("click", () => {
      const val = $("serverTargetIpInput").value.trim();
      apiPost("/api/control", { action: "set_target_ip", target_ip: val })
        .then(() => {
          showToast(val ? `Capture target set to ${val}` : "Monitoring all traffic", "success");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));
    });

    $("clearTargetIpBtn").addEventListener("click", () => {
      $("serverTargetIpInput").value = "";
      apiPost("/api/control", { action: "set_target_ip", target_ip: "" })
        .then(() => {
          showToast("Monitoring all traffic", "info");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));
    });

    // Alerts filters
    $("alertSeverityFilter").addEventListener("change", (e) => {
      state.alertFilters.severity = e.target.value;
      renderAll();
    });
    $("alertTypeFilter").addEventListener("change", (e) => {
      state.alertFilters.type = e.target.value;
      renderAll();
    });
    $("alertSearchInput").addEventListener("input", (e) => {
      state.alertFilters.q = e.target.value.trim();
      renderAll();
    });
    $("clearAlertsBtn").addEventListener("click", () => {
      apiPost("/api/control", { action: "clear_alerts" })
        .then(() => {
          showToast("Security alerts cleared", "success");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));
    });

    // Quick packet search
    $("quickPacketSearch").addEventListener("input", (e) => {
      state.quickPacketSearch = e.target.value.trim();
      renderAll();
    });

    // Host monitor filters
    $("hostSearchInput").addEventListener("input", (e) => {
      state.hostFilters.q = e.target.value.trim();
      renderAll();
    });
    $("hostScopeFilter").addEventListener("change", (e) => {
      state.hostFilters.scope = e.target.value;
      renderAll();
    });
    $("hostSortSelect").addEventListener("change", (e) => {
      state.hostFilters.sort = e.target.value;
      renderAll();
    });

    // Traffic graph metric buttons
    $("metricPpsBtn").addEventListener("click", () => {
      state.trafficMetric = "pps";
      $("metricPpsBtn").className = "btn btn-primary btn-sm";
      $("metricBpsBtn").className = "btn btn-sm";
      renderCharts();
    });
    $("metricBpsBtn").addEventListener("click", () => {
      state.trafficMetric = "bps";
      $("metricBpsBtn").className = "btn btn-primary btn-sm";
      $("metricPpsBtn").className = "btn btn-sm";
      renderCharts();
    });

    // Settings
    const dirtyIds = [
      "settingInterval",
      "settingDemoRate",
      "settingMaxPackets",
      "settingStoreRaw",
      "settingPortScan",
      "settingScanThreshold",
      "settingSynProbe",
      "settingCleartext",
      "settingHighPort",
    ];
    dirtyIds.forEach((id) => {
      $(id).addEventListener("input", () => {
        state.settingsDirty = true;
        $("settingsInfo").textContent = "Unsaved changes";
      });
    });

    $("settingDemoRate").addEventListener("input", (e) => {
      $("settingDemoRateLabel").textContent = `${e.target.value}/s`;
    });

    $("saveSettingsBtn").addEventListener("click", () => {
      const payload = {
        update_interval_ms: Number($("settingInterval").value),
        demo_rate: Number($("settingDemoRate").value),
        max_packets: Number($("settingMaxPackets").value),
        store_raw_packets: $("settingStoreRaw").checked,
        enable_port_scan: $("settingPortScan").checked,
        port_scan_threshold: Number($("settingScanThreshold").value),
        enable_syn_probe: $("settingSynProbe").checked,
        enable_cleartext: $("settingCleartext").checked,
        enable_high_port: $("settingHighPort").checked,
      };
      apiPost("/api/settings", payload)
        .then(() => {
          state.settingsDirty = false;
          $("settingsInfo").textContent = "Saved";
          showToast("Settings saved", "success");
          fetchStateOnce();
        })
        .catch((err) => showToast(err.message, "error"));
    });

    // Drawer close
    $("closeDrawerBtn").addEventListener("click", closePacketInspector);
    $("drawerBackdrop").addEventListener("click", closePacketInspector);
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") closePacketInspector();
    });

    // Tooltips & resize
    bindLineTooltip("overviewLineCanvas", "overviewTooltip", "overview");
    bindLineTooltip("trafficMainCanvas", "trafficTooltip", "traffic");
    window.addEventListener("resize", () => {
      if (state.snapshot) renderCharts();
    });
  }

  // Boot
  const savedTheme = localStorage.getItem("netpulse_theme") || "dark";
  applyTheme(savedTheme);
  initEvents();
  fetchStateOnce();
  connectStream();
})();
