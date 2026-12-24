(function () {
  "strict";

  const $ = (id) => document.getElementById(id);
  const state = {
    snapshot: null,
    paused: false,
    publicOnly: true,
    proto: "ALL",
    connectionState: "ALL",
    search: "",
    focusPid: null,
    activeTab: "connections",
    sortKey: "process",
    sortDir: "asc",
    selectedId: null,
    pingHistory: {},
    pingTarget: null,
  };

  const map = new window.NetScopeWorldMap($("worldMap"), $("mapTooltip"));
  const throughputHistory = [];
  let lastUpdate = Date.now();
  let sessionStart = Date.now();
  let pingTimer = null;
  let snapshotRequestPending = false;
  let searchDebounce = null;
  let resizeDebounce = null;

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes) || bytes < 1000) return `${Math.max(0, Math.round(bytes || 0))} B`;
    const units = ["KB", "MB", "GB", "TB"];
    let value = bytes / 1000;
    let index = 0;
    while (value >= 1000 && index < units.length - 1) {
      value /= 1000;
      index++;
    }
    return `${value.toFixed(value >= 10 ? 1 : 2)} ${units[index]}`;
  }

  function formatBytesPerSecond(value) {
    return `${formatBytes(value)}/s`;
  }

  function formatAge(seconds) {
    if (!Number.isFinite(seconds)) return "—";
    if (seconds < 60) return `${seconds}s`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
    return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`;
  }

  function rttClass(value) {
    if (value == null) return "";
    if (value < 50) return "rtt-good";
    if (value < 150) return "rtt-mid";
    return "rtt-bad";
  }

  function stateClass(connection) {
    if (connection.state === "ESTABLISHED") return "tag-est";
    if (connection.state === "LISTEN") return "tag-listen";
    if (connection.state === "OPEN") return "tag-udp";
    if (["TIME_WAIT", "CLOSE_WAIT", "CLOSING", "LAST_ACK"].includes(connection.state)) return "tag-warn";
    return "";
  }

  function filteredConnections() {
    if (!state.snapshot) return [];
    const needle = state.search.toLowerCase().trim();
    return state.snapshot.connections.filter((connection) => {
      if (state.publicOnly && !connection.is_public) return false;
      if (state.proto !== "ALL" && connection.proto !== state.proto) return false;
      if (state.connectionState !== "ALL") {
        if (state.connectionState === "OPEN" && connection.state !== "OPEN") return false;
        if (state.connectionState !== "OPEN" && connection.state !== state.connectionState) return false;
      }
      if (state.focusPid != null && connection.pid !== state.focusPid) return false;
      if (!needle) return true;
      const haystack = [
        connection.process, connection.pid, connection.proto, connection.remote_ip,
        connection.remote_port, connection.local_ip, connection.local_port,
        connection.hostname, connection.country, connection.country_code,
        connection.region, connection.city, connection.isp, connection.org,
        connection.asn, connection.service, connection.path, connection.state,
      ].join(" ").toLowerCase();
      return haystack.includes(needle);
    });
  }

  function sortedConnections(connections) {
    const factor = state.sortDir === "asc" ? 1 : -1;
    return [...connections].sort((a, b) => {
      let av = a[state.sortKey];
      let bv = b[state.sortKey];
      if (av == null) av = "";
      if (bv == null) bv = "";
      if (typeof av === "number" && typeof bv === "number") return (av - bv) * factor;
      return String(av).localeCompare(String(bv), undefined, { numeric: true }) * factor;
    });
  }

  function updateKpis(snapshot) {
    const summary = snapshot.summary;
    const system = snapshot.system;
    $("kpiEstablished").textContent = summary.established;
    $("kpiConnsMeta").textContent =
      `Total: ${summary.total_conns} · Listen: ${summary.listening} · UDP: ${summary.udp_open}`;
    $("kpiUniqueIps").textContent = summary.unique_remote_ips;
    $("kpiCountriesMeta").textContent = `Across ${summary.countries} countries`;
    $("kpiRx").textContent = formatBytesPerSecond(system.rx_bps);
    $("kpiTx").textContent = formatBytesPerSecond(system.tx_bps);
    $("kpiCpu").textContent = `${system.cpu_pct.toFixed(1)}%`;
    $("kpiRam").textContent = `${system.mem.percent.toFixed(0)}%`;
    $("kpiRamMeta").textContent =
      `RAM: ${system.mem.used_gb} / ${system.mem.total_gb} GB`;
    $("kpiBytesMeta").textContent =
      `Session: ${formatBytes(system.total_rx_bytes)} ↓ · ${formatBytes(system.total_tx_bytes)} ↑`;
  }

  function updateProcesses(snapshot) {
    const chips = $("processChips");
    const processes = snapshot.processes.slice().sort((a, b) =>
      b.unique_public_ips - a.unique_public_ips || b.established - a.established || b.total_conns - a.total_conns
    ).slice(0, 16);
    chips.innerHTML = processes.map((process) =>
      `<button class="chip ${state.focusPid === process.pid ? "active" : ""}" data-pid="${process.pid}" title="${escapeHtml(process.path)}">
        <span>${escapeHtml(process.name)}</span>
        <span class="chip-count">${process.total_conns}</span>
      </button>`
    ).join("");
    chips.querySelectorAll("[data-pid]").forEach((chip) => {
      chip.addEventListener("click", () => {
        const pid = Number(chip.dataset.pid);
        state.focusPid = state.focusPid === pid ? null : pid;
        $("clearFocusBtn").hidden = state.focusPid == null;
        updateFocusBanner();
        render();
      });
    });
  }

  function renderInterfaces(system) {
    const body = $("interfaceTbody");
    const interfaces = system.interfaces || [];
    if (!interfaces.length) {
      body.innerHTML = '<tr><td class="empty-row" colspan="8">No active network interfaces reported by Windows</td></tr>';
      return;
    }
    body.innerHTML = interfaces.map((iface) => `<tr>
      <td><div class="proc-cell"><span class="proc-name">${escapeHtml(iface.name)}</span><span class="proc-pid">${escapeHtml(iface.description || "Adapter")}</span></div></td>
      <td>${escapeHtml(iface.status)} · ${Number(iface.speed_mbps || 0).toLocaleString()} Mbps</td>
      <td class="num"><span class="rx">${formatBytesPerSecond(iface.rx_bps || 0)}</span><br><span class="muted">${formatBytes(iface.rx_bytes)}</span></td>
      <td class="num"><span class="tx">${formatBytesPerSecond(iface.tx_bps || 0)}</span><br><span class="muted">${formatBytes(iface.tx_bytes)}</span></td>
      <td class="num">${Number(iface.rx_packets || 0).toLocaleString()} / ${Number(iface.tx_packets || 0).toLocaleString()}</td>
      <td class="num">${Number(iface.rx_errors || 0).toLocaleString()} / ${Number(iface.tx_errors || 0).toLocaleString()}</td>
      <td class="num">${Number(iface.rx_discards || 0).toLocaleString()} / ${Number(iface.tx_discards || 0).toLocaleString()}</td>
      <td class="num">${Number(iface.mtu || 0).toLocaleString()}</td>
    </tr>`).join("");
  }

  function updateFocusBanner() {
    const banner = $("focusBanner");
    if (state.focusPid == null) {
      banner.hidden = true;
      return;
    }
    const process = state.snapshot.processes.find((item) => item.pid === state.focusPid);
    if (!process) {
      banner.hidden = true;
      return;
    }
    banner.hidden = false;
    $("focusName").textContent = process.name;
    $("focusPid").textContent = `PID ${process.pid}`;
    $("focusPath").textContent = process.path || "Executable path unavailable";
    $("focusCpu").textContent = `${process.cpu_pct.toFixed(1)}%`;
    $("focusMem").textContent = `${process.mem_mb.toFixed(1)} MB`;
    $("focusIps").textContent = process.unique_public_ips;
    $("focusCountries").textContent = process.countries.join(", ") || "—";
  }

  function updateCountries(snapshot) {
    const countries = snapshot.countries.slice(0, 8);
    $("countriesCountLabel").textContent = snapshot.countries.length;
    if (!countries.length) {
      $("countryBars").innerHTML = '<div class="muted">No public destinations yet</div>';
      return;
    }
    const max = Math.max(...countries.map((country) => country.unique_ips), 1);
    $("countryBars").innerHTML = countries.map((country) =>
      `<div class="cbar-row">
        <div class="cbar-label" title="${escapeHtml(country.country)}">${escapeHtml(country.country)}</div>
        <div class="cbar-track"><div class="cbar-fill" style="width:${(country.unique_ips / max) * 100}%"></div></div>
        <div class="cbar-val">${country.unique_ips} IP</div>
      </div>`
    ).join("");
  }

  function renderConnections(connections) {
    const tbody = $("connTbody");
    if (!connections.length) {
      tbody.innerHTML = '<tr><td class="empty-row" colspan="9">No matching connections</td></tr>';
      return;
    }
    tbody.innerHTML = sortedConnections(connections).slice(0, 800).map((connection) => {
      const location = [connection.city, connection.country_code || connection.country].filter(Boolean).join(", ");
      let ping = '<button class="ping-mini" title="Ping remote IP">PING</button>';
      if (connection.rtt_ms != null) {
        ping = `<span class="${rttClass(connection.rtt_ms)}">${connection.rtt_ms} ms</span>`;
      }
      return `<tr data-id="${escapeHtml(connection.id)}" class="${state.selectedId === connection.id ? "selected" : ""}">
        <td><div class="proc-cell"><span class="proc-name">${escapeHtml(connection.process)}</span><span class="proc-pid">PID ${connection.pid}</span></div></td>
        <td><span class="tag ${connection.proto === "TCP" ? "tag-tcp" : "tag-udp"}">${escapeHtml(connection.proto)}</span></td>
        <td class="mono">${escapeHtml(connection.remote_ip)}${connection.remote_port ? ":" + connection.remote_port : ""}</td>
        <td>${connection.service ? `<span class="tag tag-svc">${escapeHtml(connection.service)}</span>` : ""}${escapeHtml(connection.hostname || "—")}</td>
        <td>${escapeHtml(location || connection.geo_status || "—")}</td>
        <td title="${escapeHtml(connection.org)}">${escapeHtml(connection.isp || "—")}</td>
        <td><span class="tag ${stateClass(connection)}">${escapeHtml(connection.state)}</span></td>
        <td class="num ping-cell" data-ip="${escapeHtml(connection.remote_ip)}">${ping}</td>
        <td class="num">${formatAge(connection.age_s)}</td>
      </tr>`;
    }).join("");

    tbody.querySelectorAll("tr[data-id]").forEach((row) => {
      row.addEventListener("click", (event) => {
        if (event.target.classList.contains("ping-mini")) {
          event.stopPropagation();
          pingAddress(row.querySelector(".ping-cell").dataset.ip);
          return;
        }
        state.selectedId = row.dataset.id;
        const connection = state.snapshot.connections.find((item) => item.id === state.selectedId);
        if (connection) openDrawer(connection);
        renderConnections(filteredConnections());
      });
    });
  }

  function renderProcesses() {
    const tbody = $("procTbody");
    const processes = state.snapshot.processes;
    if (!processes.length) {
      tbody.innerHTML = '<tr><td class="empty-row" colspan="10">No processes found</td></tr>';
      return;
    }
    tbody.innerHTML = processes.map((process) =>
      `<tr data-pid="${process.pid}">
        <td><div class="proc-cell"><span class="proc-name">${escapeHtml(process.name)}</span><span class="proc-pid mono">${escapeHtml(process.path || "—")}</span></div></td>
        <td class="num mono">${process.pid}</td>
        <td class="num">${process.unique_public_ips}</td>
        <td class="num">${process.established}</td>
        <td class="num">${process.udp}</td>
        <td class="num">${process.listening}</td>
        <td>${escapeHtml(process.countries.join(", ") || "—")}</td>
        <td>${escapeHtml(process.top_isp || "—")}</td>
        <td class="num">${process.cpu_pct.toFixed(1)}%</td>
        <td class="num">${process.mem_mb.toFixed(1)} MB</td>
      </tr>`
    ).join("");
    tbody.querySelectorAll("tr[data-pid]").forEach((row) => {
      row.addEventListener("click", () => {
        state.focusPid = Number(row.dataset.pid);
        $("clearFocusBtn").hidden = false;
        updateFocusBanner();
        render();
        switchTab("connections");
      });
    });
  }

  function renderEvents() {
    const tbody = $("eventTbody");
    const events = state.snapshot.events;
    if (!events.length) {
      tbody.innerHTML = '<tr><td class="empty-row" colspan="7">No public connection events yet</td></tr>';
      return;
    }
    tbody.innerHTML = events.map((event) => {
      const date = new Date(event.ts * 1000);
      return `<tr>
        <td class="mono">${escapeHtml(date.toLocaleTimeString())}</td>
        <td><span class="tag ${event.type === "OPEN" ? "tag-est" : "tag-close"}">${escapeHtml(event.type)}</span></td>
        <td>${escapeHtml(event.process)} <span class="muted">PID ${event.pid}</span></td>
        <td><span class="tag ${event.proto === "TCP" ? "tag-tcp" : "tag-udp"}">${escapeHtml(event.proto)}</span></td>
        <td class="mono">${escapeHtml(event.remote)}</td>
        <td>${escapeHtml(event.location || "—")}</td>
        <td>${escapeHtml(event.isp || "—")}</td>
      </tr>`;
    }).join("");
  }

  function renderMap() {
    const nodesByLocation = new Map();
    for (const connection of state.snapshot.connections) {
      if (!connection.is_public || connection.lat == null || connection.lon == null) continue;
      if (state.focusPid != null && connection.pid !== state.focusPid) continue;
      const key = `${connection.lat.toFixed(2)},${connection.lon.toFixed(2)}`;
      if (!nodesByLocation.has(key)) {
        nodesByLocation.set(key, {
          lat: connection.lat,
          lon: connection.lon,
          city: connection.city,
          country: connection.country,
          isp: connection.isp,
          ipCount: 0,
          connCount: 0,
          ips: new Set(),
          processes: new Set(),
        });
      }
      const node = nodesByLocation.get(key);
      node.connCount++;
      node.ips.add(connection.remote_ip);
      node.processes.add(connection.process);
    }
    const nodes = [...nodesByLocation.values()].map((node) => ({
      ...node,
      ipCount: node.ips.size,
      processes: [...node.processes],
    }));
    map.setData(state.snapshot.self_location, nodes);
  }

  function drawThroughputChart() {
    const canvas = $("throughputChart");
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(100, rect.width * dpr);
    canvas.height = Math.max(100, rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const width = rect.width;
    const height = rect.height;
    ctx.clearRect(0, 0, width, height);
    ctx.fillStyle = "#080c12";
    ctx.fillRect(0, 0, width, height);

    ctx.strokeStyle = "rgba(38,55,79,.45)";
    ctx.lineWidth = 1;
    for (let i = 1; i < 4; i++) {
      const y = (height / 4) * i;
      ctx.beginPath();
      ctx.moveTo(0, y);
      ctx.lineTo(width, y);
      ctx.stroke();
    }
    if (!throughputHistory.length) return;
    const maxValue = Math.max(
      1024,
      ...throughputHistory.flatMap((point) => [point.rx, point.tx])
    ) * 1.12;

    function drawSeries(key, color) {
      ctx.beginPath();
      throughputHistory.forEach((point, index) => {
        const x = throughputHistory.length === 1
          ? width
          : (index / (throughputHistory.length - 1)) * width;
        const y = height - (point[key] / maxValue) * (height - 10);
        if (index === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 1.8;
      ctx.stroke();
    }
    drawSeries("rx", "#10b981");
    drawSeries("tx", "#a78bfa");
  }

  function render() {
    if (!state.snapshot) return;
    updateKpis(state.snapshot);
    renderInterfaces(state.snapshot.system);
    updateProcesses(state.snapshot);
    updateFocusBanner();
    updateCountries(state.snapshot);
    renderConnections(filteredConnections());
    renderProcesses();
    renderEvents();
    renderMap();

    const selfLocation = state.snapshot.self_location || {};
    $("selfLocationText").textContent =
      [selfLocation.city, selfLocation.country].filter(Boolean).join(", ") || "Locating host...";

    $("tabCountConns").textContent = filteredConnections().length;
    $("tabCountProcs").textContent = state.snapshot.processes.length;
    $("tabCountEvents").textContent = state.snapshot.events.length;
    $("tableMeta").textContent = `Updated ${new Date().toLocaleTimeString()}`;
  }

  async function fetchSnapshot() {
    if (state.paused || snapshotRequestPending || document.hidden) return;
    snapshotRequestPending = true;
    try {
      const response = await fetch("/api/snapshot", { cache: "no-store" });
      if (!response.ok) throw new Error(`Snapshot request failed: ${response.status}`);
      const snapshot = await response.json();
      state.snapshot = snapshot;
      throughputHistory.push({
        rx: snapshot.system.rx_bps,
        tx: snapshot.system.tx_bps,
      });
      if (throughputHistory.length > 90) throughputHistory.shift();
      render();
      drawThroughputChart();
      lastUpdate = Date.now();
    } catch (error) {
      $("liveDot").classList.add("paused");
      $("tableMeta").textContent = "Telemetry connection lost";
      console.error(error);
    }
    finally {
      snapshotRequestPending = false;
    }
  }

  async function pingAddress(ip) {
    if (!ip || ip === "*") return;
    $("dRttStatus").textContent = "Pinging...";
    try {
      const response = await fetch(`/api/ping?ip=${encodeURIComponent(ip)}`);
      if (!response.ok) throw new Error(`Ping request failed: ${response.status}`);
      const result = await response.json();
      state.pingHistory[ip] = result.history || [];
      if (result.ok) {
        $("dRttValue").textContent = `${result.rtt_ms} ms`;
        $("dRttValue").className = `rtt-big ${rttClass(result.rtt_ms)}`;
        $("dRttStatus").textContent = result.ttl != null ? `TTL ${result.ttl}` : "Reply received";
      } else {
        $("dRttValue").textContent = "Timeout";
        $("dRttValue").className = "rtt-big rtt-bad";
        $("dRttStatus").textContent = result.error || "No reply";
      }
      drawRttSparkline(ip);
      updatePingStats(ip);
    } catch (error) {
      $("dRttValue").textContent = "Error";
      $("dRttStatus").textContent = error.message;
    }
  }

  function updatePingStats(ip) {
    const points = (state.pingHistory[ip] || []).slice(-25);
    const replies = points.filter((point) => point.ok && point.rtt_ms != null).map((point) => point.rtt_ms);
    const loss = points.length ? ((points.length - replies.length) / points.length) * 100 : 0;
    const average = replies.length ? replies.reduce((sum, value) => sum + value, 0) / replies.length : null;
    const jitter = replies.length > 1
      ? replies.slice(1).reduce((sum, value, index) => sum + Math.abs(value - replies[index]), 0) / (replies.length - 1)
      : null;
    $("dRttStats").textContent = `${replies.length}/${points.length} replies · ${loss.toFixed(0)}% loss · ${average == null ? "—" : `avg ${average.toFixed(1)} ms`} · ${jitter == null ? "jitter —" : `jitter ${jitter.toFixed(1)} ms`}`;
  }

  function setPingMonitor(ip) {
    if (!ip || ip === "*") return;
    state.pingTarget = ip;
    if (pingTimer) clearInterval(pingTimer);
    pingAddress(ip);
    pingTimer = setInterval(() => {
      if (state.pingTarget) pingAddress(state.pingTarget);
    }, 2000);
  }

  function drawRttSparkline(ip) {
    const canvas = $("rttSparkline");
    const rect = canvas.getBoundingClientRect();
    const dpr = window.devicePixelRatio || 1;
    canvas.width = Math.max(100, rect.width * dpr);
    canvas.height = 56 * dpr;
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, 56);
    const values = (state.pingHistory[ip] || [])
      .filter((point) => point.ok && point.rtt_ms != null)
      .map((point) => point.rtt_ms);
    if (!values.length) return;
    const max = Math.max(...values, 1) * 1.15;
    ctx.beginPath();
    values.forEach((value, index) => {
      const x = values.length === 1 ? rect.width : (index / (values.length - 1)) * rect.width;
      const y = 52 - (value / max) * 46;
      if (index === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = "#10b981";
    ctx.lineWidth = 2;
    ctx.stroke();
  }

  function openDrawer(connection) {
    $("detailDrawer").classList.add("open");
    $("detailDrawer").setAttribute("aria-hidden", "false");
    $("drawerBackdrop").hidden = false;
    $("dRemoteIp").textContent = connection.remote_ip;
    $("dProcName").textContent = connection.process;
    $("dPid").textContent = connection.pid;
    $("dProcRes").textContent = `${connection.cpu_pct.toFixed(1)}% / ${connection.mem_mb.toFixed(1)} MB`;
    $("dProcPath").textContent = connection.path || "Unavailable";
    $("dProto").textContent = `${connection.proto} / ${connection.family}`;
    $("dState").textContent = connection.state;
    $("dLocal").textContent = `${connection.local_ip}:${connection.local_port}`;
    $("dRemote").textContent = `${connection.remote_ip}:${connection.remote_port}`;
    $("dService").textContent = connection.service || "Unknown";
    $("dHostname").textContent = connection.hostname || "—";
    $("dAge").textContent = formatAge(connection.age_s);
    $("dLocation").textContent =
      [connection.city, connection.region, connection.country].filter(Boolean).join(", ") || "Not available";
    $("dCoords").textContent =
      connection.lat != null && connection.lon != null ? `${connection.lat}, ${connection.lon}` : "—";
    $("dIsp").textContent = connection.isp || "—";
    $("dOrg").textContent = connection.org || "—";
    $("dAsn").textContent = connection.asn || "—";
    $("dFlags").textContent =
      [connection.hosting ? "Hosting" : "", connection.proxy ? "Proxy" : "", connection.is_public ? "Public" : "Private"]
        .filter(Boolean).join(" · ");
    $("dRttValue").textContent = connection.rtt_ms != null ? `${connection.rtt_ms} ms` : "—";
    $("dRttStatus").textContent = connection.rtt_ms != null ? "Last ping result" : 'Click "Ping IP" to measure RTT';
    state.selectedId = connection.id;
    drawRttSparkline(connection.remote_ip);
  }

  function closeDrawer() {
    $("detailDrawer").classList.remove("open");
    $("detailDrawer").setAttribute("aria-hidden", "true");
    $("drawerBackdrop").hidden = true;
  }

  function switchTab(tab) {
    state.activeTab = tab;
    document.querySelectorAll(".tab").forEach((button) =>
      button.classList.toggle("active", button.dataset.tab === tab)
    );
    document.querySelectorAll(".tab-pane").forEach((pane) =>
      pane.classList.toggle("active", pane.id === `pane-${tab}`)
    );
  }

  $("searchInput").addEventListener("input", (event) => {
    const value = event.target.value;
    $("clearSearchBtn").hidden = !value;
    if (searchDebounce) clearTimeout(searchDebounce);
    searchDebounce = setTimeout(() => {
      state.search = value;
      render();
    }, 120);
  });
  $("clearSearchBtn").addEventListener("click", () => {
    $("searchInput").value = "";
    state.search = "";
    $("clearSearchBtn").hidden = true;
    render();
  });
  $("publicOnlyBtn").addEventListener("click", (event) => {
    state.publicOnly = !state.publicOnly;
    event.currentTarget.classList.toggle("active", state.publicOnly);
    render();
  });
  $("protoFilter").addEventListener("change", (event) => {
    state.proto = event.target.value;
    render();
  });
  $("stateFilter").addEventListener("change", (event) => {
    state.connectionState = event.target.value;
    render();
  });
  $("pauseBtn").addEventListener("click", (event) => {
    state.paused = !state.paused;
    event.currentTarget.textContent = state.paused ? "Resume" : "Pause";
    $("liveDot").classList.toggle("paused", state.paused);
    if (!state.paused) fetchSnapshot();
  });
  $("clearFocusBtn").addEventListener("click", () => {
    state.focusPid = null;
    $("clearFocusBtn").hidden = true;
    render();
  });
  document.querySelectorAll(".tab").forEach((button) =>
    button.addEventListener("click", () => switchTab(button.dataset.tab))
  );
  document.querySelectorAll("thead th[data-sort]").forEach((header) =>
    header.addEventListener("click", () => {
      const key = header.dataset.sort;
      if (state.sortKey === key) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else {
        state.sortKey = key;
        state.sortDir = "asc";
      }
      document.querySelectorAll("thead th[data-sort]").forEach((item) =>
        item.classList.remove("sorted-asc", "sorted-desc")
      );
      header.classList.add(state.sortDir === "asc" ? "sorted-asc" : "sorted-desc");
      renderConnections(filteredConnections());
    })
  );

  $("closeDrawerBtn").addEventListener("click", closeDrawer);
  $("drawerBackdrop").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape") closeDrawer();
  });
  $("drawerPingBtn").addEventListener("click", () => {
    if (state.selectedId && state.snapshot) {
      const connection = state.snapshot.connections.find((item) => item.id === state.selectedId);
      if (connection) setPingMonitor(connection.remote_ip);
    }
  });
  $("drawerCopyIpBtn").addEventListener("click", async () => {
    if (!state.selectedId || !state.snapshot) return;
    const connection = state.snapshot.connections.find((item) => item.id === state.selectedId);
    if (!connection) return;
    try {
      await navigator.clipboard.writeText(connection.remote_ip);
      $("drawerCopyIpBtn").textContent = "Copied";
      setTimeout(() => { $("drawerCopyIpBtn").textContent = "Copy IP"; }, 900);
    } catch {
      $("drawerCopyIpBtn").textContent = "Copy unavailable";
    }
  });
  $("drawerFocusProcBtn").addEventListener("click", () => {
    if (!state.selectedId || !state.snapshot) return;
    const connection = state.snapshot.connections.find((item) => item.id === state.selectedId);
    if (!connection) return;
    state.focusPid = connection.pid;
    $("clearFocusBtn").hidden = false;
    closeDrawer();
    updateFocusBanner();
    render();
  });
  $("mapZoomIn").addEventListener("click", () => map.zoomBy(1.25));
  $("mapZoomOut").addEventListener("click", () => map.zoomBy(0.8));
  $("mapReset").addEventListener("click", () => map.reset());

  window.addEventListener("resize", () => {
    if (resizeDebounce) clearTimeout(resizeDebounce);
    resizeDebounce = setTimeout(drawThroughputChart, 100);
  });

  fetchSnapshot();
  setInterval(fetchSnapshot, 1000);
})();
