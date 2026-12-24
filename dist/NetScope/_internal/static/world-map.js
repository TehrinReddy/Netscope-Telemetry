/**
 * Self-contained interactive Canvas World Connection Map (zero CDN deps).
 * Supports simplified continent outlines, great-circle arcs, pulsing server dots,
 * zoom/pan, and hover tooltips.
 */
(function () {
  // Simplified [lon, lat] continent polygons for clean dark-mode radar aesthetic
  const LAND_POLYGONS = [
    // North America
    [[-168,66],[-162,70],[-140,70],[-125,70],[-110,68],[-95,69],[-80,62],[-65,60],[-55,52],[-60,46],[-66,45],[-70,42],[-75,35],[-80,32],[-81,25],[-83,29],[-90,29],[-97,26],[-96,20],[-87,21],[-83,10],[-78,8],[-82,8],[-85,11],[-92,15],[-105,20],[-110,24],[-114,32],[-120,35],[-124,42],[-125,49],[-135,57],[-148,61],[-160,55],[-166,60]],
    // Greenland
    [[-44,60],[-35,66],[-20,70],[-18,80],[-35,83],[-55,81],[-68,77],[-58,70],[-50,62]],
    // South America
    [[-78,9],[-70,12],[-60,8],[-50,1],[-35,-6],[-38,-14],[-41,-22],[-48,-28],[-53,-34],[-58,-38],[-65,-42],[-68,-54],[-73,-53],[-75,-45],[-72,-35],[-70,-18],[-81,-5],[-79,2]],
    // Europe
    [[-9,37],[-9,43],[-2,43],[-4,48],[2,51],[6,53],[10,55],[10,58],[5,62],[12,66],[22,70],[30,70],[32,65],[28,60],[22,57],[20,54],[14,54],[12,48],[18,45],[20,40],[24,38],[28,41],[30,46],[20,45],[14,45],[16,40],[12,41],[9,44],[4,43],[0,39],[-5,36]],
    // UK & Ireland
    [[-6,50],[1,51],[2,53],[-2,56],[-5,58],[-6,55],[-4,52]],
    [[-10,52],[-6,52],[-6,55],[-9,55]],
    // Iceland
    [[-24,64],[-14,64],[-14,66],[-23,66]],
    // Africa
    [[-17,15],[-15,24],[-10,30],[-5,35],[10,37],[12,33],[22,32],[32,31],[36,24],[41,14],[51,12],[49,6],[41,-1],[40,-12],[35,-24],[30,-30],[25,-34],[18,-34],[14,-22],[12,-10],[9,4],[2,6],[-8,5],[-15,10]],
    // Madagascar
    [[44,-25],[47,-25],[50,-15],[48,-12],[44,-16]],
    // Asia
    [[26,41],[32,46],[40,47],[48,47],[55,52],[60,60],[65,68],[80,72],[100,74],[125,73],[150,70],[170,66],[165,60],[150,58],[140,54],[135,45],[128,36],[122,38],[121,31],[118,24],[110,20],[108,16],[104,10],[101,13],[103,2],[100,6],[97,16],[90,22],[85,20],[78,8],[72,20],[66,25],[56,26],[50,29],[48,20],[43,13],[35,28],[36,36],[28,36]],
    // Japan
    [[130,31],[135,34],[140,36],[142,41],[145,44],[141,45],[139,40],[136,37],[131,34]],
    // Indonesia / Maritime SE Asia (simplified)
    [[96,5],[102,0],[105,-6],[102,-5],[96,2]],
    [[106,-6],[115,-8],[114,-7],[106,-5]],
    [[110,1],[117,6],[119,1],[116,-3],[111,-3]],
    [[120,14],[126,7],[122,6],[120,12]],
    // Australia
    [[114,-22],[122,-18],[131,-12],[136,-12],[141,-16],[143,-11],[148,-18],[153,-27],[151,-34],[148,-38],[140,-38],[135,-33],[124,-33],[115,-34],[114,-26]],
    // New Zealand
    [[167,-46],[172,-41],[175,-37],[178,-38],[174,-43],[170,-46]],
  ];

  class WorldMap {
    constructor(canvas, tooltip) {
      this.canvas = canvas;
      this.ctx = canvas.getContext("2d");
      this.tooltip = tooltip;
      this.nodes = [];
      this.selfLoc = null;
      this.zoom = 1;
      this.panX = 0;
      this.panY = 0;
      this.dragging = false;
      this.dragStart = null;
      this.hovered = null;
      this.pulsePhase = 0;

      this._bindEvents();
      this.resize();
      window.addEventListener("resize", () => this.resize());
      this._animate();
    }

    resize() {
      const rect = this.canvas.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      this.w = Math.max(100, rect.width);
      this.h = Math.max(100, rect.height);
      this.canvas.width = this.w * dpr;
      this.canvas.height = this.h * dpr;
      this.ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      this.draw();
    }

    setData(selfLoc, nodes) {
      this.selfLoc = selfLoc;
      this.nodes = nodes || [];
      this.draw();
    }

    zoomBy(factor) {
      this.zoom = Math.max(1, Math.min(6, this.zoom * factor));
      if (this.zoom === 1) {
        this.panX = 0;
        this.panY = 0;
      }
      this.draw();
    }

    reset() {
      this.zoom = 1;
      this.panX = 0;
      this.panY = 0;
      this.draw();
    }

    project(lon, lat) {
      // Equirectangular projection clamped cleanly to [-60, 84]
      const minLat = -60, maxLat = 84;
      const clat = Math.max(minLat, Math.min(maxLat, lat));
      const baseW = this.w * this.zoom;
      const baseH = this.h * this.zoom;
      const offsetX = (this.w - baseW) / 2 + this.panX;
      const offsetY = (this.h - baseH) / 2 + this.panY;
      const x = ((lon + 180) / 360) * baseW + offsetX;
      const y = ((maxLat - clat) / (maxLat - minLat)) * baseH + offsetY;
      return [x, y];
    }

    _bindEvents() {
      this.canvas.addEventListener("mousedown", (e) => {
        this.dragging = true;
        this.dragStart = { x: e.clientX - this.panX, y: e.clientY - this.panY };
      });
      window.addEventListener("mouseup", () => {
        this.dragging = false;
      });
      window.addEventListener("mousemove", (e) => {
        if (this.dragging && this.dragStart) {
          this.panX = e.clientX - this.dragStart.x;
          this.panY = e.clientY - this.dragStart.y;
          this.draw();
          return;
        }
        const rect = this.canvas.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        if (mx < 0 || my < 0 || mx > this.w || my > this.h) {
          this.hovered = null;
          this.tooltip.hidden = true;
          return;
        }
        let found = null;
        let bestDist = 14;
        for (const n of this.nodes) {
          const [px, py] = this.project(n.lon, n.lat);
          const d = Math.hypot(mx - px, my - py);
          if (d < bestDist) {
            bestDist = d;
            found = n;
          }
        }
        this.hovered = found;
        if (found) {
          const loc = [found.city, found.country].filter(Boolean).join(", ") || "Unknown";
          const procs = found.processes.slice(0, 4).join(", ") + (found.processes.length > 4 ? "…" : "");
          this.tooltip.innerHTML =
            `<div class="tt-title">${escapeHtml(loc)}</div>` +
            `<div class="tt-sub">${escapeHtml(found.isp || "Unknown ISP")}</div>` +
            `<div class="tt-mono">${found.ipCount} IP${found.ipCount !== 1 ? "s" : ""} · ${found.connCount} conn${found.connCount !== 1 ? "s" : ""}</div>` +
            `<div class="tt-sub" style="margin-top:3px">${escapeHtml(procs)}</div>`;
          this.tooltip.style.left = Math.min(this.w - 220, Math.max(8, mx + 12)) + "px";
          this.tooltip.style.top = Math.max(8, my - 12) + "px";
          this.tooltip.hidden = false;
        } else {
          this.tooltip.hidden = true;
        }
      });
      this.canvas.addEventListener("wheel", (e) => {
        e.preventDefault();
        this.zoomBy(e.deltaY < 0 ? 1.2 : 1 / 1.2);
      }, { passive: false });
    }

    _animate() {
      this.pulsePhase = (this.pulsePhase + 0.03) % (Math.PI * 2);
      if (!document.hidden && this.nodes.length > 0) {
        this.draw();
      }
      requestAnimationFrame(() => this._animate());
    }

    draw() {
      const ctx = this.ctx;
      ctx.clearRect(0, 0, this.w, this.h);

      // Background
      ctx.fillStyle = "#070b11";
      ctx.fillRect(0, 0, this.w, this.h);

      // Subtle lat/lon grid
      ctx.strokeStyle = "rgba(38, 55, 79, 0.35)";
      ctx.lineWidth = 0.7;
      for (let lon = -150; lon <= 180; lon += 30) {
        const [x, y1] = this.project(lon, 84);
        const [, y2] = this.project(lon, -60);
        ctx.beginPath();
        ctx.moveTo(x, y1);
        ctx.lineTo(x, y2);
        ctx.stroke();
      }
      for (let lat = -40; lat <= 80; lat += 20) {
        const [x1, y] = this.project(-180, lat);
        const [x2] = this.project(180, lat);
        ctx.beginPath();
        ctx.moveTo(x1, y);
        ctx.lineTo(x2, y);
        ctx.stroke();
      }

      // Continents
      ctx.fillStyle = "#141f2e";
      ctx.strokeStyle = "#263952";
      ctx.lineWidth = 0.9;
      for (const poly of LAND_POLYGONS) {
        ctx.beginPath();
        poly.forEach(([lon, lat], idx) => {
          const [x, y] = this.project(lon, lat);
          if (idx === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        });
        ctx.closePath();
        ctx.fill();
        ctx.stroke();
      }

      // Origin point
      let origin = null;
      if (this.selfLoc && typeof this.selfLoc.lat === "number" && typeof this.selfLoc.lon === "number") {
        origin = this.project(this.selfLoc.lon, this.selfLoc.lat);
      }

      // Arcs from origin to each remote cluster
      if (origin) {
        const [ox, oy] = origin;
        for (const n of this.nodes) {
          const [tx, ty] = this.project(n.lon, n.lat);
          const dist = Math.hypot(tx - ox, ty - oy);
          const mx = (ox + tx) / 2;
          const my = (oy + ty) / 2 - Math.min(85, dist * 0.22);

          const isHover = this.hovered === n;
          ctx.beginPath();
          ctx.moveTo(ox, oy);
          ctx.quadraticCurveTo(mx, my, tx, ty);
          ctx.strokeStyle = isHover
            ? "rgba(56, 189, 248, 0.95)"
            : "rgba(56, 189, 248, 0.32)";
          ctx.lineWidth = isHover ? 2.1 : Math.min(2.2, 0.8 + n.connCount * 0.12);
          ctx.stroke();
        }
      }

      // Remote nodes
      const pulse = 0.5 + 0.5 * Math.sin(this.pulsePhase);
      for (const n of this.nodes) {
        const [x, y] = this.project(n.lon, n.lat);
        const r = Math.min(9, 3.2 + Math.sqrt(n.connCount) * 1.15);
        const isHover = this.hovered === n;

        // Soft glow ring
        ctx.beginPath();
        ctx.arc(x, y, r + 3 + pulse * 4, 0, Math.PI * 2);
        ctx.fillStyle = isHover ? "rgba(56, 189, 248, 0.28)" : "rgba(56, 189, 248, 0.11)";
        ctx.fill();

        // Core dot
        ctx.beginPath();
        ctx.arc(x, y, isHover ? r + 1.5 : r, 0, Math.PI * 2);
        ctx.fillStyle = isHover ? "#7dd3fc" : "#38bdf8";
        ctx.fill();
        ctx.strokeStyle = "#080c12";
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      // Origin marker
      if (origin) {
        const [ox, oy] = origin;
        ctx.beginPath();
        ctx.arc(ox, oy, 7 + pulse * 5, 0, Math.PI * 2);
        ctx.fillStyle = "rgba(16, 185, 129, 0.18)";
        ctx.fill();

        ctx.beginPath();
        ctx.arc(ox, oy, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = "#10b981";
        ctx.fill();
        ctx.strokeStyle = "#06131d";
        ctx.lineWidth = 1.5;
        ctx.stroke();
      }
    }
  }

  function escapeHtml(s) {
    return String(s || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  window.NetScopeWorldMap = WorldMap;
})();
