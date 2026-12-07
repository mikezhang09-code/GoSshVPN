(() => {
  const $ = (id) => document.getElementById(id);
  const state = {
    status: { daemon_online: false, state: "offline" },
    vps: [],
    activeProfile: "",
    logs: [],
    selectedMode: "proxy",
    rxHistory: new Array(60).fill(0),
    txHistory: new Array(60).fill(0),
    busy: false,
  };

  let toastTimer = null;
  function toast(msg, isErr = false) {
    const el = $("toast");
    el.textContent = msg;
    el.className = "toast " + (isErr ? "err" : "ok");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.classList.add("hidden"), 4000);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      ...opts,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function fmtBytes(b) {
    if (!b || b < 0) return "0 B";
    if (b >= 1 << 30) return (b / (1 << 30)).toFixed(1) + " GiB";
    if (b >= 1 << 20) return (b / (1 << 20)).toFixed(1) + " MiB";
    if (b >= 1 << 10) return (b / (1 << 10)).toFixed(1) + " KiB";
    return Math.round(b) + " B";
  }

  function fmtDuration(sec) {
    sec = Math.max(0, Math.floor(sec || 0));
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  function esc(str) {
    return String(str ?? "").replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  // Navigation tabs
  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".view").forEach((v) => v.classList.remove("active"));
      btn.classList.add("active");
      $("view-" + btn.dataset.view).classList.add("active");
    });
  });

  // Mode toggle
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const nextMode = btn.dataset.mode;
      state.selectedMode = nextMode;
      renderModeButtons();
      if (state.status.daemon_online && state.status.state === "connected" && state.status.mode !== nextMode) {
        await connectProfile(state.status.active_profile, nextMode);
      }
    });
  });

  function renderModeButtons() {
    $("mode-proxy").classList.toggle("active", state.selectedMode === "proxy");
    $("mode-tun").classList.toggle("active", state.selectedMode === "tun");
  }

  // Power button
  $("power-btn").addEventListener("click", async () => {
    if (state.busy) return;
    if (!state.status.daemon_online) {
      toast("Daemon is offline. Start it with: sudo sshvpn daemon", true);
      return;
    }
    if (state.status.state === "connected") {
      await disconnectVPN();
    } else {
      const target = $("vps-select").value || state.activeProfile;
      if (!target) {
        toast("Add a VPS server first.", true);
        return;
      }
      await connectProfile(target, state.selectedMode);
    }
  });

  // Quick VPS dropdown switch when already connected
  $("vps-select").addEventListener("change", async () => {
    const target = $("vps-select").value;
    if (state.status.daemon_online && state.status.state === "connected" && target && target !== state.status.active_profile) {
      await connectProfile(target, state.selectedMode);
    }
  });

  async function connectProfile(name, mode) {
    state.busy = true;
    $("power-btn").className = "power-btn connecting";
    $("conn-state").textContent = "Connecting…";
    try {
      await api("/api/connect", {
        method: "POST",
        body: JSON.stringify({ profile: name, mode: mode || "" }),
      });
      toast(`Connected to ${name}`);
      await poll();
    } catch (e) {
      toast("Connect failed: " + e.message, true);
    } finally {
      state.busy = false;
    }
  }

  async function disconnectVPN() {
    state.busy = true;
    try {
      await api("/api/disconnect", { method: "POST" });
      toast("Disconnected");
      await poll();
    } catch (e) {
      toast("Disconnect failed: " + e.message, true);
    } finally {
      state.busy = false;
    }
  }

  // Copy proxy exports
  $("copy-env-btn").addEventListener("click", async () => {
    const httpAddr = state.status.http_listen || "127.0.0.1:8080";
    const s5Addr = state.status.socks5_listen || "127.0.0.1:1080";
    const snippet = `export http_proxy=http://${httpAddr} https_proxy=http://${httpAddr} all_proxy=socks5h://${s5Addr}`;
    try {
      await navigator.clipboard.writeText(snippet);
      toast("Copied proxy environment exports");
    } catch {
      toast(snippet);
    }
  });

  // Reload split rules
  $("reload-split-btn").addEventListener("click", async () => {
    try {
      const res = await api("/api/reload-split", { method: "POST" });
      toast(`Reloaded split rules (${res.cidrs} CIDRs)`);
      await poll();
    } catch (e) {
      toast("Reload split failed: " + e.message, true);
    }
  });

  // Cleanup stale routes
  $("cleanup-btn").addEventListener("click", async () => {
    if (!confirm("Remove stale TUN routes and disarm nftables kill switch?")) return;
    try {
      await api("/api/cleanup", { method: "POST" });
      toast("Stale TUN/nft artefacts cleaned up");
    } catch (e) {
      toast("Cleanup failed: " + e.message, true);
    }
  });

  // Add VPS modal
  const openModal = () => {
    $("vps-form").reset();
    $("pubkey-box").classList.add("hidden");
    $("modal-backdrop").classList.remove("hidden");
  };
  const closeModal = () => $("modal-backdrop").classList.add("hidden");
  $("open-add-btn").addEventListener("click", openModal);
  $("close-modal-btn").addEventListener("click", closeModal);
  $("cancel-modal-btn").addEventListener("click", closeModal);

  $("gen-key-btn").addEventListener("click", async () => {
    const name = $("vps-form").elements["name"].value.trim();
    if (!name) {
      toast("Enter a VPS Name first before generating a key.", true);
      return;
    }
    try {
      const res = await api("/api/vps/gen-key", {
        method: "POST",
        body: JSON.stringify({ name }),
      });
      $("key-file-input").value = res.key_file;
      $("pubkey-text").value = res.pub_key;
      $("pubkey-box").classList.remove("hidden");
      toast("Generated ed25519 SSH keypair");
    } catch (e) {
      toast("Key generation failed: " + e.message, true);
    }
  });

  $("copy-pubkey-btn").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("pubkey-text").value);
      toast("Public key copied");
    } catch {
      toast("Select and copy the public key manually");
    }
  });

  $("vps-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const payload = {
      name: String(fd.get("name") || "").trim(),
      host: String(fd.get("host") || "").trim(),
      port: Number(fd.get("port") || 22),
      user: String(fd.get("user") || "root").trim(),
      key_file: String(fd.get("key_file") || "").trim(),
      mode: String(fd.get("mode") || "proxy"),
      pool_size: Number(fd.get("pool_size") || 2),
      kill_switch: String(fd.get("mode")) === "tun",
    };
    try {
      await api("/api/vps", { method: "POST", body: JSON.stringify(payload) });
      toast(`Saved VPS "${payload.name}"`);
      closeModal();
      await poll();
    } catch (e) {
      toast("Save failed: " + e.message, true);
    }
  });

  // Log filters
  $("log-level-filter").addEventListener("change", renderLogs);
  $("log-search").addEventListener("input", renderLogs);

  function renderStatus() {
    const st = state.status;
    const online = !!st.daemon_online;
    $("offline-banner").classList.toggle("hidden", online);
    const pill = $("daemon-pill");
    pill.textContent = online ? "● Daemon online" : "○ Daemon offline";
    pill.className = "pill " + (online ? "pill-green" : "pill-amber");

    if (!state.busy) {
      const btn = $("power-btn");
      btn.className = "power-btn " + (st.state || "disconnected");
      if (!online) {
        $("conn-state").textContent = "Daemon Offline";
        $("conn-sub").textContent = "Start sshvpn daemon to connect";
      } else if (st.state === "connected") {
        $("conn-state").textContent = `Connected — ${st.active_profile}`;
        $("conn-sub").textContent = `${st.user}@${st.host}:${st.port} · ${st.disconnects || 0} disconnects`;
        state.selectedMode = st.mode || "proxy";
        renderModeButtons();
      } else if (st.state === "error") {
        $("conn-state").textContent = "Connection Error";
        $("conn-sub").textContent = st.last_error || "Check logs for details";
      } else {
        $("conn-state").textContent = "Disconnected";
        $("conn-sub").textContent = state.vps.length ? "Click power to connect" : "Add a VPS server to get started";
      }
    }

    const connected = online && st.state === "connected";
    $("badge-mode").classList.toggle("hidden", !connected);
    $("badge-mode").textContent = (st.mode || "proxy").toUpperCase();
    $("badge-ks").classList.toggle("hidden", !(connected && st.kill_switch));
    $("badge-uptime").classList.toggle("hidden", !connected);
    $("badge-uptime").textContent = "Uptime " + fmtDuration(st.uptime_seconds);

    $("rx-rate").textContent = fmtBytes(st.rx_bytes_per_sec) + "/s";
    $("tx-rate").textContent = fmtBytes(st.tx_bytes_per_sec) + "/s";
    $("rx-total").textContent = fmtBytes(st.rx_bytes);
    $("tx-total").textContent = fmtBytes(st.tx_bytes);

    $("ep-socks5").textContent = st.socks5_listen || "127.0.0.1:1080";
    $("ep-http").textContent = st.http_listen || "127.0.0.1:8080";
    $("ep-dns").textContent = st.dns_listen || "127.0.0.1:53";
    const hitPct = st.dns_queries > 0 ? ((st.dns_cache_hits * 100) / st.dns_queries).toFixed(1) : "0.0";
    $("stat-dns").textContent = `${st.dns_queries || 0} queries (${hitPct}% hits)`;
    $("stat-split").textContent = String(st.split_cidrs || 0);

    // Tunnel pool grid
    const tunnels = st.tunnels || [];
    $("pool-summary").textContent = `${st.healthy_tunnels || 0} / ${st.total_tunnels || 0} healthy`;
    const grid = $("tunnel-grid");
    if (!tunnels.length) {
      grid.innerHTML = `<div class="muted">No active tunnels.</div>`;
    } else {
      grid.innerHTML = tunnels.map((t) => `
        <div class="tunnel-tile">
          <div class="t-head">
            <span>Tunnel #${t.id}</span>
            <span class="${t.healthy ? "dot-ok" : "dot-bad"}">${t.healthy ? "● Healthy" : "● Down"}</span>
          </div>
          <div class="muted">RTT: ${t.rtt_ms > 0 ? t.rtt_ms + " ms" : "—"} · In-flight: ${t.inflight}</div>
          <div class="muted" style="font-size:11.5px;margin-top:2px;">${esc(t.socks_addr)}</div>
        </div>
      `).join("");
    }
  }

  function renderVPS() {
    // Update quick dropdown without losing selection
    const sel = $("vps-select");
    const prev = sel.value;
    sel.innerHTML = state.vps.length
      ? state.vps.map((p) => `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.host)})</option>`).join("")
      : `<option value="">No VPS configured</option>`;
    const desired = (state.status.state === "connected" && state.status.active_profile) || prev || state.activeProfile;
    if (desired && state.vps.some((p) => p.name === desired)) {
      sel.value = desired;
    }

    const tbody = $("vps-tbody");
    if (!state.vps.length) {
      tbody.innerHTML = `<tr><td colspan="5" class="muted">No VPS servers yet. Click "+ Add VPS" to add one.</td></tr>`;
      return;
    }
    tbody.innerHTML = state.vps.map((p) => {
      const isActive = state.status.daemon_online && state.status.state === "connected" && state.status.active_profile === p.name;
      const rtt = p.last_rtt_ms > 0 ? `${p.last_rtt_ms} ms` : "—";
      return `
        <tr>
          <td><strong>${esc(p.name)}</strong> ${isActive ? '<span class="badge badge-green">ACTIVE</span>' : ""}</td>
          <td><code>${esc(p.user)}@${esc(p.host)}:${p.port}</code></td>
          <td><span class="badge badge-muted">${esc((p.mode || "proxy").toUpperCase())}</span></td>
          <td>${rtt}</td>
          <td class="right">
            <div class="actions">
              <button class="btn btn-sm ${isActive ? "" : "btn-primary"}" data-act="connect" data-name="${esc(p.name)}">${isActive ? "Reconnect" : "Connect"}</button>
              <button class="btn btn-sm" data-act="test" data-name="${esc(p.name)}">Test</button>
              <button class="btn btn-sm btn-danger" data-act="delete" data-name="${esc(p.name)}">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join("");

    tbody.querySelectorAll("button[data-act]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const act = btn.dataset.act;
        const name = btn.dataset.name;
        if (act === "connect") {
          await connectProfile(name, "");
        } else if (act === "test") {
          toast(`Testing ${name}…`);
          try {
            const res = await api("/api/vps/test", { method: "POST", body: JSON.stringify({ name }) });
            if (res.ssh_auth_ok) {
              toast(`${name} OK — TCP ${res.tcp_rtt_ms}ms, SSH ${res.total_rtt_ms}ms`);
            } else {
              toast(`${name} failed: ${res.error}`, true);
            }
            await poll();
          } catch (e) {
            toast("Test failed: " + e.message, true);
          }
        } else if (act === "delete") {
          if (!confirm(`Delete VPS profile "${name}"?`)) return;
          try {
            await api(`/api/vps?name=${encodeURIComponent(name)}`, { method: "DELETE" });
            toast(`Deleted "${name}"`);
            await poll();
          } catch (e) {
            toast("Delete failed: " + e.message, true);
          }
        }
      });
    });
  }

  function renderLogs() {
    const lvl = $("log-level-filter").value;
    const q = $("log-search").value.trim().toLowerCase();
    const filtered = state.logs.filter((line) => {
      if (lvl !== "ALL" && !line.includes(` ${lvl} `)) return false;
      if (q && !line.toLowerCase().includes(q)) return false;
      return true;
    });
    const box = $("log-output");
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
    box.textContent = filtered.length ? filtered.join("\n") : "No matching logs.";
    if (atBottom) box.scrollTop = box.scrollHeight;
  }

  function drawChart() {
    const canvas = $("speed-chart");
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height;
    ctx.clearRect(0, 0, w, h);

    const maxVal = Math.max(1024, ...state.rxHistory, ...state.txHistory);
    // Subtle grid lines
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = 1;
    for (let i = 1; i <= 3; i++) {
      const y = (h * i) / 4;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
    }

    const drawSeries = (arr, color, fill) => {
      ctx.beginPath();
      const step = w / (arr.length - 1);
      arr.forEach((v, i) => {
        const x = i * step;
        const y = h - 6 - (v / maxVal) * (h - 14);
        if (i === 0) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      });
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.stroke();
      ctx.lineTo(w, h); ctx.lineTo(0, h); ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    };
    drawSeries(state.rxHistory, "#22c55e", "rgba(34,197,94,0.12)");
    drawSeries(state.txHistory, "#38bdf8", "rgba(56,189,248,0.10)");
  }

  async function poll() {
    try {
      const [st, vpsResp, logsResp] = await Promise.all([
        api("/api/status"),
        api("/api/vps"),
        api("/api/logs"),
      ]);
      state.status = st;
      state.vps = vpsResp.profiles || [];
      state.activeProfile = vpsResp.active || "";
      state.logs = logsResp.lines || [];

      state.rxHistory.push(st.rx_bytes_per_sec || 0);
      state.rxHistory.shift();
      state.txHistory.push(st.tx_bytes_per_sec || 0);
      state.txHistory.shift();

      renderStatus();
      renderVPS();
      renderLogs();
      drawChart();
    } catch {
      // GUI server temporarily unreachable
    }
  }

  poll();
  setInterval(poll, 1000);
})();
