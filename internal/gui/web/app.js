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
    files: {
      loaded: false,
      profile: "",
      local: { pathB64: "", path: "", parentPathB64: "", entries: [], selected: new Set(), loading: false },
      remote: { pathB64: "", path: "", parentPathB64: "", entries: [], selected: new Set(), loading: false },
      transfer: null,
    },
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
      if (btn.dataset.view === "files") loadFilesView();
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

  // Windows builds have proxy mode only: hide the TUN controls (mode
  // toggle, TUN default in Add VPS, route cleanup) once the server says
  // so. Runs on every status poll but changes the page only once.
  let platformApplied = false;
  function daemonStartCmd() {
    return state.status.platform === "windows" ? "sshvpn start" : "sudo sshvpn daemon";
  }
  function applyPlatform(st) {
    if (platformApplied || !st || st.platform === undefined) return;
    platformApplied = true;
    $("daemon-start-cmd").textContent = daemonStartCmd();
    if (st.tun_supported !== false) return;
    $("mode-toggle").classList.add("hidden");
    $("recovery-card").classList.add("hidden");
    const tunOpt = $("mode-input").querySelector('option[value="tun"]');
    if (tunOpt) tunOpt.remove();
    state.selectedMode = "proxy";
    renderModeButtons();
  }

  function renderModeButtons() {
    $("mode-proxy").classList.toggle("active", state.selectedMode === "proxy");
    $("mode-tun").classList.toggle("active", state.selectedMode === "tun");
  }

  // Power button
  $("power-btn").addEventListener("click", async () => {
    if (state.busy) return;
    if (!state.status.daemon_online) {
      toast("Daemon is offline. Start it with: " + daemonStartCmd(), true);
      return;
    }
    if (state.status.state === "connected") {
      await disconnectVPN();
    } else {
      const target = $("vps-select").value;
      if (!target) {
        toast(state.vps.length ? "Every VPS is set to SSH and files only. Turn on Use as VPN for one in VPS Servers." : "Add a VPS server first.", true);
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
  // "Use as VPN" off = SSH and files only: the VPN settings do not apply.
  const syncUseVPN = () => {
    const useVPN = $("use-vpn-input").checked;
    $("mode-input").disabled = !useVPN;
    $("pool-input").disabled = !useVPN;
    $("use-vpn-hint").textContent = useVPN
      ? "This VPS can be connected as a proxy or full VPN."
      : "SSH and files only: never connected as a VPN. SSH terminal (sshvpn ssh) and Files still work.";
  };
  $("use-vpn-input").addEventListener("change", syncUseVPN);
  // "Use a saved VPS as the jump host" fills the jump fields from it.
  $("jump-profile-input").addEventListener("change", () => {
    const jp = state.vps.find((p) => p.name === $("jump-profile-input").value);
    if (!jp) return;
    $("jump-host-input").value = jp.host;
    $("jump-port-input").value = jp.port || 22;
    $("jump-user-input").value = jp.user || "";
    $("jump-key-input").value = jp.key_file || "";
  });
  const openModal = () => {
    $("vps-form").reset();
    $("jump-box").open = false;
    $("jump-profile-input").innerHTML = '<option value="">(none: enter it below)</option>' +
      state.vps.filter((p) => !p.jump_host).map((p) => `<option value="${esc(p.name)}">${esc(p.name)} · ${esc(p.user)}@${esc(p.host)}</option>`).join("");
    syncUseVPN();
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
      ssh_only: !$("use-vpn-input").checked,
    };
    const jumpHost = String(fd.get("jump_host") || "").trim();
    if (jumpHost) {
      payload.jump_host = jumpHost;
      payload.jump_port = Number(fd.get("jump_port") || 0);
      payload.jump_user = String(fd.get("jump_user") || "").trim();
      payload.jump_key_file = String(fd.get("jump_key_file") || "").trim();
    }
    if (payload.ssh_only) {
      // Disabled fields are left out of FormData; keep the defaults.
      payload.mode = "proxy";
      payload.pool_size = 2;
      payload.kill_switch = false;
    }
    try {
      await api("/api/vps", { method: "POST", body: JSON.stringify(payload) });
      toast(`Saved VPS "${payload.name}"`);
      closeModal();
      await poll();
    } catch (e) {
      toast("Save failed: " + e.message, true);
    }
  });

  // Export VPS profiles
  const closeExport = () => {
    $("export-backdrop").classList.add("hidden");
    $("export-pass").value = "";
    $("export-pass2").value = "";
  };
  $("open-export-btn").addEventListener("click", () => {
    if (!state.vps.length) {
      toast("No VPS profiles to export", true);
      return;
    }
    $("export-list").innerHTML = state.vps.map((p) => `
      <label><input type="checkbox" name="export-name" value="${esc(p.name)}" checked>
        <strong>${esc(p.name)}</strong><span class="muted">${esc(p.user)}@${esc(p.host)}:${p.port}</span></label>`).join("");
    $("export-keys").checked = true;
    $("export-backdrop").classList.remove("hidden");
    $("export-pass").focus();
  });
  $("close-export-btn").addEventListener("click", closeExport);
  $("cancel-export-btn").addEventListener("click", closeExport);
  $("export-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const names = [...document.querySelectorAll('input[name="export-name"]:checked')].map((c) => c.value);
    if (!names.length) {
      toast("Select at least one VPS", true);
      return;
    }
    if ($("export-pass").value !== $("export-pass2").value) {
      toast("The passphrases do not match", true);
      return;
    }
    try {
      const res = await api("/api/vps/export", {
        method: "POST",
        body: JSON.stringify({ names, passphrase: $("export-pass").value, include_keys: $("export-keys").checked }),
      });
      const url = URL.createObjectURL(new Blob([res.content], { type: "application/json" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = res.filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 10000);
      toast(`Exported ${res.profiles.length} VPS profile(s), ${res.keys} key(s). Keep the passphrase safe.`);
      closeExport();
    } catch (e) {
      toast("Export failed: " + e.message, true);
    }
  });

  // Import VPS profiles: open the file (preview), then pick and import.
  let importContent = "";
  const importStep = (pick) => {
    $("import-open-form").classList.toggle("hidden", pick);
    $("import-pick-form").classList.toggle("hidden", !pick);
  };
  const closeImport = () => {
    $("import-backdrop").classList.add("hidden");
    $("import-pass").value = "";
    importContent = "";
  };
  $("open-import-btn").addEventListener("click", () => {
    $("import-open-form").reset();
    $("import-replace").checked = false;
    importStep(false);
    $("import-backdrop").classList.remove("hidden");
  });
  $("close-import-btn").addEventListener("click", closeImport);
  $("cancel-import-btn").addEventListener("click", closeImport);
  $("back-import-btn").addEventListener("click", () => importStep(false));
  $("import-open-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const file = $("import-file").files[0];
    if (!file) return;
    try {
      importContent = await file.text();
      const res = await api("/api/vps/import", {
        method: "POST",
        body: JSON.stringify({ content: importContent, passphrase: $("import-pass").value, preview: true }),
      });
      $("import-summary").textContent = `${res.profiles.length} VPS profile(s), exported ${res.created} by sshvpn ${res.sshvpn_version}.`;
      $("import-list").innerHTML = res.profiles.map((p) => {
        const tags = [p.key ? "key" : "no key", p.host_key ? "host key" : "no host key"];
        if (p.exists) tags.push("exists here");
        return `<label><input type="checkbox" name="import-name" value="${esc(p.name)}" ${p.exists ? "" : "checked"}>
          <strong>${esc(p.name)}</strong> <code>${esc(p.endpoint)}</code>${p.jump ? ` <span class="muted">via ${esc(p.jump)}</span>` : ""}<span class="muted">${esc(tags.join(" · "))}</span></label>`;
      }).join("");
      importStep(true);
    } catch (e) {
      toast("Open failed: " + e.message, true);
    }
  });
  $("import-pick-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const names = [...document.querySelectorAll('input[name="import-name"]:checked')].map((c) => c.value);
    if (!names.length) {
      toast("Select at least one VPS", true);
      return;
    }
    try {
      const res = await api("/api/vps/import", {
        method: "POST",
        body: JSON.stringify({ content: importContent, passphrase: $("import-pass").value, names, replace: $("import-replace").checked }),
      });
      const failedItems = res.result.items.filter((i) => i.action === "failed");
      let msg = `Imported ${res.imported}, skipped ${res.skipped}, failed ${res.failed}`;
      if (failedItems.length) msg += ": " + failedItems.map((i) => `${i.name} (${i.detail})`).join("; ");
      if (res.result.warnings && res.result.warnings.length) msg += ". " + res.result.warnings.join(" ");
      toast(msg, res.failed > 0);
      closeImport();
      await poll();
    } catch (e) {
      toast("Import failed: " + e.message, true);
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
        $("conn-sub").textContent = "Start it with: " + daemonStartCmd();
      } else if (st.state === "connected") {
        $("conn-state").textContent = `Connected — ${st.active_profile}`;
        $("conn-sub").textContent = `${st.user}@${st.host}:${st.port} · ${st.disconnects || 0} disconnects`;
        state.selectedMode = st.tun_supported === false ? "proxy" : (st.mode || "proxy");
        renderModeButtons();
      } else if (st.state === "error") {
        $("conn-state").textContent = "Connection Error";
        $("conn-sub").textContent = st.last_error || "Check logs for details";
      } else {
        $("conn-state").textContent = "Disconnected";
        $("conn-sub").textContent = vpnProfiles().length
          ? "Click power to connect"
          : state.vps.length ? "Every VPS is set to SSH and files only" : "Add a VPS server to get started";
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
          <div class="muted" style="font-size:11.5px;margin-top:2px;">${esc(t.socks_addr || (t.engine === "native" ? "native SSH" : ""))}</div>
        </div>
      `).join("");
    }
  }

  // Profiles that may be connected as a VPN (SSH-only ones never are).
  function vpnProfiles() {
    return state.vps.filter((p) => !p.ssh_only);
  }

  function openFilesFor(name) {
    const select = $("files-profile-select");
    if (!state.files.loaded) {
      state.files.profile = name;
      select.value = name;
    } else if (select.value !== name) {
      select.value = name;
      select.dispatchEvent(new Event("change"));
    }
    document.querySelector('.nav-btn[data-view="files"]').click();
  }

  function renderVPS() {
    renderFileProfiles();
    // Update quick dropdown without losing selection. It lists only the
    // VPN profiles: an SSH-only VPS cannot be connected.
    const sel = $("vps-select");
    const prev = sel.value;
    const vpnList = vpnProfiles();
    sel.innerHTML = vpnList.length
      ? vpnList.map((p) => `<option value="${esc(p.name)}">${esc(p.name)} (${esc(p.host)})</option>`).join("")
      : `<option value="">${state.vps.length ? "No VPS set to Use as VPN" : "No VPS configured"}</option>`;
    const desired = (state.status.state === "connected" && state.status.active_profile) || prev || state.activeProfile;
    if (desired && vpnList.some((p) => p.name === desired)) {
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
          <td><code>${esc(p.user)}@${esc(p.host)}:${p.port}</code>${p.jump_host
            ? `<span class="muted jump-via">via ${esc(p.jump_user || p.user)}@${esc(p.jump_host)}:${p.jump_port || 22}</span>` : ""}</td>
          <td>${p.ssh_only
            ? '<span class="badge badge-amber" title="SSH and files only: never connected as a VPN">SSH ONLY</span>'
            : `<span class="badge badge-muted">${esc((p.mode || "proxy").toUpperCase())}</span>`}</td>
          <td>${rtt}</td>
          <td class="right">
            <div class="actions">
              ${p.ssh_only
                ? `<button class="btn btn-sm btn-primary" data-act="files" data-name="${esc(p.name)}" title="Browse and transfer files on this VPS">Files</button>`
                : `<button class="btn btn-sm ${isActive ? "" : "btn-primary"}" data-act="connect" data-name="${esc(p.name)}">${isActive ? "Reconnect" : "Connect"}</button>`}
              <button class="btn btn-sm" data-act="test" data-name="${esc(p.name)}">Test</button>
              <button class="btn btn-sm" data-act="${p.ssh_only ? "use-vpn" : "ssh-only"}" data-name="${esc(p.name)}"
                title="${p.ssh_only ? "Allow this VPS to be connected as a VPN" : "Use this VPS for the SSH terminal and files only, never as a VPN"}"
                ${isActive && !p.ssh_only ? "disabled" : ""}>${p.ssh_only ? "Use as VPN" : "SSH only"}</button>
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
        } else if (act === "files") {
          openFilesFor(name);
        } else if (act === "ssh-only" || act === "use-vpn") {
          const sshOnly = act === "ssh-only";
          try {
            await api("/api/vps/ssh-only", { method: "POST", body: JSON.stringify({ name, ssh_only: sshOnly }) });
            toast(sshOnly ? `${name} is now SSH and files only` : `${name} can be used as a VPN again`);
            await poll();
          } catch (e) {
            toast("Change failed: " + e.message, true);
          }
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

  let fileProfilesSignature = "";
  function renderFileProfiles() {
    const select = $("files-profile-select");
    if (!select) return;
    const signature = state.vps.map((p) => p.name + "@" + p.host).join("|") + "#" + (state.activeProfile || "");
    if (signature === fileProfilesSignature && select.options.length) {
      $("remote-pane-title").textContent = state.files.profile ? `${state.files.profile} files` : "VPS files";
      return;
    }
    fileProfilesSignature = signature;
    const previous = state.files.profile;
    select.innerHTML = state.vps.length
      ? state.vps.map((p) => `<option value="${esc(p.name)}">${esc(p.name)} · ${esc(p.host)}</option>`).join("")
      : `<option value="">No VPS profiles</option>`;
    if (state.vps.some((p) => p.name === previous)) {
      select.value = previous;
    } else {
      state.files.profile = state.activeProfile || (state.vps[0] && state.vps[0].name) || "";
      select.value = state.files.profile;
    }
    $("remote-pane-title").textContent = select.value ? `${select.value} files` : "VPS files";
  }

  function fileSide(side) { return state.files[side]; }

  function renderFilePane(side) {
    const data = fileSide(side);
    const prefix = side === "local" ? "local" : "remote";
    $(prefix + "-file-path").textContent = data.path || "Loading…";
    const list = $(prefix + "-file-list");
    if (data.loading) {
      list.innerHTML = `<div class="file-empty">Reading folder…</div>`;
      return;
    }
    if (data.error) {
      list.innerHTML = `<div class="file-empty">Could not read this folder: ${esc(data.error)}</div>`;
      return;
    }
    if (!data.entries.length) {
      list.innerHTML = `<div class="file-empty">This folder is empty.</div>`;
      return;
    }
    list.innerHTML = data.entries.map((entry, index) => {
      const checked = data.selected.has(entry.path_b64);
      const icon = entry.type === "folder" ? "▰" : entry.type === "link" ? "↗" : "·";
      const detail = entry.type === "folder" || entry.type === "link"
        ? entry.type
        : `${fmtBytes(entry.size)} · ${entry.mod_time ? new Date(entry.mod_time).toLocaleString() : ""}`;
      return `<div class="file-row ${checked ? "selected" : ""}" data-file-index="${index}">
        <input class="file-check" type="checkbox" ${checked ? "checked" : ""} aria-label="Select ${esc(entry.name)}">
        <span class="file-kind ${entry.type}">${icon}</span>
        <span class="file-name" title="${esc(entry.name)}">${esc(entry.name)}</span>
        <span class="file-detail">${esc(detail)}</span>
      </div>`;
    }).join("");
    list.querySelectorAll(".file-row").forEach((row) => {
      const entry = data.entries[Number(row.dataset.fileIndex)];
      const toggle = () => {
        if (data.selected.has(entry.path_b64)) data.selected.delete(entry.path_b64);
        else data.selected.add(entry.path_b64);
        renderFilePane(side);
        renderFileButtons();
      };
      row.addEventListener("click", (event) => {
        if (event.target instanceof HTMLInputElement) return;
        toggle();
      });
      row.querySelector(".file-check").addEventListener("change", toggle);
      row.addEventListener("dblclick", () => {
        if (entry.type === "folder" || (entry.type === "link" && entry.is_dir)) loadFileListing(side, entry.path_b64);
      });
    });
  }

  function renderFileButtons() {
    const busy = !!(state.files.transfer && state.files.transfer.running);
    $("upload-files-btn").disabled = busy || !state.files.local.selected.size || !state.files.profile;
    $("download-files-btn").disabled = busy || !state.files.remote.selected.size || !state.files.profile;
  }

  async function loadFileListing(side, pathB64 = "") {
    const data = fileSide(side);
    data.loading = true;
    renderFilePane(side);
    try {
      let url = side === "local" ? "/api/files/local" : `/api/files/remote?profile=${encodeURIComponent(state.files.profile)}`;
      if (side === "remote" && !state.files.profile) throw new Error("Choose a VPS profile first");
      if (pathB64) url += `${url.includes("?") ? "&" : "?"}path=${encodeURIComponent(pathB64)}`;
      const response = await api(url);
      const listing = side === "remote" ? response.listing : response;
      data.path = listing.path || "";
      data.pathB64 = listing.path_b64 || "";
      data.parentPathB64 = listing.parent_path_b64 || "";
      data.entries = listing.entries || [];
      data.error = "";
      data.selected.clear();
    } catch (e) {
      data.entries = [];
      data.path = "";
      data.error = e.message;
      toast(`Could not read ${side} folder: ${e.message}`, true);
    } finally {
      data.loading = false;
      renderFilePane(side);
      renderFileButtons();
    }
  }

  async function loadFilesView() {
    if (!state.files.profile) renderFileProfiles();
    if (!state.files.loaded) {
      state.files.loaded = true;
      await Promise.all([loadFileListing("local"), state.files.profile ? loadFileListing("remote") : Promise.resolve()]);
      await pollFileTransfer(true);
    }
  }

  function startFileTransfer(direction) {
    const sourceSide = direction === "upload" ? "local" : "remote";
    const destSide = direction === "upload" ? "remote" : "local";
    const source = fileSide(sourceSide);
    const dest = fileSide(destSide);
    const selected = source.entries.filter((entry) => source.selected.has(entry.path_b64));
    if (!selected.length || !state.files.profile) return;
    api("/api/files/transfer", {
      method: "POST",
      body: JSON.stringify({
        profile: state.files.profile,
        direction,
        sources: selected.map((entry) => entry.path_b64),
        dest_dir: dest.pathB64,
      }),
    }).then(() => {
      source.selected.clear();
      renderFilePane(sourceSide);
      renderFileButtons();
      toast(direction === "upload" ? "Upload started" : "Download started");
      pollFileTransfer(true);
    }).catch((e) => toast("Transfer could not start: " + e.message, true));
  }

  function renderTransferStatus(status) {
    const previous = state.files.transfer;
    const now = Date.now();
    if (previous && previous.progress && status.progress && now > previous._polledAt) {
      const seconds = (now - previous._polledAt) / 1000;
      status.speed = Math.max(0, (status.progress.bytes_moved - previous.progress.bytes_moved) / seconds);
    }
    status._polledAt = now;
    state.files.transfer = status;
    if (previous && previous.running && !status.running && state.files.loaded) {
      loadFileListing("local", state.files.local.pathB64);
      if (state.files.profile) loadFileListing("remote", state.files.remote.pathB64);
    }
    $("file-transfer-card").classList.toggle("hidden", status.phase === "idle" && !status.summary && !status.error);
    const progress = status.progress || {};
    const phaseNames = {
      connecting: "Connecting…", scanning: "Scanning…", "awaiting-conflicts": "Waiting for your choice",
      copying: "Copying", reconnecting: "Reconnecting…", completed: "Complete", canceled: "Canceled", error: "Stopped",
    };
    $("file-transfer-phase").textContent = phaseNames[status.phase] || status.phase || "Ready";
    $("file-transfer-current").textContent = progress.current_name || status.error || "Waiting";
    $("file-transfer-count").textContent = progress.files_total ? `${progress.files_done || 0} / ${progress.files_total} files` : "";
    $("file-transfer-bytes").textContent = progress.bytes_total ? `${fmtBytes(progress.bytes_done || 0)} / ${fmtBytes(progress.bytes_total)}` : "";
    $("file-transfer-speed").textContent = status.speed ? `${fmtBytes(status.speed)}/s` : "";
    const pct = progress.bytes_total ? Math.min(100, (progress.bytes_done * 100) / progress.bytes_total) : 0;
    $("file-transfer-progress").style.width = `${pct}%`;
    $("file-cancel-btn").classList.toggle("hidden", !status.running);
    $("file-resume-btn").classList.toggle("hidden", !status.can_resume);
    const summary = status.summary;
    if (summary) {
      const problems = (summary.problems || []).map((p) => `<li>${esc(p.name)} <span class="muted">${esc(p.reason)}</span></li>`).join("");
      $("file-transfer-summary").innerHTML = `<strong>${summary.copied || 0} copied · ${summary.skipped || 0} skipped</strong>${problems ? `<ul>${problems}</ul>` : ""}`;
    } else {
      $("file-transfer-summary").textContent = status.error || "";
    }
    const conflicts = status.conflicts || [];
    if (conflicts.length && status.running) {
      $("file-conflict-list").innerHTML = conflicts.map((c) => `<div class="conflict-item"><span>${esc(c.name)}</span><span class="muted">${esc(c.existing.type || "existing")}</span></div>`).join("");
      $("file-conflict-backdrop").classList.remove("hidden");
    } else {
      $("file-conflict-backdrop").classList.add("hidden");
    }
    renderFileButtons();
  }

  let filePollInFlight = false;
  async function pollFileTransfer(force = false) {
    if (filePollInFlight || (!force && (!state.files.transfer || !state.files.transfer.running))) return;
    filePollInFlight = true;
    try {
      renderTransferStatus(await api("/api/files/transfer"));
    } catch (e) {
      if (force) toast("Could not read transfer status: " + e.message, true);
    } finally {
      filePollInFlight = false;
    }
  }

  async function answerFileConflict(choice, cancel = false) {
    try {
      await api("/api/files/transfer/conflicts", { method: "POST", body: JSON.stringify({ choice, cancel }) });
      await pollFileTransfer(true);
    } catch (e) {
      toast("Conflict answer failed: " + e.message, true);
    }
  }

  $("files-profile-select").addEventListener("change", () => {
    state.files.profile = $("files-profile-select").value;
    $("remote-pane-title").textContent = state.files.profile ? `${state.files.profile} files` : "VPS files";
    state.files.remote = { pathB64: "", path: "", parentPathB64: "", entries: [], selected: new Set(), loading: false };
    loadFileListing("remote");
  });
  $("local-up-btn").addEventListener("click", () => loadFileListing("local", state.files.local.parentPathB64));
  $("local-refresh-btn").addEventListener("click", () => loadFileListing("local", state.files.local.pathB64));
  $("remote-up-btn").addEventListener("click", () => loadFileListing("remote", state.files.remote.parentPathB64));
  $("remote-refresh-btn").addEventListener("click", () => loadFileListing("remote", state.files.remote.pathB64));
  $("upload-files-btn").addEventListener("click", () => startFileTransfer("upload"));
  $("download-files-btn").addEventListener("click", () => startFileTransfer("download"));
  $("file-cancel-btn").addEventListener("click", async () => {
    try { await api("/api/files/transfer/cancel", { method: "POST" }); await pollFileTransfer(true); }
    catch (e) { toast("Cancel failed: " + e.message, true); }
  });
  $("file-resume-btn").addEventListener("click", async () => {
    try { await api("/api/files/transfer/resume", { method: "POST" }); await pollFileTransfer(true); }
    catch (e) { toast("Resume failed: " + e.message, true); }
  });
  $("file-conflict-skip").addEventListener("click", () => answerFileConflict("skip"));
  $("file-conflict-replace").addEventListener("click", () => answerFileConflict("replace"));
  $("file-conflict-keep").addEventListener("click", () => answerFileConflict("keep-both"));
  $("file-conflict-cancel").addEventListener("click", () => answerFileConflict("skip", true));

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
      applyPlatform(st);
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
      await pollFileTransfer();
    } catch {
      // GUI server temporarily unreachable
    }
  }

  poll();
  setInterval(poll, 1000);
})();
