(() => {
  "use strict";
  let csrf = null;
  let generation = 0;
  let clients = [];
  let telemetry = new Map();
  const TRAFFIC_RING = 50;
  const trafficSeries = new Map();
  let auditCursor = null;
  let poll = null;
  let artifactUrl = null;
  let clientPage = 1;
  let clientPageSize = 25;

  const $ = (id) => document.getElementById(id);
  const form = (id) => Object.fromEntries(new FormData($(id)).entries());
  const setVisible = (id, value) => { $(id).hidden = !value; };
  const banner = () => $("banner");
  const clearBanner = () => { const el = banner(); el.textContent = ""; el.hidden = true; };
  const message = (text, level = "info") => {
    const el = banner();
    el.dataset.level = level;
    el.setAttribute("aria-live", level === "danger" ? "assertive" : "polite");
    el.textContent = text;
    el.hidden = false;
  };
  const moveBanner = (host) => { const el = banner(); if (el.parentElement !== host) host.insertBefore(el, host.firstElementChild); };
  const json = (response) => response.json().catch(() => ({}));

  async function api(method, path, body) {
    const headers = { Accept: "application/json" };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    if (csrf) headers["x-wg-basic-csrf"] = csrf;
    const response = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: "same-origin", redirect: "error" });
    if (response.status === 401 && csrf && path !== "/api/v1/login") void showSignedOut();
    return response;
  }

  function familyRoutes(data, family) {
    const mode = data[`routes_${family}_mode`];
    if (mode === "full") return [family === "v4" ? "0.0.0.0/0" : "::/0"];
    if (mode === "split") return data[`routes_${family}_prefixes`].split(",").map((value) => value.trim()).filter(Boolean);
    return [];
  }

  function routePolicy(data) {
    return { prefixes: [...familyRoutes(data, "v4"), ...familyRoutes(data, "v6")] };
  }

  function isPlaceholderEndpoint(value) {
    const endpoint = value.trim().toLowerCase();
    return !endpoint || /(?:^|\.)example\.(?:com|org|net|test)(?::\d+)?$/.test(endpoint);
  }

  function refreshEndpointWarning() {
    const field = $("setup-form").elements.advertised_endpoint;
    const warning = $("endpoint-warning");
    if (!field || !warning) return;
    warning.hidden = !isPlaceholderEndpoint(field.value);
  }

  function refreshEgressNote() {
    const note = $("egress-note");
    const field = $("setup-form").elements.egress_interface;
    if (!note || !field || !prerequisites || prerequisites.host_platform !== "linux") {
      if (note) note.hidden = true;
      return;
    }
    const name = field.value.trim().toLowerCase();
    if (name === "eth0") {
      note.textContent = "Pi on Wi‑Fi: try wlan0, not eth0.";
      note.hidden = false;
    } else {
      note.hidden = true;
    }
  }

  function applyRemoteAccessPreset() {
    const setup = $("setup-form");
    if (!setup.elements.remote_access_goal) return;
    const goal = setup.elements.remote_access_goal.value;
    const tunnel = setup.elements.tunnel_prefix.value.trim();
    const homeRow = $("home-lan-prefix-row");
    if (homeRow) homeRow.hidden = goal !== "vpn_and_lan";
    if (goal === "vpn_only") {
      setup.elements.routes_v4_mode.value = "split";
      setup.elements.routes_v4_prefixes.value = tunnel;
    } else if (goal === "vpn_and_lan") {
      const lan = setup.elements.home_lan_prefix.value.trim();
      setup.elements.routes_v4_mode.value = "split";
      setup.elements.routes_v4_prefixes.value = [tunnel, lan].filter(Boolean).join(", ");
    } else if (goal === "full") {
      setup.elements.routes_v4_mode.value = "full";
      setup.elements.routes_v4_prefixes.value = "";
    }
  }

  function setRouteFields(formElement, policy) {
    for (const family of ["v4", "v6"]) {
      const full = family === "v4" ? "0.0.0.0/0" : "::/0";
      const matching = policy.prefixes.filter((prefix) => family === "v4" ? prefix.includes(".") : prefix.includes(":"));
      const hasFull = matching.includes(full);
      formElement.elements[`routes_${family}_mode`].value = hasFull && matching.length === 1 ? "full" : matching.length ? "split" : "none";
      formElement.elements[`routes_${family}_prefixes`].value = hasFull && matching.length === 1 ? "" : matching.join(", ");
    }
  }

  function explainMutation(response, result, removing) {
    if (response.status === 409) {
      void loadConsole().then(() => message("State changed elsewhere; view refreshed.", "warning"));
      return false;
    }
    if (!response.ok) { message("Save failed. Check values.", "danger"); return false; }
    if (response.status === 202 || result.enforcement !== "converged") {
      message(removing
        ? "Saved, but network access has not been confirmed revoked. The server is still applying this change."
        : "Saved; network application is pending or degraded. The server is still applying this change.", "warning");
    } else clearBanner();
    generation = result.generation;
    return true;
  }

  async function refreshAfterMutation(response, result, removing) {
    if (!explainMutation(response, result, removing)) return false;
    const pending = response.status === 202 || result.enforcement !== "converged";
    const notice = pending ? banner().textContent : "";
    const level = pending ? banner().dataset.level : "info";
    await loadConsole();
    if (notice) message(notice, level);
    return true;
  }

  function stopPolling() {
    if (poll !== null) window.clearInterval(poll);
    poll = null;
  }

  function startPolling() {
    stopPolling();
    poll = window.setInterval(() => { if (!document.hidden && csrf) void loadTelemetry(); }, 7000);
  }

  async function showSignedOut() {
    csrf = null;
    stopPolling();
    setVisible("logout", false); setVisible("login-pane", true);
    setVisible("setup-pane", false); setVisible("app-pane", false);
    closeClientDialog();
  }

  async function loadSession() {
    const response = await api("GET", "/api/v1/session");
    if (!response.ok) { await showSignedOut(); return false; }
    const session = await json(response);
    csrf = session.csrf_token;
    setVisible("logout", true); setVisible("login-pane", false);
    return true;
  }

  async function loadConsole() {
    if (!await loadSession()) return;
    clearBanner();
    const healthResponse = await api("GET", "/api/v1/health");
    const serverResponse = await api("GET", "/api/v1/server");
    if (!serverResponse.ok) { message("Server settings unavailable.", "danger"); return; }
    const summary = await json(serverResponse);
    generation = summary.generation;
    if (!summary.server) {
      setVisible("setup-pane", true); setVisible("app-pane", false); stopPolling();
      await applySetupDefaults();
      return;
    }
    setVisible("setup-pane", false); setVisible("app-pane", true);
    await renderServer(summary.server, healthResponse.ok ? await json(healthResponse) : {});
    await Promise.all([loadClients(), loadAudit(true), loadTelemetry()]);
    startPolling();
  }

  function renderServer(server, health) {
    const container = $("health-summary");
    container.replaceChildren();
    const values = [
      ["Backend", health.backend?.answered ? "up" : "down"],
      ["Endpoint", server.advertised_endpoint],
      ["Port", String(server.listen_port)],
      ["Gen", String(generation)],
      ["Net", `${server.name} · ${server.tunnel_prefix}`],
    ];
    if (server.ipv6_tunnel_prefix) {
      values.push(["IPv6", `${server.ipv6_server_address} · ${server.ipv6_tunnel_prefix}`]);
    }
    for (const [label, value] of values) {
      const card = document.createElement("div"); card.className = "card";
      const title = document.createElement("span"); title.className = "card-label"; title.textContent = label;
      const output = document.createElement("strong"); output.textContent = value;
      card.append(title, output); container.append(card);
    }
    const healthNote = $("health-note");
    healthNote.textContent = health.health?.convergence && health.health.convergence !== "converged"
      ? "Settings saved; server apply pending."
      : "Settings saved. Request an export for client details.";
  }

  async function loadClients() {
    const response = await api("GET", "/api/v1/clients");
    if (!response.ok) { message("Clients could not be loaded.", "danger"); return; }
    const data = await json(response); generation = data.generation; clients = data.clients;
    renderClients();
  }

  function renderClients() {
    const tbody = $("client-rows"); tbody.replaceChildren();
    const counts = $("health-summary");
    counts.querySelectorAll("[data-product-count]").forEach((item) => item.remove());
    for (const [label, value] of [
      ["Enabled", clients.filter((row) => row.settings.enabled === "enabled").length],
      ["Disabled", clients.filter((row) => row.settings.enabled !== "enabled").length],
      ["Live", telemetry.size],
    ]) {
      const card = document.createElement("div"); card.className = "card"; card.dataset.productCount = "true";
      const title = document.createElement("span"); title.className = "card-label"; title.textContent = label;
      const output = document.createElement("strong"); output.textContent = String(value); card.append(title, output); counts.append(card);
    }
    const filters = form("client-filters");
    const query = filters.query.trim().toLowerCase();
    const visible = clients.filter((client) => {
      const addresses = [client.assigned_address, client.assigned_ipv6_address].filter(Boolean).join(" ");
      const haystack = `${client.settings.label} ${addresses}`.toLowerCase();
      if (query && !haystack.includes(query)) return false;
      if (filters.enabled === "enabled" && client.settings.enabled !== "enabled") return false;
      if (filters.enabled === "disabled" && client.settings.enabled === "enabled") return false;
      if (filters.expiry !== "all" && client.expiry_state !== filters.expiry) return false;
      return true;
    });
    $("empty-clients").textContent = clients.length === 0
      ? "No clients yet. Add a client to create its first connection."
      : "No clients match these filters.";
    setVisible("empty-clients", visible.length === 0);
    const pages = Math.max(1, Math.ceil(visible.length / clientPageSize));
    if (clientPage > pages) clientPage = pages;
    const start = (clientPage - 1) * clientPageSize;
    const pageClients = visible.slice(start, start + clientPageSize);
    const rootStyle = getComputedStyle(document.documentElement);
    const chartStrokes = [
      rootStyle.getPropertyValue("--accent").trim() || "#1f5fa9",
      rootStyle.getPropertyValue("--ok").trim() || "#1b5e3f",
    ];
    setVisible("client-pagination", visible.length > clientPageSize);
    $("client-page-label").textContent = visible.length ? `${clientPage}/${pages}·${visible.length}` : "";
    $("client-prev").disabled = clientPage <= 1;
    $("client-next").disabled = clientPage >= pages;
    for (const client of pageClients) {
      const row = document.createElement("tr");
      const live = telemetry.get(client.client_id);
      const expiry = client.expiry_state && client.expiry_state !== "none" ? ` · ${client.expiry_state}` : "";
      const state = (client.settings.enabled === "enabled" ? (live?.observation ?? "unknown") : "disabled") + expiry;
      const drift = live?.drift ? " · drift" : "";
      const handshake = live?.latest_handshake_age_seconds == null ? "Never" : `${live.latest_handshake_age_seconds}s ago`;
      const addresses = [client.assigned_address, client.assigned_ipv6_address].filter(Boolean).join(" · ");
      const scalar = [
        ["Client", client.settings.label],
        ["VPN address", addresses],
        ["State", state + drift],
        ["Last handshake", handshake],
      ];
      for (const [label, value] of scalar) {
        const cell = document.createElement("td");
        cell.textContent = value;
        cell.dataset.label = label;
        row.append(cell);
      }
      const trafficTd = document.createElement("td");
      trafficTd.dataset.label = "Traffic";
      trafficTd.append(trafficCell(live, client.client_id, chartStrokes));
      row.append(trafficTd);
      const actions = document.createElement("td"); actions.className = "actions"; actions.dataset.label = "Actions";
      actions.append(action("Edit", "edit", client.client_id, client.settings.label));
      actions.append(action(client.settings.enabled === "enabled" ? "Disable" : "Enable", "toggle", client.client_id, client.settings.label));
      actions.append(action("Delete", "delete", client.client_id, client.settings.label)); row.append(actions); tbody.append(row);
    }
  }

  function action(label, actionName, id, clientName) {
    const button = document.createElement("button"); button.type = "button"; button.className = "small secondary";
    button.textContent = label; button.setAttribute("aria-label", `${label} ${clientName}`); button.dataset.action = actionName; button.dataset.id = id; return button;
  }

  function bytes(value) {
    if (value < 1024) return `${value} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"]; let size = value;
    for (const unit of units) { size /= 1024; if (size < 1024) return `${size.toFixed(1)} ${unit}`; }
    return `${size.toFixed(1)} PiB`;
  }

  function noteTraffic(rows) {
    for (const row of rows) {
      if (row.rx_bytes == null || row.tx_bytes == null) continue;
      let s = trafficSeries.get(row.client_id);
      if (!s) { s = { pRx: null, pTx: null, rx: [], tx: [] }; trafficSeries.set(row.client_id, s); }
      if (s.pRx != null) {
        s.rx.push(Math.max(0, row.rx_bytes - s.pRx)); if (s.rx.length > TRAFFIC_RING) s.rx.shift();
        s.tx.push(Math.max(0, row.tx_bytes - s.pTx)); if (s.tx.length > TRAFFIC_RING) s.tx.shift();
      }
      s.pRx = row.rx_bytes; s.pTx = row.tx_bytes;
    }
  }

  function spark(values, stroke) {
    if (!values.length) return null;
    const el = document.createElement("canvas");
    el.width = 72; el.height = 18; el.className = "sparkline";
    const ctx = el.getContext("2d");
    const top = Math.max(...values, 1);
    const step = values.length > 1 ? 72 / (values.length - 1) : 0;
    ctx.strokeStyle = stroke || "#1f5fa9"; ctx.lineWidth = 1.5; ctx.beginPath();
    values.forEach((v, i) => {
      const x = i * step;
      const y = 17 - (v / top) * 15;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.stroke();
    return el;
  }

  function trafficCell(live, id, strokes) {
    const box = document.createElement("div");
    box.className = "traffic-cell";
    const line = document.createElement("span");
    line.className = "traffic-totals";
    line.textContent = live?.rx_bytes == null ? "—" : `↓ ${bytes(live.rx_bytes)} · ↑ ${bytes(live.tx_bytes)}`;
    box.append(line);
    const s = trafficSeries.get(id);
    if (!s || (!s.rx.length && !s.tx.length)) return box;
    const charts = document.createElement("div");
    charts.className = "traffic-sparklines";
    const rx = spark(s.rx, strokes[0]);
    const tx = spark(s.tx, strokes[1]);
    if (rx) charts.append(rx);
    if (tx) charts.append(tx);
    if (charts.childElementCount) box.append(charts);
    return box;
  }

  async function loadTelemetry() {
    if (!csrf || document.hidden) return;
    const response = await api("GET", "/api/v1/clients/telemetry");
    if (!response.ok) { telemetry = new Map(); renderClients(); $("health-note").textContent = "Live status unavailable."; return; }
    const snapshot = await json(response);
    noteTraffic(snapshot.clients);
    telemetry = new Map(snapshot.clients.map((row) => [row.client_id, row]));
    $("health-note").textContent = snapshot.truncated
      ? `Live · ${snapshot.unassociated_peer_count} extra peers; truncated.`
      : `Live · ${snapshot.unassociated_peer_count} extra peers.`;
    renderClients();
  }

  async function loadAudit(reset) {
    if (reset) { auditCursor = null; $("audit-list").replaceChildren(); }
    const path = auditCursor ? `/api/v1/audit/${auditCursor.occurred_at}/${auditCursor.event_id}` : "/api/v1/audit";
    const response = await api("GET", path);
    if (!response.ok) return;
    const page = await json(response); auditCursor = page.next_cursor;
    setVisible("more-audit", Boolean(auditCursor));
    setVisible("empty-audit", $("audit-list").childElementCount === 0 && page.events.length === 0);
    for (const event of page.events) {
      const item = document.createElement("li");
      const title = document.createElement("strong"); title.textContent = event.action.replaceAll("_", " ");
      const detail = document.createElement("span"); detail.textContent = ` · ${event.resource_kind} ${event.resource_id ?? ""} · ${new Date(event.occurred_at * 1000).toLocaleString()}`;
      item.append(title, detail); $("audit-list").append(item);
    }
  }

  async function submitSetup(event) {
    event.preventDefault(); clearBanner();
    const data = form("setup-form");
    if (isPlaceholderEndpoint(data.advertised_endpoint)) {
      message("Set a real public endpoint before saving.", "danger");
      $("setup-form").elements.advertised_endpoint.focus();
      return;
    }
    if (data.remote_access_goal === "vpn_and_lan" && !data.home_lan_prefix.trim()) {
      message("Enter a home LAN prefix or change phone access.", "danger");
      return;
    }
    const body = {
      expected_generation: generation, interface_name: data.interface_name,
      tunnel_prefix: data.tunnel_prefix, server_address: data.server_address,
      listen_port: Number(data.listen_port), advertised_endpoint: data.advertised_endpoint,
      egress_interface: data.egress_interface, ipv4_forwarding_required: $("setup-form").elements.ipv4_forwarding_required.checked,
      ipv6_forwarding_required: $("setup-form").elements.ipv6_forwarding_required.checked,
      masquerade: $("setup-form").elements.masquerade.checked,
      default_client_route_policy: routePolicy(data),
    };
    if (data.ipv6_tunnel_prefix.trim()) body.ipv6_tunnel_prefix = data.ipv6_tunnel_prefix.trim();
    if (data.ipv6_server_address.trim()) body.ipv6_server_address = data.ipv6_server_address.trim();
    if (data.network_mode === "gateway") body.mode = "gateway";
    if (data.network_mode === "routed_lan") {
      body.mode = "routed_lan";
      body.destination_prefixes = data.destination_prefixes.split(",").map((value) => value.trim()).filter(Boolean);
    }
    const response = await api("POST", "/api/v1/setup", body); const result = await json(response);
    await refreshAfterMutation(response, result, false);
  }

  async function submitCreate(event) {
    event.preventDefault(); clearBanner(); const data = form("create-form");
    const serverResponse = await api("GET", "/api/v1/server");
    if (!serverResponse.ok) { message("Server config unavailable.", "danger"); return; }
    const server = await json(serverResponse);
    const body = { expected_generation: generation, interface_id: server.server.interface_id, label: data.label };
    if (data.address.trim()) body.address = data.address.trim();
    if (data.ipv6_address.trim()) body.ipv6_address = data.ipv6_address.trim();
    if (data.dns_servers.trim()) body.dns_servers = data.dns_servers.split(",").map((x) => x.trim()).filter(Boolean);
    const createdDeadline = deadlineSeconds(data.expires_at);
    if (createdDeadline != null) body.expires_at = createdDeadline;
    if (data.mtu.trim()) body.mtu = Number(data.mtu);
    if (data.client_keepalive_seconds !== "" && data.client_keepalive_seconds != null) {
      body.client_keepalive_seconds = Number(data.client_keepalive_seconds);
    }
    if ($("create-form").elements.preshared_key.checked) body.preshared_key = "generate";
    if ($("create-form").elements.device_held_key.checked) { const key = data.public_key.trim(); if (!key) { message("Enter the client public key.", "danger"); return; } body.public_key = key; }
    const response = await api("POST", "/api/v1/clients", body); const result = await json(response);
    if (await refreshAfterMutation(response, result, false)) { $("create-form").reset(); setVisible("create-form", false); }
  }

  function openClient(client) {
    const edit = $("edit-form"); edit.elements.client_id.value = client.client_id;
    edit.elements.label.value = client.settings.label; edit.elements.address.value = client.assigned_address.split("/")[0];
    edit.elements.ipv6_address.value = client.assigned_ipv6_address?.split("/")[0] ?? "";
    setRouteFields(edit, client.route_policy); edit.elements.dns_servers.value = client.dns_servers.join(", ");
    edit.elements.client_keepalive_seconds.value = client.settings.client_keepalive_seconds ?? "";
    edit.elements.expires_at.value = deadlineLocal(client.expires_at);
    edit.elements.mtu.value = client.mtu ?? "";
    $("preshared-note").textContent = (client.private_key_held_on_device ? "Device key: template export. " : "") + (client.preshared_key_configured ? "PSK set. " : "No PSK. ") + "PSK changes need re-import; key hidden here.";
    $("artifact").replaceChildren(); setVisible("artifact", false); moveBanner($("client-dialog")); $("client-dialog").showModal();
  }

  function clearArtifact() {
    if (artifactUrl) URL.revokeObjectURL(artifactUrl);
    artifactUrl = null; $("artifact").replaceChildren(); setVisible("artifact", false);
  }

  function closeClientDialog() {
    const dialog = $("client-dialog"); if (dialog.open) dialog.close(); clearArtifact();
  }

  async function submitEdit(event) {
    event.preventDefault(); clearBanner(); const data = form("edit-form");
    const body = { expected_generation: generation, label: data.label, address: data.address, route_policy: routePolicy(data), dns_servers: data.dns_servers.split(",").map((x) => x.trim()).filter(Boolean), client_keepalive_seconds: data.client_keepalive_seconds === "" ? null : Number(data.client_keepalive_seconds), expires_at: deadlineSeconds(data.expires_at), mtu: data.mtu.trim() ? Number(data.mtu) : null };
    if (data.ipv6_address.trim()) body.ipv6_address = data.ipv6_address.trim();
    const response = await api("PATCH", `/api/v1/clients/${data.client_id}`, body); const result = await json(response);
    await refreshAfterMutation(response, result, false);
  }

  async function mutateClient(button) {
    const client = clients.find((item) => item.client_id === button.dataset.id); if (!client) return;
    if (button.dataset.action === "edit") { openClient(client); return; }
    if (button.dataset.action === "delete" && !window.confirm(`Delete ${client.settings.label}? Access drops when enforced.`)) return;
    const deleting = button.dataset.action === "delete";
    const disabling = button.dataset.action === "toggle" && client.settings.enabled === "enabled";
    const path = deleting ? `/api/v1/clients/${client.client_id}` : `/api/v1/clients/${client.client_id}/${disabling ? "disable" : "enable"}`;
    const payload = { expected_generation: generation };
    if (!deleting && !disabling && client.expiry_state === "expired") payload.expires_at = null;
    const response = await api(deleting ? "DELETE" : "POST", path, payload);
    const result = await json(response);
    await refreshAfterMutation(response, result, deleting || disabling);
  }

  function revealArtifact(target) {
    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    target.scrollIntoView({ block: "center", behavior: reduced ? "auto" : "smooth" });
  }

  async function artifact(kind) {
    const id = $("edit-form").elements.client_id.value; if (!id) return;
    clearBanner(); clearArtifact(); const target = $("artifact"); setVisible("artifact", true);
    if (kind === "config") {
      const response = await api("GET", `/api/v1/clients/${id}/config`);
      if (!response.ok) { message("Configuration export is unavailable.", "danger"); return; }
      artifactUrl = URL.createObjectURL(await response.blob());
      const link = document.createElement("a"); link.href = artifactUrl; link.download = `wg-client-${id}.conf`; link.textContent = "Download config"; target.append(link);
      revealArtifact(target);
    } else if (kind === "qr") {
      const hint = document.createElement("p"); hint.className = "help"; hint.textContent = "Scan in WG. Same phone: one-time link or another screen.";
      const image = document.createElement("img"); image.src = `/api/v1/clients/${id}/qr`; image.alt = "WireGuard QR"; image.className = "qr-image";
      image.addEventListener("load", () => revealArtifact(target), { once: true });
      image.addEventListener("error", () => { image.remove(); message("QR export is unavailable.", "danger"); }, { once: true });
      target.append(hint, image);
      if (image.complete && image.naturalWidth > 0) revealArtifact(target);
    } else {
      const response = await api("POST", `/api/v1/clients/${id}/enrollment-links`, { expires_in_seconds: 600 });
      const link = await json(response);
      if (!response.ok) { message("A one-time link could not be created.", "danger"); return; }
      const heading = document.createElement("p");
      heading.textContent = `Open on the phone. Expires ${new Date(link.expires_at * 1000).toLocaleString()}. Off-LAN: HTTPS + --canonical-origin.`;
      const value = document.createElement("code"); value.className = "share-link"; value.textContent = link.share_url;
      const copy = document.createElement("button"); copy.type = "button"; copy.textContent = "Copy link"; copy.addEventListener("click", async () => { try { await navigator.clipboard.writeText(link.share_url); copy.textContent = "Copied"; } catch (_error) { copy.textContent = "Copy failed - select the link"; } });
      const revoke = document.createElement("button"); revoke.type = "button"; revoke.className = "secondary"; revoke.textContent = "Revoke link";
      revoke.addEventListener("click", async () => { const result = await api("DELETE", `/api/v1/enrollment-links/${link.capability_id}`); if (result.ok) { value.textContent = "Link revoked"; copy.disabled = true; revoke.disabled = true; } });
      target.append(heading, value, copy, revoke);
      revealArtifact(target);
    }
  }

  async function login(event) {
    event.preventDefault(); clearBanner(); const data = form("login-form");
    const response = await api("POST", "/api/v1/login", { username: data.username, password: data.password });
    $("login-form").elements.password.value = "";
    if (!response.ok) { message("Those credentials were not accepted.", "danger"); return; }
    await loadConsole();
  }

  async function logout() {
    try {
      const response = await api("POST", "/api/v1/logout");
      if (response.ok || response.status === 401) {
        await showSignedOut();
        message("You have signed out.", "info");
      } else {
        message("Sign out failed. Please try again.", "danger");
      }
    } catch (_error) {
      message("Sign out failed. Please try again.", "danger");
    }
  }

  let setupTouched = false;
  let prerequisites = null;

  function deadlineSeconds(value) {
    if (!value) return null;
    const parsed = new Date(value);
    if (Number.isNaN(parsed.getTime())) return null;
    return Math.floor(parsed.getTime() / 1000);
  }

  function deadlineLocal(seconds) {
    if (seconds == null) return "";
    const date = new Date(seconds * 1000);
    const pad = (part) => String(part).padStart(2, "0");
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
  }

  function renderAttachment() {
    const box = $("setup-attachment");
    box.replaceChildren();
    if (!prerequisites || prerequisites.host_platform !== "macos") return;
    const mode = $("setup-form").elements.network_mode.value;
    if (mode !== "gateway" && mode !== "routed_lan") return;
    const note = document.createElement("p");
    note.textContent = "Administrator must add these lines; wg-basic does not write them.";
    box.append(note);
    if (mode === "gateway" && prerequisites.attachment) {
      for (const line of [prerequisites.attachment.nat_anchor, prerequisites.attachment.filter_anchor, prerequisites.attachment.load_anchor]) {
        const row = document.createElement("code");
        row.textContent = line;
        box.append(row);
      }
    }
    if (mode === "routed_lan") {
      for (const rule of prerequisites.required_filter_rules || []) {
        const row = document.createElement("code");
        row.textContent = rule;
        box.append(row);
      }
    }
  }

  async function applySetupDefaults() {
    if (setupTouched) return;
    const response = await api("GET", "/api/v1/network-prerequisites");
    if (!response.ok) return;
    prerequisites = await json(response);
    const setup = $("setup-form");
    const note = $("setup-platform-note");
    note.textContent = "";
    if (prerequisites.host_platform === "linux") {
      setup.elements.ipv4_forwarding_required.checked = true;
      setup.elements.masquerade.checked = true;
    } else {
      setup.elements.ipv4_forwarding_required.checked = false;
      setup.elements.masquerade.checked = false;
      setup.elements.egress_interface.value = "";
      if (prerequisites.host_platform === "macos") setup.elements.egress_interface.placeholder = "en0";
      else if (prerequisites.host_platform !== "windows") note.textContent = "Unknown host: forwarding and masquerade start off.";
    }
    applyRemoteAccessPreset();
    refreshEndpointWarning();
    refreshEgressNote();
    renderAttachment();
  }

  async function setPreshared(verb) {
    const id = $("edit-form").elements.client_id.value;
    if (!id) return;
    clearBanner();
    const response = await api("PATCH", `/api/v1/clients/${id}`, { expected_generation: generation, preshared_key: verb });
    const result = await json(response);
    await refreshAfterMutation(response, result, false);
  }

  function main() {
    void fetch("/api/v1/meta",{credentials:"same-origin"}).then((r)=>r.ok?r.json():0).then((m)=>{if(m){$("product-version").textContent="v"+m.version;$("product-version").title=m.releases_url;}});
    $("login-form").addEventListener("submit", login);
    $("setup-form").addEventListener("submit", submitSetup);
    $("setup-form").addEventListener("input", (event) => {
      setupTouched = true;
      if (event.target.name === "advertised_endpoint") refreshEndpointWarning();
      if (event.target.name === "egress_interface") refreshEgressNote();
      if (["remote_access_goal", "home_lan_prefix", "tunnel_prefix"].includes(event.target.name)) applyRemoteAccessPreset();
    });
    $("setup-form").elements.network_mode.addEventListener("change", renderAttachment);
    $("client-filters").addEventListener("input", () => { clientPage = 1; renderClients(); });
    $("client-prev").addEventListener("click", () => { clientPage -= 1; renderClients(); });
    $("client-next").addEventListener("click", () => { clientPage += 1; renderClients(); });
    $("client-page-size").addEventListener("change", (e) => { clientPageSize = Number(e.target.value); clientPage = 1; renderClients(); });
    $("device-held-key").addEventListener("change", (e) => setVisible("client-public-key-label", e.target.checked));
    $("generate-preshared").addEventListener("click", () => setPreshared("generate"));
    $("clear-preshared").addEventListener("click", () => setPreshared("clear"));
    $("create-form").addEventListener("submit", submitCreate);
    $("edit-form").addEventListener("submit", submitEdit);
    $("logout").addEventListener("click", logout);
    $("refresh").addEventListener("click", loadConsole);
    $("new-client").addEventListener("click", () => setVisible("create-form", true));
    $("cancel-create").addEventListener("click", () => setVisible("create-form", false));
    $("client-rows").addEventListener("click", (event) => { const button = event.target.closest("button[data-action]"); if (button) void mutateClient(button); });
    $("more-audit").addEventListener("click", () => loadAudit(false));
    document.querySelectorAll(".close-dialog").forEach((button) => button.addEventListener("click", closeClientDialog));
    $("client-dialog").addEventListener("close", () => { clearArtifact(); moveBanner($("banner-slot")); });
    document.querySelectorAll("[data-artifact]").forEach((button) => button.addEventListener("click", () => artifact(button.dataset.artifact)));
    document.addEventListener("visibilitychange", () => { if (document.hidden) stopPolling(); else if (csrf) { void loadTelemetry(); startPolling(); } });
    window.addEventListener("focus", () => { if (!csrf) void loadConsole(); });
    void loadConsole().catch(() => message("Management service unreachable.", "danger"));
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", main); else main();
})();
