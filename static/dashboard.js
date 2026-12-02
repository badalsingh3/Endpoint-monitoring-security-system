(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const state = {
    events: [], alerts: [], source: "", search: "", refreshTimer: null,
    feedItems: [], feedSeen: new Set(), feedInitialized: false, feedPaused: false,
    feedPending: [], feedTimer: null, feedFailures: 0, feedLastNewAt: 0
  };
  const numberFormat = new Intl.NumberFormat();
  let toastTimer;

  function safe(value, fallback = "—") {
    return value === null || value === undefined || value === "" ? fallback : String(value);
  }

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }

  function formatTime(value) {
    if (!value) return "—";
    let date;
    if (typeof value === "number" || /^\d+(\.\d+)?$/.test(String(value))) {
      date = new Date(Number(value) * 1000);
    } else {
      date = new Date(value);
    }
    if (Number.isNaN(date.getTime())) return safe(value);
    return date.toLocaleString(undefined, {
      month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit",
      hour12: false
    });
  }

  async function getJson(url) {
    const response = await fetch(url, { headers: { "Accept": "application/json" }, cache: "no-store" });
    if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
    return response.json();
  }

  async function loadStats() {
    const stats = await getJson("/api/stats");
    $("total-events").textContent = numberFormat.format(stats.total_events || 0);
    $("total-alerts").textContent = numberFormat.format(stats.total_alerts || 0);
    $("host-events").textContent = numberFormat.format(stats.host_events || 0);
    $("network-events").textContent = numberFormat.format(stats.network_events || 0);
    $("sidebar-alert-count").textContent = numberFormat.format(stats.total_alerts || 0);
  }

  async function loadAlerts() {
    state.alerts = await getJson("/api/alerts?limit=12");
    renderAlerts();
  }

  async function loadEvents() {
    const query = new URLSearchParams({ limit: "25" });
    if (state.source) query.set("source_type", state.source);
    state.events = await getJson(`/api/events?${query.toString()}`);
    renderEvents();
  }

  function renderAlerts() {
    const body = $("alerts-body");
    $("alert-result-count").textContent = `${state.alerts.length} records`;
    if (!state.alerts.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty-cell">No detections have been recorded.</td></tr>';
      return;
    }
    body.innerHTML = state.alerts.map((alert) => {
      const severity = safe(alert.severity, "unknown").toLowerCase();
      const severityClass = ["critical", "high", "medium", "low", "info"].includes(severity) ? severity : "unknown";
      return `<tr>
        <td><span class="severity ${severityClass}">${escapeHtml(severity)}</span></td>
        <td><span class="rule-name">${escapeHtml(safe(alert.rule_name, "Unknown rule"))}</span></td>
        <td><span class="host-name">${escapeHtml(safe(alert.hostname))}</span></td>
        <td><span class="source-tag ${escapeHtml(alert.source_type)}">${escapeHtml(safe(alert.source_type))}</span></td>
        <td><span class="timestamp">${escapeHtml(formatTime(alert.created_at))}</span></td>
        <td><button class="inspect-button" data-kind="alert" data-id="${escapeHtml(alert.id)}">Inspect</button></td>
      </tr>`;
    }).join("");
  }

  function renderEvents() {
    const body = $("events-body");
    const term = state.search.trim().toLowerCase();
    const filtered = state.events.filter((event) => {
      if (!term) return true;
      return [event.id, event.hostname, event.source_type, event.event_type, event.event_id,
        JSON.stringify(event.detail || {})].some((value) => String(value ?? "").toLowerCase().includes(term));
    });
    $("event-result-count").textContent = `${filtered.length} of ${state.events.length} records shown`;
    if (!filtered.length) {
      body.innerHTML = '<tr><td colspan="7" class="empty-cell">No matching events found.</td></tr>';
      return;
    }
    body.innerHTML = filtered.map((event) => `<tr>
      <td><span class="row-id">#${escapeHtml(safe(event.id))}</span></td>
      <td><span class="host-name">${escapeHtml(safe(event.hostname))}</span></td>
      <td><span class="source-tag ${escapeHtml(event.source_type)}">${escapeHtml(safe(event.source_type))}</span></td>
      <td>${escapeHtml(safe(event.event_type))}</td>
      <td><span class="row-id">${escapeHtml(safe(event.event_id))}</span></td>
      <td><span class="timestamp">${escapeHtml(formatTime(event.received_at || event.timestamp))}</span></td>
      <td><button class="inspect-button" data-kind="event" data-id="${escapeHtml(event.id)}">Inspect</button></td>
    </tr>`).join("");
  }

  async function refreshAll() {
    const button = $("refresh-button");
    button.classList.add("is-refreshing");
    const results = await Promise.allSettled([loadStats(), loadAlerts(), loadEvents()]);
    const failed = results.filter((result) => result.status === "rejected");
    $("last-updated").textContent = new Date().toLocaleTimeString([], { hour12: false });
    button.classList.remove("is-refreshing");
    if (failed.length) {
      showToast("Some data could not be refreshed. Check the Flask server.");
      console.error("ESMS refresh error:", failed.map((item) => item.reason));
    }
  }

  function showDetails(kind, id) {
    const list = kind === "alert" ? state.alerts
      : kind === "feed-alert" ? state.feedItems.filter((item) => item.kind === "alert").map((item) => item.record)
      : kind === "feed-event" ? state.feedItems.filter((item) => item.kind === "event").map((item) => item.record)
      : state.events;
    const record = list.find((item) => String(item.id) === String(id));
    if (!record) return;
    const isAlert = kind === "alert" || kind === "feed-alert";
    $("drawer-kicker").textContent = isAlert ? "DETECTION DETAILS" : "EVENT DETAILS";
    $("drawer-title").textContent = isAlert
      ? safe(record.rule_name, "Security detection")
      : `Event #${safe(record.id)}`;
    $("drawer-description").textContent = `${safe(record.hostname)} · ${safe(record.source_type)} · ${formatTime(record.created_at || record.received_at || record.timestamp)}`;
    $("drawer-json").textContent = JSON.stringify(record, null, 2);
    $("detail-drawer").classList.add("open");
    $("drawer-backdrop").classList.add("open");
    $("detail-drawer").setAttribute("aria-hidden", "false");
  }

  function feedTime(record, kind) {
    return kind === "alert"
      ? (record.created_at || record.timestamp)
      : (record.received_at || record.timestamp || record.created_at);
  }

  function feedSortValue(item) {
    const value = feedTime(item.record, item.kind);
    if (!value) return 0;
    const parsed = typeof value === "number" || /^\d+(\.\d+)?$/.test(String(value))
      ? Number(value) * 1000 : new Date(value).getTime();
    return Number.isFinite(parsed) ? parsed : 0;
  }

  function feedDescription(record, kind) {
    if (kind === "alert") {
      const detail = record.detail && typeof record.detail === "object" ? record.detail : {};
      return safe(record.description || detail.description || detail.message || detail.reason,
        `Rule matched${record.rule_name ? `: ${record.rule_name}` : ""}.`);
    }
    const detail = record.detail && typeof record.detail === "object" ? record.detail : {};
    const parts = [];
    for (const key of ["notice", "message", "uid", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "service", "process_name", "command_line"]) {
      if (detail[key] !== undefined && detail[key] !== null && detail[key] !== "") parts.push(`${key}: ${detail[key]}`);
      if (parts.length >= 3) break;
    }
    return parts.length ? parts.join(" · ") : `Received ${safe(record.event_type, "telemetry event")}.`;
  }

  function feedIdentity(kind, record) {
    return `${kind}:${record.id}`;
  }

  function setFeedStatus(status, label) {
    const node = $("feed-status");
    if (!node) return;
    node.className = `feed-status ${status || ""}`.trim();
    const dotClass = status === "offline" ? "offline" : status === "stale" ? "warning" : "online";
    node.innerHTML = `<span class="status-dot ${dotClass}"></span> ${escapeHtml(label)}`;
  }

  function renderFeed(newKeys = new Set()) {
    const list = $("live-feed-list");
    if (!list) return;
    $("feed-event-count").textContent = String(state.feedItems.length);
    if (!state.feedItems.length) {
      list.innerHTML = '<div class="feed-placeholder">Connected. Waiting for events or detections…</div>';
      return;
    }
    list.innerHTML = state.feedItems.map((item) => {
      const { kind, record } = item;
      const isAlert = kind === "alert";
      const severity = safe(record.severity, "high").toLowerCase();
      const timestamp = formatTime(feedTime(record, kind));
      const title = isAlert
        ? safe(record.rule_name, "Security detection")
        : `${safe(record.event_type, "Event")} · ${safe(record.hostname)}`;
      const summary = feedDescription(record, kind);
      const meta = isAlert
        ? `${safe(record.hostname)} · ${safe(record.source_type)} source · ${safe(severity).toUpperCase()}`
        : `${safe(record.hostname)} · ${safe(record.source_type)} source · event #${safe(record.id)}`;
      const identity = feedIdentity(kind, record);
      return `<article class="feed-entry ${isAlert ? "is-alert" : ""} ${newKeys.has(identity) ? "is-new" : ""}">
        <div class="feed-time">${escapeHtml(timestamp)}</div>
        <div class="feed-main">
          <div class="feed-title-line">
            <span class="feed-kind">${isAlert ? "SECURITY DETECTION" : "COLLECTOR EVENT"}</span>
            ${isAlert ? `<span class="feed-alert-badge">${escapeHtml(severity)} alert</span>` : ""}
            <span class="feed-title">${escapeHtml(title)}</span>
          </div>
          <div class="feed-summary">${escapeHtml(summary)}</div>
          <div class="feed-meta">${escapeHtml(meta)}</div>
        </div>
        <button class="feed-inspect" data-kind="${isAlert ? "feed-alert" : "feed-event"}" data-id="${escapeHtml(record.id)}" type="button">Inspect</button>
      </article>`;
    }).join("");
  }

  async function pollLiveFeed() {
    try {
      const [events, alerts] = await Promise.all([
        getJson("/api/events?limit=25"),
        getJson("/api/alerts?limit=25")
      ]);
      state.feedFailures = 0;
      const incoming = [
        ...events.map((record) => ({ kind: "event", record })),
        ...alerts.map((record) => ({ kind: "alert", record }))
      ];
      const newItems = [];
      for (const item of incoming) {
        const key = feedIdentity(item.kind, item.record);
        if (!state.feedSeen.has(key)) {
          state.feedSeen.add(key);
          if (state.feedInitialized) newItems.push(item);
        }
      }

      if (!state.feedInitialized) {
        state.feedItems = incoming
          .filter((item, index, all) => all.findIndex((other) => feedIdentity(other.kind, other.record) === feedIdentity(item.kind, item.record)) === index)
          .sort((a, b) => feedSortValue(b) - feedSortValue(a))
          .slice(0, 50);
        state.feedInitialized = true;
        state.feedLastNewAt = Date.now();
        renderFeed();
      } else if (newItems.length) {
        state.feedLastNewAt = Date.now();
        if (state.feedPaused) {
          state.feedPending.push(...newItems);
          state.feedPending = state.feedPending.slice(-50);
        } else {
          const existing = new Set(state.feedItems.map((item) => feedIdentity(item.kind, item.record)));
          const uniqueNew = newItems.filter((item) => !existing.has(feedIdentity(item.kind, item.record)));
          state.feedItems = [...uniqueNew, ...state.feedItems].sort((a, b) => feedSortValue(b) - feedSortValue(a)).slice(0, 50);
          renderFeed(new Set(uniqueNew.map((item) => feedIdentity(item.kind, item.record))));
        }
      }
      const age = Date.now() - state.feedLastNewAt;
      if (state.feedLastNewAt && age < 30000) setFeedStatus("", "LIVE");
      else setFeedStatus("stale", "NO NEW EVENTS");
      $("feed-last-check").textContent = `Last check ${new Date().toLocaleTimeString([], { hour12: false })}`;
    } catch (error) {
      state.feedFailures += 1;
      setFeedStatus("offline", "CONNECTION LOST");
      $("feed-last-check").textContent = "Could not reach the event API; existing entries retained";
      console.warn("ESMS live feed poll failed:", error);
    }
  }

  function toggleFeedPause() {
    state.feedPaused = !state.feedPaused;
    const button = $("feed-pause-button");
    if (state.feedPaused) {
      button.textContent = "Resume feed";
      button.setAttribute("aria-pressed", "true");
      showToast("Live feed paused. New records are being buffered.");
      return;
    }
    button.textContent = "Pause feed";
    button.setAttribute("aria-pressed", "false");
    if (state.feedPending.length) {
      const existing = new Set(state.feedItems.map((item) => feedIdentity(item.kind, item.record)));
      const pending = state.feedPending.filter((item) => !existing.has(feedIdentity(item.kind, item.record)));
      state.feedItems = [...pending, ...state.feedItems].sort((a, b) => feedSortValue(b) - feedSortValue(a)).slice(0, 50);
      state.feedPending = [];
      renderFeed(new Set(pending.map((item) => feedIdentity(item.kind, item.record))));
    }
    showToast("Live feed resumed.");
  }

  function closeDetails() {
    $("detail-drawer").classList.remove("open");
    $("drawer-backdrop").classList.remove("open");
    $("detail-drawer").setAttribute("aria-hidden", "true");
  }

  function showToast(message) {
    const toast = $("toast");
    toast.textContent = message;
    toast.classList.add("show");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toast.classList.remove("show"), 2200);
  }

  $("source-filter").addEventListener("change", async (event) => {
    state.source = event.target.value;
    $("events-body").innerHTML = '<tr><td colspan="7" class="loading-cell">Loading events…</td></tr>';
    try { await loadEvents(); } catch (error) { showToast("Unable to load events."); console.error(error); }
  });
  $("event-search").addEventListener("input", (event) => {
    state.search = event.target.value;
    renderEvents();
  });
  $("refresh-button").addEventListener("click", refreshAll);
  $("feed-pause-button").addEventListener("click", toggleFeedPause);
  $("view-alerts-button").addEventListener("click", async () => {
    try { await loadAlerts(); showToast("Detections refreshed."); }
    catch (error) { showToast("Unable to load detections."); console.error(error); }
  });
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-kind][data-id]");
    if (button) showDetails(button.dataset.kind, button.dataset.id);
  });
  $("drawer-close").addEventListener("click", closeDetails);
  $("drawer-backdrop").addEventListener("click", closeDetails);
  document.addEventListener("keydown", (event) => { if (event.key === "Escape") closeDetails(); });
  $("copy-json").addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText($("drawer-json").textContent);
      showToast("JSON copied to clipboard.");
    } catch {
      showToast("Clipboard access unavailable in this browser.");
    }
  });

  refreshAll();
  state.refreshTimer = setInterval(refreshAll, 10000);
  pollLiveFeed();
  state.feedTimer = setInterval(pollLiveFeed, 3000);
})();
