"use strict";

const byId = (id) => document.getElementById(id);
const count = new Intl.NumberFormat("en-US");
const date = new Intl.DateTimeFormat("en-GB", {
  day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", second: "2-digit",
  timeZone: "UTC", hourCycle: "h23",
});
const hour = new Intl.DateTimeFormat("en-GB", {
  hour: "2-digit", minute: "2-digit", timeZone: "UTC", hourCycle: "h23",
});
const name = (value) => String(value ?? "—").replaceAll("_", " ").replace(/\b\w/g, (c) => c.toUpperCase());
const displayTime = (value) => date.format(new Date(value));
const dialog = byId("investigation");
const filters = byId("filters");
const PAGE_SIZE = 25;
let view = "overview";
let offset = 0;
let requestNumber = 0;
let selected = null;
let lastTriggerId = null;
let refreshTimer;

function element(type, value, className) {
  const node = document.createElement(type);
  if (value !== undefined) node.textContent = value;
  if (className) node.className = className;
  return node;
}

function cell(row, value, className) {
  const td = element("td", undefined, className);
  td.append(value);
  row.append(td);
  return td;
}

function badge(level) {
  const allowed = ["critical", "high", "medium", "low"];
  return element("span", name(level), allowed.includes(level) ? "badge " + level : "badge");
}

async function getJSON(path, init) {
  const result = await fetch(path, init);
  const data = await result.json();
  if (!result.ok) {
    const detail = Array.isArray(data.detail)
      ? data.detail.map((issue) => issue.msg).join(", ") : data.detail;
    throw new Error(detail || "The engine could not complete the request.");
  }
  return data;
}

function query() {
  const params = new URLSearchParams();
  for (const [key, value] of new FormData(filters)) if (value) params.set(key, value);
  return params;
}

function showError(id, error) {
  const display = byId(id);
  display.textContent = error ? error.message : "";
  display.hidden = !error;
}

function emptyRow(label) {
  const row = element("tr");
  cell(row, label, "empty").colSpan = 6;
  return row;
}

function renderAlerts(data) {
  const focusedAlert = document.activeElement?.dataset.alertId;
  byId("alert-count").textContent = count.format(data.total) + " matching alerts";
  const rows = data.items.map((item) => {
    const row = element("tr");
    cell(row, badge(item.severity));
    const button = element("button", item.title, "alert-link");
    button.type = "button";
    button.dataset.alertId = item.id;
    button.addEventListener("click", () => openAlert(item.id, button));
    row.addEventListener("click", (event) => {
      if (event.target !== button) openAlert(item.id, button);
    });
    cell(row, button).append(element("span", item.description, "cell-description"));
    cell(row, item.src_ip ?? "—", "mono");
    cell(row, name(item.priority) + " · " + item.score, "nowrap");
    cell(row, name(item.status), "nowrap");
    cell(row, displayTime(item.ts), "nowrap mono");
    return row;
  });
  byId("alert-rows").replaceChildren(...(rows.length ? rows : [emptyRow("No alerts in this view.")]));
  focusAlert(focusedAlert);
  byId("pagination").hidden = view !== "alerts" || data.total <= PAGE_SIZE;
  byId("previous").disabled = offset === 0;
  byId("next").disabled = offset + PAGE_SIZE >= data.total;
  byId("page-number").textContent = (offset + 1) + "–" + Math.min(offset + PAGE_SIZE, data.total);
}

function focusAlert(id) {
  if (!id) return;
  const button = Array.from(byId("alert-rows").querySelectorAll("button"))
    .find((candidate) => candidate.dataset.alertId === id);
  button?.focus({preventScroll: true});
}

function svg(type, attributes = {}, value) {
  const node = document.createElementNS("http://www.w3.org/2000/svg", type);
  for (const [key, item] of Object.entries(attributes)) node.setAttribute(key, item);
  if (value !== undefined) node.textContent = value;
  return node;
}

function drawTrend(samples) {
  const chart = byId("trend");
  const left = 47, right = 645, top = 17, bottom = 185;
  const maxCount = Math.max(1, ...samples.map((item) => item.count));
  const unit = Math.max(1, Math.ceil(maxCount / 4));
  const max = 4 * unit;
  const x = (i) => left + i * (right - left) / (samples.length - 1);
  const y = (n) => bottom - n * (bottom - top) / max;
  const title = svg("title", {}, samples.map((item) =>
    hour.format(new Date(item.time)) + " UTC: " + item.count).join(", "));
  const gradient = svg("linearGradient", {id: "area", x2: "0", y2: "1"});
  gradient.append(svg("stop", {offset: "0%", "stop-color": "#f75661", "stop-opacity": ".25"}),
    svg("stop", {offset: "100%", "stop-color": "#f75661", "stop-opacity": ".01"}));
  const defs = svg("defs");
  defs.append(gradient);
  chart.replaceChildren(title, defs);
  for (let n = 0; n <= max; n += unit) {
    chart.append(svg("line", {x1: left, x2: right, y1: y(n), y2: y(n), class: "chart-grid"}));
    chart.append(svg("text", {x: left - 8, y: y(n) + 3, "text-anchor": "end", class: "chart-label"}, n));
  }
  for (const i of [0, 4, 8, 12, 16, 20, 23]) {
    chart.append(svg("text", {x: x(i), y: 208, "text-anchor": "middle", class: "chart-label"},
      hour.format(new Date(samples[i].time))));
  }
  const points = samples.map((sample, i) => x(i) + "," + y(sample.count)).join(" ");
  chart.append(svg("polygon", {points: left + "," + bottom + " " + points + " " + right + "," + bottom,
    fill: "url(#area)"}));
  chart.append(svg("polyline", {points, class: "chart-line"}));
  samples.forEach((sample, i) => {
    const marker = svg("circle", {cx: x(i), cy: y(sample.count), r: 3.5, class: "chart-point"});
    marker.append(svg("title", {}, hour.format(new Date(sample.time)) + " UTC · " + sample.count + " alerts"));
    chart.append(marker);
  });
}

function renderStats(data) {
  byId("total").textContent = count.format(data.total_alerts);
  byId("high").textContent = count.format(data.high_risk_alerts);
  byId("events").textContent = count.format(data.events_analyzed);
  byId("delta").textContent = (data.delta_24h > 0 ? "+" : "") + count.format(data.delta_24h) + " vs previous 24h";
  byId("rejected").textContent = data.malformed ? count.format(data.malformed) + " malformed records" : "All sources · all time";
  drawTrend(data.over_time);
  byId("categories").replaceChildren(...data.top_types.map((item) => {
    const li = element("li");
    const title = element("div", undefined, "category-title");
    title.append(element("span", name(item.category)), element("span", item.percent + "%"));
    const bar = element("progress");
    bar.max = 100;
    bar.value = item.percent;
    bar.setAttribute("aria-label", name(item.category) + " " + item.percent + "%");
    li.append(title, bar);
    return li;
  }));
  if (!data.top_types.length) byId("categories").append(element("li", "No categories in this view.", "empty"));
}

function renderRules(rules) {
  byId("rule-count").textContent = rules.filter((rule) => rule.enabled).length + " active · " + rules.length + " total";
  byId("rule-rows").replaceChildren(...rules.map((rule) => {
    const row = element("tr");
    cell(row, badge(rule.severity));
    cell(row, element("strong", rule.title)).append(element("span", rule.id, "cell-description mono"));
    cell(row, name(rule.type));
    cell(row, rule.logsource === "*" ? "All sources" : name(rule.logsource));
    cell(row, rule.tags.join(", ") || "—", "mono");
    cell(row, rule.enabled ? "Enabled" : "Disabled");
    return row;
  }));
}

async function refresh() {
  const version = ++requestNumber;
  const current = view;
  try {
    if (current === "rules") {
      const rules = await getJSON("/api/rules");
      if (version === requestNumber) renderRules(rules);
    } else {
      const parameters = query();
      const statistics = current === "overview" ? getJSON("/api/stats?" + parameters) : Promise.resolve(null);
      parameters.set("limit", current === "overview" ? 10 : PAGE_SIZE);
      parameters.set("offset", current === "overview" ? 0 : offset);
      const [alerts, data] = await Promise.all([getJSON("/api/alerts?" + parameters), statistics]);
      if (version !== requestNumber) return;
      if (offset && offset >= alerts.total && current === "alerts") {
        offset = Math.max(0, Math.floor((alerts.total - 1) / PAGE_SIZE) * PAGE_SIZE);
        scheduleRefresh();
        return;
      }
      renderAlerts(alerts);
      if (data) renderStats(data);
    }
    if (version === requestNumber) showError("error", null);
  } catch (error) {
    if (version === requestNumber) showError("error", error);
  }
}

function scheduleRefresh() {
  if (refreshTimer) return;
  refreshTimer = setTimeout(() => {
    refreshTimer = undefined;
    refresh();
  }, 200);
}

function navigate() {
  const current = location.hash.slice(1);
  view = ["alerts", "rules"].includes(current) ? current : "overview";
  offset = 0;
  const pages = {
    overview: ["Overview", "Security overview", "Monitor detections and investigate security events."],
    alerts: ["Alert queue", "Alert queue", "Filter alerts and open an investigation."],
    rules: ["Detection rules", "Detection rules", "Review the active YAML rule inventory."],
  };
  const [crumb, title, description] = pages[view];
  document.title = crumb + " · Threat Detection Engine";
  byId("breadcrumb").textContent = crumb;
  byId("page-title").textContent = title;
  byId("page-description").textContent = description;
  for (const link of document.querySelectorAll("nav a")) {
    if (link.dataset.page === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  }
  byId("overview").hidden = view !== "overview";
  filters.hidden = view === "rules";
  byId("alert-panel").hidden = view === "rules";
  byId("rule-panel").hidden = view !== "rules";
  byId("view-queue").hidden = view !== "overview";
  byId("alert-title").textContent = view === "overview" ? "Recent alerts" : "Matching alerts";
  refresh();
}

function renderDetail(item, reset = false) {
  byId("investigation-title").textContent = item.title;
  byId("investigation-meta").textContent = displayTime(item.ts) + " UTC · Incident " + item.incident_id;
  byId("detail-score").replaceChildren(badge(item.priority), document.createTextNode(
    "  Priority " + item.score + "/100 · " + item.occurrences + " occurrence" + (item.occurrences === 1 ? "" : "s")));
  byId("detail-description").textContent = item.description;
  byId("detail-evidence").textContent = [
    item.src_ip, item.user, item.host, ...item.tags,
    ...Object.entries(item.factors).map(([key, value]) => name(key) + " +" + value),
  ].filter(Boolean).join(" · ");
  const nextStatus = {new: ["investigating"], investigating: ["resolved", "false_positive"]};
  const select = byId("status-change");
  select.replaceChildren(...[item.status, ...(nextStatus[item.status] || [])].map((value) => {
    const option = element("option", name(value));
    option.value = value;
    return option;
  }));
  byId("save-status").disabled = true;
  byId("notes").replaceChildren(...item.notes.map((note) =>
    element("li", displayTime(note.ts) + " UTC · " + note.body)));
  byId("status-history").replaceChildren(...item.status_history.map((change) =>
    element("li", displayTime(change.ts) + " UTC · " + name(change.prior_status) + " → " + name(change.status))));
  byId("actions").replaceChildren(...item.actions.map((action) =>
    element("li", displayTime(action.ts) + " UTC · Simulated " + name(action.type) + " · " + action.ip)));
  if (reset) byId("action-ip").value = item.src_ip || item.event.dst_ip || "";
  const path = "/api/alerts/" + encodeURIComponent(item.id) + "/report?format=";
  byId("export-md").href = path + "md";
  byId("export-json").href = path + "json";
  byId("investigation-content").hidden = false;
}

function renderTimeline(timeline) {
  byId("timeline-count").textContent = timeline.items.length + " entries · ±15 minutes"
    + (timeline.truncated ? " · nearest records shown" : "");
  const items = timeline.items.map((item) => {
    const row = element("li");
    const stamp = element("time", displayTime(item.time) + " UTC");
    stamp.dateTime = item.time;
    const data = item.data;
    row.append(stamp);
    if (item.kind === "event") {
      row.append(element("b", [name(data.source_type), name(data.event_action), data.host].filter(Boolean).join(" · ")));
      const details = element("details");
      details.append(element("summary", "View raw event"), element("pre", data.raw));
      row.append(details);
    } else if (item.kind === "intel") {
      row.append(element("b", "Intel · " + data.value + " · " + data.reputation + "/100 · " + data.feed));
    } else {
      const link = element("button", "Related alert · " + data.title, "alert-link");
      link.addEventListener("click", () => openAlert(item.id, null));
      row.append(link);
    }
    return row;
  });
  byId("timeline").replaceChildren(...items);
}

async function openAlert(id, trigger) {
  if (trigger) lastTriggerId = id;
  selected = id;
  const path = "/api/alerts/" + encodeURIComponent(id);
  showError("detail-error", null);
  byId("investigation-title").textContent = "Loading alert";
  byId("investigation-meta").textContent = "";
  byId("investigation-content").hidden = true;
  byId("note").value = "";
  if (!dialog.open) dialog.showModal();
  try {
    const [item, timeline] = await Promise.all([getJSON(path), getJSON(path + "/timeline")]);
    if (selected !== id) return;
    renderDetail(item, true);
    renderTimeline(timeline);
  } catch (error) {
    if (selected === id) showError("detail-error", error);
  }
}

async function updateAlert(data, form, afterSave) {
  const id = selected;
  if (!id) return;
  const button = form.querySelector("button");
  button.disabled = true;
  showError("detail-error", null);
  try {
    const item = await getJSON("/api/alerts/" + encodeURIComponent(id), {
      method: "PATCH", headers: {"Content-Type": "application/json"}, body: JSON.stringify(data),
    });
    if (selected !== id) return;
    renderDetail(item);
    if (afterSave) afterSave();
    scheduleRefresh();
  } catch (error) {
    if (selected === id) showError("detail-error", error);
  } finally {
    if (form.id !== "triage" || form.querySelector("select").selectedIndex > 0) button.disabled = false;
  }
}

byId("status-change").addEventListener("change", (event) => {
  byId("save-status").disabled = event.target.selectedIndex === 0;
});
byId("triage").addEventListener("submit", (event) => {
  event.preventDefault();
  updateAlert({status: byId("status-change").value}, event.currentTarget);
});
byId("notes-form").addEventListener("submit", (event) => {
  event.preventDefault();
  updateAlert({note: byId("note").value}, event.currentTarget, () => { byId("note").value = ""; });
});
byId("response-form").addEventListener("submit", (event) => {
  event.preventDefault();
  updateAlert({action: {type: byId("action-type").value, ip: byId("action-ip").value}}, event.currentTarget);
});
dialog.addEventListener("close", () => {
  selected = null;
  focusAlert(lastTriggerId);
  lastTriggerId = null;
});
filters.addEventListener("submit", (event) => event.preventDefault());
filters.addEventListener("change", () => { offset = 0; refresh(); });
byId("previous").addEventListener("click", () => { offset = Math.max(0, offset - PAGE_SIZE); refresh(); });
byId("next").addEventListener("click", () => { offset += PAGE_SIZE; refresh(); });
window.addEventListener("hashchange", navigate);

const live = new EventSource("/api/stream");
function setConnection(label, connected) {
  const node = byId("live");
  node.replaceChildren(element("i"), " " + label);
  node.classList.toggle("connected", connected);
}
live.addEventListener("open", () => setConnection("Live", true));
live.addEventListener("update", scheduleRefresh);
live.addEventListener("error", () => setConnection("Reconnecting", false));
setInterval(scheduleRefresh, 60_000);
navigate();
