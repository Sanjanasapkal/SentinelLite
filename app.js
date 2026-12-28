import { buildIncidentReport, findAlerts, parseCsv, prepareLogins } from "./sentinel.mjs";

const byId = (id) => document.getElementById(id);
const fileInput = byId("csv-file");
const sampleButton = byId("sample-button");
const message = byId("message");
const workspace = byId("workspace");
byId("threshold").value = "5";
byId("window").value = "15";
let currentLogins = [];
let currentAlerts = [];

function showMessage(text) {
  message.textContent = text;
  message.hidden = false;
}

function clearMessage() {
  message.textContent = "";
  message.hidden = true;
}

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function formatTime(timestamp, options = {}) {
  const formatOptions = Object.keys(options).length > 0
    ? { timeZone: "UTC", ...options }
    : { dateStyle: "medium", timeStyle: "short", timeZone: "UTC" };
  return new Intl.DateTimeFormat(undefined, formatOptions).format(new Date(timestamp));
}

function setTable(container, headers, rows, className) {
  const table = makeElement("table", className);
  const thead = document.createElement("thead");
  const headerRow = document.createElement("tr");
  for (const label of headers) headerRow.append(makeElement("th", "", label));
  thead.append(headerRow);
  table.append(thead);

  const tbody = document.createElement("tbody");
  for (const values of rows) {
    const row = document.createElement("tr");
    for (const value of values) row.append(makeElement("td", "", String(value)));
    tbody.append(row);
  }
  table.append(tbody);
  container.replaceChildren(table);
}

function renderSummary() {
  const values = [
    ["Total logins", currentLogins.length],
    ["Failed logins", currentLogins.filter((login) => login.status === "failed").length],
    ["Successful logins", currentLogins.filter((login) => login.status === "success").length],
    ["Flagged IPs", currentAlerts.length],
  ];
  const summary = byId("summary");
  summary.replaceChildren();
  for (const [label, value] of values) {
    const card = makeElement("div", `metric-card${label === "Flagged IPs" && value > 0 ? " alert-metric" : ""}`);
    card.append(makeElement("p", "metric-label", label));
    card.append(makeElement("p", "metric-value", value));
    summary.append(card);
  }
}

function renderActivityChart() {
  const chart = byId("activity-chart");
  chart.replaceChildren();
  const hourlyCounts = new Map();
  for (const login of currentLogins) {
    const hour = Math.floor(login.timestamp / 3600000) * 3600000;
    hourlyCounts.set(hour, (hourlyCounts.get(hour) || 0) + 1);
  }
  const hours = [...hourlyCounts.keys()].sort((first, second) => first - second).slice(-24);
  if (hours.length === 0) {
    chart.append(makeElement("div", "chart-empty", "No login activity to show."));
    return;
  }

  const maxCount = Math.max(...hours.map((hour) => hourlyCounts.get(hour)));
  const list = makeElement("div", "hour-list");
  for (const hour of hours) {
    const row = makeElement("div", "hour-row");
    row.append(makeElement("span", "hour-label", formatTime(hour, {
      month: "short", day: "numeric", hour: "numeric",
    })));
    const track = makeElement("div", "bar-track");
    const fill = makeElement("div", "bar-fill");
    fill.style.width = `${(hourlyCounts.get(hour) / maxCount) * 100}%`;
    fill.setAttribute("aria-label", `${hourlyCounts.get(hour)} login records`);
    track.append(fill);
    row.append(track);
    row.append(makeElement("span", "hour-count", hourlyCounts.get(hour)));
    list.append(row);
  }
  chart.append(list);
  if (hourlyCounts.size > 24) {
    chart.append(makeElement("p", "chart-caption", "Showing the latest 24 hours with login activity."));
  }
}

function renderStatusChart() {
  const chart = byId("status-chart");
  chart.replaceChildren();
  const counts = {
    success: currentLogins.filter((login) => login.status === "success").length,
    failed: currentLogins.filter((login) => login.status === "failed").length,
  };
  const maxCount = Math.max(1, counts.success, counts.failed);
  const bars = makeElement("div", "status-bars");
  for (const [status, label] of [["success", "Successful"], ["failed", "Failed"]]) {
    const group = document.createElement("div");
    const labelRow = makeElement("div", "status-label-row");
    labelRow.append(makeElement("span", "", label));
    labelRow.append(makeElement("strong", "", counts[status]));
    const track = makeElement("div", "bar-track");
    const fill = makeElement("div", `bar-fill status-${status}`);
    fill.style.width = `${(counts[status] / maxCount) * 100}%`;
    track.append(fill);
    group.append(labelRow, track);
    bars.append(group);
  }
  chart.append(bars);
}

function renderAlerts() {
  const container = byId("alerts-content");
  const downloadButton = byId("download-report");
  downloadButton.disabled = currentAlerts.length === 0;
  if (currentAlerts.length === 0) {
    const empty = makeElement(
      "div",
      "empty-alert",
      "No IP reached this threshold in the selected time window. This does not guarantee that all activity is safe."
    );
    container.replaceChildren(empty);
    return;
  }

  const rows = currentAlerts.map((alert) => [
    alert.ip,
    alert.failedAttempts,
    `${formatTime(alert.startTime)} to ${formatTime(alert.endTime)}`,
    alert.priority,
    alert.nextStep,
  ]);
  setTable(
    container,
    ["IP address", "Failed attempts", "Time range (UTC)", "Priority", "Suggested next step"],
    rows,
    "alert-table"
  );
  for (const [index, row] of [...container.querySelectorAll("tbody tr")].entries()) {
    row.firstElementChild.className = "alert-ip";
    const priority = row.children[3];
    const alertPriority = currentAlerts[index].priority;
    priority.replaceChildren(makeElement(
      "span",
      `priority ${alertPriority === "Higher priority" ? "priority-high" : "priority-review"}`,
      alertPriority
    ));
  }
}

function renderRecords() {
  byId("records-summary").textContent = `View login records (${currentLogins.length})`;
  const rows = currentLogins.map((login) => [
    formatTime(login.timestamp),
    login.user,
    login.ip,
    login.status,
  ]);
  setTable(byId("records-table"), ["Timestamp (UTC)", "User", "IP address", "Status"], rows, "records-table");
}

function updateDashboard() {
  const threshold = Number(byId("threshold").value);
  const windowMinutes = Number(byId("window").value);
  currentAlerts = findAlerts(currentLogins, threshold, windowMinutes);
  renderSummary();
  renderActivityChart();
  renderStatusChart();
  renderAlerts();
  renderRecords();
}

function analyzeCsv(text, name) {
  clearMessage();
  try {
    currentLogins = prepareLogins(parseCsv(text));
    byId("file-name").textContent = `${name} — analyzed in this browser only.`;
    workspace.hidden = false;
    updateDashboard();
  } catch (error) {
    currentLogins = [];
    currentAlerts = [];
    workspace.hidden = true;
    byId("download-report").disabled = true;
    showMessage(error.message);
  }
}

fileInput.addEventListener("change", async () => {
  const file = fileInput.files && fileInput.files[0];
  if (!file) return;
  byId("file-name").textContent = `Reading ${file.name} in this browser…`;
  try {
    analyzeCsv(await file.text(), file.name);
  } catch {
    showMessage("The selected file could not be read. Please choose a readable CSV file.");
  }
});

sampleButton.addEventListener("click", async () => {
  clearMessage();
  try {
    const response = await fetch("data/sample_logins.csv");
    if (!response.ok) throw new Error("Sample CSV is unavailable.");
    analyzeCsv(await response.text(), "Synthetic sample");
  } catch (error) {
    showMessage(`Could not load the sample. Try downloading the sample CSV and selecting it instead. ${error.message}`);
  }
});

byId("threshold").addEventListener("change", updateDashboard);
byId("window").addEventListener("change", updateDashboard);

byId("download-report").addEventListener("click", () => {
  if (currentAlerts.length === 0) return;
  const csv = buildIncidentReport(currentAlerts);
  const link = document.createElement("a");
  const url = URL.createObjectURL(new Blob([csv], { type: "text/csv;charset=utf-8" }));
  link.href = url;
  link.download = "sentinellite_incident_report.csv";
  link.click();
  URL.revokeObjectURL(url);
});
