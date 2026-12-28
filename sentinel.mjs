export const REQUIRED_COLUMNS = ["timestamp", "user", "ip", "status"];

const SECRET_COLUMN = /(pass(word|wd)?|secret|token|credential|auth)/i;

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = "";
  let inQuotes = false;

  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];

    if (inQuotes) {
      if (character === '"' && text[index + 1] === '"') {
        field += '"';
        index += 1;
      } else if (character === '"') {
        inQuotes = false;
      } else {
        field += character;
      }
    } else if (character === '"' && field === "") {
      inQuotes = true;
    } else if (character === ",") {
      row.push(field);
      field = "";
    } else if (character === "\n" || character === "\r") {
      row.push(field);
      if (row.some((value) => value.trim() !== "")) rows.push(row);
      row = [];
      field = "";
      if (character === "\r" && text[index + 1] === "\n") index += 1;
    } else {
      field += character;
    }
  }

  if (inQuotes) throw new Error("The CSV has a quote that is not closed.");
  if (field !== "" || row.length > 0) {
    row.push(field);
    if (row.some((value) => value.trim() !== "")) rows.push(row);
  }
  if (rows.length === 0) throw new Error("The CSV is empty.");

  const headers = rows[0].map((header) => header.trim().replace(/^\uFEFF/, "").toLowerCase());
  if (new Set(headers).size !== headers.length) {
    throw new Error("The CSV has duplicate column names. Please keep each column name unique.");
  }

  const secretHeaders = headers.filter((header) => SECRET_COLUMN.test(header));
  if (secretHeaders.length > 0) {
    throw new Error(
      `This CSV includes a sensitive-looking column (${secretHeaders.join(", ")}). ` +
      "Remove password, secret, token, or credential columns before using this tool."
    );
  }

  const missing = REQUIRED_COLUMNS.filter((column) => !headers.includes(column));
  if (missing.length > 0) {
    throw new Error(`Missing required column(s): ${missing.join(", ")}.`);
  }

  const records = [];
  for (let rowIndex = 1; rowIndex < rows.length; rowIndex += 1) {
    const values = rows[rowIndex];
    if (values.length !== headers.length) {
      throw new Error(`Row ${rowIndex + 1} has a different number of values than the header.`);
    }
    records.push(Object.fromEntries(headers.map((header, index) => [header, values[index].trim()])));
  }

  if (records.length === 0) throw new Error("The CSV has no login records.");
  return records;
}

function parseTimestamp(value) {
  const trimmed = value.trim();
  const hasTimezone = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const normalized = hasTimezone ? trimmed : `${trimmed.replace(" ", "T")}Z`;
  const timestamp = Date.parse(normalized);
  return Number.isNaN(timestamp) ? null : timestamp;
}

export function prepareLogins(records) {
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error("The CSV has no login records.");
  }

  const logins = records.map((record, index) => {
    const timestamp = parseTimestamp(record.timestamp);
    if (timestamp === null) {
      throw new Error(`Row ${index + 2} has a blank or invalid timestamp.`);
    }

    const user = record.user.trim();
    const ip = record.ip.trim();
    const status = record.status.trim().toLowerCase();
    if (!user || !ip || !status) {
      throw new Error(`Row ${index + 2} has a blank user, IP address, or status.`);
    }
    if (status !== "failed" && status !== "success") {
      throw new Error(`Row ${index + 2} has an unknown status. Use only 'failed' or 'success'.`);
    }
    return { timestamp, user, ip, status };
  });

  return logins.sort((first, second) => first.timestamp - second.timestamp);
}

export function findAlerts(logins, threshold, windowMinutes) {
  if (!Number.isInteger(threshold) || threshold < 1 ||
      !Number.isInteger(windowMinutes) || windowMinutes < 1) {
    throw new Error("Threshold and time window must be positive whole numbers.");
  }

  const windowMilliseconds = windowMinutes * 60 * 1000;
  const byIp = new Map();
  for (const login of logins) {
    if (!byIp.has(login.ip)) byIp.set(login.ip, []);
    byIp.get(login.ip).push(login);
  }

  const alerts = [];
  for (const [ip, ipLogins] of byIp) {
    const failures = ipLogins.filter((login) => login.status === "failed");
    const successes = ipLogins.filter((login) => login.status === "success");
    let startIndex = 0;
    let bestBurst = null;

    for (let endIndex = 0; endIndex < failures.length; endIndex += 1) {
      while (
        failures[endIndex].timestamp - failures[startIndex].timestamp > windowMilliseconds
      ) {
        startIndex += 1;
      }
      const count = endIndex - startIndex + 1;
      const endTime = failures[endIndex].timestamp;
      if (
        count >= threshold &&
        (bestBurst === null || count > bestBurst.count ||
          (count === bestBurst.count && endTime > bestBurst.endTime))
      ) {
        bestBurst = {
          count,
          startTime: failures[startIndex].timestamp,
          endTime,
        };
      }
    }

    if (bestBurst === null) continue;
    const successFollows = successes.some((login) => login.timestamp > bestBurst.endTime);
    alerts.push({
      ip,
      failedAttempts: bestBurst.count,
      startTime: bestBurst.startTime,
      endTime: bestBurst.endTime,
      priority: successFollows ? "Higher priority" : "Review pattern",
      nextStep: successFollows
        ? "Review the account activity and confirm whether the login was expected."
        : "Check whether the failed attempts match expected user activity.",
    });
  }

  return alerts;
}

export function buildIncidentReport(alerts) {
  const headers = [
    "IP address",
    "Failed attempts",
    "Start time (UTC)",
    "End time (UTC)",
    "Priority",
    "Suggested next step",
  ];
  const rows = alerts.map((alert) => [
    alert.ip,
    alert.failedAttempts,
    new Date(alert.startTime).toISOString(),
    new Date(alert.endTime).toISOString(),
    alert.priority,
    alert.nextStep,
  ]);
  const quote = (value) => {
    let text = String(value);
    if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return `"${text.replaceAll('"', '""')}"`;
  };
  return [headers, ...rows].map((row) => row.map(quote).join(",")).join("\r\n");
}
