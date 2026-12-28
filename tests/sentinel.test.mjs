import assert from "node:assert/strict";
import test from "node:test";

import { buildIncidentReport, findAlerts, parseCsv, prepareLogins } from "../sentinel.mjs";

const CSV = `timestamp,user,ip,status
2025-03-01 09:00:00,alex,192.0.2.10,failed
2025-03-01 09:02:00,alex,192.0.2.10,failed
2025-03-01 09:04:00,alex,192.0.2.10,failed
2025-03-01 09:05:00,alex,192.0.2.10,success
2025-03-01 09:00:00,sam,198.51.100.7,failed
2025-03-01 09:20:00,sam,198.51.100.7,failed`;

test("parses quoted CSV fields and prepares usable login records", () => {
  const records = parseCsv('timestamp,user,ip,status\n2025-03-01 09:00:00,"Alex, Jr",192.0.2.10,FAILED');
  const logins = prepareLogins(records);
  assert.equal(logins[0].user, "Alex, Jr");
  assert.equal(logins[0].status, "failed");
  assert.equal(logins[0].timestamp, Date.parse("2025-03-01T09:00:00Z"));
});

test("rejects missing columns, invalid timestamps, statuses, and secret columns", () => {
  assert.throws(() => parseCsv("timestamp,user\n2025-03-01,alex"), /Missing required column/);
  assert.throws(() => parseCsv("timestamp,user,ip,status,password\n"), /sensitive-looking column/);
  assert.throws(
    () => prepareLogins(parseCsv("timestamp,user,ip,status\nbad,alex,192.0.2.1,failed")),
    /invalid timestamp/
  );
  assert.throws(
    () => prepareLogins(parseCsv("timestamp,user,ip,status\n2025-03-01,alex,192.0.2.1,locked")),
    /unknown status/
  );
});

test("flags a burst and marks a later successful login higher priority", () => {
  const logins = prepareLogins(parseCsv(CSV));
  const alerts = findAlerts(logins, 3, 10);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].ip, "192.0.2.10");
  assert.equal(alerts[0].failedAttempts, 3);
  assert.equal(alerts[0].priority, "Higher priority");
});

test("does not count failures outside the selected time window", () => {
  const logins = prepareLogins(parseCsv(CSV));
  const alerts = findAlerts(logins, 2, 5);
  assert.deepEqual(alerts.map((alert) => alert.ip), ["192.0.2.10"]);
});

test("incident reports neutralize spreadsheet formulas in untrusted text", () => {
  const report = buildIncidentReport([{
    ip: "=HYPERLINK(\"https://example.invalid\")",
    failedAttempts: 3,
    startTime: Date.parse("2025-03-01T09:00:00Z"),
    endTime: Date.parse("2025-03-01T09:04:00Z"),
    priority: "Review pattern",
    nextStep: "Review this activity.",
  }]);
  assert.match(report, /"'=HYPERLINK\(""https:\/\/example\.invalid""\)"/);
});
