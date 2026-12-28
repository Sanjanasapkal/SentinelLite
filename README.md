# SentinelLite

SentinelLite is a small, beginner-friendly login activity dashboard. Choose a CSV and it summarizes the records, highlights failed-login bursts by IP, and creates a downloadable incident report.

## Privacy by design

This is a static website. The selected CSV is read and analyzed by JavaScript in your browser. The app does not upload the selected file, send it to an API, or save it to browser storage. The site host serves the page and its sample file, but does not receive the selected CSV.

This is not a guarantee against a compromised computer, browser, or browser extension. Do not use the tool with passwords, tokens, or other secrets. The app rejects commonly named sensitive columns (such as `password`, `secret`, `token`, and `credential`), but that check cannot recognize every possible secret in data. Remove sensitive fields before use.

The app does not execute CSV content, contact IP addresses, scan networks, connect to real systems, or collect live login data. Alerts are indicators to review, not proof of an attack; no alert does not mean all activity is safe.

## Run locally on Windows

1. Install Python 3.10 or newer from [python.org](https://www.python.org/downloads/). Python is used only to serve the static files; the dashboard itself analyzes data in your browser.
2. Open PowerShell in this project folder.
3. Start a local static web server:

   ```powershell
   py -m http.server 8000
   ```
4. Open [http://localhost:8000](http://localhost:8000) in your browser. Stop the server with **Ctrl+C** in PowerShell.

The local server is needed because the page uses browser modules and loads the sample CSV. The sample uses documentation-reserved example IP addresses.

## Use the dashboard

Choose **Try synthetic sample** or select a CSV. Required columns are `timestamp`, `user`, `ip`, and `status`; status values must be `failed` or `success`. Select the failed-attempt threshold and time window. One strongest qualifying burst per IP is shown. A success after the burst raises its priority, but does not prove an attack occurred. Download the incident report from the alerts section.

The CSV file and report are processed in the browser. When hosting this static site for others, use a trusted host and HTTPS. Hosting makes the app available to others; it does not make users' computers or browsers risk-free.

## Run tests

Install Node.js if it is not already available, then run from the project folder:

```powershell
node --test tests\sentinel.test.mjs
```

Tests use Node's built-in test runner; no additional packages are needed.
