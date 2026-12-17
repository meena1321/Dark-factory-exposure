DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Exposure Operations Dashboard</title>
  <link rel="icon" href="data:,">
  <style>
    :root {
      --bg: #f4f6f8;
      --surface: #ffffff;
      --border: #d8dee6;
      --text: #17212b;
      --muted: #5b6876;
      --accent: #1d4ed8;
      --accent-hover: #1e40af;
      --danger-bg: #fef2f2;
      --danger-border: #fecaca;
      --danger-text: #991b1b;
      --warn-bg: #fff7ed;
      --warn-text: #9a3412;
      --ok-bg: #eff6ff;
      --ok-text: #1e40af;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      padding: 24px;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
    }
    .container {
      max-width: 1100px;
      margin: 0 auto;
    }
    h1 {
      margin: 0 0 16px 0;
      font-size: 1.5rem;
      font-weight: 600;
    }
    .controls {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
      align-items: center;
      padding: 14px 16px;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      margin-bottom: 16px;
    }
    .controls label {
      font-size: 0.9rem;
      font-weight: 500;
      color: var(--muted);
    }
    .controls input[type="text"] {
      flex: 1 1 260px;
      padding: 8px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      font-size: 0.95rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    }
    button {
      padding: 8px 14px;
      border-radius: 6px;
      border: 1px solid var(--accent);
      background: var(--accent);
      color: #ffffff;
      font-size: 0.9rem;
      font-weight: 500;
      cursor: pointer;
    }
    button:hover { background: var(--accent-hover); }
    button.secondary {
      background: var(--surface);
      color: var(--text);
      border-color: var(--border);
    }
    button.secondary:hover { background: #f8fafc; }
    .error-banner {
      padding: 12px 16px;
      border-radius: 8px;
      background: var(--danger-bg);
      border: 1px solid var(--danger-border);
      color: var(--danger-text);
      margin-bottom: 16px;
      font-weight: 500;
    }
    .summary-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
      gap: 12px;
      margin-bottom: 18px;
    }
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 12px 14px;
    }
    .card-label {
      font-size: 0.8rem;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
      margin-bottom: 4px;
    }
    .card-value {
      font-size: 1.5rem;
      font-weight: 600;
      font-variant-numeric: tabular-nums;
    }
    .filter-bar {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 12px;
    }
    .filter-bar select {
      padding: 6px 10px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--surface);
      font-size: 0.9rem;
    }
    .exposures-panel {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }
    .exposure-header, .exposure-row {
      display: grid;
      grid-template-columns: 2fr 1.6fr 1.2fr 0.7fr 0.9fr;
      gap: 12px;
      padding: 10px 14px;
      align-items: center;
    }
    .exposure-header {
      background: #f8fafc;
      border-bottom: 1px solid var(--border);
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.03em;
    }
    .exposure-row {
      border-bottom: 1px solid var(--border);
      font-size: 0.92rem;
    }
    .exposure-row:last-child { border-bottom: none; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    .badge {
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.8rem;
      font-weight: 600;
      text-align: center;
    }
    .badge-exploited { background: var(--danger-bg); color: var(--danger-text); }
    .badge-overdue { background: var(--warn-bg); color: var(--warn-text); }
    .badge-open { background: var(--ok-bg); color: var(--ok-text); }
    .empty-note {
      padding: 18px 14px;
      color: var(--muted);
      font-size: 0.92rem;
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>Exposure Operations Dashboard</h1>
    <div class="controls">
      <label for="token-input">Ops token</label>
      <input id="token-input" type="text" data-testid="dashboard-token" placeholder="Enter ops bearer token" autocomplete="off">
      <button type="button" data-testid="dashboard-open">Open</button>
      <button type="button" class="secondary" data-testid="dashboard-refresh">Refresh</button>
    </div>

    <div id="error-box" class="error-banner" data-testid="dashboard-error" hidden style="display:none;"></div>

    <div id="fleet-panel" hidden style="display:none;">
      <div class="summary-grid">
        <div class="card">
          <div class="card-label">Day</div>
          <div class="card-value" data-testid="summary-day"></div>
        </div>
        <div class="card">
          <div class="card-label">Open Exposures</div>
          <div class="card-value" data-testid="summary-open-exposures"></div>
        </div>
        <div class="card">
          <div class="card-label">Overdue</div>
          <div class="card-value" data-testid="summary-overdue"></div>
        </div>
        <div class="card">
          <div class="card-label">Exploited Open</div>
          <div class="card-value" data-testid="summary-exploited-open"></div>
        </div>
        <div class="card">
          <div class="card-label">Risk</div>
          <div class="card-value" data-testid="summary-risk"></div>
        </div>
      </div>

      <div class="filter-bar">
        <div>
          <label for="ecosystem-select">Ecosystem: </label>
          <select id="ecosystem-select" data-testid="exposures-ecosystem">
            <option value="">All ecosystems</option>
            <option value="plain">plain</option>
            <option value="wren">wren</option>
            <option value="heron">heron</option>
            <option value="crane">crane</option>
          </select>
        </div>
      </div>

      <div class="exposures-panel">
        <div class="exposure-header">
          <span>Exposure</span>
          <span>Package</span>
          <span>Version</span>
          <span>Due</span>
          <span>State</span>
        </div>
        <div id="exposures-list" data-testid="exposures"></div>
        <div id="empty-note" class="empty-note" hidden style="display:none;">No open exposures matching filter.</div>
      </div>
    </div>
  </div>

  <script>
    (function () {
      var tokenInput = document.querySelector('[data-testid="dashboard-token"]');
      var openBtn = document.querySelector('[data-testid="dashboard-open"]');
      var refreshBtn = document.querySelector('[data-testid="dashboard-refresh"]');
      var errorBox = document.querySelector('[data-testid="dashboard-error"]');
      var fleetPanel = document.getElementById("fleet-panel");
      var ecoSelect = document.querySelector('[data-testid="exposures-ecosystem"]');
      var exposuresList = document.getElementById("exposures-list");
      var emptyNote = document.getElementById("empty-note");

      var summaryEls = {
        day: document.querySelector('[data-testid="summary-day"]'),
        open_exposures: document.querySelector('[data-testid="summary-open-exposures"]'),
        overdue: document.querySelector('[data-testid="summary-overdue"]'),
        exploited_open: document.querySelector('[data-testid="summary-exploited-open"]'),
        risk: document.querySelector('[data-testid="summary-risk"]')
      };

      var requestSeq = 0;

      function hideFleet() {
        fleetPanel.hidden = true;
        fleetPanel.style.display = "none";
        summaryEls.day.textContent = "";
        summaryEls.open_exposures.textContent = "";
        summaryEls.overdue.textContent = "";
        summaryEls.exploited_open.textContent = "";
        summaryEls.risk.textContent = "";
        exposuresList.replaceChildren();
        emptyNote.hidden = true;
        emptyNote.style.display = "none";
      }

      function showError(msg) {
        hideFleet();
        errorBox.textContent = msg;
        errorBox.hidden = false;
        errorBox.style.display = "block";
      }

      function clearError() {
        errorBox.textContent = "";
        errorBox.hidden = true;
        errorBox.style.display = "none";
      }

      function renderSummary(summary) {
        summaryEls.day.textContent = String(summary.day);
        summaryEls.open_exposures.textContent = String(summary.open_exposures);
        summaryEls.overdue.textContent = String(summary.overdue);
        summaryEls.exploited_open.textContent = String(summary.exploited_open);
        summaryEls.risk.textContent = String(summary.risk);
      }

      function renderExposures(exposures) {
        exposuresList.replaceChildren();
        if (!exposures || exposures.length === 0) {
          emptyNote.hidden = false;
          emptyNote.style.display = "block";
          return;
        }
        emptyNote.hidden = true;
        emptyNote.style.display = "none";

        var frag = document.createDocumentFragment();
        for (var i = 0; i < exposures.length; i++) {
          var exp = exposures[i];
          var key = exp.deployment_id + "/" + exp.advisory_id;

          var row = document.createElement("div");
          row.className = "exposure-row";
          row.setAttribute("data-testid", "exposure-" + key);

          var idEl = document.createElement("div");
          idEl.className = "mono";
          idEl.textContent = key;

          var pkgEl = document.createElement("div");
          pkgEl.className = "mono";
          pkgEl.setAttribute("data-testid", "exposure-" + key + "-package");
          pkgEl.textContent = exp.ecosystem + " " + exp.package;

          var verEl = document.createElement("div");
          verEl.className = "mono";
          verEl.setAttribute("data-testid", "exposure-" + key + "-version");
          verEl.textContent = exp.version;

          var dueEl = document.createElement("div");
          dueEl.className = "mono";
          dueEl.setAttribute("data-testid", "exposure-" + key + "-due");
          dueEl.textContent = String(exp.fix_by);

          var stateVal = exp.exploited ? "exploited" : (exp.overdue ? "overdue" : "open");
          var stateWrap = document.createElement("div");
          var stateEl = document.createElement("span");
          stateEl.className = "badge badge-" + stateVal;
          stateEl.setAttribute("data-testid", "exposure-" + key + "-state");
          stateEl.textContent = stateVal;
          stateWrap.appendChild(stateEl);

          row.appendChild(idEl);
          row.appendChild(pkgEl);
          row.appendChild(verEl);
          row.appendChild(dueEl);
          row.appendChild(stateWrap);
          frag.appendChild(row);
        }
        exposuresList.appendChild(frag);
      }

      async function loadFleet() {
        var seq = ++requestSeq;
        var token = tokenInput.value;
        if (!token) {
          showError("Ops token is required.");
          return;
        }

        var headers = { "Authorization": "Bearer " + token };
        var eco = ecoSelect.value;
        var expUrl = "/exposures?limit=50" + (eco ? "&ecosystem=" + encodeURIComponent(eco) : "");

        try {
          var results = await Promise.all([
            fetch("/summary", { headers: headers }),
            fetch(expUrl, { headers: headers })
          ]);
          if (seq !== requestSeq) {
            return;
          }
          var sumResp = results[0];
          var expResp = results[1];

          if (!sumResp.ok) {
            var errMsg = "Unable to access fleet (HTTP " + sumResp.status + ").";
            try {
              var errBody = await sumResp.json();
              if (errBody && errBody.error && errBody.error.message) {
                errMsg = errBody.error.message;
              }
            } catch (_) {}
            showError(errMsg);
            return;
          }
          if (!expResp.ok) {
            var expErrMsg = "Unable to load exposures (HTTP " + expResp.status + ").";
            try {
              var expErrBody = await expResp.json();
              if (expErrBody && expErrBody.error && expErrBody.error.message) {
                expErrMsg = expErrBody.error.message;
              }
            } catch (_) {}
            showError(expErrMsg);
            return;
          }

          var sumData = await sumResp.json();
          var expData = await expResp.json();
          if (seq !== requestSeq) {
            return;
          }

          clearError();
          renderSummary(sumData);
          renderExposures(expData.exposures);
          fleetPanel.hidden = false;
          fleetPanel.style.display = "block";
        } catch (err) {
          if (seq !== requestSeq) {
            return;
          }
          showError("Failed to contact Exposure service.");
        }
      }

      openBtn.addEventListener("click", function () {
        loadFleet();
      });
      refreshBtn.addEventListener("click", function () {
        loadFleet();
      });
      ecoSelect.addEventListener("change", function () {
        loadFleet();
      });
    })();
  </script>
</body>
</html>
"""
