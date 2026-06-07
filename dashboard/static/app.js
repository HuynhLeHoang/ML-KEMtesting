const state = {
  payload: null,
  records: [],
  apiBase: "",
  busy: false,
};

const buttonIds = ["refresh-dashboard", "run-tests", "run-benchmark", "refresh-all"];

function getApiCandidates() {
  if (window.location.protocol === "file:") {
    return ["http://127.0.0.1:8000", "http://localhost:8000"];
  }
  return ["", "http://127.0.0.1:8000", "http://localhost:8000"];
}

function setBusy(flag, label = "Idle") {
  state.busy = flag;
  buttonIds.forEach((id) => {
    document.getElementById(id).disabled = flag;
  });
  document.getElementById("action-status").textContent = label;
}

function setConnectionStatus(text, healthy = false) {
  const el = document.getElementById("connection-status");
  el.textContent = text;
  el.className = healthy ? "chip" : "chip subtle";
}

function setConsole(text) {
  document.getElementById("console-output").textContent = text || "No run output yet.";
}

function metricCard(label, value) {
  return `
    <article class="metric">
      <div class="label">${label}</div>
      <div class="value">${value}</div>
    </article>
  `;
}

function formatMs(value) {
  return `${Number(value).toFixed(4)} ms`;
}

function renderMetrics(payload) {
  const summary = payload.pytest_results?.summary;
  const benchmarkCount = payload.benchmark?.results?.length || 0;
  const metricGrid = document.getElementById("metric-grid");
  metricGrid.innerHTML = [
    metricCard("Total Tests", summary?.total ?? "N/A"),
    metricCard("Passed", summary?.passed ?? 0),
    metricCard("Failed", summary?.failed ?? 0),
    metricCard("Bench Rows", benchmarkCount),
    metricCard("liboqs", payload.benchmark?.liboqs_version ?? "N/A"),
  ].join("");
}

function renderPytestOverview(payload) {
  const summary = payload.pytest_results?.summary;
  const status = document.getElementById("pytest-status");
  const bars = document.getElementById("pytest-bars");
  const summaryLine = document.getElementById("pytest-summary");

  if (!summary) {
    status.textContent = "No pytest snapshot";
    bars.innerHTML = "<p>No structured pytest result found yet. Click Run Tests.</p>";
    summaryLine.textContent = "";
    return;
  }

  status.textContent = summary.failed ? "Attention needed" : "Healthy";
  bars.innerHTML = [
    { label: "Passed", key: "passed", css: "passed" },
    { label: "Failed", key: "failed", css: "failed" },
    { label: "Skipped", key: "skipped", css: "skipped" },
    { label: "XFailed", key: "xfailed", css: "other" },
    { label: "XPassed", key: "xpassed", css: "other" },
  ]
    .map((item) => {
      const value = summary[item.key] || 0;
      const width = summary.total ? (value / summary.total) * 100 : 0;
      return `
        <div class="bar-row">
          <strong>${item.label}</strong>
          <div class="bar-rail"><div class="bar-fill ${item.css}" style="width:${width}%"></div></div>
          <span>${value}</span>
        </div>
      `;
    })
    .join("");

  summaryLine.textContent = `Collected ${summary.total} tests. Exit code: ${payload.pytest_results.exit_code}.`;
}

function renderBenchmarks(payload) {
  const panels = document.getElementById("benchmark-panels");
  const table = document.getElementById("benchmark-table");
  const meta = document.getElementById("benchmark-meta");
  const rows = payload.benchmark?.results || [];
  if (!rows.length) {
    panels.innerHTML = "<p>No benchmark data yet.</p>";
    table.innerHTML = "";
    meta.textContent = "Run Benchmark to load timing data";
    return;
  }

  meta.textContent = `Warm-up ${payload.benchmark.warmup_iterations}, measured ${payload.benchmark.measured_iterations}`;

  const grouped = {};
  rows.forEach((row) => {
    if (!grouped[row.algorithm]) grouped[row.algorithm] = [];
    grouped[row.algorithm].push(row);
  });

  panels.innerHTML = Object.entries(grouped)
    .map(([algorithm, items]) => `
      <section class="benchmark-panel">
        <h3>${algorithm}</h3>
        ${items.map((item) => `
          <div class="benchmark-item">
            <span>${item.operation}</span>
            <strong>${formatMs(item.mean_ms)}</strong>
          </div>
        `).join("")}
      </section>
    `)
    .join("");

  table.innerHTML = `
    <table>
      <thead>
        <tr>
          <th>Algorithm</th>
          <th>Operation</th>
          <th>Mean ms</th>
          <th>Median ms</th>
          <th>Min ms</th>
          <th>Max ms</th>
          <th>Stddev ms</th>
        </tr>
      </thead>
      <tbody>
        ${rows.map((row) => `
          <tr>
            <td>${row.algorithm}</td>
            <td>${row.operation}</td>
            <td>${Number(row.mean_ms).toFixed(6)}</td>
            <td>${Number(row.median_ms).toFixed(6)}</td>
            <td>${Number(row.min_ms).toFixed(6)}</td>
            <td>${Number(row.max_ms).toFixed(6)}</td>
            <td>${Number(row.stddev_ms).toFixed(6)}</td>
          </tr>
        `).join("")}
      </tbody>
    </table>
  `;
}

function renderArtifacts(payload) {
  const container = document.getElementById("artifact-chart");
  const rows = payload.artifact_lengths?.artifacts || [];
  if (!rows.length) {
    container.innerHTML = "<p>No artifact length data yet.</p>";
    return;
  }

  const maxValue = Math.max(...rows.flatMap((row) => [row.public_key_length, row.ciphertext_length, row.shared_secret_length]));
  container.innerHTML = rows.map((row) => {
    const pkWidth = (row.public_key_length / maxValue) * 100;
    const ctWidth = (row.ciphertext_length / maxValue) * 100;
    const ssWidth = Math.max((row.shared_secret_length / maxValue) * 100, 2.5);
    return `
      <section class="artifact-row">
        <strong>${row.algorithm}</strong>
        <div class="artifact-visual">
          <div class="artifact-segment artifact-pk" style="width:${pkWidth}%"></div>
          <div class="artifact-segment artifact-ct" style="width:${ctWidth}%"></div>
          <div class="artifact-segment artifact-ss" style="width:${ssWidth}%"></div>
        </div>
        <div class="artifact-line"><span>Public key</span><strong>${row.public_key_length} B</strong></div>
        <div class="artifact-line"><span>Ciphertext</span><strong>${row.ciphertext_length} B</strong></div>
        <div class="artifact-line"><span>Shared secret</span><strong>${row.shared_secret_length} B</strong></div>
      </section>
    `;
  }).join("");
}

function renderMiniPanels(targetId, rows, formatter) {
  const container = document.getElementById(targetId);
  if (!rows.length) {
    container.innerHTML = "<p>No data yet.</p>";
    return;
  }
  container.innerHTML = rows.map(formatter).join("");
}

function renderStability(payload) {
  renderMiniPanels("stability-panels", payload.stability || [], (row) => `
    <section class="mini-panel">
      <h3>${row.algorithm}</h3>
      <div class="mini-line"><span>Round trips</span><strong>${row.round_trips}</strong></div>
      <div class="mini-line"><span>Pass</span><strong>${row.pass_count}</strong></div>
      <div class="mini-line"><span>Mismatch</span><strong>${row.mismatch_count}</strong></div>
      <div class="mini-line"><span>Exception</span><strong>${row.exception_count}</strong></div>
    </section>
  `);
}

function renderRandomness(payload) {
  renderMiniPanels("randomness-panels", payload.randomness || [], (row) => `
    <section class="mini-panel">
      <h3>${row.algorithm}</h3>
      <div class="mini-line"><span>Samples</span><strong>${row.sample_count}</strong></div>
      <div class="mini-line"><span>Unique secrets</span><strong>${row.unique_shared_secrets}</strong></div>
      <div class="mini-line"><span>Uniqueness ratio</span><strong>${(row.uniqueness_ratio * 100).toFixed(1)}%</strong></div>
    </section>
  `);
}

function summarizeInputInfo(inputInfo) {
  const inputs = inputInfo.inputs || {};
  const parts = [];
  if (inputs.session_source) parts.push(inputs.session_source);
  if (inputs.generated_artifacts) parts.push(`artifacts: ${inputs.generated_artifacts.join(", ")}`);
  if (inputs.api_targets) parts.push(`apis: ${inputs.api_targets.join(", ")}`);
  if (inputs.metric) parts.push(`metric: ${inputs.metric}`);
  if (inputs.expected_behavior) parts.push(inputs.expected_behavior);
  if (inputs.smoke_cases) parts.push(`smoke: ${inputs.smoke_cases.join(", ")}`);
  if (inputs.collected_fields) parts.push(`fields: ${inputs.collected_fields.join(", ")}`);
  if (inputs.per_iteration) parts.push(`ops: ${inputs.per_iteration.join(", ")}`);
  return parts.join(" | ");
}

function renderDimensionPanel(targetId, label, payload, key, emptyText) {
  const summary = payload[key] || { total: 0, passed: 0, failed: 0, records: [] };
  const catalog = payload.test_catalog || {};
  if (!summary.records?.length) {
    document.getElementById(targetId).innerHTML = `<p>${emptyText}</p>`;
    return;
  }

  const sampleRecords = summary.records.slice(0, 4);
  renderMiniPanels(targetId, [summary], (row) => `
    <section class="mini-panel">
      <h3>${label}</h3>
      <div class="mini-line"><span>Total tests</span><strong>${row.total}</strong></div>
      <div class="mini-line"><span>Passed</span><strong>${row.passed}</strong></div>
      <div class="mini-line"><span>Failed</span><strong>${row.failed}</strong></div>
      <div class="detail-list">
        ${sampleRecords.map((record) => {
          const info = catalog[record.nodeid] || { inputs: {} };
          const algo = info.inputs?.algorithm || info.inputs?.ciphertext_source_algorithm || "-";
          return `
            <div class="detail-item">
              <strong>${record.nodeid.split("::").pop()}</strong>
              <div class="mono-soft">${algo} • ${record.outcome} • ${record.duration_ms.toFixed(3)} ms</div>
              <div>${summarizeInputInfo(info) || "No input summary"}</div>
            </div>
          `;
        }).join("")}
      </div>
    </section>
  `);
}

function statusClass(outcome) {
  return `status-pill status-${outcome}`;
}

function renderRecords(filter = "") {
  const tbody = document.getElementById("test-records");
  const needle = filter.trim().toLowerCase();
  const records = state.records.filter((record) => {
    if (!needle) return true;
    return record.nodeid.toLowerCase().includes(needle) || record.outcome.toLowerCase().includes(needle);
  });

  tbody.innerHTML = records.map((record) => `
    <tr data-nodeid="${record.nodeid}">
      <td><span class="${statusClass(record.outcome)}">${record.outcome}</span></td>
      <td title="${record.longrepr || ""}">${record.nodeid}</td>
      <td>${record.duration_ms.toFixed(3)} ms</td>
    </tr>
  `).join("");
}

function renderInputExplorer(payload, filter = "") {
  const tbody = document.getElementById("input-case-rows");
  const catalog = payload.test_catalog || {};
  const records = payload.pytest_results?.records || [];
  const needle = filter.trim().toLowerCase();

  const rows = records
    .map((record) => {
      const inputInfo = catalog[record.nodeid] || { category: "unknown", inputs: {} };
      const inputs = inputInfo.inputs || {};
      const algorithm =
        inputs.algorithm ||
        inputs.ciphertext_source_algorithm ||
        (Array.isArray(inputs.algorithms) ? inputs.algorithms.join(", ") : "");
      const iterations =
        inputs.independent_round_trips ||
        inputs.repeat_decapsulation ||
        inputs.object_creations ||
        inputs.encapsulation_samples ||
        inputs.keygen_samples ||
        inputs.round_trips ||
        inputs.total_round_trips ||
        "";
      const tamper =
        inputs.tamper_points?.join(", ") ||
        inputs.truncation_cases?.join(", ") ||
        inputs.garbage_cases?.join(", ") ||
        inputs.invalid_inputs?.join(", ") ||
        inputs.bytearray_targets?.join(", ") ||
        `${inputs.ciphertext_source_algorithm || ""}${inputs.decapsulation_target_algorithm ? ` -> ${inputs.decapsulation_target_algorithm}` : ""}`;
      const summary = summarizeInputInfo(inputInfo);

      const haystack = [
        record.nodeid,
        inputInfo.category,
        algorithm,
        String(iterations),
        tamper,
        summary,
      ]
        .join(" ")
        .toLowerCase();

      return { record, inputInfo, algorithm, iterations, tamper, summary, haystack };
    })
    .filter((row) => !needle || row.haystack.includes(needle));

  tbody.innerHTML = rows
    .map(
      ({ record, inputInfo, algorithm, iterations, tamper, summary }) => `
        <tr>
          <td><span class="category-pill">${inputInfo.category}</span></td>
          <td>
            <div><strong>${record.nodeid.split("::").pop()}</strong></div>
            <div class="mono-soft">${record.nodeid}</div>
          </td>
          <td>${algorithm || "-"}</td>
          <td>${iterations || "-"}</td>
          <td>${tamper || "-"}</td>
          <td class="summary-cell">${summary || "-"}</td>
        </tr>
      `,
    )
    .join("");
}

function wireInputFilter() {
  const input = document.getElementById("input-filter");
  input.addEventListener("input", (event) => {
    renderInputExplorer(state.payload, event.target.value);
  });
}

function render(payload) {
  state.payload = payload;
  state.records = payload.pytest_results?.records || [];
  renderMetrics(payload);
  renderPytestOverview(payload);
  renderBenchmarks(payload);
  renderArtifacts(payload);
  renderStability(payload);
  renderDimensionPanel("robustness-panels", "Robustness", payload, "robustness", "No robustness result yet.");
  renderRandomness(payload);
  renderRecords(document.getElementById("test-filter").value);
  renderInputExplorer(payload, document.getElementById("input-filter").value);
}

async function fetchJson(url, options = {}) {
  const candidates = state.apiBase ? [state.apiBase] : getApiCandidates();
  let lastError = null;

  for (const base of candidates) {
    const target = `${base}${url}`;
    try {
      const response = await fetch(target, options);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} for ${target}`);
      }
      state.apiBase = base;
      setConnectionStatus(
        base ? `Connected to ${base}` : `Connected to ${window.location.origin}`,
        true,
      );
      return response.json();
    } catch (error) {
      lastError = error;
    }
  }
  setConnectionStatus("Cannot reach dashboard server", false);
  throw lastError || new Error("Unknown API error");
}

async function loadDashboard() {
  const payload = await fetchJson("/api/results");
  render(payload);
}

async function triggerRun(endpoint) {
  setBusy(true, `Running ${endpoint} ...`);
  setConsole(`Running ${endpoint} ...`);
  try {
    const payload = await fetchJson(endpoint, { method: "POST" });
    const stdout = payload.stdout || payload.tests?.stdout || "";
    const stderr = payload.stderr || payload.tests?.stderr || "";
    setConsole([stdout, stderr].filter(Boolean).join("\n") || JSON.stringify(payload, null, 2));
    await loadDashboard();
  } finally {
    setBusy(false, "Idle");
  }
}

document.getElementById("refresh-dashboard").addEventListener("click", () => {
  setBusy(true, "Reloading results ...");
  loadDashboard()
    .catch((error) => setConsole(String(error)))
    .finally(() => setBusy(false, "Idle"));
});

document.getElementById("run-tests").addEventListener("click", () => {
  triggerRun("/api/run-tests").catch((error) => setConsole(String(error)));
});

document.getElementById("run-benchmark").addEventListener("click", () => {
  triggerRun("/api/run-benchmark").catch((error) => setConsole(String(error)));
});

document.getElementById("refresh-all").addEventListener("click", () => {
  triggerRun("/api/refresh-all").catch((error) => setConsole(String(error)));
});

document.getElementById("test-filter").addEventListener("input", (event) => {
  renderRecords(event.target.value);
});

wireInputFilter();
loadDashboard().catch((error) => setConsole(String(error)));
