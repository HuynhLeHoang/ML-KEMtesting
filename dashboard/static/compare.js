const comparisonState = {
  apiBase: "",
  busy: false,
};

function getComparisonApiCandidates() {
  if (window.location.protocol === "file:") {
    return ["http://127.0.0.1:8000", "http://localhost:8000"];
  }
  return ["", "http://127.0.0.1:8000", "http://localhost:8000"];
}

function setComparisonBusy(flag, label = "Idle") {
  comparisonState.busy = flag;
  document.getElementById("reload-comparison").disabled = flag;
  document.getElementById("run-comparison").disabled = flag;
  document.getElementById("comparison-action-status").textContent = label;
}

function setComparisonConnectionStatus(text, healthy = false) {
  const el = document.getElementById("comparison-connection-status");
  el.textContent = text;
  el.className = healthy ? "chip" : "chip subtle";
}

function setComparisonConsole(text) {
  document.getElementById("comparison-console").textContent = text || "No comparison run output yet.";
}

function metricCard(label, value) {
  return `
    <article class="metric">
      <div class="label">${label}</div>
      <div class="value">${value}</div>
    </article>
  `;
}

async function fetchComparisonJson(url, options = {}) {
  const candidates = comparisonState.apiBase ? [comparisonState.apiBase] : getComparisonApiCandidates();
  let lastError = null;

  for (const base of candidates) {
    const target = `${base}${url}`;
    try {
      const response = await fetch(target, options);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} for ${target}`);
      }
      comparisonState.apiBase = base;
      setComparisonConnectionStatus(
        base ? `Connected to ${base}` : `Connected to ${window.location.origin}`,
        true,
      );
      return response.json();
    } catch (error) {
      lastError = error;
    }
  }
  setComparisonConnectionStatus("Cannot reach dashboard server", false);
  throw lastError || new Error("Unknown API error");
}

function renderComparisonMetrics(payload) {
  const comparison = payload.comparison_benchmark;
  const rows = comparison?.results || [];
  const metrics = document.getElementById("comparison-metrics");
  if (!rows.length) {
    metrics.innerHTML = [
      metricCard("Rows", 0),
      metricCard("Schemes", 0),
      metricCard("Warm-up", "N/A"),
      metricCard("Measured", "N/A"),
      metricCard("Fastest Mean", "N/A"),
    ].join("");
    return;
  }

  const fastest = rows.reduce((best, row) => (row.mean_ms < best.mean_ms ? row : best), rows[0]);
  const schemes = [...new Set(rows.map((row) => row.scheme))].length;
  metrics.innerHTML = [
    metricCard("Rows", rows.length),
    metricCard("Schemes", schemes),
    metricCard("Transport Warm-up", comparison.transport_warmup_iterations),
    metricCard("Transport Measured", comparison.transport_measured_iterations),
    metricCard("Fastest Mean", `${fastest.scheme} ${fastest.operation}`),
  ].join("");
}

function renderComparisonPanels(payload) {
  const comparison = payload.comparison_benchmark;
  const rows = comparison?.results || [];
  const note = document.getElementById("comparison-note");
  const meta = document.getElementById("comparison-meta");
  const panels = document.getElementById("comparison-panels");
  const table = document.getElementById("comparison-table");
  const artifacts = document.getElementById("comparison-artifacts");

  if (!rows.length) {
    note.textContent = "Run the comparison benchmark to load data.";
    meta.textContent = "No comparison data";
    panels.innerHTML = "<p>No comparison data yet.</p>";
    table.innerHTML = "";
    artifacts.innerHTML = "<p>No artifact comparison yet.</p>";
    return;
  }

  note.textContent = comparison.comparison_note || "";
  meta.textContent = `Transport ${comparison.transport_measured_iterations} runs, keygen ${comparison.keygen_measured_iterations} runs`;

  const grouped = {};
  rows.forEach((row) => {
    if (!grouped[row.scheme]) grouped[row.scheme] = [];
    grouped[row.scheme].push(row);
  });

  panels.innerHTML = Object.entries(grouped)
    .map(([scheme, items]) => `
      <section class="benchmark-panel">
        <h3>${scheme}</h3>
        ${items.map((item) => `
          <div class="benchmark-item">
            <span>${item.operation}</span>
            <strong>${Number(item.mean_ms).toFixed(6)} ms</strong>
          </div>
        `).join("")}
      </section>
    `)
    .join("");

  table.innerHTML = Object.entries(grouped)
    .map(([scheme, items]) => `
      <section class="comparison-table-section">
        <h3>${scheme}</h3>
        <table>
          <thead>
            <tr>
              <th>Operation</th>
              <th>Iterations</th>
              <th>Mean ms</th>
              <th>Median ms</th>
              <th>Min ms</th>
              <th>Max ms</th>
              <th>Stddev ms</th>
            </tr>
          </thead>
          <tbody>
            ${items.map((row) => `
              <tr>
                <td>${row.operation}</td>
                <td>${row.iterations ?? "-"}</td>
                <td>${Number(row.mean_ms).toFixed(6)}</td>
                <td>${Number(row.median_ms).toFixed(6)}</td>
                <td>${Number(row.min_ms).toFixed(6)}</td>
                <td>${Number(row.max_ms).toFixed(6)}</td>
                <td>${Number(row.stddev_ms).toFixed(6)}</td>
              </tr>
            `).join("")}
          </tbody>
        </table>
      </section>
    `)
    .join("");

  const artifactRows = comparison.artifact_sizes || [];
  artifacts.innerHTML = artifactRows.map((row) => `
    <section class="mini-panel">
      <h3>${row.scheme}</h3>
      <div class="mini-line"><span>Public material</span><strong>${row.public_material_bytes} B</strong></div>
      <div class="mini-line"><span>Ciphertext</span><strong>${row.ciphertext_bytes} B</strong></div>
      <div class="mini-line"><span>Payload / secret</span><strong>${row.payload_bytes} B</strong></div>
    </section>
  `).join("");
}

function renderComparison(payload) {
  renderComparisonMetrics(payload);
  renderComparisonPanels(payload);
}

async function loadComparison() {
  const payload = await fetchComparisonJson("/api/comparison-results");
  renderComparison(payload);
}

async function triggerComparisonRun() {
  setComparisonBusy(true, "Running comparison benchmark ...");
  setComparisonConsole("Running comparison benchmark ...");
  try {
    const payload = await fetchComparisonJson("/api/run-comparison-benchmark", { method: "POST" });
    setComparisonConsole([payload.stdout, payload.stderr].filter(Boolean).join("\n") || JSON.stringify(payload, null, 2));
    await loadComparison();
  } finally {
    setComparisonBusy(false, "Idle");
  }
}

document.getElementById("reload-comparison").addEventListener("click", () => {
  setComparisonBusy(true, "Reloading comparison data ...");
  loadComparison()
    .catch((error) => setComparisonConsole(String(error)))
    .finally(() => setComparisonBusy(false, "Idle"));
});

document.getElementById("run-comparison").addEventListener("click", () => {
  triggerComparisonRun().catch((error) => setComparisonConsole(String(error)));
});

loadComparison().catch((error) => setComparisonConsole(String(error)));
