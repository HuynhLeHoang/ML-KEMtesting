const frodoState = {
  apiBase: "",
  busy: false,
};

function getFrodoApiCandidates() {
  if (window.location.protocol === "file:") {
    return ["http://127.0.0.1:8000", "http://localhost:8000"];
  }
  return ["", "http://127.0.0.1:8000", "http://localhost:8000"];
}

function setFrodoBusy(flag, label = "Idle") {
  frodoState.busy = flag;
  document.getElementById("reload-frodo-comparison").disabled = flag;
  document.getElementById("run-frodo-comparison").disabled = flag;
  document.getElementById("frodo-action-status").textContent = label;
}

function setFrodoConnectionStatus(text, healthy = false) {
  const el = document.getElementById("frodo-connection-status");
  el.textContent = text;
  el.className = healthy ? "chip" : "chip subtle";
}

function setFrodoConsole(text) {
  document.getElementById("frodo-console").textContent = text || "No comparison run output yet.";
}

function metricCard(label, value) {
  return `
    <article class="metric">
      <div class="label">${label}</div>
      <div class="value">${value}</div>
    </article>
  `;
}

async function fetchFrodoJson(url, options = {}) {
  const candidates = frodoState.apiBase ? [frodoState.apiBase] : getFrodoApiCandidates();
  let lastError = null;

  for (const base of candidates) {
    const target = `${base}${url}`;
    try {
      const response = await fetch(target, options);
      if (!response.ok) {
        throw new Error(`HTTP ${response.status} for ${target}`);
      }
      frodoState.apiBase = base;
      setFrodoConnectionStatus(
        base ? `Connected to ${base}` : `Connected to ${window.location.origin}`,
        true,
      );
      return response.json();
    } catch (error) {
      lastError = error;
    }
  }
  setFrodoConnectionStatus("Cannot reach dashboard server", false);
  throw lastError || new Error("Unknown API error");
}

function verdictClass(verdict) {
  return verdict === "PASS" ? "status-pill status-passed" : "status-pill status-failed";
}

function renderFrodoMetrics(payload) {
  const comparison = payload.frodo_comparison_benchmark;
  const threshold = comparison?.threshold || {};
  const evaluation = comparison?.evaluation || [];
  const metrics = document.getElementById("frodo-metrics");
  if (!evaluation.length) {
    metrics.innerHTML = [
      metricCard("Schemes", 0),
      metricCard("Threshold", "N/A"),
      metricCard("Pass", 0),
      metricCard("Fail", 0),
      metricCard("Measured Runs", "N/A"),
    ].join("");
    return;
  }

  const passCount = evaluation.filter((item) => item.verdict === "PASS").length;
  const failCount = evaluation.filter((item) => item.verdict === "FAIL").length;
  metrics.innerHTML = [
    metricCard("Schemes", evaluation.length),
    metricCard("Threshold", `${Number(threshold.pass_if_lte_ms).toFixed(1)} ms`),
    metricCard("Pass", passCount),
    metricCard("Fail", failCount),
    metricCard("Measured Runs", comparison.transport_measured_iterations ?? "N/A"),
  ].join("");
}

function renderFrodoComparison(payload) {
  const comparison = payload.frodo_comparison_benchmark;
  const thresholdNote = document.getElementById("frodo-threshold-note");
  const thresholdChip = document.getElementById("frodo-threshold-chip");
  const sourceChip = document.getElementById("frodo-source-chip");
  const verdictPanels = document.getElementById("frodo-verdict-panels");
  const table = document.getElementById("frodo-table");

  if (!comparison) {
    thresholdChip.textContent = "No comparison data";
    sourceChip.textContent = "Source unavailable";
    thresholdNote.innerHTML = "<p>Run the comparison benchmark to load data.</p>";
    verdictPanels.innerHTML = "<p>No verdict yet.</p>";
    table.innerHTML = "";
    return;
  }

  const threshold = comparison.threshold || {};
  thresholdChip.textContent = `${threshold.label || "Threshold"}: <= ${Number(threshold.pass_if_lte_ms).toFixed(1)} ms`;
  sourceChip.textContent = comparison.reference_note ? "FrodoKEM uses reference profile on this machine" : "Both schemes measured locally";

  thresholdNote.innerHTML = `
    <p><strong>Rule:</strong> ${threshold.metric || "N/A"} must stay at or below ${Number(threshold.pass_if_lte_ms).toFixed(1)} ms.</p>
    <p>${threshold.rationale || ""}</p>
    ${comparison.reference_note ? `<p><strong>Note:</strong> ${comparison.reference_note}</p>` : ""}
  `;

  const evaluation = comparison.evaluation || [];
  verdictPanels.innerHTML = evaluation.map((item) => `
    <section class="benchmark-panel">
      <h3>${item.scheme}</h3>
      <div class="benchmark-item"><span>Verdict</span><strong><span class="${verdictClass(item.verdict)}">${item.verdict}</span></strong></div>
      <div class="benchmark-item"><span>Encapsulation mean</span><strong>${Number(item.encapsulation_mean_ms).toFixed(6)} ms</strong></div>
      <div class="benchmark-item"><span>Decapsulation mean</span><strong>${Number(item.decapsulation_mean_ms).toFixed(6)} ms</strong></div>
      <div class="benchmark-item"><span>Combined latency</span><strong>${Number(item.transport_latency_ms).toFixed(6)} ms</strong></div>
      <div class="benchmark-item"><span>Reason</span><strong>${item.reason}</strong></div>
    </section>
  `).join("");

  const grouped = {};
  (comparison.results || []).forEach((row) => {
    if (!grouped[row.scheme]) grouped[row.scheme] = [];
    grouped[row.scheme].push(row);
  });

  table.innerHTML = Object.entries(grouped)
    .map(([scheme, items]) => `
      <section class="comparison-table-section">
        <h3>${scheme}</h3>
        <table>
          <thead>
            <tr>
              <th>Operation</th>
              <th>Iterations</th>
              <th>Source</th>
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
                <td>${row.source ?? "measured"}</td>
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
}

function renderFrodoPayload(payload) {
  renderFrodoMetrics(payload);
  renderFrodoComparison(payload);
}

async function loadFrodoComparison() {
  const payload = await fetchFrodoJson("/api/frodokem-comparison-results");
  renderFrodoPayload(payload);
}

async function triggerFrodoRun() {
  setFrodoBusy(true, "Running ML-KEM vs FrodoKEM comparison ...");
  setFrodoConsole("Running ML-KEM vs FrodoKEM comparison ...");
  try {
    const payload = await fetchFrodoJson("/api/run-frodokem-comparison-benchmark", { method: "POST" });
    setFrodoConsole([payload.stdout, payload.stderr].filter(Boolean).join("\n") || JSON.stringify(payload, null, 2));
    await loadFrodoComparison();
  } finally {
    setFrodoBusy(false, "Idle");
  }
}

document.getElementById("reload-frodo-comparison").addEventListener("click", () => {
  setFrodoBusy(true, "Reloading comparison data ...");
  loadFrodoComparison()
    .catch((error) => setFrodoConsole(String(error)))
    .finally(() => setFrodoBusy(false, "Idle"));
});

document.getElementById("run-frodo-comparison").addEventListener("click", () => {
  triggerFrodoRun().catch((error) => setFrodoConsole(String(error)));
});

loadFrodoComparison().catch((error) => setFrodoConsole(String(error)));
