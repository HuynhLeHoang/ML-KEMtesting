const state = {
  apiBase: "",
  busy: false,
  config: null,
};

const buttonIds = ["reload-config", "save-config", "save-and-run-all"];
const POSITION_OPTIONS = ["first", "middle", "last"];
const BIT_OPTIONS = [0, 1, 2, 3, 4, 5, 6, 7];
const ALGORITHM_OPTIONS = ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"];

function getApiCandidates() {
  if (window.location.protocol === "file:") {
    return ["http://127.0.0.1:8000", "http://localhost:8000"];
  }
  return ["", "http://127.0.0.1:8000", "http://localhost:8000"];
}

function setBusy(flag, label = "Idle") {
  state.busy = flag;
  buttonIds.forEach((id) => {
    const button = document.getElementById(id);
    if (button) button.disabled = flag;
  });
  document.getElementById("action-status").textContent = label;
}

function setConnectionStatus(text, healthy = false) {
  const el = document.getElementById("connection-status");
  el.textContent = text;
  el.className = healthy ? "chip" : "chip subtle";
}

function setConsole(text) {
  document.getElementById("console-output").textContent = text || "No save/run output yet.";
}

async function fetchJson(url, options = {}) {
  const candidates = state.apiBase ? [state.apiBase] : getApiCandidates();
  let lastError = null;

  for (const base of candidates) {
    const target = `${base}${url}`;
    try {
      const response = await fetch(target, options);
      if (!response.ok) throw new Error(`HTTP ${response.status} for ${target}`);
      state.apiBase = base;
      setConnectionStatus(base ? `Connected to ${base}` : `Connected to ${window.location.origin}`, true);
      return response.json();
    } catch (error) {
      lastError = error;
    }
  }
  setConnectionStatus("Cannot reach dashboard server", false);
  throw lastError || new Error("Unknown API error");
}

function fieldCard({ label, description, control }) {
  return `
    <section class="field-card">
      <label class="field-label">${label}</label>
      <p class="field-help">${description}</p>
      ${control}
    </section>
  `;
}

function renderCheckboxGroup(name, options, selectedValues) {
  return `
    <div class="checkbox-grid">
      ${options.map((option) => `
        <label class="check-option">
          <input type="checkbox" name="${name}" value="${option}" ${selectedValues.includes(option) ? "checked" : ""}>
          <span>${option}</span>
        </label>
      `).join("")}
    </div>
  `;
}

function renderNumberInput(id, value, min = 0) {
  return `<input id="${id}" class="form-input" type="number" min="${min}" value="${value}">`;
}

function renderTextInput(id, value, placeholder = "") {
  return `<input id="${id}" class="form-input" type="text" value="${value}" placeholder="${placeholder}">`;
}

function createGarbageRow(item, index) {
  return `
    <div class="repeat-row" data-index="${index}">
      <select class="form-input garbage-type">
        <option value="hex" ${item.type === "hex" ? "selected" : ""}>Hex bytes</option>
        <option value="repeat_byte" ${item.type === "repeat_byte" ? "selected" : ""}>Repeat one byte</option>
        <option value="random_bytes" ${item.type === "random_bytes" ? "selected" : ""}>Random byte count</option>
        <option value="text" ${item.type === "text" ? "selected" : ""}>Plain text</option>
      </select>
      <input class="form-input garbage-value" type="text" value="${item.value || item.byte || ""}" placeholder="Value">
      <input class="form-input garbage-count" type="number" min="0" value="${item.count ?? ""}" placeholder="Count">
      <button type="button" class="mini-action remove-row">Remove</button>
    </div>
  `;
}

function createInvalidRow(item, index) {
  const inferredType = item === null ? "null" : Number.isInteger(item) ? "integer" : "string";
  const value = item === null ? "" : String(item);
  return `
    <div class="repeat-row" data-index="${index}">
      <select class="form-input invalid-type">
        <option value="null" ${inferredType === "null" ? "selected" : ""}>Empty value</option>
        <option value="string" ${inferredType === "string" ? "selected" : ""}>Text value</option>
        <option value="integer" ${inferredType === "integer" ? "selected" : ""}>Number value</option>
      </select>
      <input class="form-input invalid-value" type="text" value="${value}" placeholder="Example value">
      <button type="button" class="mini-action remove-row">Remove</button>
    </div>
  `;
}

function renderConfigForm(config) {
  state.config = config;
  document.getElementById("general-config").innerHTML = [
    fieldCard({
      label: "Algorithms To Test",
      description: "Choose which ML-KEM parameter sets should be included when you run the suite.",
      control: renderCheckboxGroup("algorithms", ALGORITHM_OPTIONS, config.algorithms),
    }),
  ].join("");

  document.getElementById("correctness-config").innerHTML = [
    fieldCard({
      label: "Correctness Repetitions",
      description: "How many fresh round trips each correctness repetition test should perform.",
      control: renderNumberInput("correctness-repeat", config.correctness.multiple_round_trip_repeat, 1),
    }),
    fieldCard({
      label: "Cross-Parameter Round Trips",
      description: "How many normal round trips to run for each ML-KEM variant in the cross-comparison test.",
      control: renderNumberInput("cross-params-repeat", config.cross_params.round_trip_repeat, 1),
    }),
  ].join("");

  document.getElementById("negative-config").innerHTML = [
    fieldCard({
      label: "Flip Byte Positions",
      description: "Which ciphertext byte locations should be damaged in the single-byte tamper test.",
      control: renderCheckboxGroup("flip-single-byte-positions", POSITION_OPTIONS, config.negative.flip_single_byte_positions),
    }),
    fieldCard({
      label: "Bit-Flip Target Byte",
      description: "Which ciphertext byte should be used when testing individual bit flips.",
      control: renderNumberInput("flip-bit-byte-index", config.negative.flip_each_bit.byte_index, 0),
    }),
    fieldCard({
      label: "Bit Indices To Flip",
      description: "Choose which bit positions inside the target byte should be tested.",
      control: renderCheckboxGroup("flip-bit-indices", BIT_OPTIONS, config.negative.flip_each_bit.bit_indices),
    }),
    fieldCard({
      label: "Truncated Ciphertext Cases",
      description: "Comma-separated shortened ciphertext sizes to test. You can use percentages like 75% or exact lengths like 1 and 0.",
      control: renderTextInput(
        "truncation-cases",
        config.negative.truncated_ciphertext_lengths.join(", "),
        "75%, 50%, 1, 0",
      ),
    }),
    fieldCard({
      label: "Tampered Public Key Positions",
      description: "Which public key locations should be damaged before encapsulation in the tampered-public-key scenario.",
      control: renderCheckboxGroup("tampered-public-key-positions", POSITION_OPTIONS, config.negative.tampered_public_key_positions),
    }),
    fieldCard({
      label: "Wrong Input Values",
      description: "These values are passed into encapsulation and decapsulation to confirm the implementation rejects bad input safely.",
      control: `
        <div id="invalid-input-list" class="repeat-list">
          ${config.negative.invalid_inputs.map((item, index) => createInvalidRow(item, index)).join("")}
        </div>
        <button type="button" id="add-invalid-input" class="mini-action">Add Wrong Input Value</button>
      `,
    }),
    fieldCard({
      label: "Garbage Added To Ciphertext",
      description: "Extra bytes to append at the end of a valid ciphertext to simulate tampering or malformed transport data.",
      control: `
        <div id="garbage-case-list" class="repeat-list">
          ${config.negative.appended_garbage_cases.map((item, index) => createGarbageRow(item, index)).join("")}
        </div>
        <button type="button" id="add-garbage-case" class="mini-action">Add Garbage Case</button>
      `,
    }),
  ].join("");

  document.getElementById("stability-config").innerHTML = [
    fieldCard({
      label: "Long Repetition Count",
      description: "How many full encapsulation/decapsulation cycles should run in the long stability stress test.",
      control: renderNumberInput("stability-repeat-round-trip", config.stability.repeated_round_trip, 1),
    }),
    fieldCard({
      label: "Repeat Same Decapsulation",
      description: "How many times to decapsulate the exact same valid ciphertext to check output consistency.",
      control: renderNumberInput("stability-repeat-decap", config.stability.repeated_decap, 1),
    }),
    fieldCard({
      label: "Object Creation Count",
      description: "How many times to create a fresh KEM object and perform a round trip to look for setup instability.",
      control: renderNumberInput("stability-object-creation", config.stability.repeated_object_creation, 1),
    }),
    fieldCard({
      label: "Thread Count",
      description: "How many worker threads should run in the optional multithreaded stress test.",
      control: renderNumberInput("stability-thread-workers", config.stability.threaded_workers, 1),
    }),
    fieldCard({
      label: "Work Per Thread",
      description: "How many round trips each worker thread should perform during the multithreaded stress test.",
      control: renderNumberInput("stability-thread-repeat", config.stability.threaded_round_trips_per_worker, 1),
    }),
  ].join("");

  document.getElementById("randomness-config").innerHTML = [
    fieldCard({
      label: "Shared Secret Samples",
      description: "How many encapsulations to run when checking whether shared secrets stay diverse with one fixed public key.",
      control: renderNumberInput("randomness-shared-secret-samples", config.randomness.shared_secret_samples, 1),
    }),
    fieldCard({
      label: "Ciphertext Samples",
      description: "How many encapsulations to run when checking ciphertext diversity with one fixed public key.",
      control: renderNumberInput("randomness-ciphertext-samples", config.randomness.ciphertext_samples, 1),
    }),
    fieldCard({
      label: "Public Key Samples",
      description: "How many key generations to run when checking whether public keys repeat suspiciously.",
      control: renderNumberInput("randomness-public-key-samples", config.randomness.public_key_samples, 1),
    }),
  ].join("");

  document.getElementById("benchmark-config").innerHTML = [
    fieldCard({
      label: "Benchmark Warm-Up Runs",
      description: "How many unrecorded practice runs to execute before collecting timing numbers.",
      control: renderNumberInput("benchmark-warmup", config.benchmark.warmup_iterations, 0),
    }),
    fieldCard({
      label: "Benchmark Measured Runs",
      description: "How many recorded timing runs to use for each benchmark number.",
      control: renderNumberInput("benchmark-measured", config.benchmark.measured_iterations, 1),
    }),
  ].join("");

  wireDynamicLists();
}

function getCheckedValues(name) {
  return Array.from(document.querySelectorAll(`input[name="${name}"]:checked`)).map((item) => {
    const asNumber = Number(item.value);
    return Number.isNaN(asNumber) ? item.value : asNumber;
  });
}

function parseCommaList(value) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter(Boolean);
}

function collectGarbageCases() {
  return Array.from(document.querySelectorAll("#garbage-case-list .repeat-row")).map((row) => {
    const type = row.querySelector(".garbage-type").value;
    const value = row.querySelector(".garbage-value").value.trim();
    const count = row.querySelector(".garbage-count").value.trim();
    if (type === "hex") return { type, value };
    if (type === "repeat_byte") return { type, byte: value, count: Number(count || 0) };
    if (type === "random_bytes") return { type, count: Number(count || 0) };
    return { type, value };
  });
}

function collectInvalidInputs() {
  return Array.from(document.querySelectorAll("#invalid-input-list .repeat-row")).map((row) => {
    const type = row.querySelector(".invalid-type").value;
    const value = row.querySelector(".invalid-value").value;
    if (type === "null") return null;
    if (type === "integer") return Number(value);
    return value;
  });
}

function collectConfigFromForm() {
  return {
    algorithms: getCheckedValues("algorithms"),
    correctness: {
      multiple_round_trip_repeat: Number(document.getElementById("correctness-repeat").value),
    },
    cross_params: {
      round_trip_repeat: Number(document.getElementById("cross-params-repeat").value),
    },
    negative: {
      flip_single_byte_positions: getCheckedValues("flip-single-byte-positions"),
      flip_each_bit: {
        byte_index: Number(document.getElementById("flip-bit-byte-index").value),
        bit_indices: getCheckedValues("flip-bit-indices"),
      },
      truncated_ciphertext_lengths: parseCommaList(document.getElementById("truncation-cases").value),
      appended_garbage_cases: collectGarbageCases(),
      tampered_public_key_positions: getCheckedValues("tampered-public-key-positions"),
      invalid_inputs: collectInvalidInputs(),
    },
    stability: {
      repeated_round_trip: Number(document.getElementById("stability-repeat-round-trip").value),
      repeated_decap: Number(document.getElementById("stability-repeat-decap").value),
      repeated_object_creation: Number(document.getElementById("stability-object-creation").value),
      threaded_workers: Number(document.getElementById("stability-thread-workers").value),
      threaded_round_trips_per_worker: Number(document.getElementById("stability-thread-repeat").value),
    },
    randomness: {
      shared_secret_samples: Number(document.getElementById("randomness-shared-secret-samples").value),
      ciphertext_samples: Number(document.getElementById("randomness-ciphertext-samples").value),
      public_key_samples: Number(document.getElementById("randomness-public-key-samples").value),
    },
    benchmark: {
      warmup_iterations: Number(document.getElementById("benchmark-warmup").value),
      measured_iterations: Number(document.getElementById("benchmark-measured").value),
    },
  };
}

function wireDynamicLists() {
  const garbageList = document.getElementById("garbage-case-list");
  const invalidList = document.getElementById("invalid-input-list");

  document.getElementById("add-garbage-case").onclick = () => {
    garbageList.insertAdjacentHTML("beforeend", createGarbageRow({ type: "hex", value: "00" }, Date.now()));
    wireDynamicLists();
  };

  document.getElementById("add-invalid-input").onclick = () => {
    invalidList.insertAdjacentHTML("beforeend", createInvalidRow(null, Date.now()));
    wireDynamicLists();
  };

  document.querySelectorAll(".remove-row").forEach((button) => {
    button.onclick = () => button.closest(".repeat-row").remove();
  });
}

async function loadConfig() {
  const payload = await fetchJson("/api/results");
  document.getElementById("config-path").textContent = payload.config_path || "test_data/test_config.json";
  renderConfigForm(payload.config);
}

async function saveConfig() {
  const payload = collectConfigFromForm();
  setBusy(true, "Saving config ...");
  setConsole("Saving config ...");
  try {
    const response = await fetchJson("/api/save-config", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderConfigForm(response.config);
    setConsole(`Saved config to ${response.path}`);
  } finally {
    setBusy(false, "Idle");
  }
}

async function saveAndRunAll() {
  const payload = collectConfigFromForm();
  setBusy(true, "Saving config and running all ...");
  setConsole("Saving config and running all ...");
  try {
    const response = await fetchJson("/api/save-and-run-all", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    renderConfigForm(response.dashboard.config);
    const stdout = response.tests?.stdout || "";
    const stderr = response.tests?.stderr || "";
    const benchmarkOut = response.benchmark?.stdout || "";
    setConsole([stdout, stderr, benchmarkOut].filter(Boolean).join("\n") || JSON.stringify(response, null, 2));
  } finally {
    setBusy(false, "Idle");
  }
}

document.getElementById("reload-config").addEventListener("click", () => {
  setBusy(true, "Reloading config ...");
  loadConfig()
    .catch((error) => setConsole(String(error)))
    .finally(() => setBusy(false, "Idle"));
});

document.getElementById("save-config").addEventListener("click", () => {
  saveConfig().catch((error) => setConsole(String(error)));
});

document.getElementById("save-and-run-all").addEventListener("click", () => {
  saveAndRunAll().catch((error) => setConsole(String(error)));
});

loadConfig().catch((error) => setConsole(String(error)));
