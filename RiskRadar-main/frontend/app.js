let currentModel = null;
let currentConfidence = { nodes: {}, flows: {} };
const NODE_KINDS = ["external", "process", "datastore"];

function projectParams() {
  const projectId = document.getElementById("projectId").value.trim() || "demo";
  const version = document.getElementById("version").value.trim() || "1";
  return `project_id=${encodeURIComponent(projectId)}&version=${encodeURIComponent(version)}`;
}

function setStatus(message, kind) {
  const el = document.getElementById("status");
  el.textContent = message;
  el.className = kind || "";
}

async function ingestDrawio() {
  const fileInput = document.getElementById("drawioFile");
  if (!fileInput.files.length) { setStatus("Choose a .drawio file first.", "error"); return; }
  const formData = new FormData();
  formData.append("file", fileInput.files[0]);
  await runIngest(`/ingest/drawio?${projectParams()}`, { method: "POST", body: formData });
}

async function ingestMermaid() {
  const text = document.getElementById("mermaidText").value;
  if (!text.trim()) { setStatus("Paste some Mermaid text first.", "error"); return; }
  await runIngest(`/ingest/mermaid?${projectParams()}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ text }),
  });
}

async function ingestImage() {
  const fileInput = document.getElementById("imageFile");
  if (!fileInput.files.length) { setStatus("Choose an image first.", "error"); return; }
  const formData = new FormData();
  formData.append("file", fileInput.files[0]);
  await runIngest(`/ingest/image?${projectParams()}`, { method: "POST", body: formData });
}

async function runIngest(url, options) {
  setStatus("Extracting…");
  try {
    const resp = await fetch(url, options);
    const data = await resp.json();
    if (!resp.ok) {
      setStatus(`Error: ${data.error || resp.statusText}`, "error");
      return;
    }
    currentModel = data.system_model;
    currentConfidence = data.confidence || { nodes: {}, flows: {} };
    renderReviewQueue(data.review_queue || []);
    renderEditor(currentModel);
    setStatus(
      `Extracted ${currentModel.nodes.length} node(s), ${currentModel.flows.length} flow(s) ` +
      `("${currentModel.metadata.title}", source: ${currentModel.metadata.source}).`,
      "ok"
    );
  } catch (e) {
    setStatus(`Request failed: ${e}`, "error");
  }
}

function renderReviewQueue(queue) {
  const section = document.getElementById("reviewSection");
  const countEl = document.getElementById("reviewCount");
  const listEl = document.getElementById("reviewQueue");
  listEl.innerHTML = "";

  if (!queue.length) {
    section.classList.add("hidden");
    return;
  }
  section.classList.remove("hidden");
  countEl.textContent = queue.length;
  queue.forEach((item) => {
    const div = document.createElement("div");
    div.className = "review-item";
    const conf = item.confidence !== null && item.confidence !== undefined ? item.confidence.toFixed(2) : "?";
    div.textContent = `[${item.kind}] "${item.name || "(unnamed)"}" — confidence ${conf} — ${item.reason}`;
    listEl.appendChild(div);
  });
}

function renderEditor(model) {
  document.getElementById("editorSection").classList.remove("hidden");
  renderNodesTable(model);
  renderFlowsTable(model);
}

function renderNodesTable(model) {
  const tbody = document.querySelector("#nodesTable tbody");
  tbody.innerHTML = "";
  model.nodes.forEach((node, idx) => {
    const confidence = currentConfidence.nodes ? currentConfidence.nodes[node.id] : undefined;
    const needsReview = confidence !== undefined && confidence < 0.7;
    const tr = document.createElement("tr");
    if (needsReview) tr.classList.add("needs-review");

    tr.innerHTML = `
      <td><input class="cell-input" data-idx="${idx}" data-field="name" value="${escapeHtml(node.name)}"></td>
      <td>${renderKindSelect(idx, node.kind)}</td>
      <td><input class="cell-input" data-idx="${idx}" data-field="trust_zone" value="${escapeHtml(node.trust_zone)}"></td>
      <td>${confidence !== undefined ? confidence.toFixed(2) : "—"}</td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll('input[data-field="name"]').forEach((input) => {
    input.addEventListener("input", (e) => {
      currentModel.nodes[e.target.dataset.idx].name = e.target.value;
    });
  });
  tbody.querySelectorAll('input[data-field="trust_zone"]').forEach((input) => {
    input.addEventListener("input", (e) => {
      currentModel.nodes[e.target.dataset.idx].trust_zone = e.target.value;
    });
  });
  tbody.querySelectorAll('select[data-field="kind"]').forEach((select) => {
    select.addEventListener("change", (e) => {
      currentModel.nodes[e.target.dataset.idx].kind = e.target.value;
    });
  });
}

function renderKindSelect(idx, currentKind) {
  const options = NODE_KINDS.map(
    (k) => `<option value="${k}" ${k === currentKind ? "selected" : ""}>${k}</option>`
  ).join("");
  return `<select class="cell-select" data-idx="${idx}" data-field="kind">${options}</select>`;
}

function renderFlowsTable(model) {
  const tbody = document.querySelector("#flowsTable tbody");
  tbody.innerHTML = "";
  model.flows.forEach((flow, idx) => {
    const confidence = currentConfidence.flows ? currentConfidence.flows[flow.id] : undefined;
    const needsReview = confidence !== undefined && confidence < 0.7;
    const tr = document.createElement("tr");
    if (needsReview) tr.classList.add("needs-review");

    tr.innerHTML = `
      <td>${flow.source}</td>
      <td>${flow.target}</td>
      <td><input class="cell-input" data-idx="${idx}" data-field="protocol" value="${escapeHtml(flow.protocol || "")}"></td>
      <td>${renderEncryptedSelect(idx, flow.encrypted)}</td>
      <td>${confidence !== undefined ? confidence.toFixed(2) : "—"}</td>
    `;
    tbody.appendChild(tr);
  });

  tbody.querySelectorAll('input[data-field="protocol"]').forEach((input) => {
    input.addEventListener("input", (e) => {
      currentModel.flows[e.target.dataset.idx].protocol = e.target.value || null;
    });
  });
  tbody.querySelectorAll('select[data-field="encrypted"]').forEach((select) => {
    select.addEventListener("change", (e) => {
      const value = e.target.value;
      currentModel.flows[e.target.dataset.idx].encrypted = value === "unknown" ? null : value === "true";
    });
  });
}

function renderEncryptedSelect(idx, currentValue) {
  const state = currentValue === true ? "true" : currentValue === false ? "false" : "unknown";
  const options = [
    ["unknown", "Unknown"],
    ["true", "Yes"],
    ["false", "No"],
  ].map(([value, label]) => `<option value="${value}" ${value === state ? "selected" : ""}>${label}</option>`).join("");
  return `<select class="cell-select" data-idx="${idx}" data-field="encrypted">${options}</select>`;
}

async function confirmDocument() {
  if (!currentModel) return;
  const projectId = document.getElementById("projectId").value.trim() || "demo";
  const version = document.getElementById("version").value.trim() || "1";

  setStatus("Saving confirmed version…");
  try {
    const resp = await fetch(`/projects/${encodeURIComponent(projectId)}/versions/${encodeURIComponent(version)}/confirm`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(currentModel),
    });
    const data = await resp.json();
    if (!resp.ok) {
      const details = (data.details || []).map((d) => d.msg || JSON.stringify(d)).join("; ");
      setStatus(`Validation failed: ${details || data.error}`, "error");
      return;
    }
    setStatus("Confirmed and saved.", "ok");
    renderReviewQueue([]);
  } catch (e) {
    setStatus(`Request failed: ${e}`, "error");
  }
}

function escapeHtml(str) {
  const div = document.createElement("div");
  div.textContent = str == null ? "" : str;
  return div.innerHTML;
}
