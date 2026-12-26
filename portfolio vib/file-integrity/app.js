const baselineKey = "sohaib-file-integrity-baseline-v1";
const fileInput = document.querySelector("#file-input");
const folderInput = document.querySelector("#folder-input");
const selectionLabel = document.querySelector("#selection-label");
const baselineInfo = document.querySelector("#baseline-info");
const notice = document.querySelector("#notice");
const baselineButton = document.querySelector("#baseline-button");
const verifyButton = document.querySelector("#verify-button");
const clearSelectionButton = document.querySelector("#clear-selection");
const clearBaselineButton = document.querySelector("#clear-baseline");
const resultStatus = document.querySelector("#result-status");
const findings = document.querySelector("#findings");
const counts = {
  checked: document.querySelector("#count-checked"),
  modified: document.querySelector("#count-modified"),
  added: document.querySelector("#count-added"),
  removed: document.querySelector("#count-removed"),
};

let selectedFiles = [];
let busy = false;

function showNotice(message, type = "") {
  notice.textContent = message;
  notice.className = `notice ${type}`.trim();
}

function setBusy(isBusy) {
  busy = isBusy;
  baselineButton.disabled = isBusy || selectedFiles.length === 0;
  verifyButton.disabled = isBusy || selectedFiles.length === 0;
  clearSelectionButton.disabled = isBusy || selectedFiles.length === 0;
  clearBaselineButton.disabled = isBusy;
}

function fileName(file) {
  return file.webkitRelativePath || file.name;
}

function setFiles(files) {
  selectedFiles = Array.from(files);
  fileInput.value = "";
  folderInput.value = "";
  selectionLabel.textContent = selectedFiles.length
    ? `${selectedFiles.length} file${selectedFiles.length === 1 ? "" : "s"} selected`
    : "No files selected";
  showNotice("");
  setBusy(busy);
}

function readBaseline() {
  const raw = localStorage.getItem(baselineKey);
  if (!raw) return null;

  const baseline = JSON.parse(raw);
  if (!baseline || !Array.isArray(baseline.files) || typeof baseline.createdAt !== "string") {
    throw new Error("The saved baseline is invalid. Clear it and create a new one.");
  }
  return baseline;
}

function renderBaseline() {
  try {
    const baseline = readBaseline();
    baselineInfo.textContent = baseline
      ? `Saved ${baseline.files.length} file${baseline.files.length === 1 ? "" : "s"} · ${new Date(baseline.createdAt).toLocaleString()}`
      : "No baseline saved yet.";
  } catch (error) {
    baselineInfo.textContent = error.message;
  }
}

function resetCounts() {
  Object.values(counts).forEach((element) => { element.textContent = "0"; });
}

function renderFindings(items, emptyMessage) {
  findings.replaceChildren();
  if (!items.length) {
    const empty = document.createElement("p");
    empty.className = "empty-findings";
    empty.textContent = emptyMessage;
    findings.append(empty);
    return;
  }

  items.forEach((item) => {
    const row = document.createElement("div");
    row.className = "finding";
    const tag = document.createElement("span");
    tag.className = `finding-tag ${item.kind}`;
    tag.textContent = item.kind.toUpperCase();
    const detail = document.createElement("span");
    detail.className = "finding-name";
    detail.textContent = item.name;
    if (item.hash) {
      const hash = document.createElement("small");
      hash.className = "finding-hash";
      hash.textContent = `SHA-256 ${item.hash}`;
      detail.append(hash);
    }
    row.append(tag, detail);
    findings.append(row);
  });
}

function uniqueFiles(files) {
  const names = new Set();
  for (const file of files) {
    const name = fileName(file);
    if (names.has(name)) {
      throw new Error("Duplicate file names were selected. Select the containing folder to keep each file path unique.");
    }
    names.add(name);
  }
  return names;
}

async function hashFile(file) {
  if (!globalThis.crypto?.subtle) {
    throw new Error("SHA-256 is unavailable in this browser context. Open this page over HTTPS and try again.");
  }
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function hashFiles(files) {
  uniqueFiles(files);
  const result = [];
  for (const file of files) {
    result.push({ name: fileName(file), size: file.size, hash: await hashFile(file) });
  }
  return result;
}

function updateStatus(text, type = "") {
  resultStatus.textContent = text;
  resultStatus.className = `status-badge ${type}`.trim();
}

async function createBaseline() {
  if (busy || !selectedFiles.length) return;
  setBusy(true);
  showNotice("Hashing selected files in your browser…");
  updateStatus("SCANNING");
  try {
    const files = await hashFiles(selectedFiles);
    const baseline = { createdAt: new Date().toISOString(), files };
    localStorage.setItem(baselineKey, JSON.stringify(baseline));
    counts.checked.textContent = String(files.length);
    counts.modified.textContent = "0";
    counts.added.textContent = "0";
    counts.removed.textContent = "0";
    updateStatus("BASELINE SET", "is-good");
    renderFindings([], "Baseline created. Verify the same files whenever you want to check for changes.");
    renderBaseline();
    showNotice(`Baseline saved locally for ${files.length} file${files.length === 1 ? "" : "s"}.`, "success");
  } catch (error) {
    updateStatus("ERROR", "is-alert");
    showNotice(error.message, "error");
  } finally {
    setBusy(false);
  }
}

async function verifyFiles() {
  if (busy || !selectedFiles.length) return;
  setBusy(true);
  showNotice("Comparing selected files with the saved baseline…");
  updateStatus("VERIFYING");
  try {
    const baseline = readBaseline();
    if (!baseline) throw new Error("Create a baseline before running verification.");

    const currentFiles = await hashFiles(selectedFiles);
    const savedByName = new Map(baseline.files.map((file) => [file.name, file]));
    const currentByName = new Map(currentFiles.map((file) => [file.name, file]));
    const modified = currentFiles.filter((file) => savedByName.has(file.name) && savedByName.get(file.name).hash !== file.hash);
    const added = currentFiles.filter((file) => !savedByName.has(file.name));
    const removed = baseline.files.filter((file) => !currentByName.has(file.name));

    counts.checked.textContent = String(currentFiles.length);
    counts.modified.textContent = String(modified.length);
    counts.added.textContent = String(added.length);
    counts.removed.textContent = String(removed.length);

    const report = [
      ...modified.map((file) => ({ kind: "modified", name: file.name, hash: file.hash })),
      ...added.map((file) => ({ kind: "added", name: file.name, hash: file.hash })),
      ...removed.map((file) => ({ kind: "removed", name: file.name })),
    ];
    const changed = report.length > 0;
    updateStatus(changed ? "CHANGES FOUND" : "INTACT", changed ? "is-alert" : "is-good");
    renderFindings(report, changed ? "No differences found." : "All selected files match the saved baseline.");
    showNotice(changed
      ? `Found ${report.length} difference${report.length === 1 ? "" : "s"}.`
      : "Integrity verified. No changes detected.", changed ? "" : "success");
  } catch (error) {
    updateStatus("ERROR", "is-alert");
    showNotice(error.message, "error");
  } finally {
    setBusy(false);
  }
}

function clearSelection() {
  selectedFiles = [];
  fileInput.value = "";
  folderInput.value = "";
  selectionLabel.textContent = "No files selected";
  showNotice("");
  setBusy(false);
}

fileInput.addEventListener("change", () => setFiles(fileInput.files));
folderInput.addEventListener("change", () => setFiles(folderInput.files));
baselineButton.addEventListener("click", createBaseline);
verifyButton.addEventListener("click", verifyFiles);
clearSelectionButton.addEventListener("click", clearSelection);
clearBaselineButton.addEventListener("click", () => {
  try {
    localStorage.removeItem(baselineKey);
    renderBaseline();
    resetCounts();
    updateStatus("READY");
    renderFindings([], "Choose files and create a baseline to get started.");
    showNotice("Saved baseline cleared from this browser.", "success");
  } catch (error) {
    showNotice(`Could not clear the saved baseline: ${error.message}`, "error");
  }
});

renderBaseline();
setBusy(false);
