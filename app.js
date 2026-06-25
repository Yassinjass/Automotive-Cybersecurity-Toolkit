const state = {
  running: true,
  profile: "normal",
  frames: [],
  alerts: [],
  scanFindings: [],
  lastFrameCount: 0,
  fps: 0,
  busLoad: 0,
  ecuSession: "0x01",
  ecuState: "Default",
  attackState: "Idle",
  chartPoints: [],
  idWindow: new Map(),
  replayWindow: new Map(),
  spoofClaims: new Map()
};

const ecuCatalog = {
  engine: { name: "Engine ECU", tx: "7E8", rx: "7E0", exposed: ["0x10", "0x22", "0x27", "0x3E"], locked: true },
  brake: { name: "Brake ECU", tx: "7E9", rx: "7E1", exposed: ["0x10", "0x22", "0x3E"], locked: true },
  body: { name: "Body Control", tx: "7EA", rx: "7E2", exposed: ["0x10", "0x22", "0x2E", "0x3E"], locked: false },
  gateway: { name: "Gateway", tx: "7EB", rx: "7E3", exposed: ["0x10", "0x22", "0x27", "0x31", "0x3E"], locked: true }
};

const normalSignals = [
  { id: "0C9", source: "engine", signal: "rpm", base: [0x12, 0x40, 0x00, 0x00, 0x44, 0x88, 0x00, 0x10] },
  { id: "1A6", source: "brake", signal: "wheel-speed", base: [0x22, 0x21, 0x20, 0x22, 0x1f, 0x00, 0x00, 0x00] },
  { id: "244", source: "body", signal: "doors", base: [0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00] },
  { id: "2F1", source: "gateway", signal: "heartbeat", base: [0xaa, 0x55, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00] },
  { id: "3D0", source: "engine", signal: "throttle", base: [0x10, 0x18, 0x20, 0x28, 0x00, 0x00, 0x00, 0x00] },
  { id: "430", source: "body", signal: "lighting", base: [0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00] }
];

const els = {
  toggleCapture: document.getElementById("toggleCapture"),
  clearLog: document.getElementById("clearLog"),
  downloadReport: document.getElementById("downloadReport"),
  copyReport: document.getElementById("copyReport"),
  runScan: document.getElementById("runScan"),
  sendUds: document.getElementById("sendUds"),
  targetEcu: document.getElementById("targetEcu"),
  udsService: document.getElementById("udsService"),
  udsPayload: document.getElementById("udsPayload"),
  udsConsole: document.getElementById("udsConsole"),
  canFilter: document.getElementById("canFilter"),
  severityFilter: document.getElementById("severityFilter"),
  canTable: document.getElementById("canTable"),
  detectorList: document.getElementById("detectorList"),
  scanResults: document.getElementById("scanResults"),
  reportPreview: document.getElementById("reportPreview"),
  trafficCanvas: document.getElementById("trafficCanvas"),
  framesCaptured: document.getElementById("framesCaptured"),
  framesRate: document.getElementById("framesRate"),
  busLoad: document.getElementById("busLoad"),
  busLoadMini: document.getElementById("busLoadMini"),
  alertCount: document.getElementById("alertCount"),
  latestAlert: document.getElementById("latestAlert"),
  ecuState: document.getElementById("ecuState"),
  ecuSession: document.getElementById("ecuSession"),
  connectionState: document.getElementById("connectionState"),
  attackState: document.getElementById("attackState"),
  riskScore: document.getElementById("riskScore"),
  topFinding: document.getElementById("topFinding"),
  logSize: document.getElementById("logSize")
};

function hexByte(value) {
  return value.toString(16).toUpperCase().padStart(2, "0");
}

function nowStamp() {
  const d = new Date();
  return `${d.toLocaleTimeString()}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

function mutateData(base) {
  return base.map((byte, index) => {
    const variance = index < 4 ? Math.floor(Math.random() * 9) - 4 : Math.floor(Math.random() * 3);
    return Math.max(0, Math.min(255, byte + variance));
  });
}

function pushFrame(frame) {
  const enriched = {
    time: nowStamp(),
    dlc: frame.data.length,
    severity: "info",
    ...frame
  };

  state.frames.unshift(enriched);
  state.frames = state.frames.slice(0, 850);
  analyzeFrame(enriched);
}

function addAlert(title, detail, severity = "warn", frame) {
  const last = state.alerts[0];
  if (last && last.title === title && Date.now() - last.created < 1800) return;
  state.alerts.unshift({ title, detail, severity, frame, created: Date.now() });
  state.alerts = state.alerts.slice(0, 80);
}

function analyzeFrame(frame) {
  const now = Date.now();
  const idEvents = state.idWindow.get(frame.id) || [];
  idEvents.push(now);
  const recent = idEvents.filter((t) => now - t < 1400);
  state.idWindow.set(frame.id, recent);

  const signature = `${frame.id}:${frame.data.join("-")}`;
  const replayEvents = state.replayWindow.get(signature) || [];
  replayEvents.push(now);
  const replayRecent = replayEvents.filter((t) => now - t < 2600);
  state.replayWindow.set(signature, replayRecent);

  const previousSource = state.spoofClaims.get(frame.id);
  if (previousSource && previousSource !== frame.source) {
    frame.severity = "critical";
    addAlert("Identifier spoofing", `${frame.id} moved from ${previousSource} to ${frame.source}`, "critical", frame);
  }
  state.spoofClaims.set(frame.id, frame.source);

  if (recent.length > 24) {
    frame.severity = "critical";
    addAlert("CAN flood", `${frame.id} exceeded normal frame cadence`, "critical", frame);
  } else if (replayRecent.length > 9) {
    frame.severity = "warn";
    addAlert("Replay pattern", `${frame.id} repeated an identical payload`, "warn", frame);
  } else if (frame.id.startsWith("7E") && frame.data[0] === 0x27 && frame.data[1] % 2 === 1) {
    frame.severity = "warn";
    addAlert("Security access probing", `${frame.source} requested seed access`, "warn", frame);
  } else if (frame.id.startsWith("7E") && ["2E", "31"].includes(hexByte(frame.data[0]))) {
    frame.severity = "critical";
    addAlert("High-risk diagnostic service", `Service ${hexByte(frame.data[0])} observed on ${frame.source}`, "critical", frame);
  }
}

function generateNormalFrames() {
  const profileCount = state.profile === "noisy" ? 6 : state.profile === "diagnostic" ? 4 : 3;
  for (let i = 0; i < profileCount; i += 1) {
    const template = normalSignals[Math.floor(Math.random() * normalSignals.length)];
    pushFrame({
      id: template.id,
      source: template.source,
      signal: template.signal,
      data: mutateData(template.base)
    });
  }

  if (state.profile === "diagnostic" && Math.random() > 0.45) {
    const ecu = ecuCatalog.gateway;
    pushFrame({ id: ecu.rx, source: "tester", signal: "uds-request", data: [0x22, 0xf1, 0x90, 0, 0, 0, 0, 0] });
    pushFrame({ id: ecu.tx, source: "gateway", signal: "uds-response", data: [0x62, 0xf1, 0x90, 0x41, 0x43, 0x54, 0, 0] });
  }
}

function triggerAttack(type) {
  state.attackState = type.toUpperCase();
  els.attackState.textContent = state.attackState;

  if (type === "flood") {
    for (let i = 0; i < 42; i += 1) {
      pushFrame({ id: "000", source: "unknown", signal: "dominant-bus", data: [0xff, 0xff, i, 0x00, 0xaa, 0x55, 0x00, 0x00] });
    }
  }

  if (type === "replay") {
    for (let i = 0; i < 16; i += 1) {
      pushFrame({ id: "1A6", source: "replay-tool", signal: "wheel-speed", data: [0x34, 0x34, 0x34, 0x34, 0x00, 0x00, 0x00, 0x00] });
    }
  }

  if (type === "spoof") {
    pushFrame({ id: "0C9", source: "engine", signal: "rpm", data: [0x12, 0x48, 0, 0, 0, 0, 0, 0] });
    pushFrame({ id: "0C9", source: "rogue-node", signal: "rpm", data: [0x7f, 0xff, 0xff, 0xff, 0, 0, 0, 0] });
  }

  if (type === "uds") {
    pushFrame({ id: "7E0", source: "tester", signal: "security-access", data: [0x27, 0x01, 0, 0, 0, 0, 0, 0] });
    pushFrame({ id: "7E0", source: "tester", signal: "write-did", data: [0x2e, 0xf1, 0x90, 0x99, 0x99, 0, 0, 0] });
    pushFrame({ id: "7E0", source: "tester", signal: "routine-control", data: [0x31, 0x01, 0xff, 0x00, 0, 0, 0, 0] });
  }

  setTimeout(() => {
    state.attackState = "Idle";
    els.attackState.textContent = "Idle";
  }, 2400);
  renderAll();
}

function sendUdsRequest() {
  const ecu = ecuCatalog[els.targetEcu.value];
  const service = els.udsService.value;
  const payload = els.udsPayload.value
    .trim()
    .split(/\s+/)
    .filter(Boolean)
    .map((part) => parseInt(part, 16))
    .filter((value) => !Number.isNaN(value));

  const serviceByte = parseInt(service, 16);
  const request = [serviceByte, ...payload].slice(0, 8);
  while (request.length < 8) request.push(0);
  pushFrame({ id: ecu.rx, source: "tester", signal: "uds-request", data: request });

  let responseSid = serviceByte + 0x40;
  let response = [responseSid, ...payload].slice(0, 8);
  let status = "Positive response";

  if (!ecu.exposed.includes(service)) {
    response = [0x7f, serviceByte, 0x11, 0, 0, 0, 0, 0];
    status = "Service not supported";
  } else if (service === "0x27" && ecu.locked) {
    response = [0x67, 0x01, 0x12, 0x34, 0x56, 0x78, 0, 0];
    status = "Seed issued";
  } else if (service === "0x2E" && ecu.locked) {
    response = [0x7f, serviceByte, 0x33, 0, 0, 0, 0, 0];
    status = "Security access denied";
  } else if (service === "0x10") {
    state.ecuSession = payload[0] === 0x03 ? "0x03" : "0x02";
    state.ecuState = state.ecuSession === "0x03" ? "Extended" : "Programming";
  }

  while (response.length < 8) response.push(0);
  pushFrame({ id: ecu.tx, source: ecu.name.toLowerCase().replace(/\s+/g, "-"), signal: "uds-response", data: response });
  logUds(`> ${ecu.name} ${service} ${payload.map(hexByte).join(" ")}\n< ${status}: ${response.map(hexByte).join(" ")}`);
  renderAll();
}

function logUds(line) {
  els.udsConsole.textContent = `${line}\n\n${els.udsConsole.textContent}`.slice(0, 2800);
}

function runScan() {
  const findings = [];
  Object.values(ecuCatalog).forEach((ecu) => {
    if (ecu.exposed.includes("0x27")) {
      findings.push({ title: `${ecu.name}: security access exposed`, detail: `${ecu.rx} accepts seed/key workflow`, severity: "warn" });
    }
    if (ecu.exposed.includes("0x2E")) {
      findings.push({ title: `${ecu.name}: writable DID path`, detail: "Write Data by Identifier is reachable in simulation", severity: ecu.locked ? "warn" : "critical" });
    }
    if (ecu.exposed.includes("0x31")) {
      findings.push({ title: `${ecu.name}: routine control reachable`, detail: "Routine Control may trigger actuator or memory routines", severity: "critical" });
    }
  });

  const criticalAlerts = state.alerts.filter((alert) => alert.severity === "critical").length;
  if (criticalAlerts) {
    findings.push({ title: "Observed critical CAN behavior", detail: `${criticalAlerts} critical alert events in current capture`, severity: "critical" });
  }

  state.scanFindings = findings;
  renderScanResults();
  updateReport();
}

function renderCanTable() {
  const search = els.canFilter.value.trim().toLowerCase();
  const severity = els.severityFilter.value;
  const rows = state.frames
    .filter((frame) => severity === "all" || frame.severity === severity)
    .filter((frame) => {
      const haystack = `${frame.id} ${frame.source} ${frame.signal} ${frame.data.map(hexByte).join(" ")}`.toLowerCase();
      return !search || haystack.includes(search);
    })
    .slice(0, 120)
    .map((frame) => `
      <tr>
        <td>${frame.time}</td>
        <td class="mono">0x${frame.id}</td>
        <td>${frame.dlc}</td>
        <td class="mono">${frame.data.map(hexByte).join(" ")}</td>
        <td>${frame.source}</td>
        <td>${frame.signal}</td>
        <td><span class="tag ${frame.severity}">${frame.severity}</span></td>
      </tr>
    `)
    .join("");
  els.canTable.innerHTML = rows || `<tr><td colspan="7">No frames match the current filter.</td></tr>`;
}

function renderDetectors() {
  const alerts = state.alerts.slice(0, 5);
  els.detectorList.innerHTML = alerts.length
    ? alerts.map((alert) => `
      <div class="finding ${alert.severity}">
        <strong>${alert.title}</strong>
        <span>${alert.detail}</span>
      </div>
    `).join("")
    : `<div class="finding"><strong>No active findings</strong><span>Detectors are monitoring frequency, replay, spoofing, and diagnostics.</span></div>`;
}

function renderScanResults() {
  els.scanResults.innerHTML = state.scanFindings.length
    ? state.scanFindings.map((finding) => `
      <div class="finding ${finding.severity}">
        <strong>${finding.title}</strong>
        <span>${finding.detail}</span>
      </div>
    `).join("")
    : `<div class="finding"><strong>No scan run yet</strong><span>Scanner results will appear here.</span></div>`;
}

function riskScore() {
  const critical = state.alerts.filter((alert) => alert.severity === "critical").length;
  const warn = state.alerts.filter((alert) => alert.severity === "warn").length;
  const scanCritical = state.scanFindings.filter((finding) => finding.severity === "critical").length;
  return Math.min(100, critical * 16 + warn * 7 + scanCritical * 12 + Math.round(state.busLoad / 3));
}

function buildReport() {
  const top = state.alerts[0] || state.scanFindings[0];
  const reportLines = [
    "Automotive Cybersecurity Toolkit Report",
    `Generated: ${new Date().toLocaleString()}`,
    "",
    `Frames captured: ${state.frames.length}`,
    `Estimated bus load: ${state.busLoad}%`,
    `Risk score: ${riskScore()}/100`,
    `ECU state: ${state.ecuState} (${state.ecuSession})`,
    "",
    "Top findings:",
    ...(state.alerts.slice(0, 6).map((alert, index) => `${index + 1}. [${alert.severity.toUpperCase()}] ${alert.title} - ${alert.detail}`)),
    ...(state.alerts.length ? [] : ["1. No attack signatures observed yet."]),
    "",
    "Scanner findings:",
    ...(state.scanFindings.map((finding, index) => `${index + 1}. [${finding.severity.toUpperCase()}] ${finding.title} - ${finding.detail}`)),
    ...(state.scanFindings.length ? [] : ["1. Scan has not been run."]),
    "",
    "Recent CAN evidence:",
    ...state.frames.slice(0, 10).map((frame) => `${frame.time} 0x${frame.id} ${frame.data.map(hexByte).join(" ")} ${frame.source}/${frame.signal} ${frame.severity}`)
  ];
  return { text: reportLines.join("\n"), top };
}

function updateReport() {
  const report = buildReport();
  els.riskScore.textContent = riskScore();
  els.topFinding.textContent = report.top ? report.top.title : "None";
  els.logSize.textContent = `${state.frames.length} frames`;
  els.reportPreview.textContent = report.text;
}

function drawTraffic() {
  const canvas = els.trafficCanvas;
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  ctx.fillStyle = "#0d1114";
  ctx.fillRect(0, 0, width, height);

  ctx.strokeStyle = "#202a31";
  ctx.lineWidth = 1;
  for (let x = 0; x < width; x += 80) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
  }
  for (let y = 40; y < height; y += 60) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(width, y);
    ctx.stroke();
  }

  const frames = state.frames.slice(0, 120).reverse();
  frames.forEach((frame, index) => {
    const x = (index / 119) * width;
    const idValue = parseInt(frame.id, 16) || 0;
    const y = height - 30 - (idValue % 700) / 700 * (height - 60);
    const size = frame.severity === "critical" ? 8 : frame.severity === "warn" ? 6 : 4;
    ctx.fillStyle = frame.severity === "critical" ? "#f04f78" : frame.severity === "warn" ? "#f6b44b" : "#49a7f2";
    ctx.beginPath();
    ctx.arc(x, y, size, 0, Math.PI * 2);
    ctx.fill();
  });

  ctx.strokeStyle = "#48c78e";
  ctx.lineWidth = 3;
  ctx.beginPath();
  state.chartPoints.forEach((point, index) => {
    const x = (index / Math.max(1, state.chartPoints.length - 1)) * width;
    const y = height - 24 - (point / 100) * (height - 48);
    if (index === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  });
  ctx.stroke();
}

function renderMetrics() {
  els.framesCaptured.textContent = state.frames.length;
  els.framesRate.textContent = `${state.fps} fps`;
  els.busLoad.textContent = `${state.busLoad}%`;
  els.busLoadMini.textContent = `Bus load ${state.busLoad}%`;
  els.alertCount.textContent = state.alerts.length;
  els.latestAlert.textContent = state.alerts[0] ? state.alerts[0].title : "No active findings";
  els.ecuState.textContent = state.ecuState;
  els.ecuSession.textContent = `Session ${state.ecuSession}`;
}

function renderAll() {
  renderMetrics();
  renderCanTable();
  renderDetectors();
  renderScanResults();
  updateReport();
  drawTraffic();
}

function simulationTick() {
  if (state.running) {
    generateNormalFrames();
  }
  renderAll();
}

function metricsTick() {
  const current = state.frames.length;
  state.fps = Math.max(0, current - state.lastFrameCount);
  state.lastFrameCount = current;
  const loadBase = Math.min(100, Math.round(state.fps * 6 + state.alerts.filter((alert) => Date.now() - alert.created < 5000).length * 9));
  state.busLoad = Math.max(4, loadBase);
  state.chartPoints.push(state.busLoad);
  state.chartPoints = state.chartPoints.slice(-70);
  renderMetrics();
  updateReport();
}

function downloadReport() {
  const blob = new Blob([buildReport().text], { type: "text/plain" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = `autosec-report-${Date.now()}.txt`;
  link.click();
  URL.revokeObjectURL(url);
}

function bindEvents() {
  els.toggleCapture.addEventListener("click", () => {
    state.running = !state.running;
    els.toggleCapture.textContent = state.running ? "Pause Capture" : "Resume Capture";
  });

  els.clearLog.addEventListener("click", () => {
    state.frames = [];
    state.alerts = [];
    state.scanFindings = [];
    state.idWindow.clear();
    state.replayWindow.clear();
    state.spoofClaims.clear();
    renderAll();
  });

  els.downloadReport.addEventListener("click", downloadReport);
  els.copyReport.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(buildReport().text);
      els.copyReport.textContent = "Copied";
    } catch (error) {
      els.copyReport.textContent = "Copy Blocked";
    }
    setTimeout(() => { els.copyReport.textContent = "Copy Summary"; }, 1200);
  });

  els.runScan.addEventListener("click", runScan);
  els.sendUds.addEventListener("click", sendUdsRequest);
  els.canFilter.addEventListener("input", renderCanTable);
  els.severityFilter.addEventListener("change", renderCanTable);

  document.querySelectorAll("[data-attack]").forEach((button) => {
    button.addEventListener("click", () => triggerAttack(button.dataset.attack));
  });

  document.querySelectorAll("[data-profile]").forEach((button) => {
    button.addEventListener("click", () => {
      state.profile = button.dataset.profile;
      document.querySelectorAll("[data-profile]").forEach((item) => item.classList.toggle("selected", item === button));
    });
  });

  document.querySelectorAll(".nav-list a").forEach((link) => {
    link.addEventListener("click", () => {
      document.querySelectorAll(".nav-list a").forEach((item) => item.classList.toggle("active", item === link));
    });
  });
}

function boot() {
  bindEvents();
  renderScanResults();
  logUds("Simulated ECU bus online. Gateway, engine, brake, and body nodes are reachable.");
  for (let i = 0; i < 18; i += 1) generateNormalFrames();
  state.chartPoints = [18, 22, 19, 25, 21, 28, 26, 30];
  renderAll();
  setInterval(simulationTick, 850);
  setInterval(metricsTick, 1000);
}

boot();
