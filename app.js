const SERVICES = {
  0x10: "Diagnostic Session Control",
  0x11: "ECU Reset",
  0x14: "Clear Diagnostic Information",
  0x19: "Read DTC Information",
  0x22: "Read Data by Identifier",
  0x27: "Security Access",
  0x28: "Communication Control",
  0x2e: "Write Data by Identifier",
  0x31: "Routine Control",
  0x34: "Request Download",
  0x36: "Transfer Data",
  0x37: "Request Transfer Exit",
  0x3e: "Tester Present"
};

const NRC = {
  0x10: "General Reject",
  0x11: "Service Not Supported",
  0x12: "Sub-function Not Supported",
  0x22: "Conditions Not Correct",
  0x24: "Request Sequence Error",
  0x31: "Request Out Of Range",
  0x33: "Security Access Denied",
  0x35: "Invalid Key",
  0x36: "Exceeded Number Of Attempts",
  0x37: "Required Time Delay Not Expired",
  0x78: "Response Pending"
};

const DID_LIBRARY = {
  F190: { name: "VIN", value: "ACT2026CYBERLAB01", critical: false },
  F187: { name: "Vehicle Manufacturer ECU Software Number", value: "ENG-SEC-4.2.1", critical: false },
  F18C: { name: "ECU Serial Number", value: "ECU-0426-ACT", critical: false },
  F180: { name: "Boot Software Identification", value: "BOOT-UDS-1.8", critical: true },
  F186: { name: "Active Diagnostic Session", value: "dynamic", critical: true },
  F1A0: { name: "Security Level", value: "dynamic", critical: true }
};

const DTC_LIBRARY = {
  engine: [
    { code: "P0301", status: "confirmed", description: "Cylinder 1 misfire detected" },
    { code: "P0606", status: "pending", description: "ECU processor performance fault" }
  ],
  brake: [
    { code: "C0035", status: "confirmed", description: "Left front wheel speed sensor" }
  ],
  body: [
    { code: "B1000", status: "test-failed", description: "Control module configuration mismatch" }
  ],
  gateway: [
    { code: "U0100", status: "confirmed", description: "Lost communication with engine ECU" },
    { code: "UDS27", status: "historic", description: "Security access attempts detected" }
  ]
};

const ecuCatalog = {
  engine: {
    name: "Engine ECU",
    tx: "7E8",
    rx: "7E0",
    seed: [0x12, 0x34, 0x56, 0x78],
    key: [0xED, 0xCB, 0xA9, 0x87],
    sessions: ["0x01", "0x03"],
    securityLevels: ["0x01"],
    exposed: ["0x10", "0x11", "0x14", "0x19", "0x22", "0x27", "0x28", "0x2E", "0x31", "0x34", "0x36", "0x37", "0x3E"],
    dids: ["F190", "F187", "F18C", "F180", "F186", "F1A0"],
    dangerousRoutines: ["FF00", "0203"]
  },
  brake: {
    name: "Brake ECU",
    tx: "7E9",
    rx: "7E1",
    seed: [0x22, 0x44, 0x66, 0x88],
    key: [0xDD, 0xBB, 0x99, 0x77],
    sessions: ["0x01", "0x03"],
    securityLevels: [],
    exposed: ["0x10", "0x11", "0x19", "0x22", "0x27", "0x3E"],
    dids: ["F190", "F187", "F18C", "F186"],
    dangerousRoutines: []
  },
  body: {
    name: "Body Control",
    tx: "7EA",
    rx: "7E2",
    seed: [0x01, 0x23, 0x45, 0x67],
    key: [0xFE, 0xDC, 0xBA, 0x98],
    sessions: ["0x01", "0x03"],
    securityLevels: ["0x01"],
    exposed: ["0x10", "0x11", "0x14", "0x19", "0x22", "0x27", "0x2E", "0x3E"],
    dids: ["F190", "F18C", "F186", "F1A0"],
    dangerousRoutines: []
  },
  gateway: {
    name: "Gateway",
    tx: "7EB",
    rx: "7E3",
    seed: [0xAA, 0x10, 0x4C, 0x39],
    key: [0x55, 0xEF, 0xB3, 0xC6],
    sessions: ["0x01", "0x02", "0x03"],
    securityLevels: ["0x01"],
    exposed: ["0x10", "0x11", "0x19", "0x22", "0x27", "0x28", "0x31", "0x34", "0x36", "0x37", "0x3E"],
    dids: ["F190", "F187", "F18C", "F180", "F186", "F1A0"],
    dangerousRoutines: ["FF00", "1337"]
  }
};

const normalSignals = [
  { id: "0C9", source: "engine", signal: "rpm", base: [0x12, 0x40, 0x00, 0x00, 0x44, 0x88, 0x00, 0x10] },
  { id: "1A6", source: "brake", signal: "wheel-speed", base: [0x22, 0x21, 0x20, 0x22, 0x1f, 0x00, 0x00, 0x00] },
  { id: "244", source: "body", signal: "doors", base: [0x00, 0x00, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00] },
  { id: "2F1", source: "gateway", signal: "heartbeat", base: [0xaa, 0x55, 0x00, 0x01, 0x00, 0x10, 0x00, 0x00] },
  { id: "3D0", source: "engine", signal: "throttle", base: [0x10, 0x18, 0x20, 0x28, 0x00, 0x00, 0x00, 0x00] },
  { id: "430", source: "body", signal: "lighting", base: [0x02, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00] }
];

const ecuRuntime = Object.fromEntries(Object.entries(ecuCatalog).map(([key, ecu]) => [key, {
  ...ecu,
  session: "0x01",
  securityLevel: "locked",
  seedIssued: false,
  failedKeys: 0,
  lockedUntil: 0,
  downloadActive: false,
  testerPresent: 0,
  dtcs: structuredClone(DTC_LIBRARY[key] || [])
}]));

const state = {
  running: true,
  profile: "normal",
  frames: [],
  alerts: [],
  scanFindings: [],
  udsEvents: [],
  isotpMessages: [],
  lastFrameCount: 0,
  fps: 0,
  busLoad: 0,
  selectedEcu: "engine",
  attackState: "Idle",
  backendConnected: false,
  backendStatus: "Frontend simulator",
  eventSource: null,
  chartPoints: [],
  idWindow: new Map(),
  replayWindow: new Map(),
  spoofClaims: new Map(),
  serviceWindow: new Map()
};

const els = {
  connectBackend: document.getElementById("connectBackend"),
  disconnectBackend: document.getElementById("disconnectBackend"),
  toggleCapture: document.getElementById("toggleCapture"),
  clearLog: document.getElementById("clearLog"),
  downloadReport: document.getElementById("downloadReport"),
  copyReport: document.getElementById("copyReport"),
  runScan: document.getElementById("runScan"),
  runIsoTpDemo: document.getElementById("runIsoTpDemo"),
  sendUds: document.getElementById("sendUds"),
  targetEcu: document.getElementById("targetEcu"),
  udsService: document.getElementById("udsService"),
  udsPayload: document.getElementById("udsPayload"),
  securityKey: document.getElementById("securityKey"),
  udsConsole: document.getElementById("udsConsole"),
  isotpConsole: document.getElementById("isotpConsole"),
  ecuStateGrid: document.getElementById("ecuStateGrid"),
  didList: document.getElementById("didList"),
  dtcList: document.getElementById("dtcList"),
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
  backendState: document.getElementById("backendState"),
  attackState: document.getElementById("attackState"),
  riskScore: document.getElementById("riskScore"),
  topFinding: document.getElementById("topFinding"),
  logSize: document.getElementById("logSize")
};

function hexByte(value) {
  return (value & 0xff).toString(16).toUpperCase().padStart(2, "0");
}

function hexWord(bytes) {
  return bytes.map(hexByte).join("");
}

function serviceKey(byte) {
  return `0x${hexByte(byte)}`;
}

function parseHexInput(value) {
  return value
    .trim()
    .split(/[\s,]+/)
    .filter(Boolean)
    .map((part) => parseInt(part.replace(/^0x/i, ""), 16))
    .filter((part) => !Number.isNaN(part) && part >= 0 && part <= 255);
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

function asciiBytes(text) {
  return [...text].map((char) => char.charCodeAt(0));
}

function bytesToAscii(bytes) {
  return bytes.filter((byte) => byte >= 0x20 && byte <= 0x7e).map((byte) => String.fromCharCode(byte)).join("");
}

function padFrame(data) {
  const padded = data.slice(0, 8);
  while (padded.length < 8) padded.push(0);
  return padded;
}

function pushFrame(frame) {
  const enriched = {
    time: nowStamp(),
    dlc: frame.data.length,
    severity: "info",
    decoded: decodeCanFrame(frame),
    ...frame
  };
  state.frames.unshift(enriched);
  state.frames = state.frames.slice(0, 1000);
  analyzeFrame(enriched);
}

function pushBackendFrame(frame) {
  const data = Array.isArray(frame.data)
    ? frame.data.map((byte) => typeof byte === "string" ? parseInt(byte, 16) : byte).filter((byte) => Number.isFinite(byte))
    : [];
  pushFrame({
    id: String(frame.id || "000").replace(/^0x/i, "").toUpperCase().padStart(3, "0"),
    source: frame.source || "backend",
    signal: frame.signal || "live-can",
    data: padFrame(data),
    time: frame.timestamp || nowStamp()
  });
}

function addAlert(title, detail, severity = "warn", frame) {
  const last = state.alerts[0];
  if (last && last.title === title && last.detail === detail && Date.now() - last.created < 1800) return;
  state.alerts.unshift({ title, detail, severity, frame, created: Date.now() });
  state.alerts = state.alerts.slice(0, 120);
}

function addUdsEvent(ecuKey, direction, sid, detail, severity = "info") {
  state.udsEvents.unshift({
    time: nowStamp(),
    ecu: ecuRuntime[ecuKey]?.name || ecuKey,
    direction,
    service: serviceKey(sid),
    name: SERVICES[sid] || "Unknown",
    detail,
    severity
  });
  state.udsEvents = state.udsEvents.slice(0, 150);
}

function negativeResponse(sid, nrc) {
  return {
    response: padFrame([0x7f, sid, nrc]),
    status: `Negative response: ${NRC[nrc] || "Unknown NRC"} (${serviceKey(nrc)})`,
    severity: ["0x2E", "0x31", "0x34", "0x36"].includes(serviceKey(sid)) ? "warn" : "info"
  };
}

function positiveResponse(sid, payload = []) {
  return {
    response: padFrame([sid + 0x40, ...payload]),
    status: `Positive response: ${SERVICES[sid] || "UDS"}`
  };
}

function decodeCanFrame(frame) {
  if (!frame.id?.startsWith("7E") || !frame.data?.length) return frame.signal || "CAN";
  const sid = frame.data[0];
  if (sid === 0x7f) {
    return `UDS NRC for ${serviceKey(frame.data[1])}: ${NRC[frame.data[2]] || serviceKey(frame.data[2])}`;
  }
  if (sid >= 0x50 && SERVICES[sid - 0x40]) {
    return `UDS positive ${serviceKey(sid - 0x40)} ${SERVICES[sid - 0x40]}`;
  }
  return `UDS request ${serviceKey(sid)} ${SERVICES[sid] || "Unknown"}`;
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
  if (previousSource && previousSource !== frame.source && !frame.id.startsWith("7E")) {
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
  }

  if (frame.id.startsWith("7E") && frame.data[0] !== 0x7f) {
    analyzeUdsTraffic(frame, now);
  }
}

function analyzeUdsTraffic(frame, now) {
  const sid = frame.data[0];
  const key = `${frame.id}:${sid}`;
  const serviceEvents = state.serviceWindow.get(key) || [];
  serviceEvents.push(now);
  const recent = serviceEvents.filter((t) => now - t < 8000);
  state.serviceWindow.set(key, recent);

  if (sid === 0x27 && frame.data[1] % 2 === 1) {
    frame.severity = "warn";
    addAlert("Security access seed probing", `${frame.source} requested repeated seed access`, "warn", frame);
  }
  if (sid === 0x27 && frame.data[1] % 2 === 0) {
    frame.severity = "warn";
    addAlert("Security key submission observed", "Seed/key workflow is being exercised", "warn", frame);
  }
  if (sid === 0x10 && [0x02, 0x03].includes(frame.data[1])) {
    frame.severity = "warn";
    addAlert("Diagnostic session escalation", `Requested session ${serviceKey(frame.data[1])}`, "warn", frame);
  }
  if ([0x2e, 0x31, 0x34, 0x36, 0x37].includes(sid)) {
    frame.severity = "critical";
    addAlert("High-risk UDS service", `${serviceKey(sid)} ${SERVICES[sid]} observed`, "critical", frame);
  }
  if (sid === 0x14) {
    frame.severity = "critical";
    addAlert("DTC clearing attempt", "Clear Diagnostic Information may erase evidence", "critical", frame);
  }
  if (sid === 0x3e && recent.length > 8) {
    frame.severity = "warn";
    addAlert("Tester Present persistence", "Tester Present is keeping a diagnostic session alive", "warn", frame);
  }
  if (recent.length > 7 && [0x27, 0x10, 0x3e].includes(sid)) {
    frame.severity = "warn";
    addAlert("UDS brute-force cadence", `${serviceKey(sid)} repeated ${recent.length} times in short window`, "warn", frame);
  }
}

function generateNormalFrames() {
  const profileCount = state.profile === "noisy" ? 6 : state.profile === "diagnostic" ? 4 : 3;
  for (let i = 0; i < profileCount; i += 1) {
    const template = normalSignals[Math.floor(Math.random() * normalSignals.length)];
    pushFrame({ id: template.id, source: template.source, signal: template.signal, data: mutateData(template.base) });
  }
  if (state.profile === "diagnostic" && Math.random() > 0.5) {
    simulateUdsExchange("gateway", 0x22, [0xf1, 0x90], false);
  }
}

function didValue(ecu, did) {
  const entry = DID_LIBRARY[did];
  if (!entry) return undefined;
  if (entry.value === "dynamic" && did === "F186") return ecu.session;
  if (entry.value === "dynamic" && did === "F1A0") return ecu.securityLevel;
  return entry.value;
}

function encodeDidValue(value) {
  if (/^0x/i.test(value)) return [parseInt(value, 16)];
  return asciiBytes(value).slice(0, 48);
}

function processUdsRequest(ecuKey, sid, payload) {
  const ecu = ecuRuntime[ecuKey];
  const service = serviceKey(sid);
  const now = Date.now();

  if (!ecu.exposed.includes(service)) return negativeResponse(sid, 0x11);
  if (ecu.lockedUntil > now && sid === 0x27) return negativeResponse(sid, 0x37);

  if (sid === 0x10) {
    const session = serviceKey(payload[0] || 0x01);
    if (!ecu.sessions.includes(session)) return negativeResponse(sid, 0x12);
    ecu.session = session;
    if (session === "0x01") {
      ecu.securityLevel = "locked";
      ecu.downloadActive = false;
    }
    return positiveResponse(sid, [payload[0] || 0x01, 0x00, 0x32, 0x01, 0xf4]);
  }

  if (sid === 0x11) {
    ecu.session = "0x01";
    ecu.securityLevel = "locked";
    ecu.downloadActive = false;
    return positiveResponse(sid, [payload[0] || 0x01]);
  }

  if (sid === 0x14) {
    if (ecu.securityLevel === "locked") return negativeResponse(sid, 0x33);
    ecu.dtcs = [];
    return positiveResponse(sid, []);
  }

  if (sid === 0x19) {
    const encoded = ecu.dtcs.flatMap((dtc) => asciiBytes(dtc.code).slice(0, 5));
    return positiveResponse(sid, [payload[0] || 0x02, ecu.dtcs.length, ...encoded]);
  }

  if (sid === 0x22) {
    const did = hexWord(payload.slice(0, 2));
    if (!ecu.dids.includes(did)) return negativeResponse(sid, 0x31);
    const encoded = encodeDidValue(String(didValue(ecu, did)));
    return { response: [0x62, payload[0], payload[1], ...encoded], status: `Read DID ${did}: ${DID_LIBRARY[did].name}` };
  }

  if (sid === 0x27) {
    const sub = payload[0] || 0x01;
    if (!ecu.securityLevels.length) return negativeResponse(sid, 0x12);
    if (sub % 2 === 1) {
      ecu.seedIssued = true;
      return positiveResponse(sid, [sub, ...ecu.seed]);
    }
    if (!ecu.seedIssued) return negativeResponse(sid, 0x24);
    const submitted = payload.slice(1, 5);
    const valid = submitted.length === ecu.key.length && submitted.every((byte, index) => byte === ecu.key[index]);
    if (!valid) {
      ecu.failedKeys += 1;
      if (ecu.failedKeys >= 3) {
        ecu.lockedUntil = now + 15000;
        addAlert("Security Access lockout", `${ecu.name} entered delay after invalid keys`, "critical");
        return negativeResponse(sid, 0x36);
      }
      return negativeResponse(sid, 0x35);
    }
    ecu.securityLevel = "0x01";
    ecu.seedIssued = false;
    ecu.failedKeys = 0;
    return positiveResponse(sid, [sub]);
  }

  if (sid === 0x28) {
    if (ecu.session === "0x01") return negativeResponse(sid, 0x22);
    return positiveResponse(sid, [payload[0] || 0x00, payload[1] || 0x01]);
  }

  if (sid === 0x2e) {
    const did = hexWord(payload.slice(0, 2));
    if (ecu.session !== "0x03" || ecu.securityLevel === "locked") return negativeResponse(sid, 0x33);
    if (!ecu.dids.includes(did) || !DID_LIBRARY[did]?.critical) return negativeResponse(sid, 0x31);
    return positiveResponse(sid, payload.slice(0, 2));
  }

  if (sid === 0x31) {
    const routine = hexWord(payload.slice(1, 3));
    if (ecu.session === "0x01" || ecu.securityLevel === "locked") return negativeResponse(sid, 0x33);
    if (!ecu.dangerousRoutines.includes(routine)) return negativeResponse(sid, 0x31);
    return positiveResponse(sid, [payload[0] || 0x01, ...payload.slice(1, 3), 0x00]);
  }

  if (sid === 0x34) {
    if (ecu.session !== "0x02" || ecu.securityLevel === "locked") return negativeResponse(sid, 0x33);
    ecu.downloadActive = true;
    return positiveResponse(sid, [0x20, 0x00, 0x80]);
  }

  if (sid === 0x36) {
    if (!ecu.downloadActive) return negativeResponse(sid, 0x24);
    return positiveResponse(sid, [payload[0] || 0x01]);
  }

  if (sid === 0x37) {
    if (!ecu.downloadActive) return negativeResponse(sid, 0x24);
    ecu.downloadActive = false;
    return positiveResponse(sid, [0x00]);
  }

  if (sid === 0x3e) {
    ecu.testerPresent += 1;
    return positiveResponse(sid, [payload[0] || 0x00]);
  }

  return negativeResponse(sid, 0x10);
}

function simulateUdsExchange(ecuKey, sid, payload, shouldLog = true) {
  const ecu = ecuRuntime[ecuKey];
  const request = padFrame([sid, ...payload]);
  pushFrame({ id: ecu.rx, source: "tester", signal: `${serviceKey(sid)} ${SERVICES[sid] || "UDS request"}`, data: request });
  addUdsEvent(ecuKey, "request", sid, payload.map(hexByte).join(" "));

  const result = processUdsRequest(ecuKey, sid, payload);
  const responseFrames = emitIsoTpIfNeeded(ecuKey, result.response, sid);
  responseFrames.forEach((data) => {
    pushFrame({ id: ecu.tx, source: ecu.name.toLowerCase().replace(/\s+/g, "-"), signal: decodeCanFrame({ id: ecu.tx, data }), data });
  });

  const responseSid = result.response[0] === 0x7f ? result.response[1] : sid;
  addUdsEvent(ecuKey, "response", responseSid, result.status, result.response[0] === 0x7f ? "warn" : "info");
  if (result.response[0] === 0x7f) {
    addAlert("UDS negative response", `${ecu.name}: ${result.status}`, result.severity || "warn");
  }
  if (shouldLog) {
    logUds(`> ${ecu.name} ${serviceKey(sid)} ${SERVICES[sid] || "UDS"} ${payload.map(hexByte).join(" ")}
< ${result.status}: ${result.response.map(hexByte).join(" ")}
  decoded: ${decodeResponse(result.response)}`);
  }
}

function emitIsoTpIfNeeded(ecuKey, response, sid) {
  const ecu = ecuRuntime[ecuKey];
  if (response.length <= 8) return [padFrame(response)];
  const total = response.length;
  const firstFrame = [0x10 | ((total >> 8) & 0x0f), total & 0xff, ...response.slice(0, 6)];
  const flowControl = [0x30, 0x00, 0x00, 0, 0, 0, 0, 0];
  const frames = [padFrame(firstFrame)];
  pushFrame({ id: ecu.rx, source: "tester", signal: "ISO-TP flow-control", data: flowControl });
  let index = 6;
  let sequence = 1;
  while (index < response.length) {
    frames.push(padFrame([0x20 | (sequence & 0x0f), ...response.slice(index, index + 7)]));
    index += 7;
    sequence += 1;
  }
  const decoded = reconstructIsoTp(frames);
  state.isotpMessages.unshift({ time: nowStamp(), ecu: ecu.name, sid: serviceKey(sid), length: total, payload: decoded.map(hexByte).join(" ") });
  state.isotpMessages = state.isotpMessages.slice(0, 20);
  logIsoTp(`${ecu.name} ${serviceKey(sid)} ISO-TP ${total} bytes\n${decoded.map(hexByte).join(" ")}\nASCII: ${bytesToAscii(decoded) || "binary payload"}`);
  return frames;
}

function reconstructIsoTp(frames) {
  if (!frames.length) return [];
  const first = frames[0];
  const type = first[0] >> 4;
  if (type === 0) return first.slice(1, 1 + (first[0] & 0x0f));
  if (type !== 1) return [];
  const total = ((first[0] & 0x0f) << 8) | first[1];
  const payload = first.slice(2);
  frames.slice(1).forEach((frame) => {
    if ((frame[0] >> 4) === 2) payload.push(...frame.slice(1));
  });
  return payload.slice(0, total);
}

function decodeResponse(bytes) {
  if (bytes[0] === 0x7f) return `${serviceKey(bytes[1])} rejected with ${NRC[bytes[2]] || serviceKey(bytes[2])}`;
  if (bytes[0] === 0x62) {
    const did = hexWord(bytes.slice(1, 3));
    return `${DID_LIBRARY[did]?.name || did}: ${bytesToAscii(bytes.slice(3)) || bytes.slice(3).map(hexByte).join(" ")}`;
  }
  if (bytes[0] === 0x59) return `DTC count/data: ${bytes.slice(1).map(hexByte).join(" ")}`;
  return `${SERVICES[bytes[0] - 0x40] || "UDS response"} ${bytes.slice(1).map(hexByte).join(" ")}`;
}

function sendUdsRequest() {
  const ecuKey = els.targetEcu.value;
  const sid = parseInt(els.udsService.value, 16);
  let payload = parseHexInput(els.udsPayload.value);
  if (sid === 0x27 && payload[0] && payload[0] % 2 === 0 && payload.length === 1) {
    payload = [payload[0], ...parseHexInput(els.securityKey.value)];
  }
  state.selectedEcu = ecuKey;
  simulateUdsExchange(ecuKey, sid, payload, true);
  renderAll();
}

function connectBackend() {
  if (state.eventSource) state.eventSource.close();
  state.backendStatus = "Connecting to /events";
  renderMetrics();
  const stream = new EventSource("/events");
  state.eventSource = stream;
  stream.onopen = () => {
    state.backendConnected = true;
    state.backendStatus = "Live backend connected";
    state.running = false;
    els.toggleCapture.textContent = "Resume Capture";
    logUds("Live backend connected. Dashboard is receiving real-time CAN/UDS frames from the Python data bridge.");
    renderAll();
  };
  stream.onmessage = (event) => {
    const message = JSON.parse(event.data);
    if (message.type === "frame") pushBackendFrame(message.frame);
    if (message.type === "status") state.backendStatus = message.message;
    if (message.type === "uds") addUdsEvent(message.ecu || "gateway", message.direction || "observe", parseInt(message.service, 16), message.detail || "backend event", message.severity || "info");
    renderAll();
  };
  stream.onerror = () => {
    state.backendConnected = false;
    state.backendStatus = "Backend disconnected";
    if (state.eventSource) state.eventSource.close();
    state.eventSource = null;
    renderAll();
  };
}

function disconnectBackend() {
  if (state.eventSource) state.eventSource.close();
  state.eventSource = null;
  state.backendConnected = false;
  state.backendStatus = "Frontend simulator";
  logUds("Live backend disconnected. Frontend simulator is available.");
  renderAll();
}

function requestBackendAttack(type) {
  return fetch(`/api/attack?type=${encodeURIComponent(type)}`, { method: "POST" })
    .then((response) => response.ok)
    .catch(() => false);
}

function triggerAttack(type) {
  state.attackState = type.toUpperCase();
  els.attackState.textContent = state.attackState;
  if (state.backendConnected) {
    requestBackendAttack(type);
    setTimeout(() => {
      state.attackState = "Idle";
      els.attackState.textContent = "Idle";
    }, 2400);
    return;
  }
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
    for (let i = 0; i < 4; i += 1) simulateUdsExchange("gateway", 0x27, [0x01], false);
    simulateUdsExchange("gateway", 0x10, [0x03], false);
    simulateUdsExchange("gateway", 0x2e, [0xf1, 0x80, 0x99, 0x99], false);
    simulateUdsExchange("gateway", 0x31, [0x01, 0xff, 0x00], false);
    simulateUdsExchange("gateway", 0x34, [0x00, 0x44, 0x00, 0x10], false);
    simulateUdsExchange("gateway", 0x14, [0xff, 0xff, 0xff], false);
  }
  setTimeout(() => {
    state.attackState = "Idle";
    els.attackState.textContent = "Idle";
  }, 2400);
  renderAll();
}

function runIsoTpDemo() {
  simulateUdsExchange(state.selectedEcu, 0x22, [0xf1, 0x90], true);
  renderAll();
}

function logUds(line) {
  els.udsConsole.textContent = `${line}\n\n${els.udsConsole.textContent}`.slice(0, 5000);
}

function logIsoTp(line) {
  els.isotpConsole.textContent = `${line}\n\n${els.isotpConsole.textContent}`.slice(0, 3000);
}

function runScan() {
  const findings = [];
  Object.values(ecuRuntime).forEach((ecu) => {
    const dangerous = ecu.exposed.filter((service) => ["0x2E", "0x31", "0x34", "0x36", "0x37", "0x14"].includes(service));
    if (ecu.exposed.includes("0x27")) findings.push({ title: `${ecu.name}: Security Access exposed`, detail: `${ecu.rx} supports seed/key; failed-key lockout is ${ecu.failedKeys}/3`, severity: "warn" });
    if (dangerous.length) findings.push({ title: `${ecu.name}: dangerous UDS services`, detail: dangerous.join(", "), severity: dangerous.includes("0x34") ? "critical" : "warn" });
    if (ecu.session !== "0x01") findings.push({ title: `${ecu.name}: non-default diagnostic session`, detail: `Current session ${ecu.session}`, severity: "warn" });
    if (ecu.securityLevel !== "locked") findings.push({ title: `${ecu.name}: unlocked security level`, detail: `Security level ${ecu.securityLevel}`, severity: "critical" });
    if (ecu.dtcs.length === 0) findings.push({ title: `${ecu.name}: DTC store cleared`, detail: "Diagnostic evidence may have been erased", severity: "critical" });
  });
  const criticalAlerts = state.alerts.filter((alert) => alert.severity === "critical").length;
  if (criticalAlerts) findings.push({ title: "Observed critical CAN/UDS behavior", detail: `${criticalAlerts} critical alert events in current capture`, severity: "critical" });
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
      const haystack = `${frame.id} ${frame.source} ${frame.signal} ${frame.decoded} ${frame.data.map(hexByte).join(" ")}`.toLowerCase();
      return !search || haystack.includes(search);
    })
    .slice(0, 140)
    .map((frame) => `
      <tr>
        <td>${frame.time}</td>
        <td class="mono">0x${frame.id}</td>
        <td>${frame.dlc}</td>
        <td class="mono">${frame.data.map(hexByte).join(" ")}</td>
        <td>${frame.source}</td>
        <td>${frame.decoded || frame.signal}</td>
        <td><span class="tag ${frame.severity}">${frame.severity}</span></td>
      </tr>
    `)
    .join("");
  els.canTable.innerHTML = rows || `<tr><td colspan="7">No frames match the current filter.</td></tr>`;
}

function renderDetectors() {
  const alerts = state.alerts.slice(0, 6);
  els.detectorList.innerHTML = alerts.length
    ? alerts.map((alert) => `<div class="finding ${alert.severity}"><strong>${alert.title}</strong><span>${alert.detail}</span></div>`).join("")
    : `<div class="finding"><strong>No active findings</strong><span>Monitoring frequency, replay, spoofing, UDS escalation, Security Access, DTC clearing, and firmware-download services.</span></div>`;
}

function renderScanResults() {
  els.scanResults.innerHTML = state.scanFindings.length
    ? state.scanFindings.map((finding) => `<div class="finding ${finding.severity}"><strong>${finding.title}</strong><span>${finding.detail}</span></div>`).join("")
    : `<div class="finding"><strong>No scan run yet</strong><span>Scanner checks ECU services, sessions, security access, DTC state, and observed attack evidence.</span></div>`;
}

function renderUdsIntel() {
  const selected = ecuRuntime[state.selectedEcu];
  els.ecuStateGrid.innerHTML = Object.entries(ecuRuntime).map(([key, ecu]) => `
    <div class="state-card ${key === state.selectedEcu ? "selected" : ""}">
      <strong>${ecu.name}</strong>
      <span>Session ${ecu.session}</span>
      <span>Security ${ecu.securityLevel}</span>
      <span>DTCs ${ecu.dtcs.length}</span>
    </div>
  `).join("");

  els.didList.innerHTML = selected.dids.map((did) => `
    <div class="mini-row">
      <strong>${did}</strong>
      <span>${DID_LIBRARY[did].name}</span>
      <code>${didValue(selected, did)}</code>
    </div>
  `).join("");

  els.dtcList.innerHTML = selected.dtcs.length
    ? selected.dtcs.map((dtc) => `<div class="mini-row"><strong>${dtc.code}</strong><span>${dtc.description}</span><code>${dtc.status}</code></div>`).join("")
    : `<div class="mini-row"><strong>No DTCs</strong><span>Diagnostic memory is clear</span><code>cleared</code></div>`;
}

function riskScore() {
  const critical = state.alerts.filter((alert) => alert.severity === "critical").length;
  const warn = state.alerts.filter((alert) => alert.severity === "warn").length;
  const scanCritical = state.scanFindings.filter((finding) => finding.severity === "critical").length;
  const unlocked = Object.values(ecuRuntime).filter((ecu) => ecu.securityLevel !== "locked").length;
  return Math.min(100, critical * 14 + warn * 6 + scanCritical * 11 + unlocked * 18 + Math.round(state.busLoad / 4));
}

function buildReport() {
  const top = state.alerts[0] || state.scanFindings[0];
  const serviceCounts = state.udsEvents.reduce((acc, event) => {
    acc[event.service] = (acc[event.service] || 0) + 1;
    return acc;
  }, {});
  const reportLines = [
    "Automotive Cybersecurity Toolkit Report",
    `Generated: ${new Date().toLocaleString()}`,
    "",
    `Frames captured: ${state.frames.length}`,
    `Estimated bus load: ${state.busLoad}%`,
    `Risk score: ${riskScore()}/100`,
    "",
    "ECU diagnostic state:",
    ...Object.values(ecuRuntime).map((ecu) => `- ${ecu.name}: session ${ecu.session}, security ${ecu.securityLevel}, DTCs ${ecu.dtcs.length}, download ${ecu.downloadActive ? "active" : "inactive"}`),
    "",
    "UDS services observed:",
    ...(Object.entries(serviceCounts).map(([service, count]) => `- ${service}: ${count}`)),
    ...(Object.keys(serviceCounts).length ? [] : ["- No UDS traffic observed yet."]),
    "",
    "Top findings:",
    ...(state.alerts.slice(0, 8).map((alert, index) => `${index + 1}. [${alert.severity.toUpperCase()}] ${alert.title} - ${alert.detail}`)),
    ...(state.alerts.length ? [] : ["1. No attack signatures observed yet."]),
    "",
    "Scanner findings:",
    ...(state.scanFindings.map((finding, index) => `${index + 1}. [${finding.severity.toUpperCase()}] ${finding.title} - ${finding.detail}`)),
    ...(state.scanFindings.length ? [] : ["1. Scan has not been run."]),
    "",
    "Recent UDS events:",
    ...state.udsEvents.slice(0, 10).map((event) => `${event.time} ${event.ecu} ${event.direction} ${event.service} ${event.name} - ${event.detail}`),
    "",
    "Recent CAN evidence:",
    ...state.frames.slice(0, 10).map((frame) => `${frame.time} 0x${frame.id} ${frame.data.map(hexByte).join(" ")} ${frame.source}/${frame.decoded || frame.signal} ${frame.severity}`),
    "",
    "Recommended mitigations:",
    "- Gate dangerous UDS services by session, security level, and physical/secure diagnostics policy.",
    "- Rate-limit Security Access and enforce delay timers after failed keys.",
    "- Alert on DTC clearing, firmware download services, and persistent Tester Present traffic.",
    "- Keep gateway filtering rules for functional addressing and unauthorized tester IDs."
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
  state.frames.slice(0, 120).reverse().forEach((frame, index) => {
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

function selectedEcuState() {
  const ecu = ecuRuntime[state.selectedEcu];
  const name = ecu.session === "0x01" ? "Default" : ecu.session === "0x02" ? "Programming" : "Extended";
  return { ecu, name };
}

function renderMetrics() {
  const { ecu, name } = selectedEcuState();
  els.framesCaptured.textContent = state.frames.length;
  els.framesRate.textContent = `${state.fps} fps`;
  els.busLoad.textContent = `${state.busLoad}%`;
  els.busLoadMini.textContent = `Bus load ${state.busLoad}%`;
  els.alertCount.textContent = state.alerts.length;
  els.latestAlert.textContent = state.alerts[0] ? state.alerts[0].title : "No active findings";
  els.ecuState.textContent = `${name}`;
  els.ecuSession.textContent = `${ecu.name} ${ecu.session} / ${ecu.securityLevel}`;
  els.connectionState.textContent = state.backendConnected ? "Live CAN backend" : `${ecu.name} simulator`;
  els.backendState.textContent = state.backendStatus;
}

function renderAll() {
  renderMetrics();
  renderCanTable();
  renderDetectors();
  renderScanResults();
  renderUdsIntel();
  updateReport();
  drawTraffic();
}

function simulationTick() {
  if (state.running && !state.backendConnected) generateNormalFrames();
  renderAll();
}

function metricsTick() {
  const current = state.frames.length;
  state.fps = Math.max(0, current - state.lastFrameCount);
  state.lastFrameCount = current;
  const recentAlerts = state.alerts.filter((alert) => Date.now() - alert.created < 5000).length;
  state.busLoad = Math.max(4, Math.min(100, Math.round(state.fps * 6 + recentAlerts * 9)));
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

function clearState() {
  state.frames = [];
  state.alerts = [];
  state.scanFindings = [];
  state.udsEvents = [];
  state.isotpMessages = [];
  state.idWindow.clear();
  state.replayWindow.clear();
  state.spoofClaims.clear();
  state.serviceWindow.clear();
  Object.keys(ecuRuntime).forEach((key) => {
    ecuRuntime[key].session = "0x01";
    ecuRuntime[key].securityLevel = "locked";
    ecuRuntime[key].seedIssued = false;
    ecuRuntime[key].failedKeys = 0;
    ecuRuntime[key].lockedUntil = 0;
    ecuRuntime[key].downloadActive = false;
    ecuRuntime[key].testerPresent = 0;
    ecuRuntime[key].dtcs = structuredClone(DTC_LIBRARY[key] || []);
  });
  renderAll();
}

function bindEvents() {
  els.connectBackend.addEventListener("click", connectBackend);
  els.disconnectBackend.addEventListener("click", disconnectBackend);
  els.toggleCapture.addEventListener("click", () => {
    state.running = !state.running;
    els.toggleCapture.textContent = state.running ? "Pause Capture" : "Resume Capture";
  });
  els.clearLog.addEventListener("click", clearState);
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
  els.runIsoTpDemo.addEventListener("click", runIsoTpDemo);
  els.sendUds.addEventListener("click", sendUdsRequest);
  els.targetEcu.addEventListener("change", () => {
    state.selectedEcu = els.targetEcu.value;
    renderAll();
  });
  els.udsService.addEventListener("change", () => {
    const sid = parseInt(els.udsService.value, 16);
    const defaults = {
      0x10: "03",
      0x11: "01",
      0x14: "FF FF FF",
      0x19: "02 FF",
      0x22: "F1 90",
      0x27: "01",
      0x28: "03 01",
      0x2e: "F1 80 41 43 54",
      0x31: "01 FF 00",
      0x34: "00 44 00 10",
      0x36: "01 AA BB CC DD",
      0x37: "00",
      0x3e: "00"
    };
    els.udsPayload.value = defaults[sid] || "";
  });
  els.canFilter.addEventListener("input", renderCanTable);
  els.severityFilter.addEventListener("change", renderCanTable);
  document.querySelectorAll("[data-attack]").forEach((button) => button.addEventListener("click", () => triggerAttack(button.dataset.attack)));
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
  logUds("Simulated UDS bus online. Use 0x27 seed request, then submit the ECU-specific key to unlock protected services.");
  logIsoTp("ISO-TP decoder ready. Long UDS responses are split into First Frame, Flow Control, and Consecutive Frames.");
  for (let i = 0; i < 18; i += 1) generateNormalFrames();
  state.chartPoints = [18, 22, 19, 25, 21, 28, 26, 30];
  renderAll();
  setInterval(simulationTick, 850);
  setInterval(metricsTick, 1000);
}

boot();
