// Excalidraw skeleton diagrams for CHA-BAGAN OPS AI Part II.
// Palette matches Part I figures: blue, lavender, cream, mint; rose only for failures.
const C = { blue: "#dbe7f3", lav: "#e6e0f0", cream: "#fdf0d5", mint: "#dcf0e2", rose: "#f9d9d9", white: "#ffffff" };
const FS = 26;
let uid = 0;
const id = (p) => `${p}-${++uid}`;

function box(x, y, w, h, text, bg, opts = {}) {
  return {
    type: "rectangle", id: opts.id || id("box"), x, y, width: w, height: h,
    backgroundColor: bg, fillStyle: "solid", strokeWidth: 1, roughness: 1,
    strokeStyle: opts.dashed ? "dashed" : "solid",
    label: { text, fontSize: opts.fs || FS, fontFamily: 1 },
  };
}
function text(x, y, t, fs = 22, align = "left") {
  return { type: "text", x, y, text: t, fontSize: fs, fontFamily: 1, textAlign: align };
}
// orthogonal arrow through absolute points
function arrow(pts, opts = {}) {
  const [x0, y0] = pts[0];
  return {
    type: "arrow", x: x0, y: y0,
    points: pts.map(([x, y]) => [x - x0, y - y0]),
    strokeWidth: 1, roughness: 1, strokeStyle: opts.dashed ? "dashed" : "solid",
    strokeColor: opts.color || "#1e1e1e",
    endArrowhead: opts.noHead ? null : "arrow", startArrowhead: opts.both ? "arrow" : null,
  };
}
function line(pts) { const a = arrow(pts, { noHead: true }); a.type = "line"; return a; }

// ---- small pictograms (editable primitives) ----
function dbIcon(x, y) { // stacked disks = database
  return [0, 12, 24].map((d) => ({ type: "ellipse", x, y: y + d, width: 34, height: 14, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1, roughness: 1 }));
}
function personIcon(x, y) {
  return [
    { type: "ellipse", x: x + 9, y, width: 16, height: 16, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1, roughness: 1 },
    { type: "ellipse", x, y: y + 18, width: 34, height: 22, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1, roughness: 1 },
  ];
}
function docIcon(x, y) {
  return [
    { type: "rectangle", x, y, width: 26, height: 34, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1, roughness: 1 },
    line([[x + 5, y + 10], [x + 21, y + 10]]), line([[x + 5, y + 17], [x + 21, y + 17]]), line([[x + 5, y + 24], [x + 16, y + 24]]),
  ];
}
function filterIcon(x, y) { // funnel = processor / filter
  return [line([[x, y], [x + 34, y], [x + 21, y + 16], [x + 21, y + 32], [x + 13, y + 28], [x + 13, y + 16], [x, y]])];
}
function gitIcon(x, y) { // commit graph
  return [
    { type: "ellipse", x, y: y + 22, width: 12, height: 12, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1 },
    { type: "ellipse", x: x + 22, y, width: 12, height: 12, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1 },
    { type: "ellipse", x: x + 22, y: y + 22, width: 12, height: 12, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1 },
    line([[x + 12, y + 28], [x + 22, y + 28]]), line([[x + 28, y + 12], [x + 28, y + 22]]),
  ];
}
function modelIcon(x, y) { // small network = model
  const n = (dx, dy) => ({ type: "ellipse", x: x + dx, y: y + dy, width: 10, height: 10, backgroundColor: C.white, fillStyle: "solid", strokeWidth: 1 });
  return [n(0, 0), n(0, 24), n(24, 12), line([[x + 10, y + 5], [x + 24, y + 17]]), line([[x + 10, y + 29], [x + 24, y + 17]])];
}
function shieldIcon(x, y) {
  return [line([[x, y + 4], [x + 15, y], [x + 30, y + 4], [x + 28, y + 22], [x + 15, y + 34], [x + 2, y + 22], [x, y + 4]])];
}

// ===================== Figure 8: Collect and Correlate =====================
function fig8() {
  uid = 0; const E = [];
  E.push(box(40, 175, 300, 210, "Stand-in services\n+ Envoy sidecars\n(load generator)", C.blue));
  E.push(...personIcon(56, 185));
  E.push(box(470, 150, 380, 260, "OTel Collector\n\nmemory_limiter · batch\nresource · transform\n(semconv normalise)\ntail_sampling (keep errors)", C.lav, { fs: 24 }));
  E.push(...filterIcon(490, 165));
  E.push(arrow([[340, 280], [470, 280]]));
  // backends
  const be = [["Metrics backend\nPrometheus / Mimir", C.blue, 60], ["Logs backend\nLoki / OpenSearch", C.cream, 215], ["Traces backend\nTempo / Jaeger", C.mint, 370]];
  be.forEach(([t, c, y]) => { E.push(box(980, y, 330, 120, t, c, { fs: 24 })); E.push(...dbIcon(995, y + 12)); E.push(arrow([[850, 280], [915, 280], [915, y + 60], [980, y + 60]])); });
  // ports + core
  E.push(box(1440, 120, 230, 320, "Query ports\n\nPromQL\nLogQL\nTraceQL", C.white, { fs: 24 }));
  be.forEach(([, , y]) => E.push(arrow([[1310, y + 60], [1440, y + 60]])));
  E.push(box(1780, 150, 330, 260, "Domain core\nCorrelate\n\njoin by trace_id,\nx-request-id,\nexemplars, labels", C.mint, { fs: 24 }));
  E.push(arrow([[1670, 280], [1780, 280]]));
  // change events
  E.push(box(1720, 510, 450, 150, "Change events: Git · GitOps sync\nK8s audit log · feature flags", C.cream, { fs: 24 }));
  E.push(...gitIcon(1735, 518));
  E.push(arrow([[1945, 510], [1945, 410]]));
  // injected faults (rose)
  E.push(box(380, 520, 560, 120, "Injected: broken traceparent, split tail sampler,\ndropped exemplars, 90 s Collector outage", C.rose, { fs: 22, dashed: true }));
  E.push(arrow([[660, 520], [660, 410]], { dashed: true, color: "#c0392b" }));
  E.push(text(1100, 560, "join failure = reported gap,\nnot absence of a problem", 22));
  E.push(arrow([[1440, 590], [1700, 590], [1700, 420]], { dashed: true }));
  return E;
}

// ===================== Figure 9: Hexagonal architecture =====================
function fig9() {
  uid = 0; const E = [];
  // driving side
  E.push(box(30, 150, 250, 140, "Operator UI", C.blue)); E.push(...personIcon(42, 156));
  E.push(box(30, 330, 250, 140, "REST / RPC API", C.blue)); E.push(...docIcon(42, 338));
  E.push(box(370, 230, 210, 160, "Incident\nCommand\nport", C.white, { fs: 24 }));
  E.push(arrow([[280, 225], [325, 225], [325, 300], [370, 300]]));
  E.push(arrow([[280, 395], [325, 395], [325, 320], [370, 320]]));
  // core
  E.push(box(690, 70, 560, 480, "DOMAIN CORE\n(no framework imports)\n\nSLO arithmetic · exclusions\nattribution · safety chain\nlifecycle State · event store\nSaga orchestrator", C.mint, { fs: 26 }));
  E.push(...shieldIcon(710, 85));
  E.push(arrow([[580, 310], [690, 310]]));
  // driven ports and adapters
  const ports = [
    ["Metrics / Log / Trace Query", "fixture | Prometheus · Loki · Tempo"],
    ["ChangeEvent", "Git | GitOps | K8s audit | flagd"],
    ["Remediation", "simulated cluster | Git pull request"],
    ["Reasoning", "LLM | deterministic rules"],
    ["AuditStore · Clock · Notify", "SQLite/Postgres | test clock | in-app"],
  ];
  ports.forEach(([p, a], i) => {
    const y = 40 + i * 110;
    E.push(box(1370, y, 300, 86, p, C.white, { fs: 22 }));
    E.push(arrow([[1250, y + 43], [1370, y + 43]]));
    E.push(box(1760, y, 420, 86, a, i === 3 ? C.lav : C.cream, { fs: 22 }));
    E.push(arrow([[1670, y + 43], [1760, y + 43]]));
  });
  E.push(...modelIcon(1772, 40 + 3 * 110 + 6));
  E.push(text(1370, 600, "driven ports (owned by core)", 22));
  E.push(text(1760, 600, "adapters: swap one live, config only", 22));
  E.push(text(30, 600, "architecture test fails the build if the core imports an adapter", 22));
  return E;
}

// ===================== Figure 10: Safety chain + GitOps Saga =====================
function fig10() {
  uid = 0; const E = [];
  const guards = ["human\nrecency", "emergency\nrecord", "self-heal\nowner", "sync\nwindow", "idempotency", "blast\nradius", "approval"];
  guards.forEach((g, i) => {
    const x = 40 + i * 290;
    E.push(box(x, 40, 230, 110, g, C.lav, { fs: 24 }));
    if (i < guards.length - 1) E.push(arrow([[x + 230, 95], [x + 290, 95]]));
  });
  E.push(...shieldIcon(52, 50));
  E.push(text(420, 160, "Chain of Responsibility: each guard approves, refuses (naming itself) or passes on", 22));
  // refused branch
  E.push(box(40, 230, 330, 100, "refused → ESCALATED\nreason + guard recorded", C.rose, { fs: 22 }));
  E.push(arrow([[155, 150], [155, 230]], { dashed: true, color: "#c0392b" }));
  // saga
  const steps = [["revert PR\n+ evidence", C.cream], ["approval\n+ CI", C.cream], ["controller\nsync confirmed", C.blue], ["cause removed?\nsymptom resolved?", C.mint], ["RESOLVED\n(human closes)", C.mint]];
  steps.forEach(([s, c], i) => {
    const x = 470 + i * 340;
    E.push(box(x, 250, 280, 110, s, c, { fs: 24 }));
    if (i < steps.length - 1) E.push(arrow([[x + 280, 305], [x + 340, 305]]));
  });
  E.push(...gitIcon(482, 262));
  E.push(arrow([[1925, 150], [1925, 200], [610, 200], [610, 250]]));
  // compensations
  E.push(box(470, 430, 960, 90, "compensate in reverse: close PR · re-apply previous revision · re-enable auto-sync", C.rose, { fs: 22, dashed: true }));
  E.push(arrow([[1290, 360], [1290, 430]], { dashed: true, color: "#c0392b" }));
  E.push(box(1500, 430, 640, 90, "cause removed, symptom persists → metastable\nretry storm → held load-shedding step", C.rose, { fs: 22, dashed: true }));
  E.push(arrow([[1630, 360], [1630, 430]], { dashed: true, color: "#c0392b" }));
  return E;
}

window.DIAGRAMS = { fig8, fig9, fig10 };

// ===================== Figure 11: Bounded agent, HITL and guardrails =====================
function fig11() {
  uid = 0; const E = [];
  E.push(box(30, 60, 300, 150, "Untrusted inputs\nlogs, commit messages,\nPR text, span attributes", C.blue, { fs: 22 }));
  E.push(...docIcon(42, 70));
  E.push(box(30, 290, 300, 150, "Input guardrail\ndata, never instructions;\ninjection flagged", C.cream, { fs: 22 }));
  E.push(...shieldIcon(42, 300));
  E.push(arrow([[180, 210], [180, 290]]));
  // agent loop (2x2)
  E.push(box(430, 40, 190, 90, "Observe", C.lav)); E.push(box(700, 40, 190, 90, "Plan", C.lav));
  E.push(box(700, 210, 190, 90, "Act\n(tool call)", C.lav)); E.push(box(430, 210, 190, 90, "Reflect", C.lav));
  E.push(arrow([[620, 85], [700, 85]])); E.push(arrow([[795, 130], [795, 210]]));
  E.push(arrow([[700, 255], [620, 255]])); E.push(arrow([[525, 210], [525, 130]]));
  E.push(...modelIcon(388, 322));
  E.push(text(432, 320, "agent loop: one model or several roles\n(triage · attribution · planner · critic)", 20));
  E.push(arrow([[330, 365], [380, 365], [380, 85], [430, 85]]));
  // guardrails after Act
  E.push(box(980, 40, 420, 120, "Tool guardrail\nallowlist · schema · least privilege\ndry-run · idempotency key", C.cream, { fs: 20 }));
  E.push(box(980, 200, 420, 110, "Output guardrail\nJSON schema · evidence IDs exist\nno invented probability", C.cream, { fs: 20 }));
  E.push(box(980, 350, 420, 110, "Budget guardrail\nsteps · tool calls · tokens · time\nloop detection → escalate", C.cream, { fs: 20 }));
  E.push(arrow([[890, 255], [935, 255], [935, 100], [980, 100]]));
  E.push(arrow([[935, 255], [980, 255]]));
  E.push(arrow([[935, 255], [935, 405], [980, 405]]));
  // policy + human + execute
  E.push(box(1480, 40, 300, 120, "Policy: safety chain\n(Figure 10)\nmodel cannot override", C.cream, { fs: 20 }));
  E.push(...shieldIcon(1492, 50));
  E.push(arrow([[1400, 100], [1480, 100]]));
  E.push(box(1480, 220, 300, 160, "Human checkpoint\napprove · edit · reject\ntake over · close", C.mint, { fs: 22 }));
  E.push(...personIcon(1492, 228));
  E.push(arrow([[1630, 160], [1630, 220]]));
  E.push(box(1870, 220, 330, 160, "Executor\n+ audit trail\n+ agent trajectory", C.mint, { fs: 22 }));
  E.push(...dbIcon(1882, 230));
  E.push(arrow([[1780, 300], [1870, 300]]));
  E.push(box(1870, 40, 330, 120, "Autonomy L0–L3\nkill switch → L0", C.white, { fs: 22 }));
  E.push(arrow([[2035, 160], [2035, 190], [1760, 190], [1760, 220]], { dashed: true }));
  E.push(box(1480, 450, 720, 80, "budget breach or approval timeout → escalate; never auto-approve", C.rose, { fs: 20, dashed: true }));
  E.push(arrow([[1630, 380], [1630, 450]], { dashed: true, color: "#c0392b" }));
  E.push(arrow([[1400, 405], [1440, 405], [1440, 490], [1480, 490]], { dashed: true, color: "#c0392b" }));
  return E;
}
window.DIAGRAMS.fig11 = fig11;

// ===================== Five stages: Observe → Attribute → Decide → Remediate → Verify =====================
function stages() {
  uid = 0; const E = [];
  const st = [
    ["Observe", "is the SLO really\nburning?", C.blue],
    ["Attribute", "which object, field\nand commit?", C.lav],
    ["Decide", "what is safe,\nwho owns it?", C.cream],
    ["Remediate", "act once,\nidempotently", C.lav],
    ["Verify", "did the indicator\nrecover?", C.mint],
  ];
  const X = (i) => 40 + i * 420, W = 330, Y = 60, H = 200;
  st.forEach(([t, sub, c], i) => {
    E.push(box(X(i), Y, W, H, t + "\n\n" + sub, c, { fs: 26 }));
    if (i < st.length - 1) E.push(arrow([[X(i) + W, Y + H / 2], [X(i + 1), Y + H / 2]]));
  });
  E.push(...dbIcon(X(0) + 14, Y + 12));
  E.push(...filterIcon(X(1) + 14, Y + 14));
  E.push(...shieldIcon(X(2) + 14, Y + 14));
  E.push(...gitIcon(X(3) + 14, Y + 16));
  E.push(...personIcon(X(4) + 14, Y + 10));
  // early exits
  const exits = [[0, "nothing user-visible\n→ no incident"], [1, "evidence too thin\n→ NEEDS_REVIEW"], [2, "a human or a controller\nowns it → escalate"]];
  exits.forEach(([i, t]) => {
    E.push(box(X(i), 380, W, 110, t, C.white, { fs: 22, dashed: true }));
    E.push(arrow([[X(i) + W / 2, Y + H], [X(i) + W / 2, 380]], { dashed: true }));
  });
  // verify failure loops back to decide
  E.push(box(X(3), 380, W + 420, 110, "not recovered → back to Decide\n(cause removed ≠ symptom resolved)", C.rose, { fs: 22, dashed: true }));
  E.push(arrow([[X(4) + W / 2, Y + H], [X(4) + W / 2, 380]], { dashed: true, color: "#c0392b" }));
  E.push(arrow([[X(3) + 40, 380], [X(3) + 40, 330], [X(2) + W - 40, 330], [X(2) + W - 40, Y + H]], { dashed: true, color: "#c0392b" }));
  E.push(text(X(4) + 40, 20, "closed only by a human", 20));
  return E;
}
window.DIAGRAMS.stages = stages;
