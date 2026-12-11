// Logic ported from ../index.html (single-file constraint prevents sharing the
// code directly, so each block cites its source lines; keep in sync manually).
// Engine calls (permissionCallers / summarizeCapabilities / findClassesBy-
// Superclass) stay in the engine — only the JS-side shaping lives here.

import { createRequire } from "node:module";
const { computeLineOwners } = createRequire(import.meta.url)("../lineowners.js");

// ── index.html:1374,1376 ─────────────────────────────────────────────────────
export const descToJava = d =>
  (d.startsWith("L") && d.endsWith(";")) ? d.slice(1, -1).replace(/\//g, ".") : d;
export const escRe = s => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// ── rename store (index.html:1388-1402, session-local — no localStorage) ─────
export const renameStore = { classes: new Map(), methods: new Map(), fields: new Map() };
let _dottedDisplayToDesc = new Map();

export const renameCount = () =>
  renameStore.classes.size + renameStore.methods.size + renameStore.fields.size;

export function setRenames(obj) {
  renameStore.classes = new Map(Object.entries(obj?.classes || {}));
  renameStore.methods = new Map(Object.entries(obj?.methods || {}));
  renameStore.fields  = new Map(Object.entries(obj?.fields  || {}));
  rebuildRenameMaps();
}
export function clearRenames() { setRenames(null); }

// index.html:1485-1494 (simple-name reverse map omitted — unused server-side)
function rebuildRenameMaps() {
  _dottedDisplayToDesc = new Map();
  for (const desc of renameStore.classes.keys()) {
    _dottedDisplayToDesc.set(displayDotted(desc), desc);
    _dottedDisplayToDesc.set(displaySpelled(desc), desc);
  }
}

// ── display helpers (index.html:1406-1483) ───────────────────────────────────
export function displayClassDesc(desc) {
  if (!renameStore.classes.size || !desc.startsWith("L") || !desc.endsWith(";")) return desc;
  const body = desc.slice(1, -1);
  const slash = body.lastIndexOf("/");
  const prefix = body.slice(0, slash + 1);
  let acc = "";
  const segs = body.slice(slash + 1).split("$").map(s => {
    acc = acc ? acc + "$" + s : s;
    return renameStore.classes.get("L" + prefix + acc + ";") || s;
  });
  return "L" + prefix + segs.join("$") + ";";
}
export function displayDotted(desc) { return descToJava(displayClassDesc(desc)); }
// index.html spelledJava / displaySpelled — the text spells a proven member
// class `a.b.Outer.Inner` (dexllm#127). The engine is passed in here (the web
// reads activeQueryDk()); cached per engine instance.
let _engine = null;
export function setEngine(dk) { _engine = dk; }
const _spelledCache = new WeakMap();
export function spelledJava(desc) {
  const dk = _engine;
  if (!dk || !dk.javaClassName) return descToJava(desc);
  let m = _spelledCache.get(dk);
  if (!m) { m = new Map(); _spelledCache.set(dk, m); }
  let v = m.get(desc);
  if (v === undefined) {
    try { v = dk.javaClassName(desc); } catch (_) { v = descToJava(desc); }
    m.set(desc, v);
  }
  return v;
}
export function displaySpelled(desc) {
  const sp = spelledJava(desc), body = desc.slice(1, -1);
  if (sp.length !== body.length) return displayDotted(desc);    // java.lang drops its package
  const seps = [];
  for (let i = 0; i < body.length; i++) if (body[i] === "/" || body[i] === "$") seps.push(sp[i]);
  return displayClassDesc(desc).slice(1, -1).split(/[\/$]/).map((g, k) => (k ? seps[k - 1] : "") + g).join("");
}
export function displayClassSimple(desc) {
  const rn = renameStore.classes.get(desc);
  if (rn) return rn;
  return displayBare(desc).split("$").pop();
}
export function displayBare(desc) {
  const b = displayClassDesc(desc).slice(1, -1);
  return b.slice(b.lastIndexOf("/") + 1);
}
export function displayMember(cls, kind, name) {
  const m = kind === "f" ? renameStore.fields : renameStore.methods;
  return m.get(cls + "->" + name) || name;
}
// index.html origDottedToDesc
export function origDottedToDesc(dotted) {
  const hit = _dottedDisplayToDesc.get(dotted);
  if (hit) return hit;
  for (let i = dotted.length; (i = Math.max(dotted.lastIndexOf("$", i - 1), dotted.lastIndexOf(".", i - 1))) > 0; ) {
    const pre = _dottedDisplayToDesc.get(dotted.slice(0, i));
    if (pre) return pre.slice(0, -1) + "$" + dotted.slice(i + 1).replace(/\./g, "$") + ";";
  }
  return null;
}
// A dotted class name as the text spells it -> descriptor, checked against
// the engine: a member reads `a.b.Outer.Inner`, so a trailing dot may stand
// for `$`. Renamed names reverse-map first. null when no class matches.

// index.html:1460-1483
export function displayDesc(desc) {
  if (!renameCount()) return desc;
  const a = desc.indexOf("->");
  if (a < 0) return displayClassDesc(desc);
  const cls = desc.slice(0, a);
  let rest = desc.slice(a + 2);
  const p = rest.indexOf("("), c = rest.indexOf(":");
  if (p >= 0 && (c < 0 || p < c)) {
    rest = displayMember(cls, "m", rest.slice(0, p)) + renameDescTypes(rest.slice(p));
  } else if (c >= 0) {
    rest = displayMember(cls, "f", rest.slice(0, c)) + renameDescTypes(rest.slice(c));
  } else {
    rest = displayMember(cls, "m", rest);
  }
  return displayClassDesc(cls) + "->" + rest;
}
function renameDescTypes(s) {
  for (const desc of renameStore.classes.keys()) {
    if (!s.includes(desc)) continue;
    s = s.split(desc).join(displayClassDesc(desc));
  }
  return s;
}

// ── applyRenames (index.html applyRenames + _renameSubs) ────────────────────
// Tier order and string-literal preservation are invariants shared with the
// web viewer; see the source block comment there for the full rationale.
// Since dexllm v0.33 the text holds member classes rendered inside it and
// inlined anonymous classes, so member tiers run per run of lines with one
// owner (computeLineOwners, shared with the web's worker from ../lineowners.js).
const _STR_SEG_RE = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/g;
function _memberRenameMaps(cls) {
  const mMap = new Map(), fMap = new Map();
  for (const [k, v] of renameStore.methods) {
    if (k.startsWith(cls + "->")) mMap.set(k.slice(cls.length + 2), v);
  }
  for (const [k, v] of renameStore.fields) {
    if (k.startsWith(cls + "->")) fMap.set(k.slice(cls.length + 2), v);
  }
  return { mMap, fMap };
}
// The substitution tiers for lines owned by `own` in the text of `cls`.
// `owners`: every class owning a line of that text; `members`: those that are
// member classes (their header and constructor carry the simple name).
function _renameSubs(own, cls, owners, members) {
  const subs = [];
  const push = (re, map) => subs.push([re, (m, g) => map.get(g)]);
  const fqnAlt = (c) => [...new Set([descToJava(c), spelledJava(c)])].map(escRe).join("|");

  // member tiers (own class only). A bare `this.` — never the `this` of
  // `Outer.this.`, which reaches the enclosing class's member (M3/F3).
  const { mMap, fMap } = _memberRenameMaps(own);
  if (mMap.size) {
    const alt = "(" + [...mMap.keys()].map(escRe).join("|") + ")";
    // Unqualified `name(` is only ever a declaration in DAD output (calls are
    // always receiver-qualified); '@' excluded so annotations survive.
    push(new RegExp("(?<![\\w$.@])" + alt + "(?=\\s*\\()", "g"), mMap);
    push(new RegExp("(?<=(?:(?<![\\w$.])this|" + fqnAlt(own) + ")\\.)" + alt + "(?=\\s*\\()", "g"), mMap);
  }
  if (fMap.size) {
    const alt = "(" + [...fMap.keys()].map(escRe).join("|") + ")";
    // Unqualified bare name = declaration. Excluding a following '.' keeps
    // single-letter package segments ("a.b.C") out of a field tier's reach.
    push(new RegExp("(?<![\\w$.@])" + alt + "(?![\\w$.]|\\s*\\()", "g"), fMap);
    push(new RegExp("(?<=(?:(?<![\\w$.])this|" + fqnAlt(own) + ")\\.)" + alt + "(?![\\w$(])", "g"), fMap);
  }
  // `Outer.this.name` inside a nested / inlined body (M3/F3)
  for (const o of owners) {
    if (o === own) continue;
    const maps = _memberRenameMaps(o);
    const lb = "(?<=(?:" + fqnAlt(o) + ")\\.this\\.)";
    if (maps.mMap.size) push(new RegExp(lb + "(" + [...maps.mMap.keys()].map(escRe).join("|") + ")(?=\\s*\\()", "g"), maps.mMap);
    if (maps.fMap.size) push(new RegExp(lb + "(" + [...maps.fMap.keys()].map(escRe).join("|") + ")(?![\\w$(])", "g"), maps.fMap);
  }

  // class tiers (corpus-wide)
  const cMap = new Map();
  for (const desc of renameStore.classes.keys()) {
    const from = descToJava(desc), to = displayDotted(desc);
    if (from !== to) cMap.set(from, to);
    const sFrom = spelledJava(desc), sTo = displaySpelled(desc);
    if (sFrom !== sTo) cMap.set(sFrom, sTo);
  }
  if (cMap.size) {
    const alt = "(" + [...cMap.keys()].sort((a, b) => b.length - a.length).map(escRe).join("|") + ")";
    push(new RegExp("(?<![\\w$.])" + alt + "(?![\\w$])", "g"), cMap);   // C1 exact
    push(new RegExp("(?<![\\w$.])" + alt + "(?=\\$)", "g"), cMap);      // C2 inner propagation
  }
  // C3: bare own simple name (header "class C", ctor "C(") — only in own view.
  // A member rendered inside its outer is written by its simple name.
  if (own === cls || members.has(own)) {
    const b = own.slice(1, -1);
    const bare = own === cls ? b.slice(b.lastIndexOf("/") + 1) : b.slice(b.lastIndexOf("$") + 1);
    const bareTo = own === cls ? displayBare(own) : displayClassSimple(own);
    // Only where the class names itself — its header and its constructor
    // headers (no return type): R8 members share names with fields and
    // methods (`class b { Method b; }`), which must keep theirs.
    if (bare !== bareTo) {
      const map = new Map([[bare, bareTo]]);
      const b = escRe(bare);
      push(new RegExp("(?<=\\b(?:class|interface|enum|annotation)\\s+)(" + b + ")(?![\\w$.])", "g"), map);
      push(new RegExp("(?<=^\\s*(?:(?:public|private|protected|static|final|synthetic|varargs|strictfp|constructor)\\s+)*)(" +
        b + ")(?=\\s*\\()", "gm"), map);
    }
  }
  return subs;
}
function _runRenameSubs(text, subs) {
  if (!subs.length) return text;
  // Run all tiers on every non-string segment.
  const run = (seg) => {
    for (const [re, fn] of subs) seg = seg.replace(re, fn);
    return seg;
  };
  const out = [];
  let last = 0, m;
  _STR_SEG_RE.lastIndex = 0;
  while ((m = _STR_SEG_RE.exec(text))) {
    out.push(run(text.slice(last, m.index)), m[0]);
    last = _STR_SEG_RE.lastIndex;
  }
  out.push(run(text.slice(last)));
  return out.join("");
}
export function applyRenames(text, cls, dk) {
  if (!renameCount()) return text;
  setEngine(dk);
  const lo = dk ? computeLineOwners(text, cls, dk) : null;
  if (!lo || lo.every(o => o === cls)) return _runRenameSubs(text, _renameSubs(cls, cls, new Set([cls]), new Set()));
  const ownerSet = new Set(lo), subsOf = new Map();
  const lines = text.split("\n"), out = [];
  for (let i = 0, start = 0; i <= lines.length; i++) {
    if (i < lines.length && (lo[i] || cls) === (lo[start] || cls)) continue;
    const own = lo[start] || cls;
    if (!subsOf.has(own)) subsOf.set(own, _renameSubs(own, cls, ownerSet, lo.members || new Set()));
    out.push(_runRenameSubs(lines.slice(start, i).join("\n"), subsOf.get(own)));
    start = i;
  }
  return out.join("\n");
}

// ── permission bucketing + flattening (index.html:1082-1086, 1727-1744) ─────
export const levelBucket = lvl =>
  lvl === "dangerous" ? "dangerous" :
  (lvl === "signature" || lvl === "signatureOrSystem") ? "signature" :
  lvl === "internal" ? "internal" :
  lvl === "normal" ? "normal" : "other";

export function computePerms(dkInst, appOnly = true) {
  const permIndex = [];
  const perms = new Set(), callersAll = new Set();
  for (const g of dkInst.permissionCallers(appOnly)) {
    const level = levelBucket(g.protectionLevel || "unknown");
    for (const row of g.rows) {
      if (!row.callers.length) continue;
      permIndex.push({ perm: g.perm, level, api: row.api, callers: row.callers });
      perms.add(g.perm); for (const c of row.callers) callersAll.add(c);
    }
  }
  return {
    permIndex,
    totals: { perms: perms.size, apis: permIndex.length, callers: callersAll.size },
  };
}

// ── component candidates (index.html:1113-1124, 1753-1780) ──────────────────
// Ordered MOST SPECIFIC FIRST; first match wins (DeviceAdminReceiver would
// otherwise drown in the plain receiver bucket). dex-only: these are
// candidates by superclass chain, NOT manifest-declared components.
export const COMPONENT_BASES = [
  { base: "Landroid/app/admin/DeviceAdminReceiver;",                    kind: "device-admin",   tag: "DA" },
  { base: "Landroid/accessibilityservice/AccessibilityService;",        kind: "accessibility",  tag: "AX" },
  { base: "Landroid/service/notification/NotificationListenerService;", kind: "notif-listener", tag: "NL" },
  { base: "Landroid/net/VpnService;",                                   kind: "vpn",            tag: "VPN" },
  { base: "Landroid/app/job/JobService;",                               kind: "job",            tag: "J" },
  { base: "Landroid/app/Application;",                                  kind: "application",    tag: "APP" },
  { base: "Landroid/content/ContentProvider;",                          kind: "provider",       tag: "P" },
  { base: "Landroid/content/BroadcastReceiver;",                        kind: "receiver",       tag: "R" },
  { base: "Landroid/app/Service;",                                      kind: "service",        tag: "S" },
  { base: "Landroid/app/Activity;",                                     kind: "activity",       tag: "A" },
];

// BFS to the transitive closure — findClassesBySuperclass is direct-only.
export function computeComponents(dkInst) {
  const componentIndex = new Map();
  const groups = [];
  for (const entry of COMPONENT_BASES) {
    const found = [];
    const seen = new Set([entry.base]);
    let frontier = [entry.base];
    while (frontier.length) {
      const next = [];
      for (const cls of frontier) {
        let subs;
        try { subs = dkInst.findClassesBySuperclass(cls); } catch (_) { continue; }
        for (let i = 0; i < subs.size(); i++) {
          const s = subs.get(i);
          if (seen.has(s)) continue;
          seen.add(s); next.push(s);
          if (!componentIndex.has(s)) { componentIndex.set(s, entry); found.push(s); }
        }
        subs.delete();
      }
      frontier = next;
    }
    if (found.length) groups.push({ kind: entry.kind, tag: entry.tag, classes: found.sort() });
  }
  return groups;
}

// ── capability profile normalization (index.html:1852-1884) ──────────────────
// Plain-JS up front: apiHits is an embind vector of embind objects.
export function computeCaps(dkInst, appOnly = true) {
  const r = dkInst.summarizeCapabilities(appOnly);
  return {
    categories: { ...r.categories },
    permissions: { ...r.permissions },
    flags: { ...r.flags },
    catalogVersion: r.catalogVersion,
    catalogSize: r.catalogSize,
    matchedApis: r.matchedApis,
    totalCallSites: r.totalCallSites,
    totalFieldAccesses: r.totalFieldAccesses,
    droppedTouches: r.droppedTouches,
    droppedApis: r.droppedApis,
    shadowedTouches: r.shadowedTouches,
    apiHits: Array.from(r.apiHits, h => ({
      apiSignature: h.apiSignature,
      permissions: Array.from(h.permissions),
      categories: Array.from(h.categories),
      flags: Array.from(h.flags),
      callSiteCount: h.callSiteCount,
      fieldAccessCount: h.fieldAccessCount,
      callers: Array.from(h.callers),
    })),
  };
}
