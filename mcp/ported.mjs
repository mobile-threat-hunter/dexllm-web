// Logic ported from ../index.html (single-file constraint prevents sharing the
// code directly, so each block cites its source lines; keep in sync manually).
// Engine calls (permissionCallers / summarizeCapabilities / findClassesBy-
// Superclass) stay in the engine — only the JS-side shaping lives here.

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
// owner (computeLineOwners, ported verbatim).
const _STR_SEG_RE = /"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'/g;
function computeLineOwners(text, cls, dk) {
  const lines = text.split("\n");
  const owners = new Array(lines.length).fill(cls);
  owners.members = new Set();        // the owners that are member classes
  const spell = new Map();
  const javaName = d => {
    let s = spell.get(d);
    if (s === undefined) { try { s = dk.javaClassName(d); } catch (_) { s = ""; } spell.set(d, s); }
    return s;
  };
  // A Dalvik parameter type as a header writes it: `java.io.File`, `int[]`.
  const PRIM = { Z: "boolean", B: "byte", S: "short", C: "char", I: "int", J: "long", F: "float", D: "double" };
  const javaType = t => { const n = t.lastIndexOf("[") + 1, b = t.slice(n); return (PRIM[b] || javaName(b)) + "[]".repeat(n); };
  const members = new Map();
  const membersOf = c => {
    if (!members.has(c)) { let a = []; try { a = dk.nestedMemberClasses(c); } catch (_) {} members.set(c, a); }
    return members.get(c);
  };
  let anon = [];
  try { anon = dk.inlinedAnonymousClasses(cls); } catch (_) {}
  // One the writer declined is spelled as a plain `new Outer$1(` instead.
  anon = anon.filter(a => !text.includes("new " + javaName(a.descriptor) + "("))
    .map(a => {
      const [siteCls, rest = ""] = a.site.split("->");
      const params = rest.slice(rest.indexOf("(") + 1, rest.indexOf(")")).match(/\[*(?:L[^;]*;|[ZBSCIJFD])/g) || [];
      return { descriptor: a.descriptor, base: a.base, site: a.site, siteCls, siteName: rest.split("(")[0],
               siteParams: params.map(javaType).join(","), used: false };
    });
  if (!anon.length && !membersOf(cls).length) return owners;

  const simpleOf = d => d.slice(1, -1).split("/").pop().split("$").pop();
  // A constructor header names the class by its simple name when rendered
  // inside its outer, by its whole last segment (`A$B`) when opened alone.
  const ctorName = (c, n) => n === simpleOf(c) || n === c.slice(1, -1).split("/").pop();
  // Several bodies built in one method from one base: match each header to
  // its class by bytecode, not by name order (DAD may reorder branches). A
  // statement's pcMap offset ends it, so the `<init>` invokes of the bodies
  // written in it lie between the previous offset and its own, in text order.
  const sitePc = new Map();
  const bySiteOffset = (cands, localLine) => {
    const site = cands[0].site;
    let sp = sitePc.get(site);
    if (!sp) {
      sp = { line: new Map(), init: new Map(), offs: [] };
      try {
        for (const e of dk.decompileMethodJavaWithPc(site).pcMap) {
          sp.line.set(e.line, Math.max(sp.line.get(e.line) ?? -1, e.offset));
          sp.offs.push(e.offset);
        }
        for (const cs of dk.findCallSitesFromMethod(site)) {
          const [c, m = ""] = cs.callee.split("->");
          if (m.startsWith("<init>(") && cs.offset >= 0 && !sp.init.has(c)) sp.init.set(c, cs.offset);
        }
      } catch (_) {}
      sitePc.set(site, sp);
    }
    // `}).on("x", new Y() {` continues a statement: its offset is the head's
    // (inline bodies carry no offsets of the site method).
    let l = localLine;
    while (l > 0 && !sp.line.has(l)) l--;
    if (l <= 0) return null;
    const hi = sp.line.get(l);
    const lo = Math.max(-1, ...sp.offs.filter(o => o < hi));
    const inWin = cands.filter(c => { const o = sp.init.get(c.descriptor); return o !== undefined && o > lo && o <= hi; })
      .sort((a, b) => sp.init.get(a.descriptor) - sp.init.get(b.descriptor));
    return inWin.find(c => !c.used) || inWin[0] || null;
  };
  // Strip string / char literals and line comments so braces inside them don't count.
  const code = l => l.replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""').replace(/\/\/.*$/, "");
  // depth: the brace depth the frame closes at; its members sit at depth + 1.
  const stack = [{ cls, depth: 0, method: null }];
  let depth = 0;
  for (let i = 0; i < lines.length; i++) {
    let c = code(lines[i]);
    // `}).on("x", new Y() {` closes one inline body and opens the next: the
    // leading closers end their frames before the line is matched.
    const lead = c.match(/^\s*\}/);
    if (lead && /\{\s*$/.test(c) && stack.length > 1) {
      depth--;
      c = c.replace(/^\s*\}/, " ");
      while (stack.length > 1 && depth <= stack[stack.length - 1].depth) stack.pop();
    }
    const top = stack[stack.length - 1];
    if (depth === top.depth + 1 && /\S/.test(c) && !/[;}]\s*$/.test(c) && !/^\s*[{@]/.test(c)) {
      // A member-level line that is not a field: a method header (DAD puts
      // the `{` on the next line), or `static` for the class initializer.
      if (/^\s*static\s*$/.test(c)) { top.method = "<clinit>"; top.methodLine = i; top.params = ""; }
      else {
        // `[mods] [Type] name(` — R8 synthetics carry "-"; no return type
        // before the name makes it a constructor.
        const m = c.match(/^\s*((?:(?:public|private|protected|static|final|abstract|synchronized|native|synthetic|bridge|varargs|strictfp|constructor)\s+)*)([^(]*?)([A-Za-z_$][\w$-]*)\s*\(/);
        if (m) {
          top.method = !m[2].trim() && ctorName(top.cls, m[3]) ? "<init>" : m[3];
          top.methodLine = i;
          // parameter types tell overloads apart (`load(java.io.File p3)`)
          const ps = c.slice(c.indexOf("(", m.index + m[0].length - 1) + 1).replace(/\).*$/, "").trim();
          top.params = ps ? ps.split(",").map(x => x.trim().replace(/\s+\S+$/, "")).join(",") : "";
        }
      }
    }
    let opened = null;
    if (/\{\s*$/.test(c)) {
      // member header: `[mods] class|interface|enum Name ... {`
      // (DAD writes an annotation type as `interface annotation Name`)
      const hm = c.match(/^\s*(?:(?:public|private|protected|static|final|abstract|synthetic|strictfp)\s+)*(?:(?:class|interface|enum|annotation)\s+)+([A-Za-z_$][\w$]*)/);
      // Only at member level, and never under the name of a class it would
      // sit inside (the engine does not nest that one: Java rejects it).
      if (hm && depth === top.depth + 1 && !stack.some(f => simpleOf(f.cls) === hm[1])) {
        const m = membersOf(top.cls).find(x => x.name === hm[1]);
        if (m) { opened = { cls: m.descriptor, anon: false }; owners.members.add(m.descriptor); }
      }
      if (!opened) {
        // anonymous: `new X(args) {` — the `{` right after the `)` closing
        // that `new`'s own argument list (so `if (f(new X())) {` is not one)
        const re = /\bnew\s+([A-Za-z_$][\w$.]*)\s*\(/g;
        let mm, hit = null;
        while ((mm = re.exec(c))) {
          let p = re.lastIndex, n = 1;
          for (; p < c.length && n; p++) { if (c[p] === "(") n++; else if (c[p] === ")") n--; }
          if (!n && /^\s*\{\s*$/.test(c.slice(p))) hit = mm;
        }
        if (hit) {
          // Unused candidates first; DAD can write one construction site on
          // several branches, so the same class's body may recur.
          const fits = x => x.siteCls === top.cls && x.siteName === top.method &&
            (top.params == null || x.siteParams === top.params) && javaName(x.base) === hit[1];
          const all = anon.filter(fits);
          // The method text starts with a blank line: its header is line 2.
          const a = (all.length > 1 && top.methodLine != null && bySiteOffset(all, i - top.methodLine + 2)) ||
                    all.find(x => !x.used) || all[0];
          if (a) { a.used = true; opened = { cls: a.descriptor, anon: true }; }
        }
      }
    }
    owners[i] = opened && !opened.anon ? opened.cls : top.cls;
    const before = depth;
    for (const ch of c) { if (ch === "{") depth++; else if (ch === "}") depth--; }
    if (opened) stack.push({ cls: opened.cls, depth: before, anon: opened.anon, method: null });
    // The line that closes a frame keeps the frame's owner, except an
    // anonymous body's `});` / `}.start();` tail: that is the enclosing
    // statement, so it belongs to the class around the body.
    while (stack.length > 1 && depth <= stack[stack.length - 1].depth) {
      const f = stack.pop();
      if (f.anon && /^\s*\}\s*\S/.test(c)) owners[i] = stack[stack.length - 1].cls;
    }
  }
  return owners;
}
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
