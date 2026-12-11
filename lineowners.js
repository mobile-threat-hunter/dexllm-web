// Line -> owning class for dexllm's decompileClassJava text. Shared by
// worker.js (importScripts) and mcp/ported.mjs (require): the worker computes
// it with the very kit that decompiled the text, so a per-source tab whose
// class a dump shadows is described by its own copy.
//
// Since dexllm v0.33 (#127-#129) one class's text holds more than that class:
// its proven member classes are rendered inside it, and an anonymous class
// constructed at exactly one site is written there as `new Base(args) {`.
// computeLineOwners matches the text against the engine's own oracles
// (javaClassName, nestedMemberClasses, inlinedAnonymousClasses); every line
// outside a nested or inlined body belongs to the class the text is of. The
// returned array also carries `.members`: the owners that are member classes.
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

if (typeof module !== "undefined") module.exports = { computeLineOwners };
