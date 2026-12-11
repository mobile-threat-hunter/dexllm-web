#!/usr/bin/env node
// dexllm MCP server — stdio transport over the dexllm-web wasm engine.
// Register with:  claude mcp add dexllm -- node /path/to/dexllm-web/mcp/server.mjs
//
// Scope note repeated in every tool description: the engine sees dex bytecode
// ONLY (no AndroidManifest.xml), so components/permissions are code-derived
// candidates, not declared facts. One APK per process; load_apk resets all.
import fs from "node:fs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { z } from "zod";
import {
  ensureEngine, session, requireDk, classList, stringList,
  loadApk, addDump, vecToArray, describeError,
} from "./engine.mjs";
import {
  descToJava, setRenames, clearRenames, renameCount, setEngine,
  displayClassDesc, displayDesc, origDottedToDesc, applyRenames,
  computePerms, computeComponents, computeCaps,
} from "./ported.mjs";

const DEX_ONLY = " (dex bytecode only — no AndroidManifest access)";
const TEXT_CAP = 200_000;

// ── response helpers ─────────────────────────────────────────────────────────
function textResult(s) {
  if (s.length > TEXT_CAP) {
    s = s.slice(0, TEXT_CAP) +
      "\n…[TRUNCATED: full result was " + s.length +
      " chars — narrow the query with limit/offset/prefix parameters]";
  }
  return { content: [{ type: "text", text: s }] };
}
const jsonResult = (obj) => textResult(JSON.stringify(obj, null, 1));

function wrap(fn) {
  return async (args) => {
    try {
      return await fn(args ?? {});
    } catch (err) {
      return { isError: true, content: [{ type: "text", text: describeError(err) }] };
    }
  };
}

// {desc, display} pairing when renames are loaded, bare string otherwise.
const disp = (d) => {
  const x = displayDesc(d);
  return x !== d ? { desc: d, display: x } : d;
};

// Accept an original descriptor, a display descriptor, or a dotted FQN
// (original or display) and resolve to the original descriptor.
function resolveClassDesc(input) {
  const classes = classList();
  if (classes.includes(input)) return input;
  const dotted = (input.startsWith("L") && input.endsWith(";")) ? descToJava(input) : input;
  const o = origDottedToDesc(dotted);
  if (o && classes.includes(o)) return o;
  // A member class reads `a.b.Outer.Inner` in decompiled text (dexllm#127):
  // a trailing dot may stand for `$`.
  const parts = dotted.split(".");
  for (let k = parts.length; k >= 1; k--) {
    const asDesc = "L" + parts.slice(0, k).join("/") +
      (k < parts.length ? "$" + parts.slice(k).join("$") : "") + ";";
    if (classes.includes(asDesc)) return asDesc;
  }
  throw new Error("class not found: " + input);
}

// search_symbols corpora, cached per dk instance (invalidated by load/add_dump
// because those produce a new WasmDexKit object).
let _sym = { dk: null, method: null, field: null };
function symbolCorpus(kind) {
  const dk = requireDk();
  if (_sym.dk !== dk) _sym = { dk, method: null, field: null };
  if (kind === "class") return classList();
  if (kind === "string") return stringList();
  if (kind === "method") {
    if (!_sym.method) _sym.method = vecToArray(dk.listAllMethodDescriptors());
    return _sym.method;
  }
  if (!_sym.field) _sym.field = vecToArray(dk.listAllFieldDescriptors());
  return _sym.field;
}

// ── server + tools ───────────────────────────────────────────────────────────
// Server-level instructions: sent in the initialize response so MCP clients
// (Claude Code, VS Code Copilot, Copilot CLI, …) can inject them as standing
// guidance before any tool call. Keep in sync with tool descriptions.
const INSTRUCTIONS = `dexllm — static analysis of Android dex bytecode (APK / dex / runtime dumps) via a wasm engine.

Workflow: call load_apk first — every other tool errors until a file is loaded. For malware triage, read the four evidence panels (permissions, capabilities, components, iocs) BEFORE decompiling anything, then shortlist the classes they point at and read those with decompile_class plus the xref tools (callers_of_method, usages_of_string, accessors_of_field, references_to_type). The analyze_apk prompt packages this flow.

Standing caveats:
- dex bytecode only — no AndroidManifest.xml. permissions / components / capabilities are code-derived candidates, not declared facts; dead and library code appears too.
- search_symbols accepts java form (com.foo.Bar.baz) and smali form (Lcom/foo/Bar;->baz) interchangeably; kind=string stays literal.
- Results can be large: narrow with limit / offset / package_prefix; responses hard-cap at 200k chars.
- After add_dump, call sites flagged shadowed:true never execute under first-wins load order — weigh the live copies.
- load_apk defaults to mode=runtime: only the dexes ART's open would load (a zip stops at the first classesN.dex ART cannot open). Its "rejected" rows name what was left out; reload with mode=isolated to inspect dexes the device never loads. add_dump follows the session mode and fails for a dump that yields no dex in it.
- load_renames applies display-level renames (shown alongside originals); load_apk resets the session including renames.

Malware-analysis guidance:
- Obfuscated (single-letter) names carry no meaning — triage by evidence instead: string literals (usages_of_string), capability API hits, and xref topology. Once a class's role is identified, persist it via load_renames so later tool outputs stay readable.
- With no manifest there are no intent-filter / exported facts. Recover trigger paths from code: search_symbols kind=string for action constants ("BOOT_COMPLETED", "SMS_RECEIVED", "USER_PRESENT") or C2 endpoints from iocs, then usages_of_string → callers_of_method to walk from registration to behavior.
- permissions rows carry up to 20 caller methods — decompile a window around those methods directly instead of scanning whole classes.
- Suspect packing when capabilities show DexClassLoader / reflection against a thin or inert class list: analyze the unpacker stub, obtain a runtime dump externally, then add_dump it — dump classes override the packed originals and shadowed:true marks the dead packed copies.
- Encrypted strings (crypto/Base64 capability + high-entropy literals): find the shared decrypt helper, then callers_of_method on it enumerates every protected call site — usually the fastest map of hidden behavior.
- Budget context: decompile_class in windows (start_line / max_lines) around the evidence, not whole classes; permissions / capabilities / components / iocs are whole-file summaries — once per session is enough.
- Verdict discipline: static analysis cannot prove execution. Distinguish behaviors with a reachable trigger path from present-but-unreferenced code, and say which is which.`;

const server = new McpServer({ name: "dexllm", version: "0.1.0" },
                              { instructions: INSTRUCTIONS });

// Guided malware-triage flow: evidence panels first, then targeted reading.
// Exposed as an MCP prompt so clients surface it as a one-shot command
// (Claude Code: /mcp__dexllm__analyze_apk).
server.registerPrompt("analyze_apk", {
  title: "Analyze APK for malicious behavior",
  description: "Evidence-first malware triage: load the APK, read permissions/" +
    "capabilities/components/iocs, shortlist suspicious core-behavior classes, " +
    "then decompile and xref them into a behavior report." + DEX_ONLY,
  argsSchema: { path: z.string().describe("absolute path to the .apk/.dex file") },
}, ({ path }) => ({
  messages: [{
    role: "user",
    content: {
      type: "text",
      text: `Analyze the Android app at ${path} for malicious behavior using the dexllm tools (static dex bytecode only — no manifest).

Step 1 — Load: call load_apk with the path above.

Step 2 — Evidence sweep (run ALL four before reading any code):
- permissions: note dangerous/signature rows and the caller methods attached to each
- capabilities: note the top API hits (SMS, telephony, location, camera/mic, crypto, reflection/DexClassLoader, accessibility, device-admin, …)
- components: note high-signal kinds (device-admin, accessibility, notif-listener, vpn, job) and receivers/services
- iocs: note network endpoints, content-provider URIs, shell/su commands, and other suspicious strings

Step 3 — Triage: cross-correlate the four lists into a shortlist of classes most likely implementing core malicious behavior. Classes appearing in multiple lists rank first; set aside well-known library packages unless the evidence points into them.

Step 4 — Deep dive each shortlisted class:
- decompile_class (window large classes with start_line/max_lines rather than dumping whole files)
- callers_of_method / usages_of_string / references_to_type to establish trigger paths (e.g. boot receiver → service → exfiltration sink)

Step 5 — Report. For each suspected behavior give: WHAT it does, the TRIGGER path, and the EVIDENCE (class/method descriptors, strings, endpoints). Separate confirmed behaviors (reachable trigger path) from present-but-unreferenced code. Finish with an overall verdict and a consolidated IOC list.`,
    },
  }],
}));

server.registerTool("load_apk", {
  description: "Load an APK/DEX file from a local path into the analysis session. " +
    "Resets everything (previous APK, dumps, renames). Call this first." + DEX_ONLY,
  inputSchema: {
    path: z.string().describe("absolute path to the .apk/.dex file"),
    mode: z.enum(["runtime", "isolated"]).optional().describe(
      "runtime (default): load only what ART's open would — a zip stops at the first " +
      "classesN.dex ART cannot open (corrupt, or a bad header checksum), so later dexes " +
      "are rejected rows. isolated: judge each dex on its own and load every dex that " +
      "verifies, including ones the device would never load. Rejected rows are returned."),
  },
}, wrap(async ({ path, mode }) => {
  clearRenames();
  const r = await loadApk(path, mode || "runtime");
  return jsonResult({ ...r, note: "session reset; renames cleared" });
}));

server.registerTool("add_dump", {
  description: "Add a runtime-dumped dex/apk as an extra source. Dumps SHADOW the " +
    "original (ART-mirror semantics): a class redeclared in a dump wins over the " +
    "packed original. Useful for unpacking packed samples." + DEX_ONLY,
  inputSchema: {
    path: z.string().describe("absolute path to the dumped .dex/.apk"),
    label: z.string().optional().describe("display label for this source"),
  },
}, wrap(async ({ path, label }) => jsonResult(await addDump(path, label))));

server.registerTool("load_renames", {
  description: "Load a renames JSON file exported from the dexllm-web UI " +
    '({"classes":{},"methods":{},"fields":{}}). After loading, all tool outputs ' +
    "pair original descriptors with display names, and decompiled code shows " +
    "display names. Replaces any previously loaded renames.",
  inputSchema: { path: z.string().describe("path to the exported renames JSON") },
}, wrap(async ({ path }) => {
  setEngine(requireDk());      // the reverse map also keys the engine's member spelling
  const o = JSON.parse(fs.readFileSync(path, "utf8"));
  setRenames(o);
  return jsonResult({
    classes: Object.keys(o.classes || {}).length,
    methods: Object.keys(o.methods || {}).length,
    fields: Object.keys(o.fields || {}).length,
    total: renameCount(),
  });
}));

server.registerTool("list_classes", {
  description: "List class descriptors, paginated. Use package_prefix " +
    '(descriptor form, e.g. "Lcom/example/") to narrow. Never dumps the whole ' +
    "corpus at once — iterate with offset." + DEX_ONLY,
  inputSchema: {
    package_prefix: z.string().optional().describe('descriptor prefix filter, e.g. "La2dp/"'),
    offset: z.number().int().min(0).default(0),
    limit: z.number().int().min(1).max(500).default(200),
  },
}, wrap(async ({ package_prefix, offset = 0, limit = 200 }) => {
  requireDk();
  const all = package_prefix
    ? classList().filter(c => c.startsWith(package_prefix))
    : classList();
  const page = all.slice(offset, offset + limit).map(c => {
    const d = displayClassDesc(c);
    return d !== c ? { desc: c, display: d } : c;
  });
  return jsonResult({ total: all.length, offset, count: page.length, classes: page });
}));

server.registerTool("decompile_class", {
  description: "Decompile one class to Java (DAD decompiler). Accepts an original " +
    'descriptor ("La/b/C;"), dotted FQN, or a renamed display name. Output is ' +
    "windowed — use start_line/max_lines to page through large classes (the " +
    "decompile itself is cached, window moves are free). Display renames applied " +
    "when loaded.",
  inputSchema: {
    class_desc: z.string().describe("class descriptor or dotted FQN"),
    start_line: z.number().int().min(1).default(1),
    max_lines: z.number().int().min(1).max(2000).default(800),
  },
}, wrap(async ({ class_desc, start_line = 1, max_lines = 800 }) => {
  const dk = requireDk();
  const cls = resolveClassDesc(class_desc);
  if (session.decompiled?.cls !== cls) {
    session.decompiled = { cls, text: dk.decompileClassJava(cls) };
  }
  const lines = applyRenames(session.decompiled.text, cls, dk).split("\n");
  const from = Math.min(start_line - 1, Math.max(lines.length - 1, 0));
  const win = lines.slice(from, from + max_lines);
  const meta = {
    class: cls,
    ...(displayClassDesc(cls) !== cls ? { display: displayClassDesc(cls) } : {}),
    totalLines: lines.length,
    window: { start: from + 1, end: from + win.length },
  };
  return textResult(JSON.stringify(meta) + "\n" + win.join("\n"));
}));

server.registerTool("search_symbols", {
  description: "Substring search (case-insensitive) over one symbol kind: class " +
    "descriptors, method descriptors, field descriptors, or string literals. " +
    "For symbol kinds the query may use java form (a.b.C.member) or smali form " +
    "(La/b/C;->member) interchangeably; string queries match literally. " +
    "When renames are loaded, matches against BOTH original and display names.",
  inputSchema: {
    query: z.string().min(1),
    kind: z.enum(["class", "method", "field", "string"]),
    limit: z.number().int().min(1).max(600).default(200),
  },
}, wrap(async ({ query, kind, limit = 200 }) => {
  requireDk();
  const q = query.toLowerCase();
  // Java/smali bridge (mirrors index.html's palette scorer): `/`, `$`, and
  // `;->` (also a bare `->` in the query) all normalize to `.` on both sides
  // for symbol kinds; strings stay literal ("a/b" must not hit "a.b").
  const normSep = (s) => s.replace(/;?->/g, ".").replace(/[/$]/g, ".");
  const qn = normSep(q);
  const matches = kind === "string"
    ? (s) => s.toLowerCase().includes(q)
    : (s) => normSep(s.toLowerCase()).includes(qn);
  const corpus = symbolCorpus(kind);
  const mapped = kind !== "string" && renameCount() > 0;
  const results = [];
  let truncated = false;
  for (const s of corpus) {
    let hit = matches(s);
    let d = null;
    if (!hit && mapped) {
      d = displayDesc(s);
      hit = d !== s && matches(d);
    }
    if (!hit) continue;
    if (results.length >= limit) { truncated = true; break; }
    if (kind === "string") results.push(s);
    else {
      d = d ?? (mapped ? displayDesc(s) : s);
      results.push(d !== s ? { desc: s, display: d } : s);
    }
  }
  return jsonResult({ kind, count: results.length, truncated, results });
}));

server.registerTool("callers_of_method", {
  description: "Cross-references TO a method: every call site invoking the given " +
    'method descriptor ("La/b/C;->name(...)Ret"), with bytecode offsets. Same ' +
    "engine path as the web UI's xref popup. Sites carry shadowed:true when the " +
    "caller's class resolves to another loaded dex (first-wins), i.e. that copy " +
    "never executes — typically only in multi-source (add_dump) sessions, though " +
    "a single APK with duplicate classdefs can also set it.",
  inputSchema: {
    method_desc: z.string().describe("full method descriptor"),
    limit: z.number().int().min(1).max(1000).default(200),
  },
}, wrap(async ({ method_desc, limit = 200 }) => {
  const dk = requireDk();
  const sites = dk.findCallSitesWithOffset(method_desc);
  const out = sites.slice(0, limit).map(s =>
    ({ caller: disp(s.caller), offset: s.offset, ...(s.shadowed ? { shadowed: true } : {}) }));
  return jsonResult({ total: sites.length, truncated: sites.length > limit, callSites: out });
}));

server.registerTool("usages_of_string", {
  description: "Find methods whose bytecode loads the given string literal " +
    "(exact match). Use search_symbols kind=string first to discover values.",
  inputSchema: {
    value: z.string().describe("exact string literal value"),
    limit: z.number().int().min(1).max(1000).default(200),
  },
}, wrap(async ({ value, limit = 200 }) => {
  const dk = requireDk();
  const methods = vecToArray(dk.findMethodsUsingString(value));
  return jsonResult({
    total: methods.length,
    truncated: methods.length > limit,
    methods: methods.slice(0, limit).map(disp),
  });
}));

server.registerTool("accessors_of_field", {
  description: "Find methods reading (getters) and writing (putters) the given " +
    'field descriptor ("La/b/C;->name:Type").',
  inputSchema: {
    field_desc: z.string().describe("full field descriptor"),
    limit: z.number().int().min(1).max(1000).default(200),
  },
}, wrap(async ({ field_desc, limit = 200 }) => {
  const dk = requireDk();
  const getters = vecToArray(dk.findFieldGetMethods(field_desc));
  const putters = vecToArray(dk.findFieldPutMethods(field_desc));
  return jsonResult({
    getters: getters.slice(0, limit).map(disp),
    putters: putters.slice(0, limit).map(disp),
    truncated: getters.length > limit || putters.length > limit,
  });
}));

server.registerTool("references_to_type", {
  description: "Find structural references to a class type: fields of that type, " +
    "methods returning it, methods taking it as a parameter.",
  inputSchema: {
    class_desc: z.string().describe("class descriptor or dotted FQN"),
    limit_per_bucket: z.number().int().min(1).max(500).default(100),
  },
}, wrap(async ({ class_desc, limit_per_bucket = 100 }) => {
  const dk = requireDk();
  const cls = resolveClassDesc(class_desc);
  const r = dk.findTypeReferences(cls);
  const cap = (a) => a.slice(0, limit_per_bucket).map(disp);
  return jsonResult({
    class: cls,
    fields: cap(r.fields),
    methodsReturning: cap(r.methodsReturning),
    methodsWithParam: cap(r.methodsWithParam),
    truncated: r.fields.length > limit_per_bucket ||
      r.methodsReturning.length > limit_per_bucket ||
      r.methodsWithParam.length > limit_per_bucket,
  });
}));

server.registerTool("iocs", {
  description: "Extract indicators of compromise from string literals: network " +
    "indicators (URLs/IPs/domains by category) and sensitive content-provider " +
    "URIs, each with the classes referencing them." + DEX_ONLY,
  inputSchema: {},
}, wrap(async () => {
  const dk = requireDk();
  const r = dk.extractIocs();
  const mapClasses = (e) => ({ ...e, classes: e.classes.map(disp) });
  return jsonResult({
    network: r.network.map(mapClasses),
    providers: r.providers.map(mapClasses),
  });
}));

server.registerTool("capabilities", {
  description: "Behavioural capability profile: the engine matches bytecode " +
    "against its API catalog (categories like REFLECTION/DYNAMIC/STORAGE/SMS…, " +
    "permissions, flags) and resolves call sites. apiHits sorted by callSiteCount " +
    "descending." + DEX_ONLY,
  inputSchema: {
    app_only: z.boolean().default(true).describe("drop library/framework callers"),
    min_call_sites: z.number().int().min(0).default(0),
    limit: z.number().int().min(1).max(1000).default(300),
  },
}, wrap(async ({ app_only = true, min_call_sites = 0, limit = 300 }) => {
  const dk = requireDk();
  const r = computeCaps(dk, app_only);
  const hits = r.apiHits
    .filter(h => h.callSiteCount + h.fieldAccessCount >= min_call_sites)
    .sort((a, b) => b.callSiteCount - a.callSiteCount);
  return jsonResult({
    ...r,
    apiHits: hits.slice(0, limit).map(h => ({ ...h, callers: h.callers.map(disp) })),
    apiHitsShown: Math.min(hits.length, limit),
    truncated: hits.length > limit,
  });
}));

server.registerTool("permissions", {
  description: "Permission→API→caller join over the engine's bundled permission " +
    "catalog. These are permissions IMPLIED by called APIs in the code — the " +
    "manifest's declared list is not available. Buckets: " +
    "dangerous/signature/internal/normal/other. Callers capped at 20 per API.",
  inputSchema: {
    app_only: z.boolean().default(true),
    bucket: z.enum(["dangerous", "signature", "internal", "normal", "other"]).optional(),
  },
}, wrap(async ({ app_only = true, bucket }) => {
  const dk = requireDk();
  const { permIndex, totals } = computePerms(dk, app_only);
  const rows = (bucket ? permIndex.filter(r => r.level === bucket) : permIndex)
    .map(r => ({
      perm: r.perm, level: r.level, api: r.api,
      callerCount: r.callers.length,
      callers: r.callers.slice(0, 20).map(disp),
    }));
  return jsonResult({ totals, bucket: bucket || "all", rows });
}));

server.registerTool("components", {
  description: "Android component CANDIDATES by superclass-chain walk (BFS to " +
    "transitive closure): activities, services, receivers, providers, plus " +
    "high-signal kinds (device-admin, accessibility, notif-listener, vpn, job, " +
    "application). NOT manifest-declared components — the manifest is not " +
    "available; runtime-registered and dead classes appear too." + DEX_ONLY,
  inputSchema: {},
}, wrap(async () => {
  const dk = requireDk();
  const groups = computeComponents(dk).map(g => ({
    kind: g.kind, tag: g.tag, count: g.classes.length,
    classes: g.classes.map(c => {
      const d = displayClassDesc(c);
      return d !== c ? { desc: c, display: d } : c;
    }),
  }));
  return jsonResult({ kinds: groups.length, groups });
}));

// ── boot ─────────────────────────────────────────────────────────────────────
await ensureEngine();
await server.connect(new StdioServerTransport());
process.stderr.write("dexllm MCP server ready (stdio)\n");
