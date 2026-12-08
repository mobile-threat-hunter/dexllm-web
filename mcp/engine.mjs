// wasm engine boot + per-process session state for the dexllm MCP server.
// Mirrors ../worker.js's source bookkeeping (handleAddDump / rebuildDk,
// worker.js:122-172) — dumps shadow the original like the ART mirror does.
import fs from "node:fs";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = dirname(dirname(fileURLToPath(import.meta.url)));

let Module = null;

export async function ensureEngine() {
  if (Module) return Module;
  const require = createRequire(import.meta.url);
  const createDexllm = require(join(repoRoot, "dexllm.js"));
  Module = await createDexllm({
    // Anything emscripten prints to stdout would corrupt JSON-RPC framing on
    // the stdio transport — route everything to stderr / nowhere.
    print: () => {},
    printErr: (s) => process.stderr.write(String(s) + "\n"),
    locateFile: (f) => join(repoRoot, f),
  });
  return Module;
}

// Every embind vector read goes through here so .delete() is never missed.
export function vecToArray(v, map) {
  try {
    const out = [];
    const n = v.size();
    for (let i = 0; i < n; i++) out.push(map ? map(v.get(i)) : v.get(i));
    return out;
  } finally {
    v.delete();
  }
}

// worker.js:66-98 — always return a STRING; translate emscripten CppException
// pointers so callers never see {"excPtr":N}.
export function describeError(err) {
  if (err == null) return "unknown error";
  if (typeof err === "string") return err;
  const ptr = (err && typeof err.excPtr === "number") ? err.excPtr : null;
  // -fwasm-exceptions builds hand JS a WebAssembly.Exception (no excPtr);
  // getExceptionMessage takes that object itself instead of a pointer.
  const wasmExc = typeof WebAssembly !== "undefined" && typeof WebAssembly.Exception === "function" &&
    err instanceof WebAssembly.Exception;
  const ref = ptr != null ? ptr : (wasmExc ? err : null);
  if (ref != null) {
    if (Module && typeof Module.getExceptionMessage === "function") {
      try {
        const r = Module.getExceptionMessage(ref);
        if (Array.isArray(r)) {
          const msg = r.filter(Boolean).map(String).join(": ");
          if (msg) return msg;
        }
        if (typeof r === "string" && r) return r;
      } catch (_) {}
    }
    return ptr != null ? "wasm exception (excPtr=" + ptr + ")" : "wasm exception";
  }
  if (err.message) return String(err.message);
  if (err.name) return String(err.name);
  try {
    const s = JSON.stringify(err);
    if (s && s !== "{}") return s;
  } catch (_) {}
  return Object.prototype.toString.call(err);
}

// ── session: one APK per process ─────────────────────────────────────────────
export const session = {
  dk: null,                 // aggregated (or single-source) WasmDexKit
  originalSource: null,     // { vfs, label, slotCount, dk, dump:false }
  dumpedSources: [],        // [{ vfs, label, slotCount, dk, dump:true }]
  mode: "runtime",          // dexllm#120 load mode of this session (load_apk)
  classes: null,            // cached dk.listClasses() as a plain array
  strings: null,            // lazy dk.listValueStrings() cache (search_symbols)
  decompiled: null,         // { cls, text } — last decompile, window moves are free
};

export function requireDk() {
  if (!session.dk) throw new Error("no APK loaded — call load_apk first");
  return session.dk;
}

function invalidateCaches() {
  session.classes = null;
  session.strings = null;
  session.decompiled = null;
}

export function classList() {
  if (!session.classes) session.classes = vecToArray(session.dk.listClasses());
  return session.classes;
}

export function stringList() {
  if (!session.strings) session.strings = vecToArray(session.dk.listValueStrings());
  return session.strings;
}

function resetState() {
  for (const s of session.dumpedSources) { try { s.dk.delete(); } catch (_) {} }
  if (session.dk && session.dk !== session.originalSource?.dk) {
    try { session.dk.delete(); } catch (_) {}
  }
  if (session.originalSource) { try { session.originalSource.dk.delete(); } catch (_) {} }
  session.dk = null;
  session.originalSource = null;
  session.dumpedSources = [];
  invalidateCaches();
}

// worker.js:122-139 — aggregate rebuild, dumps FIRST then original (lenient).
function rebuildDk() {
  const aliasesOrig = session.dk === session.originalSource?.dk;
  if (session.dk && !aliasesOrig) { try { session.dk.delete(); } catch (_) {} }
  session.dk = null;
  if (!session.dumpedSources.length) { session.dk = session.originalSource.dk; return; }
  session.dk = openDk([...session.dumpedSources.map(d => d.vfs), session.originalSource.vfs], session.mode);
}

// index.html openDk — dexllm#120 load mode. "runtime" loads what ART's open
// would (a zip stops at the first classesN.dex ART cannot open; a dex ART
// refuses, bad checksum included, is a rejected row); "isolated" judges every
// dex on its own. Lenient either way. Throws when no source yields a dex.
function openDk(paths, mode) {
  const VS = new Module.VectorString();
  for (const p of paths) VS.push_back(p);
  try { return new Module.WasmDexKit(VS, true, mode); }
  finally { VS.delete(); }
}

// Rows the load left out, capped — in runtime mode that includes every dex
// after the first one ART cannot open.
function rejectedRows(dk, cap = 20) {
  const out = [];
  for (const r of dk.verifyReport()) if (!r.valid) out.push({ name: r.name, reason: r.reason });
  return out.length > cap ? [...out.slice(0, cap), { more: out.length - cap }] : out;
}

function writeVfs(vfs, bytes) {
  try { Module.FS.writeFile(vfs, bytes); } catch (_) {
    try { Module.FS.unlink(vfs); } catch (_) {}
    Module.FS.writeFile(vfs, bytes);
  }
}

export async function loadApk(path, mode = "runtime") {
  await ensureEngine();
  const bytes = fs.readFileSync(path);
  resetState();
  writeVfs("/input.bin", bytes);
  const dk = openDk(["/input.bin"], mode);
  session.mode = mode;
  const slotCount = dk.verifyReport().length;
  session.originalSource = { vfs: "/input.bin", label: path, slotCount, dk, dump: false };
  session.dk = dk;
  return { mode, dexCount: dk.dexCount(), classCount: classList().length, slotCount, rejected: rejectedRows(dk) };
}

export async function addDump(path, label) {
  await ensureEngine();
  requireDk();
  const bytes = fs.readFileSync(path);
  const vfs = "/dump" + (session.dumpedSources.length + 1) + ".bin";
  writeVfs(vfs, bytes);
  // The session's mode, as dexllm.add_dumped_dexes: a dump that yields no dex
  // in it throws here rather than being analysed around silently.
  const dk = openDk([vfs], session.mode);
  const slotCount = dk.verifyReport().length;
  session.dumpedSources.push({ vfs, label: label || path, slotCount, dk, dump: true });
  rebuildDk();
  invalidateCaches();
  return { mode: session.mode, dexCount: session.dk.dexCount(), classCount: classList().length,
           sources: session.dumpedSources.length + 1, rejected: rejectedRows(session.dk) };
}
