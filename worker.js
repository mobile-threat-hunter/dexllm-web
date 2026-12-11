// dexllm-web decompile worker.
//
// Keeps a parallel set of WasmDexKits (one per source) on a background thread
// so decompile calls (which are synchronous in wasm) don't freeze the UI when
// they take many seconds on a heavy class. Mirrors the main thread's load /
// dump / rebuild state — the main thread sends "load" / "addDump" / "reset"
// messages whenever its own state changes, and "decompile" for each click.
//
// Protocol (postMessage):
//   main → worker: { id, type: "load",     bytes: Uint8Array, label: string }
//                  { id, type: "addDump",  bytes: Uint8Array, label: string, vfs: string }
//                  { id, type: "decompile", cls: string, sourceIdx: number /*-1 = aggregated dk*/ }
//                  { id, type: "decompileSlice", req, cls, sourceIdx, isolatedKey, sliceMs }  (paced)
//                  { id, type: "extractIocs", sourceIdx: number, isolatedKey }
//                  { id, type: "warmup", sliceMs: number }   (idle tier-up warm-up)
//                  { id, type: "reset" }
//   worker → main: { id, ok: true,  result?: any }
//                  { id, ok: false, error: string }
//
// Each call carries an opaque `id`; the worker echoes it so the main thread
// can pair the response with its pending Promise.

// Cache-bust via the same `?v=SHA` query the main thread uses (the bootstrap
// posts a {type:"init", buildSha} message before the first call).
let BUILD_SHA = "";
let CREATE = null;
function bootstrapModule() {
  // importScripts has no native promise form, but we can call it lazily after
  // the first init message arrives so we know which cache-busted path to use.
  const qs = BUILD_SHA ? "?v=" + BUILD_SHA : "";
  importScripts("dexllm.js" + qs);
  // Line owners are an aid, not the engine: without them the viewer falls
  // back to the open class for every line, so a failed load must not take
  // the worker down with it (importScripts is all-or-nothing).
  try { importScripts("lineowners.js" + qs); } catch (_) { /* ownerRuns returns null */ }
  // emscripten's MODULARIZE exports `createDexllm` on `self`.
  CREATE = self.createDexllm;
}

let Module = null;
let dk = null;                         // multi-source aggregated DexKit
let sources = [];                      // [{vfs, label, slotCount, dk, baseDexId, dump}]
let dumpedSources = [];                // alias of sources where .dump === true
let originalSource = null;             // alias of sources[i] where .dump === false
let initPromise = null;

// Isolated-mode per-dex DexKits: each loaded classes*.dex (across all
// sources) gets its OWN single-dex WasmDexKit so the per-tab IoC and
// dangerous-perm panels are TRULY isolated — no first-wins, no aggregation
// pooling values from other dexes. Key = global aggregated dex_id for
// regular APK dexes, or "x<N>" strings for Isolated-only extras (matches
// what main thread tracks in `dexInfo`).
let isolatedMap = new Map();

function ensureInit() {
  if (Module) return Promise.resolve();
  if (initPromise) return initPromise;
  if (!CREATE) bootstrapModule();
  const qs = BUILD_SHA ? "?v=" + BUILD_SHA : "";
  initPromise = CREATE({ locateFile: f => f + qs }).then(m => { Module = m; });
  return initPromise;
}

// Always returns a STRING — never an array or object — so the main thread's
// `new Error(e.data.error)` never stringifies to "[object Object]" or the raw
// emscripten CppException JSON ({"excPtr":N}). Emscripten 6.x's
// getExceptionMessage returns [type, message]; older versions a plain string.
// If that path fails (function missing, throws, or returns empty), we MUST
// still return a useful string — never JSON.stringify the CppException itself,
// since its only enumerable property is excPtr which leaks as the raw pointer
// to the user as "decompile failed: {\"excPtr\":35302424}".
function describeError(err) {
  if (err == null) return "unknown error";
  if (typeof err === "string") return err;

  // emscripten CppException: { excPtr: number }. Translate via Module if
  // it's available; otherwise fall through to a human-readable pointer note.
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
      } catch (e) {
        console.error("getExceptionMessage failed:", e);
      }
    }
    // Last-resort label so the user sees SOMETHING coherent, not raw JSON.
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

function resetState() {
  for (const s of sources) { try { s.dk && s.dk.delete(); } catch (_) {} }
  if (dk && (!sources.length || dk !== sources.find(s => !s.dump)?.dk)) {
    try { dk.delete(); } catch (_) {}
  }
  sources = []; dumpedSources = []; originalSource = null; dk = null;
  resetIsolated();
}

// resetIsolated({keepExtras:true}) preserves the user's Isolated-mode "+ dex"
// additions ("x1"/"x2"/...) while dropping the isolated view of the loaded
// sources ("i<si>.<k>", rebuilt from them). Used when Runtime adds a dump and the aggregate dk is
// rebuilt — the runtime change must NOT clobber Isolated-only extras.
function resetIsolated(opts) {
  const keepExtras = !!(opts && opts.keepExtras);
  for (const [key, isoDk] of [...isolatedMap]) {
    if (keepExtras && typeof key === "string" && key[0] === "x") continue;
    try { isoDk.delete(); } catch (_) {}
    // Same vfs names the main thread writes (addIsolated carries them).
    try { Module.FS.unlink(typeof key === "string" && key[0] === "x" ? `/extra-${key}.dex` : `/iso-${key}.dex`); } catch (_) {}
    isolatedMap.delete(key);
  }
}

function rebuildDk() {
  // Drop the aggregated dk if it doesn't alias originalSource.dk (the single-
  // source case, where we just reuse the same instance).
  const aliasesOrig = dk === (originalSource && originalSource.dk);
  if (dk && !aliasesOrig) { try { dk.delete(); } catch (_) {} }
  dk = null;
  if (!dumpedSources.length) { dk = originalSource.dk; return; }
  dk = openDk([...dumpedSources.map(d => d.vfs), originalSource.vfs], loadMode);

  // Recompute baseDexId per source for routing.
  let cursor = 0;
  for (const s of dumpedSources) { s.baseDexId = cursor; cursor += s.slotCount; }
  originalSource.baseDexId = cursor;
}

// `bytes` arrives as a transferred Uint8Array; FS.writeFile copies it into the
// wasm heap itself, so wrapping it in another new Uint8Array(bytes) here only
// added a second full-size memcpy (50 MB on a big APK) and its GC churn.
// The main thread's load mode (dexllm#120): "runtime" = ART's open, or
// "isolated" when ART would open nothing from the file. The aggregate and the
// per-source DexKits use it so dex_ids and rows match the main thread's.
let loadMode = "runtime";
function openDk(paths, mode) {
  const VS = new Module.VectorString();
  for (const p of paths) VS.push_back(p);
  try { return new Module.WasmDexKit(VS, true, mode); }
  finally { VS.delete(); }
}

async function handleLoad({ bytes, label, mode }) {
  resetState();
  loadMode = mode || "runtime";
  const buf = bytes;
  try { Module.FS.writeFile("/input.bin", buf); } catch (_) {
    try { Module.FS.unlink("/input.bin"); } catch (_) {}
    Module.FS.writeFile("/input.bin", buf);
  }
  const singleDk = openDk(["/input.bin"], loadMode);
  const slotCount = singleDk.verifyReport().length;
  originalSource = { vfs: "/input.bin", label, slotCount, dk: singleDk, baseDexId: 0, dump: false };
  sources = [originalSource];
  dk = singleDk;
  return { dexCount: dk.dexCount() };
}

async function handleAddDump({ bytes, label, vfs, mode }) {
  if (mode) loadMode = mode;
  const buf = bytes;
  try { Module.FS.writeFile(vfs, buf); } catch (_) {
    try { Module.FS.unlink(vfs); } catch (_) {}
    Module.FS.writeFile(vfs, buf);
  }
  const singleDk = openDk([vfs], loadMode);
  const slotCount = singleDk.verifyReport().length;
  const entry = { vfs, label, slotCount, dk: singleDk, baseDexId: 0, dump: true };
  dumpedSources.push(entry);
  sources = [...dumpedSources, originalSource];
  rebuildDk();
  return { dexCount: dk.dexCount() };
}

// Isolated mode routes to the isolated single-dex WasmDexKit so the caller
// sees THAT dex's view (no first-wins from siblings in the same source, no
// aggregation across sources). Otherwise sourceIdx -1 means the aggregate.
function pickDk(sourceIdx, isolatedKey) {
  if (isolatedKey != null) {
    const isoDk = isolatedMap.get(isolatedKey);
    if (!isoDk) throw new Error("isolated dex not loaded (key=" + isolatedKey + ")");
    return isoDk;
  }
  const useDk = sourceIdx === -1 ? dk : (sources[sourceIdx] && sources[sourceIdx].dk) || dk;
  if (!useDk) throw new Error("no source loaded");
  return useDk;
}

// Idle warm-up, driven by the main thread's startWarmup(). The first decompile
// of a big class used to trip V8's wasm tier-up: TurboFan optimizes the hot
// decompiler functions on a background thread per core, and that burst (plus
// the Liftoff-speed decompile it slowed down) is the CPU spike a click caused
// — 375% peak and ~900 ms of compile CPU on the first 70k-char class, measured
// in Chrome 139. Exercising the same code paths ahead of time moves the
// tier-up off the click.
//
// One call runs METHOD decompiles of random classes for ~sliceMs and returns:
// a single method is small (≤ ~60 ms measured), so a click queued behind a
// slice waits at most that long — a random whole class could be a 900k-char
// monster that holds the worker for seconds. Measured alternatives that lost:
// whole-class warm-up (unbounded slices), small-class + method hybrid (no
// gain, higher peak), sharing one compiled Module with the main thread (V8
// already shares it). The decompiled text is discarded.
//
// The class list stays an embind vector and is indexed per draw — copying a
// 100k-class list into JS strings would itself hold the queue (review).
let warm = null;                       // { dk, cls: VectorString, size, seed, methods } for the current corpus
function handleWarmup({ sliceMs }) {
  if (!dk) return { n: 0 };
  if (!warm || warm.dk !== dk) {
    if (warm) warm.cls.delete();
    const cls = dk.listClasses();
    warm = { dk, cls, size: cls.size(), seed: 7, methods: [] };
  }
  const W = warm;
  if (!W.size) return { n: 0 };
  const rnd = () => { W.seed = (W.seed * 1103515245 + 12345) & 0x7fffffff; return W.seed / 0x7fffffff; };
  const t0 = performance.now(); let n = 0;
  while (performance.now() - t0 < sliceMs) {
    if (!W.methods.length) {
      const mv = dk.listClassMethods(W.cls.get(Math.floor(rnd() * W.size)));
      for (let i = 0; i < mv.size(); i++) W.methods.push(mv.get(i));
      mv.delete();
      continue;
    }
    try { dk.decompileMethodJava(W.methods.pop()); n++; } catch (_) { /* warm-up only */ }
  }
  return { n };
}

// Paced decompile, driven by selectClass. One call decompiles the next methods
// of `cls` for ~sliceMs and reports progress; the call that runs out of
// methods assembles the class with decompileClassJava, which reuses the
// engine's per-method LRU — measured 0.1–0.2 ms, byte-identical to a one-shot
// decompile, and the per-method total equals the one-shot time. A single
// method took ≤ 5 ms on the corpus, so slices stay short; the main thread
// spaces them out so a big class no longer pins a core for its whole decompile.
let paced = null;                      // { req, d, cls, methods, i }
function handleDecompileSlice({ req, cls, sourceIdx, isolatedKey, sliceMs }) {
  if (!paced || paced.req !== req) {
    const d = pickDk(sourceIdx, isolatedKey);
    const mv = d.listClassMethods(cls), methods = [];
    for (let i = 0; i < mv.size(); i++) methods.push(mv.get(i));
    mv.delete();
    paced = { req, d, cls, methods, i: 0 };
  }
  const P = paced, t0 = performance.now();
  while (P.i < P.methods.length && performance.now() - t0 < sliceMs) {
    try { P.d.decompileMethodJava(P.methods[P.i]); } catch (_) { /* the class call reports it */ }
    P.i++;
  }
  if (P.i < P.methods.length) return { done: false, i: P.i, n: P.methods.length };
  paced = null;
  const text = P.d.decompileClassJava(P.cls);
  return { done: true, text, owners: ownerRuns(text, P.cls, P.d) };
}

// Line ownership of the text (lineowners.js), computed with the kit that
// decompiled it — the main thread only holds the aggregate, whose copy of a
// class a dump shadows is not the one a per-source tab shows. Sent as runs
// ([firstLine, owner] per change) plus the member classes among them.
function ownerRuns(text, cls, d) {
  if (typeof computeLineOwners !== "function") return null;
  let o;
  try { o = computeLineOwners(text, cls, d); } catch (_) { return null; }
  const runs = [];
  for (let i = 0; i < o.length; i++) if (!i || o[i] !== o[i - 1]) runs.push([i, o[i]]);
  return { runs, members: [...o.members], n: o.length };
}

function handleDecompile({ cls, sourceIdx, isolatedKey }) {
  return pickDk(sourceIdx, isolatedKey).decompileClassJava(cls);
}

// The whole-corpus indicator scan — the one load-time pass that walks every
// string in every dex. It cost ~8s on a 40k-class APK and froze the page
// before the class tree had painted, which is why it moved here; it also
// overflowed the worker's JS stack on that corpus, which a Chrome worker gets
// half as much of as the main thread. The vendored engine's switch to a single
// Aho-Corasick pass (vendor/ioc.cpp XrefMethods) took it to ~230ms and the
// overflow with it. It stays off the main thread because the remaining cost
// scales with the corpus, not the indicator count. The result is small (tens
// of KB) and already plain arrays/objects, so it structured-clones as-is.
//
// Note this shares the worker's single message queue with decompile, so a
// class clicked mid-scan waits for the scan to finish. That is deliberate: a
// second worker instance would mean a third parsed copy of the corpus (+82 MB
// on a 48 MB APK), and the main thread cannot help because the engine call is
// synchronous.
function handleExtractIocs({ sourceIdx, isolatedKey }) {
  const r = pickDk(sourceIdx, isolatedKey).extractIocs();
  return { network: r.network, providers: r.providers };
}

// Receive ONE extracted dex's bytes from main, create an isolated DexKit, and
// store under the global dex_id key. Called once per dex on entry to
// Isolated mode; idempotent if main re-sends.
async function handleAddIsolated({ bytes, vfs, key }) {
  const buf = bytes;
  try { Module.FS.writeFile(vfs, buf); } catch (_) {
    try { Module.FS.unlink(vfs); } catch (_) {}
    Module.FS.writeFile(vfs, buf);
  }
  const isoDk = openDk([vfs], "isolated");   // one dex, judged on its own
  const prev = isolatedMap.get(key);
  if (prev) { try { prev.delete(); } catch (_) {} }
  isolatedMap.set(key, isoDk);
  return { key, dexCount: isoDk.dexCount() };
}

// Serialize all messages through a single in-order queue. Each onmessage call
// pushes a job onto `queue`; the queue resolves jobs one at a time, so a
// `decompile` posted right after `load` is guaranteed to see `dk != null`. The
// previous version awaited ensureInit() per-message and let handlers race,
// which let `handleDecompile` run before `handleLoad` finished writing the
// VFS file — surfaced as "decompile failed: no source loaded" on the main
// thread (stringified through new Error → "[object Object]" before the
// describeError fix in this commit).
let queue = Promise.resolve();
self.onmessage = (e) => {
  queue = queue.then(async () => {
    const msg = e.data;
    const { id, type } = msg;
    try {
      if (type === "init") {
        BUILD_SHA = msg.buildSha || "";
        await ensureInit();
        self.postMessage({ id, ok: true, result: { ready: true } });
        return;
      }
      await ensureInit();
      let result;
      if (type === "load")             result = await handleLoad(msg);
      else if (type === "addDump")     result = await handleAddDump(msg);
      else if (type === "decompile")   result = handleDecompile(msg);
      else if (type === "decompileSlice") result = handleDecompileSlice(msg);
      else if (type === "warmup")      result = handleWarmup(msg);
      else if (type === "extractIocs") result = handleExtractIocs(msg);
      else if (type === "addIsolated") result = await handleAddIsolated(msg);
      else if (type === "resetIsolated") { resetIsolated(msg); result = {}; }
      else if (type === "reset")       { resetState(); result = {}; }
      else throw new Error("unknown message type: " + type);
      self.postMessage({ id, ok: true, result });
    } catch (err) {
      self.postMessage({ id, ok: false, error: describeError(err) });
    }
  });
};
