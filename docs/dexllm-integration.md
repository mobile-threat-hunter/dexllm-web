# dexllm-web — how the web app is built on the dexllm engine

This document explains how **dexllm-web** wraps the
[dex-analyzer-for-llm](https://github.com/mobile-threat-hunter/dex-analyzer-for-llm)
("dexllm") engine and drives its API to build a fully client-side DEX / APK
decompiler that runs in the browser — no server, no upload.

- **Hosted demo:** <https://mobile-threat-hunter.github.io/dexllm-web>
- Companion docs: [`xref.md`](xref.md) (cross-reference subsystem),
  [`d3-pc-line-map.md`](d3-pc-line-map.md) (smali ↔ Java PC line mapping).

---

## 1. What "dexllm" is here

dexllm is a native C++ DEX analysis / decompilation engine. In this repo it is
**not** an HTTP API and **not** a hosted service — it is compiled to
**WebAssembly** with Emscripten and shipped as two static artifacts that the
page loads directly:

| Artifact | Size | Role |
|---|---|---|
| [`dexllm.wasm`](../dexllm.wasm) | ~2.1 MB | The compiled engine (all DEX parsing + decompilation logic). |
| [`dexllm.js`](../dexllm.js) | ~110 KB | Emscripten glue: `MODULARIZE` factory `createDexllm`, the embind class bindings, and the virtual filesystem (`Module.FS`). |

Because the engine runs as WASM inside the user's browser, **the analyzed file
never leaves the device.** That is the core privacy property of the product.

The engine is exposed to JavaScript through Emscripten **embind** as a single
C++ class, `Module.WasmDexKit`, plus a few helper types (`Module.VectorString`,
`Module.FS`, `Module.getExceptionMessage`).

---

## 2. Loading the engine

The page pins a build tag in `<head>` and cache-busts every engine asset with
`?v=<tag>` so a redeploy never serves a stale wasm against a fresh glue file.
The pin is defined ONCE; the `dexllm.js` script tag is written from it
(`document.write`, parser-blocking so load order is unchanged) and both
`locateFile` hooks derive from it — hand-syncing multiple `?v=` literals is
what shipped a mismatched js/wasm pair once. The same head script appends a
`<link rel="preload" as="fetch" crossorigin>` for `dexllm.wasm`, which starts
the biggest fetch in parallel with the rest of the document instead of after
`dexllm.js` executes (measured: engine-ready −15% on an RTT-bound profile):

```html
<script>
window.__DEXLLM_BUILD = "2fe44ea-1";
{ const l = document.createElement("link");
  l.rel = "preload"; l.as = "fetch"; l.crossOrigin = "anonymous";
  l.href = "dexllm.wasm?v=" + window.__DEXLLM_BUILD;
  document.head.appendChild(l); }
</script>
...
<script>document.write('<script src="dexllm.js?v=' + window.__DEXLLM_BUILD + '"><\/script>');</script>
```

The tag is `<dexllm commit>-<rebuild counter>`. The counter exists because
`wasm-build/wasm_module.cpp` can change without the engine moving, and the
browser still has to refetch — bump on every wasm rebuild, not every sync.

The main thread instantiates the module with a `locateFile` hook so the wasm
is fetched with the same cache-buster ([`index.html:1467`](../index.html#L1467)):

```js
createDexllm({ locateFile: (f) => f + "?v=" + window.__DEXLLM_BUILD }).then(m => {
  Module = m;
  statusEl.innerHTML = "engine ready · <b>drop a file</b>";
});
```

### Why it needs a real HTTP origin

Both the Web Worker and `WebAssembly.instantiateStreaming` are rejected by
browsers under `file://`. That is why simply opening `index.html` from disk
does **not** work, and why the repo ships a tiny Go launcher
([`cmd/dexllm-web/main.go`](../cmd/dexllm-web/main.go)) that binds
`127.0.0.1` on a random port and serves the embedded bundle for offline /
Windows use. On the web, GitHub Pages provides the HTTP origin.

---

## 3. Two-thread architecture (main thread + worker)

Decompilation in wasm is **synchronous** on the calling thread — a heavy class
can block for many seconds. To keep the UI responsive, the app runs the engine
in **two places at once**:

```
┌─────────────────────────── main thread (index.html) ───────────────────────────┐
│ createDexllm() → Module.WasmDexKit                                               │
│   • fast, structural queries (class lists, xref, strings, smali, perms)          │
│   • everything that must feel instant                                            │
└─────────────────────────────────────────────────────────────────────────────────┘
                    │  new Worker("worker.js")   ▲  postMessage {id, ok, result}
                    ▼  postMessage {id, type…}   │
┌─────────────────────────────── worker.js ───────────────────────────────────────┐
│ importScripts("dexllm.js") → its OWN parallel set of WasmDexKits                  │
│   • decompileClassJava()  ← the slow work, off the UI thread                      │
└─────────────────────────────────────────────────────────────────────────────────┘
```

Two independent WASM instances are loaded (one per thread); they do **not**
share memory. The main thread keeps its `WasmDexKit`(s) for interactive
queries; the worker keeps a mirrored set purely for decompilation.

### The worker protocol

Defined in [`worker.js`](../worker.js). Every message carries an opaque `id`
that the worker echoes so the main thread can pair the reply to a pending
Promise:

```
main → worker: { id, type: "init",     buildSha }
               { id, type: "load",      bytes, label }
               { id, type: "addDump",   bytes, label, vfs }
               { id, type: "addIsolated", bytes, vfs, key }
               { id, type: "decompile", cls, sourceIdx, isolatedKey }
               { id, type: "extractIocs", sourceIdx, isolatedKey }
               { id, type: "reset" }
worker → main: { id, ok: true,  result }
               { id, ok: false, error }
```

The main-thread side is a thin promise wrapper
([`index.html:1507`](../index.html#L1507)):

```js
const worker = new Worker("worker.js?v=" + window.__DEXLLM_BUILD);
function wcall(msg, transfer) {
  const id = _wid++;
  return new Promise((res, rej) => {
    _pending.set(id, { resolve: res, reject: rej });
    worker.postMessage({ ...msg, id }, transfer || []);
  });
}
wcall({ type: "init", buildSha: window.__DEXLLM_BUILD });
```

The worker **serializes all messages through a single in-order queue**
([`worker.js:233`](../worker.js#L233)) so a `decompile` posted immediately
after `load` is guaranteed to see the VFS file already written — handlers can't
race.

---

## 4. Data flow: from dropped file to rendered code

1. **Intake.** User drops an `.apk` / `.dex` / `.jar`. The main thread reads
   the bytes and writes them into the WASM virtual filesystem, then constructs a
   DexKit over that path:

   ```js
   Module.FS.writeFile("/input.bin", bytes);
   const dk = new Module.WasmDexKit("/input.bin");
   ```

   The identical bytes are also handed to the worker via `wcall({type:"load", …})`
   so both instances hold the same source ([`worker.js:141`](../worker.js#L141)).

2. **Structural analysis (main thread, instant).** The app calls DexKit query
   methods to populate the class list, component badges and the dex tab strip —
   see the API map in §5. This is the first paint, and it is the only part of
   load the user waits on.

3. **Deferred passes (async).** The two expensive whole-corpus passes are kicked
   off without being awaited, so the class tree is interactive while they run,
   and each patches its own panel in when it lands:

   - **Indicators** — `extractIocs()` walks every string in every dex. It runs
     in the **worker**, because the engine call is synchronous and on the main
     thread it froze the page before the tree had painted, throwing away the
     benefit of the engine parsing lazily. It cost ~8 s on a 40k-class APK —
     the overwhelming majority of load — and also overflowed the worker's JS
     stack there, Chrome giving a worker half the main thread's. Both went away
     when the vendored engine stopped issuing one full-corpus search per
     indicator (`wasm-build/vendor/ioc.cpp`, `XrefMethods`): ~230 ms on the same
     APK. The result is small and already plain arrays, so it structured-clones
     as-is ([`worker.js:204`](../worker.js#L204)).
   - **Permissions / capabilities** — `permissionCallers()` +
     `summarizeCapabilities()`, still on the main thread behind a `setTimeout`.

   Both carry a *pending* flag that the status pills and panels render honestly
   rather than showing a premature zero. The indicator scan additionally carries
   a generation token (`iocGen`), since dropping another file mid-scan must
   discard the in-flight result instead of painting it over the new corpus.
   Because the worker runs one job at a time, a class clicked mid-scan queues
   behind it — deliberate, as a second worker would mean a third parsed copy of
   the corpus, and the wait is never longer than the old behaviour of blocking
   the tree itself.

4. **Decompile on demand (worker, async).** Clicking a class sends
   `wcall({type:"decompile", cls, sourceIdx})`; the worker runs
   `dk.decompileClassJava(cls)` off the UI thread and posts the Java text back
   ([`worker.js:185`](../worker.js#L185)).

5. **Render + tokenize.** The main thread syntax-highlights the returned Java
   into clickable `.tk-*` tokens, which the xref subsystem hangs navigation on
   (see [`xref.md`](xref.md)).

### Multiple sources: Runtime vs Isolated

The two views are **independent loads** in the engine's two load modes
(dexllm#120), passed through `WasmDexKit(VectorString, true, mode)`:

- **Runtime** (default) opens every source in `"runtime"` mode: only what ART's
  open would load. A zip stops at the first `classesN.dex` ART cannot open —
  with `classes2.dex` corrupt (or carrying a bad header checksum),
  `classes3.dex` is a rejected row too, not a loaded dex. The status pill's
  tooltip lists each rejected row and its reason.
- **Isolated** re-opens each source in `"isolated"` mode, where every dex is
  judged on its own, and gives each dex that verifies a single-dex
  `WasmDexKit` and a tab. Tabs are keyed `"<source>.<row>"` (`o` = the loaded
  file, `d<N>` = `/dump-N.bin`), never runtime dex ids. A tab for a dex the
  runtime load leaves out is underlined and says "not in runtime".
- When ART would open **no** dex from the dropped file (a broken first
  `classes.dex`, a bare `.dex` with a bad checksum), the runtime ctor throws:
  the app loads the isolated aggregate instead, switches to Isolated with an
  "ART opens no dex" notice and disables Runtime until a file ART can open is
  loaded.

Both threads keep a **parallel, order-matched set of DexKits** in the same mode
so cross-source routing stays consistent:

- **Runtime mode** (`addDumpedDex` → `addDump`): dumped dexes are aggregated
  with the original. Sources are ordered **dumps first, original last**, so on
  a class collision the unpacked/dumped class wins (first-wins) — mirroring ART
  after a packer unpacks ([`worker.js` `rebuildDk()`](../worker.js)). A dump
  follows the session mode, and one that yields no dex in it is refused, as
  `dexllm.add_dumped_dexes` raises — a dump with a stale checksum is runtime-
  refused and can be inspected via Isolated "+ dex".
- **Isolated mode** (`addIsolatedDex` → `addIsolated`): each `classes*.dex`
  gets its **own** single-dex `WasmDexKit`, so per-dex IoC / permission panels
  are truly isolated with no first-wins aggregation. "+ dex" additions here are
  keyed `x<N>` and survive runtime dump additions.

  **Component detection needs one extra step**, and has to. It walks *down*
  from each Android base through `findClassesBySuperclass`, so a single dex
  cannot see a chain that leaves it — and `MyActivity → AppCompatActivity`
  across a multidex split is the norm, not a corner. So each isolated tab runs
  its own BFS, then `mergeCorpusComponents` uses the aggregate's answer purely
  as a **candidate list**: for every candidate the tab declares, the verdict is
  re-derived by walking *up* that class's own `class_def` chain
  (`getClassSuperAndInterfaces`, one link at a time) and only leaving this dex
  once the chain does. Candidates rather than a full sweep because each hop
  costs a linear dex scan.

  Re-deriving rather than copying is what keeps the mode honest. The aggregate
  resolves a redeclared descriptor first-wins, so taking its verdict by
  descriptor alone would let a runtime dump's resolved chain vouch for the
  packed original's stub of the same descriptor — the one comparison Isolated
  mode exists to make. A dex the aggregate never saw (an Isolated-only `+ dex`
  extra) gets only what its own class_defs support, for the same reason.

---

## 5. The dexllm API surface used

Everything the web app can do is a call into `Module.WasmDexKit`. The methods
actually invoked across [`index.html`](../index.html) and
[`worker.js`](../worker.js), grouped by the feature they power:

### Loading & structure
| Method | Used for |
|---|---|
| `new WasmDexKit(VectorString, true, mode)` | Construct a kit over sources in priority order, in `"runtime"` or `"isolated"` load mode (dexllm#120). The legacy `(path)` / `(VectorString, true)` ctors stay and load in isolated mode. **All load leniently** — see below. |
| `verifyReport()` | One row per attempted dex: `dex_id`, `name`, `valid`, `reason`, `source`, `art_open`, `art_deviations`. |

**Every load in the web app is lenient** (`DexKitExt(..., lenient=true)`:
ART-structural-equivalent verification with `VerifyInsns` off). The multi-source
ctor is passed `true` explicitly; the single-path ctor defaults to it in
`wasm-build/wasm_module.cpp`. The reason is the input mix — this tool is aimed at
packed and obfuscated samples, and strict instruction verification throws away a
whole dex over bytecode a real device would run, which leaves the analyst with
nothing. Measured on 300 corrupted-but-structurally-valid dexes, lenient loaded
32 that strict rejected and lost none. The cost is that the decompiler now walks
unverified instruction streams, which the reader paths are already written for
(the bounds guards in `dex_item.cpp` / `dataflow.cpp`); a malformed body fails
that one method instead of the load. The `verified ✓` status pill therefore means
the structural bar, and its tooltip says so. Lenient also accepts a post-build
string edit that ART rejects — an unsorted string table whose identifier strings
stay content-unique (dexllm#112, relaxed in v0.37) and a stale `utf16_size`
(v0.37) — and records each in that dex's `art_deviations`.
| `dexCount()` | Number of dexes in the kit. |
| `extractDexBytes(dexId)` | Pull one dex's raw bytes out (feeds Isolated-mode per-dex kits). |
| `listClasses()` / `listClassesInDex()` | Populate the sidebar class list. |
| `listClassMethods()` / `listClassFieldDescriptors()` | Class member listings. |
| `locateClassDex(cls)` | Which dex a class lives in (also "is this external?"). |
| `getClassSuperAndInterfaces()` | Type-hierarchy popup. |

### Decompilation & smali (the "↔ smali" toggle, type inference)
| Method | Used for |
|---|---|
| `decompileClassJava(cls)` | **Primary output** — full Java for a class (runs in the worker). Since dexllm v0.33 the text holds more than `cls`: proven member classes are rendered inside it (#128) and spelled `Outer.Inner` (#127), and an anonymous class constructed at exactly one site is written there as `new Base(args) { … }` (#129). |
| `javaClassName(desc)` / `nestedMemberClasses(cls)` / `inlinedAnonymousClasses(cls)` | The engine's own oracles for that structure: how the text spells a descriptor, the members rendered inside `cls` (`{descriptor, name, flags}`), and the anonymous classes under `cls`'s `$` prefix with their one construction `site`. `computeLineOwners` (`lineowners.js`, shared by `worker.js` and the MCP server) matches the text against them. The worker runs it with the same kit that decompiled the text and returns the owners with it, so every line-context lookup in `index.html` (enclosing method, callers, smali sync, renames) asks which class a line belongs to — `ownerAt(lineIdx)` — instead of assuming the open class. A jump into a class rendered inside the open text glows it in place. |
| `renderMethodSmali(methodDesc)` | The smali pane; backs the **↔ smali** toggle and the smali↔Java line sync. |
| `decompileMethodJavaWithPc(...)` | Java with per-line PC info, used to map smali lines ↔ Java lines. |

### Cross-references (the xref subsystem)
| Method | Used for |
|---|---|
| `findCallSitesToApi(desc)` / `findCallSitesWithOffset(...)` | Caller popups for a method / API. |
| `findCallSitesFromMethod(desc)` | The FORWARD direction — every invoke inside a method as `{callee, offset, opcode}`. Joined to `decompileMethodJavaWithPc`'s pcMap to break callee ties the receiver text can't. |
| `findMethodsByName` / `findMethodsUsingString` | Method search & string→method links. |
| `findFieldGetMethods` / `findFieldPutMethods` | Field **READ BY / WRITTEN BY** popups. |
| `findClassesByName` / `findClassesBySuperclass` / `findClassesImplementing` | Class search & hierarchy navigation. |
| `findTypeReferences` / `listExternalTypeRefs` / `listExternalMethodRefs` | Type/ref cross-navigation. |
| `listAllMethodDescriptors` / `listAllFieldDescriptors` | Global indexes the xref resolver builds on. |

### Strings & indicators
| Method | Used for |
|---|---|
| `listValueStrings()` | The Strings tab. |
| `xrefStringsToClasses()` / `findClassesWithStaticValueString()` | String → owning class links. |

### Lifecycle
| Method | Used for |
|---|---|
| `delete()` | Free a kit's WASM memory on reset / rebuild (manual — embind objects aren't GC'd). |

Supporting Emscripten APIs: `Module.FS` (write dropped bytes into the VFS,
22 call sites), `Module.VectorString` (pass multi-source path lists),
`Module.getExceptionMessage` (translate C++ exception pointers into readable
strings).

---

## 6. Feature → engine mapping

The user-facing features and the dexllm calls behind each:

| Feature (UI) | Backed by |
|---|---|
| Class browser sidebar | `listClasses`, `listClassesInDex`, `locateClassDex` |
| Java decompilation view | `decompileClassJava` (worker) |
| **↔ smali** toggle & line-sync | `renderMethodSmali`, `decompileMethodJavaWithPc` |
| Click-to-navigate xref (callers, callees, field get/set, type hierarchy) | the `find*` / `xref*` family in §5 (see [`xref.md`](xref.md)) |
| **Indicators** panel (network IOCs + content providers) | `WasmDexKit.extractIocs()` — one engine call returns `{network:[{value,category,classes[]}], providers:[{uri,family,classes[]}]}`, with the public-suffix list + content-URI dataset **bundled in the engine**. Each row navigates to the caller. Runs in the worker, off the load path (§4.3). The provider bucket matches **literal** `content://` strings only; a framework `CONTENT_URI` constant carries no literal in the APK and surfaces under capabilities instead (#33). |
| **Capabilities** tab (same panel as permissions) | `WasmDexKit.summarizeCapabilities(appOnly)` — one call returns the behavioural profile over the engine's **bundled** API catalog (0.8, mirroring dexllm v0.25.0's `capability.py`): `{categories, permissions, flags, apiHits:[{apiSignature, permissions[], categories[], flags[], callSiteCount, fieldAccessCount, callers[]}], byCaller, catalogVersion, catalogSize, matchedApis, totalCallSites, totalFieldAccesses, droppedTouches, droppedApis, shadowedTouches}`. A catalog key may be a FIELD descriptor (dexllm#36) — e.g. `Telephony$Sms$Inbox;->CONTENT_URI` — resolved through the field-read xref, so framework-constant provider access is visible (#33). `appOnly=true` (the UI default, dexllm#49) drops framework/library callers. Covers un-gated behaviour (REFLECTION, DYNAMIC_LOAD, STORAGE…) that the permissions view structurally cannot show. |
| **Permissions** panel (all protection levels) | `WasmDexKit.permissionCallers(appOnly)` — the engine does the whole permission→API→callers join over its **bundled** perm→API table + protection levels, returning `[{perm, protectionLevel, rows:[{api, descriptors[], callers[]}]}]`. The panel groups/filters by dangerous / signature / normal / internal. |
| **Components** tab + sidebar class badges | `WasmDexKit.findClassesBySuperclass()`, BFS'd to the transitive closure of ten Android component bases (activity / service / receiver / provider / application, plus device-admin, accessibility, notification-listener, VPN, job). Reported as **candidates**: the engine only sees dex bytes, so `AndroidManifest.xml` cannot confirm a class is actually declared — and a class registered at runtime or never declared still shows up, which is usually the interesting case. |
| Strings tab | `listValueStrings`, `xrefStringsToClasses` |
| Runtime / Isolated dex modes | multi-source `WasmDexKit` aggregation vs per-dex isolation |

---

## 7. Error handling across the WASM boundary

Emscripten throws C++ exceptions as `{ excPtr: number }` objects. Naively
stringifying one leaks a raw pointer to the user (e.g.
`decompile failed: {"excPtr":35302424}`). Both threads share a `describeError`
helper ([`index.html:1479`](../index.html#L1479),
[`worker.js:66`](../worker.js#L66)) that routes such objects through
`Module.getExceptionMessage(ptr)` and always returns a plain human-readable
string — the inner call is itself guarded because it can throw "memory access
out of bounds" if the exception was already freed.

---

## 8. File map

| Path | Role |
|---|---|
| [`index.html`](../index.html) | The entire app: UI, main-thread engine instance, xref, panels, rendering (~4.6k lines). |
| [`worker.js`](../worker.js) | Background decompile worker + multi-source DexKit mirror. |
| [`dexllm.js`](../dexllm.js) / [`dexllm.wasm`](../dexllm.wasm) | The Emscripten-compiled dexllm engine + glue. The AOSP datasets (perm→API table, protection levels, public-suffix list, `content://` URIs) are **bundled inside the wasm** and exposed via `permissionCallers()` / `extractIocs()` / `summarizeCapabilities()` — the web app no longer ships or joins them (dex-analyzer-for-llm#13). |
| [`wasm-build/`](../wasm-build/) | The embind project (`wasm_module.cpp` + `CMakeLists.txt`) that builds `dexllm.js`/`.wasm` against a dexllm checkout. [`wasm-build/vendor/`](../wasm-build/vendor/) holds the IoC / content-provider / capability engine, which dexllm dropped from its core in `4b085d8` as web-only — see its README. `permissionCallers()` still comes from dexllm itself. |
| [`cmd/dexllm-web/`](../cmd/dexllm-web/) | Go launcher that serves the bundle over `127.0.0.1` for offline / Windows use. |
| [`dist/dexllm-web.exe`](../dist/) | Prebuilt Windows launcher. |
| [`docs/`](.) | This doc plus `xref.md` and `d3-pc-line-map.md`. |
</content>
</invoke>
