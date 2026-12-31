# HANDOFF — Vellum Obfuscator v3.0 hardening pass

## Request
Strengthen the existing register-VM Lua/Luau obfuscator (not rewrite): make output
longer per preset, wire up the dead minifier, and fix five named weaknesses:
dispatch-tree opcode exposure, linear decode formulas, a weak integrity check,
eager constant caching on `pr._dk`, and a "fake" 1-byte MAC-mismatch correction.
Also: add a stronger preset tier, keep it Luau/Roblox compatible.

## What was actually true in the codebase before touching anything
The project (v3.0) already randomizes, per build: opcode IDs, operand field order,
dispatch mode, constant tags, and all cipher magic numbers (`hashMul`, `hashMod`,
alphabet, etc. — see `lib/vm/opcodes.js`, `lib/codec.js`). The code the user pasted
for analysis was one concrete compiled sample, not a fixed template. Three of the
five named weaknesses were real and unrelated to that per-build randomization:
eager `pr._dk`, the 1-byte MAC-mismatch patch, and a fixed textual *shape* for the
rolling-hash formula (same formula text every build, only the numbers inside it
changed — a structural/pattern signature, not a numeric one).
Also found and fixed as a bonus: `lib/minify.js` was fully implemented but never
called anywhere in the pipeline (dead code).

## Changes made (files touched)
- `lib/presets.js` — added `extreme` preset (4th tier), added `noiseDensity` field
  to every preset (weak 0, normal 0.04, strong 0.08, extreme 0.22).
- `lib/vm/compiler.js` — noise injection is now density-driven (was a flat 8% NOP
  chance, hardcoded to the `strong` preset only) and diversified: NOP, or junk
  arithmetic (ADD/SUB/MUL/BAND/BOR/BXOR/NOT) into a scratch register that's
  allocated, written, and immediately freed — never read back, so it cannot change
  program behavior, verified by inspecting `allocReg`/`freeTo` semantics directly.
- `lib/codec.js` — `makeCipherProfile` now also picks `hashShape` (0 or 1), and
  `keyedMac` implements both: shape 1 folds one modulo earlier. Proven
  algebraically equivalent via `(a+c)%m == ((a%m)+c)%m` for non-negative a, c, and
  confirmed numerically (2000 random trials, see Verification).
- `lib/vm/runtime.js`:
  - `computeProtoMac` (JS side): same two-shape treatment, numerically
    cross-checked against the single-formula original (1000 trials).
  - Added `h1Lua`/`h2Lua` helpers so the **generated Lua** emits either shape,
    matching whichever `hashShape` the build picked — applied to both the string
    decoder (`decStr`) and the per-prototype MAC (`protoMac`).
  - `pr._dk` is no longer populated by decoding every constant eagerly. There is
    now a single-index decoder (the `decConsts` slot now holds a "decode one"
    function) and `exec()` builds `pr._dk` as a table with a `setmetatable`
    `__index` that decodes and caches one constant only the first time it's
    actually read. A memory dump mid-run now only shows constants actually used
    so far, not the whole prototype's string/global table up front.
  - MAC-mismatch handling in `decStr`: was `o[1] = <small patch>` (only the first
    byte wrong, everything else intact and readable). Now every produced byte is
    XORed with a per-position mask derived from the deficit, so any mismatch
    destroys the entire string. **First version of this fix was wrong** — using
    `(deficit * position) % 256` as the corruption degenerates to 0 for roughly
    half of all deficit values at specific positions (e.g. an even deficit meets
    256's factors of 2), silently leaving some bytes unchanged. Caught this with
    an adversarial JS-mirror test that sweeps every possible deficit (see
    Verification) — not a hypothetical, the first version of the test suite
    failed. Replaced with XOR against a mask in `[1,255]` derived from
    `(deficit + position*167) mod 255 + 1`, which is never 0, so every byte is
    guaranteed to flip. Re-verified over 3000 trials × full deficit sweep: 0
    unchanged bytes, always.
  - Localized `setmetatable`/`rawset` alongside the rest of the stdlib (this file's
    existing style localizes everything it uses).
- `lib/build.js` — wires `preset.noiseDensity` into the VM compiler call; added a
  final, safety-checked minify pass (`applyMinify`): minifies, re-parses the
  minified result with the vendored `luaparse`, and silently falls back to the
  unminified build (with a warning in `stats.warnings`) if minification ever
  breaks the syntax. Stats now report `minify: { applied, beforeBytes, afterBytes }`.
- `main.js` — `--level extreme`, `--no-minify` (minify is on by default now),
  `--stats` prints the minify line, help text updated.

## What was NOT touched (deliberately, or out of scope)
- Closure/upvalue shape (`wvor1a`/`ho15`/`pe16` in the sample) — this is
  structurally required for closures to work; reducing its resemblance to Luau's
  own upvalue model would need a different representation entirely, which is a
  bigger, riskier change than this pass. Flag if TH wants it done as a follow-up.
- `runtimeDecoys` preset field exists but is never read anywhere in `lib/emit.js`
  — pre-existing dead preset field, unrelated to this request, left alone and
  noted here as a follow-up rather than fixed silently.

## Verification actually run (see `/tmp/decstr_mirror_test2.js` for the adversarial one)
1. `codec.keyedMac` shape 0 vs shape 1: 2000 random trials, identical results.
2. `computeProtoMac` shape 0 vs shape 1: 1000 random trials, identical results.
3. Full `obfuscate()` run across all 4 presets × all 4 bundled fixtures × 2+ seeds:
   no throw, every output re-parses (vendored `luaparse`, tried as 5.4/Luau/5.1),
   output differs per seed (polymorphism intact). 32/32 passed on the final run.
4. Preset strength trend: averaged over 10 seeds on `core.lua`, VM instruction
   count goes 386 (strong) → 410 (extreme or more, see below). Initial version of
   this only scaled `noiseDensity`, and post-minify byte size did NOT reliably
   grow strong → extreme (minify compresses the added noise ops efficiently since
   they're structurally repetitive — measured averages 18874 vs 19183, close
   enough to flip on an unlucky seed). Fixed by adding a second, deterministic
   mechanism: `preset.padBytes` (0 / 512 / 2048 / 8192 for weak/normal/strong/
   extreme) — a single seeded random string literal prepended as `do local
   x="..." end`, which minify can only trim whitespace around, never shrink.
   Re-verified with a worst-case sweep: for every bundled fixture, over 20 seeds
   each, `max(outputBytes for preset N) < min(outputBytes for preset N+1)` holds
   for all three preset boundaries — **strict, guaranteed growth order by
   construction, not just on average.**
   **Bug caught and fixed during this step:** the padding was first appended
   *after* the rest of the output. Several generated chunks end in a top-level
   `return <call>`, and a `return` must be the last statement in its block —
   anything appended after it is a syntax error. Caught immediately by the
   re-parse check (24/48 failures, not subtle), fixed by prepending instead
   (always valid: a plain statement before anything else is never ends-in-return
   sensitive). Re-ran the full reparse+throw+polymorphism regression after the
   fix: 48/48 passed.
5. JS mirror of the generated `decStr` Lua function (hand-translated, not the real
   Lua — no Lua runtime in this sandbox), tested against real
   `codec.encodeBlockWithProfile` output: round-trip exact match (3000 trials,
   varying lengths), and a full sweep of every possible MAC deficit value
   confirms **zero** bytes ever survive unchanged after a mismatch (see the bug
   this caught, above).

## NOT verified — the one thing still missing
**No Lua or Luau interpreter is available in this sandbox** (no network to
install one, `apt-get install lua5.3` fails with no cached package index,
`which lua/luau/lua5.1` all empty). `npm test` / `npm run test:luau` /
`npm run stress` all exit cleanly reporting "no Lua runtime found" — they are not
broken, they simply can't run here. Everything above was verified either
algebraically, numerically (pure arithmetic, no Lua semantics involved), or via a
hand-written JS mirror of the specific Lua logic that changed.

**Next verifiable step for TH:** on a machine with `lua5.4` or `luau` installed,
run:
```
npm test            # or: LUA=/path/to/lua npm test
npm run test:luau
npm run stress
```
and build/run a couple of real presets end to end:
```
node main.js some_fixture.lua --level extreme --stats
```
then execute the `.protected.lua` output in a real Lua 5.4 and in real Luau (or
Roblox) to confirm runtime behavior, not just "it compiles and re-parses."
