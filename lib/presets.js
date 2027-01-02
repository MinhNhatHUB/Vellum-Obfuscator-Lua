'use strict';

/**
 * Vellum v3.0 presets.
 *
 *   weak    - rename + encrypted strings + polymorphic single-block container (fastest)
 *   normal  - + segmented strings + opaque guards + shuffled multi-block MAC container
 *   strong  - custom Register VM bytecode (NO loadstring/load!), shuffled opcodes,
 *             encrypted constants, per-proto keyed MAC bound into opcode decoding,
 *             behavioral silent anti-tamper, Luau/Roblox ready (max protection)
 */

const PRESETS = {
  weak: {
    id: 'weak',
    label: { vi: 'Yếu', en: 'Weak' },
    vm: false,             // container mode (use --vm to force VM)
    rename: true,          // scope-aware local renaming
    strings: 'flat',       // single eager string table (fast, one decode pass)
    opaque: false,         // no opaque guards
    cff: false,            // no control-flow flattening
    container: 'single',   // one encrypted block, randomized cipher/MAC
    integrity: 'chunk',    // per-block keyed MAC
    hookGuard: false,      // no runtime hook canary
    chunkMin: 16384,
    chunkMax: 65536,
    runtimeDecoys: false,
    noiseDensity: 0,       // VM junk-op density (only applies when --vm is forced)
    padBytes: 0             // guaranteed extra output size, see build.js appendPadding
  },
  normal: {
    id: 'normal',
    label: { vi: 'Bình thường', en: 'Normal' },
    vm: false,
    rename: true,
    strings: 'segmented',  // several independent tables, decoded once at load
    opaque: true,
    cff: false,
    container: 'blocks',   // many blocks, shuffled order, per-block keyed MAC
    integrity: 'chunk+shape',
    hookGuard: false,
    chunkMin: 1024,
    chunkMax: 6144,
    runtimeDecoys: true,
    noiseDensity: 0.04,
    padBytes: 512
  },
  strong: {
    id: 'strong',
    label: { vi: 'Mạnh mẽ (VM)', en: 'Strong (VM)' },
    vm: true,              // full custom register VM (no loadstring/load!)
    rename: true,
    strings: 'contextual', // used if falling back to container mode
    opaque: true,
    cff: true,             // used if falling back to container mode
    container: 'blocks',
    integrity: 'chunk+shape+canary+mac',
    hookGuard: true,
    chunkMin: 768,
    chunkMax: 3584,
    runtimeDecoys: true,
    noiseDensity: 0.08,
    padBytes: 2048
  },
  extreme: {
    id: 'extreme',
    label: { vi: 'Cực mạnh (VM+)', en: 'Extreme (VM+)' },
    vm: true,               // full custom register VM (no loadstring/load!)
    rename: true,
    strings: 'contextual',  // used if falling back to container mode
    opaque: true,
    cff: true,              // used if falling back to container mode
    container: 'blocks',
    integrity: 'chunk+shape+canary+mac',
    hookGuard: true,
    chunkMin: 256,          // smaller blocks => more blocks => longer, noisier container fallback
    chunkMax: 1536,
    runtimeDecoys: true,
    noiseDensity: 0.4,      // heavy junk-op interleave: longer bytecode, harder to read the real control flow
    numberSplit: 0.85,      // constant-obfuscation strength (0..1)
    decoys: 3,              // never-taken fake-code blocks
    vmWrap: true,           // VM script wrapped in a second encrypted container (needs loadstring)
    padBytes: 8192
  },

  roblox: {
    id: 'roblox',
    label: { vi: 'Roblox (VM)', en: 'Roblox (VM)' },
    roblox: true,           // NO loadstring / load anywhere: LocalScript + Script safe
    vm: true,
    rename: true,
    strings: 'contextual',
    opaque: true,
    cff: true,
    container: 'blocks',
    integrity: 'chunk+shape+canary+mac',
    hookGuard: true,
    chunkMin: 768,
    chunkMax: 3584,
    runtimeDecoys: true,
    noiseDensity: 0.06,
    numberSplit: 0.75,
    decoys: 2,
    vmWrap: false,          // an outer container needs loadstring -> not Roblox-safe
    padBytes: 1024
  },

  'roblox-max': {
    id: 'roblox-max',
    label: { vi: 'Roblox tối đa (VM+)', en: 'Roblox Max (VM+)' },
    roblox: true,
    vm: true,
    rename: true,
    strings: 'contextual',
    opaque: true,
    cff: true,
    container: 'blocks',
    integrity: 'chunk+shape+canary+mac',
    hookGuard: true,
    chunkMin: 256,
    chunkMax: 1536,
    runtimeDecoys: true,
    noiseDensity: 0.35,     // heavy junk-op interleave
    numberSplit: 0.9,
    decoys: 4,
    vmWrap: false,
    padBytes: 4096
  },

  bigfile: {
    id: 'bigfile',
    label: { vi: 'File nặng (VM, tối ưu)', en: 'Big file (VM, tuned)' },
    vm: true,
    rename: true,
    strings: 'flat',
    opaque: true,
    cff: false,
    container: 'blocks',
    integrity: 'chunk+shape',
    hookGuard: false,
    chunkMin: 4096,
    chunkMax: 32768,
    runtimeDecoys: false,
    noiseDensity: 0,        // zero junk ops: a 1 MB script stays a real 1 MB script
    numberSplit: 0,
    decoys: 0,
    vmWrap: false,
    padBytes: 0,
    autoTune: false
  }
};


// v4.1 — bounded-checksum opaque guards (layers.insertOpaqueGuards). Cheap on
// Luau, skipped entirely for the big-file preset so size stays linear.
const GUARDS = { weak: 0, normal: 1, strong: 2, extreme: 3, roblox: 2, 'roblox-max': 4, bigfile: 0 };
for (const key of Object.keys(PRESETS)) {
  if (PRESETS[key].guards === undefined) PRESETS[key].guards = GUARDS[key] || 0;
}

const LEVELS = ['weak', 'normal', 'strong', 'extreme', 'roblox', 'roblox-max', 'bigfile'];

/** Presets whose output never calls loadstring/load: safe inside Roblox scripts. */
const ROBLOX_SAFE = LEVELS.filter(l => !!PRESETS[l].roblox);

function getPreset(level) {
  const p = PRESETS[level];
  if (!p) throw new Error('unknown level: ' + level);
  return { ...p };
}

module.exports = { PRESETS, LEVELS, ROBLOX_SAFE, getPreset };
