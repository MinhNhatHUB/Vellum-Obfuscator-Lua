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
    padBytes: 8192
  }
};

const LEVELS = ['weak', 'normal', 'strong', 'extreme'];

function getPreset(level) {
  const p = PRESETS[level];
  if (!p) throw new Error('unknown level: ' + level);
  return { ...p };
}

module.exports = { PRESETS, LEVELS, getPreset };
