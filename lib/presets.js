'use strict';

/**
 * Vellum v2.0 presets.
 *
 * Only three levels exist on purpose: weak / normal / strong.
 * Every level is a superset of the previous one, so behaviour is predictable
 * and the runtime cost is a known multiple of the level below.
 */

const PRESETS = {
  weak: {
    id: 'weak',
    label: { vi: 'Yếu', en: 'Weak' },
    rename: true,          // scope-aware local renaming
    strings: 'flat',       // single eager string table (fast, one decode pass)
    opaque: false,         // no opaque guards
    cff: false,            // no control-flow flattening
    container: 'single',   // one encrypted block, no shuffling
    integrity: 'chunk',    // per-block checksum only
    hookGuard: false,      // no runtime hook canary
    chunkMin: 16384,
    chunkMax: 65536,
    runtimeDecoys: false
  },
  normal: {
    id: 'normal',
    label: { vi: 'Bình thường', en: 'Normal' },
    rename: true,
    strings: 'segmented',  // several independent tables, decoded once at load
    opaque: true,
    cff: false,
    container: 'blocks',   // many blocks, shuffled order, per-block checksum
    integrity: 'chunk+shape',
    hookGuard: false,
    chunkMin: 1024,
    chunkMax: 6144,
    runtimeDecoys: true
  },
  strong: {
    id: 'strong',
    label: { vi: 'Mạnh mẽ', en: 'Strong' },
    rename: true,
    strings: 'contextual', // per-function lazy buckets (decoded on first call)
    opaque: true,
    cff: true,             // statement-level control-flow flattening
    container: 'blocks',
    integrity: 'chunk+shape+canary',
    hookGuard: true,
    chunkMin: 768,
    chunkMax: 3584,
    runtimeDecoys: true
  }
};

const LEVELS = ['weak', 'normal', 'strong'];

function getPreset(level) {
  const p = PRESETS[level];
  if (!p) throw new Error('unknown level: ' + level);
  return { ...p };
}

module.exports = { PRESETS, LEVELS, getPreset };
