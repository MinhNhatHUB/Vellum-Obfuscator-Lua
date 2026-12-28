'use strict';

const crypto = require('crypto');

/**
 * Deterministic PRNG. Same seed + same preset => same output, which is what
 * the build manifest needs to reproduce / audit a shipped file.
 */
function makeRng(seedStr) {
  const digest = crypto.createHash('sha256').update(String(seedStr)).digest();
  let s0 = digest.readUInt32LE(0) || 0x9e3779b9;
  let s1 = digest.readUInt32LE(4) || 0x243f6a88;
  let s2 = digest.readUInt32LE(8) || 0xb7e15162;
  let s3 = digest.readUInt32LE(12) || 0x85ebca6b;

  function u32() {
    // xoshiro128** (fast, well distributed, deterministic)
    const r = Math.imul(rotl(Math.imul(s1, 5), 7), 9) >>> 0;
    const t = s1 << 9;
    s2 ^= s0; s3 ^= s1; s1 ^= s2; s0 ^= s3; s2 ^= t;
    s3 = rotl(s3, 11);
    return r;
  }
  function rotl(x, k) { return ((x << k) | (x >>> (32 - k))) >>> 0; }

  return {
    u32,
    int(n) { return n <= 0 ? 0 : u32() % n; },
    between(a, b) { return a + (u32() % (b - a + 1)); },
    pick(arr) { return arr[u32() % arr.length]; },
    chance(p) { return (u32() / 4294967296) < p; },
    shuffle(arr) {
      const out = arr.slice();
      for (let i = out.length - 1; i > 0; i--) {
        const j = u32() % (i + 1);
        const t = out[i]; out[i] = out[j]; out[j] = t;
      }
      return out;
    },
    bytes(n) {
      const b = Buffer.alloc(n);
      for (let i = 0; i < n; i++) b[i] = u32() & 0xff;
      return b;
    },
    /** short unique-ish identifier from a random pool */
    ident(len) {
      const letters = 'abcdefghijklmnopqrstuvwxyz';
      const all = letters + letters.toUpperCase() + '_';
      let out = rngPickLetter(this, letters);
      for (let i = 1; i < len; i++) out += rngPickLetter(this, all);
      return out;
    }
  };
}

function rngPickLetter(rng, pool) {
  return pool[rng.u32() % pool.length];
}

module.exports = { makeRng };
