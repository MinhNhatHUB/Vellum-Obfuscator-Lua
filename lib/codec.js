'use strict';

/**
 * Vellum v3.0 Polymorphic Byte Codec & Keyed MAC.
 *
 * Every build generates a completely independent cipher profile:
 *   - per-build 64-char streamed alphabet (no padding, shuffled Fisher-Yates)
 *   - per-build prime modulus, multiplier, additive constant, second-stage
 *     LCG/salt mixer (no fixed 65521 / 53287 / 59569 constants)
 *   - per-build dual-lane keyed MAC (prime mods, multipliers, lane salts)
 *     bound to each chunk's secret key instead of a static rolling hash
 *   - randomized chunk tuple field order for outer container entries
 *
 * All arithmetic stays safely below 2^43 so IEEE-754 doubles in
 * Lua 5.1 / 5.2 / 5.3 / 5.4 / LuaJIT / Luau produce bit-identical results.
 */

const ALPHABET_POOL =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' +
  '!#$%&()*+,-.:;<=>?@[]^_{|}~';

const STREAM_MOD_POOL = [
  65521, 65519, 65497, 65479, 65449, 65447, 65437, 65423,
  65419, 65413, 65407, 65393, 65381, 65371, 65357, 65353,
  65327, 65323, 65309, 65293, 65287, 65269, 65267, 65257,
  65239, 65213, 65203, 65183, 65179, 65173, 65171, 65167
];

const HASH_MOD_POOL = [
  1073741789, 1073741783, 1073741741, 1073741723, 1073741719,
  1073741717, 1073741689, 1073741671, 1073741663, 1073741651,
  1073741621, 1073741593, 1073741561, 1073741537, 1073741527,
  1073741503, 1073741477, 1073741467, 1073741441, 1073741419
];

const HASH_MUL_POOL = [
  131, 137, 139, 149, 151, 157, 163, 167, 173, 179, 181, 191,
  193, 197, 199, 211, 223, 227, 229, 233, 239, 241, 251, 257,
  263, 269, 271, 277, 281, 283, 293, 307, 311, 313, 317, 331,
  337, 347, 349, 353, 359, 367, 373, 379, 383, 389, 397, 401
];

// Kept for backward compatibility if anything imports them directly
const MOD = 65521;
const HASH_MOD = 1073741789;

function makeAlphabet(rng) {
  const pool = ALPHABET_POOL.split('');
  for (let i = pool.length - 1; i > 0; i--) {
    const j = rng.u32() % (i + 1);
    const t = pool[i]; pool[i] = pool[j]; pool[j] = t;
  }
  return pool.slice(0, 64).join('');
}

/**
 * Generates a full per-build cipher & keyed-MAC profile.
 */
function makeCipherProfile(rng) {
  const mod = rng.pick(STREAM_MOD_POOL);
  const mul = 1009 + rng.int(mod - 2000);
  const add = 1 + rng.int(mod - 2);
  const salt = 17 + rng.int(220);

  const hashMod = rng.pick(HASH_MOD_POOL);
  const hashMul = rng.pick(HASH_MUL_POOL);
  const hashAdd = 7 + rng.int(250);

  // Choose a distinct lane-2 prime/multiplier for keyed MAC mixing
  const hashMod2 = rng.pick(HASH_MOD_POOL.filter(m => m !== hashMod));
  const hashMul2 = rng.pick(HASH_MUL_POOL.filter(m => m !== hashMul));
  const hashAdd2 = 13 + rng.int(230);

  const macSecret = 100003 + rng.int(0x1ffffff);

  // Permutation of the 5 container entry fields: [index, data, len, mac, seed]
  const fieldOrder = rng.shuffle([0, 1, 2, 3, 4]);
  // Stream key combination variant (0: sub, 1: sub+salt-rot, 2: position-mixed)
  const mode = rng.int(3);
  // Structural variant for the h1/h2 rolling-hash update (mathematically identical
  // results, textually different formula shape — defeats exact string/regex
  // signatures built against one fixed "h1=(h1*mul+v+add)%mod" shape).
  const hashShape = rng.int(2);

  return {
    mod,
    mul,
    add,
    salt,
    hashMod,
    hashMul,
    hashAdd,
    hashMod2,
    hashMul2,
    hashAdd2,
    macSecret,
    fieldOrder,
    mode,
    hashShape
  };
}

function makeKeyParams(rng) {
  const p = makeCipherProfile(rng);
  return {
    mul: p.mul,
    add: p.add,
    mod: p.mod,
    salt: p.salt,
    profile: p
  };
}

/**
 * Generates keystream bytes for a block using a per-build cipher profile.
 */
function keystreamWithProfile(seed, profile, count) {
  const out = Buffer.alloc(count);
  const mod = profile.mod;
  let st = seed % mod;
  if (st <= 0) st = 1;
  for (let i = 0; i < count; i++) {
    st = (st * profile.mul + profile.add) % mod;
    if (profile.mode === 0) {
      out[i] = st % 256;
    } else if (profile.mode === 1) {
      out[i] = (st + profile.salt + i) % 256;
    } else {
      out[i] = (st + ((i * profile.salt) % 256)) % 256;
    }
  }
  return out;
}

/**
 * Legacy keystream helper (still supported).
 */
function keystream(seed, mul, add, count, mod) {
  const m = mod || MOD;
  const out = Buffer.alloc(count);
  let st = seed % m;
  if (st <= 0) st = 1;
  for (let i = 0; i < count; i++) {
    st = (st * mul + add) % m;
    out[i] = st % 256;
  }
  return out;
}

/**
 * Per-chunk keyed MAC (pure integer math, IEEE-754 double safe).
 * Bound to both the chunk seed and the build's secret MAC parameters.
 */
function keyedMac(buf, seed, profile) {
  let h1 = (seed * profile.hashMul + profile.macSecret) % profile.hashMod;
  let h2 = (seed * profile.hashMul2 + profile.salt) % profile.hashMod2;
  const shape = profile.hashShape || 0;
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i];
    if (shape === 0) {
      h1 = (h1 * profile.hashMul + b + profile.hashAdd) % profile.hashMod;
      h2 = (h2 * profile.hashMul2 + ((b + (h1 % 256)) % 256) + profile.hashAdd2) % profile.hashMod2;
    } else {
      // Equivalent by (a+c)%m == ((a%m)+c)%m for non-negative a,c: same result,
      // different shape (mod folded in one multiply earlier).
      h1 = ((h1 * profile.hashMul) % profile.hashMod + b + profile.hashAdd) % profile.hashMod;
      h2 = ((h2 * profile.hashMul2) % profile.hashMod2 + ((b + (h1 % 256)) % 256) + profile.hashAdd2) % profile.hashMod2;
    }
  }
  return (h1 + h2) % profile.hashMod;
}

function checksum(buf, profile) {
  if (profile) return keyedMac(buf, 0, profile);
  let h = 0;
  for (let i = 0; i < buf.length; i++) {
    h = (h * 131 + buf[i]) % HASH_MOD;
  }
  return h;
}

/**
 * Encode raw bytes using a custom 64-char alphabet (no padding).
 */
function encodeBase64Alpha(buf, alpha) {
  let out = '';
  for (let i = 0; i < buf.length; i += 3) {
    const has1 = i + 1 < buf.length;
    const has2 = i + 2 < buf.length;
    const b0 = buf[i];
    const b1 = has1 ? buf[i + 1] : 0;
    const b2 = has2 ? buf[i + 2] : 0;
    out += alpha[b0 >> 2];
    out += alpha[((b0 & 3) << 4) | (b1 >> 4)];
    if (has1) out += alpha[((b1 & 15) << 2) | (b2 >> 6)];
    if (has2) out += alpha[b2 & 63];
  }
  return out;
}

/**
 * Encrypt + encode one block with a cipher profile; returns { data, len, hash }.
 */
function encodeBlockWithProfile(plain, alpha, seed, profile, tamperBias) {
  const effectiveSeed = tamperBias ? ((seed + tamperBias) % profile.mod) || 1 : seed;
  const ks = keystreamWithProfile(effectiveSeed, profile, plain.length);
  const hash = keyedMac(plain, effectiveSeed, profile);
  const enc = Buffer.alloc(plain.length);
  for (let i = 0; i < plain.length; i++) {
    enc[i] = (plain[i] + ks[i]) & 0xff;
  }
  return {
    data: encodeBase64Alpha(enc, alpha),
    len: plain.length,
    hash
  };
}

/**
 * Legacy-compatible encodeBlock (upgrades to profile when 5th arg is a profile object).
 */
function encodeBlock(plain, alpha, seed, mulOrProfile, add) {
  if (mulOrProfile && typeof mulOrProfile === 'object') {
    return encodeBlockWithProfile(plain, alpha, seed, mulOrProfile);
  }
  const ks = keystream(seed, mulOrProfile, add, plain.length, MOD);
  const hash = checksum(plain);
  const enc = Buffer.alloc(plain.length);
  for (let i = 0; i < plain.length; i++) {
    enc[i] = (plain[i] + ks[i]) & 0xff;
  }
  return {
    data: encodeBase64Alpha(enc, alpha),
    len: plain.length,
    hash
  };
}

/* ------------------------------------------------------------------ *
 * Lua string literal -> exact bytes
 * ------------------------------------------------------------------ */

function utf8EncodeInto(cp, out) {
  if (cp < 0x80) out.push(cp);
  else if (cp < 0x800) {
    out.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
  } else if (cp < 0x10000) {
    out.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  } else {
    out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
}

function literalBytes(raw, value) {
  try {
    return parseLiteral(raw);
  } catch (e) {
    return Buffer.from(String(value), 'utf8');
  }
}

function parseLiteral(raw) {
  if (typeof raw !== 'string' || raw.length < 2) throw new Error('bad literal');
  if (raw[0] === '[') {
    const m = /^\[(=*)\[/.exec(raw);
    if (!m) throw new Error('bad long literal');
    const close = ']' + m[1] + ']';
    const start = m[0].length;
    const end = raw.lastIndexOf(close);
    if (end < 0) throw new Error('unterminated long literal');
    let body = raw.slice(start, end).replace(/\r\n|\n\r|\r/g, '\n');
    if (body[0] === '\n') body = body.slice(1);
    const out = [];
    for (const ch of body) {
      utf8EncodeInto(ch.codePointAt(0), out);
    }
    return Buffer.from(out);
  }
  const quote = raw[0];
  if (quote !== '"' && quote !== "'" && quote !== '`') throw new Error('bad quote');
  const body = raw.slice(1, raw.lastIndexOf(quote));
  const out = [];
  for (let i = 0; i < body.length; i++) {
    const ch = body[i];
    if (ch !== '\\') {
      const cp = body.codePointAt(i);
      if (cp > 0xffff) i++;
      utf8EncodeInto(cp, out);
      continue;
    }
    i++;
    const c = body[i];
    switch (c) {
      case 'a': out.push(7); break;
      case 'b': out.push(8); break;
      case 'f': out.push(12); break;
      case 'n': out.push(10); break;
      case 'r': out.push(13); break;
      case 't': out.push(9); break;
      case 'v': out.push(11); break;
      case '\\': out.push(92); break;
      case '"': out.push(34); break;
      case "'": out.push(39); break;
      case '`': out.push(96); break;
      case '{': out.push(123); break;
      case '\n':
        if (body[i + 1] === '\r') i++;
        out.push(10);
        break;
      case '\r':
        if (body[i + 1] === '\n') i++;
        out.push(10);
        break;
      case 'x': {
        const hex = body.slice(i + 1, i + 3);
        if (!/^[0-9a-fA-F]{2}$/.test(hex)) throw new Error('bad \\x');
        out.push(parseInt(hex, 16));
        i += 2;
        break;
      }
      case 'z': {
        while (i + 1 < body.length && /\s/.test(body[i + 1])) i++;
        break;
      }
      case 'u': {
        const m = /^\{([0-9a-fA-F]+)\}/.exec(body.slice(i + 1));
        if (!m) throw new Error('bad \\u');
        utf8EncodeInto(parseInt(m[1], 16), out);
        i += m[0].length;
        break;
      }
      default: {
        if (c >= '0' && c <= '9') {
          let ds = '';
          while (ds.length < 3 && body[i] >= '0' && body[i] <= '9') {
            ds += body[i];
            i++;
          }
          i--;
          const v = parseInt(ds, 10);
          if (v > 255) throw new Error('byte escape out of range');
          out.push(v);
        } else {
          throw new Error('unknown escape \\' + c);
        }
      }
    }
  }
  return Buffer.from(out);
}

module.exports = {
  ALPHABET_POOL,
  STREAM_MOD_POOL,
  HASH_MOD_POOL,
  HASH_MUL_POOL,
  MOD,
  HASH_MOD,
  makeAlphabet,
  makeCipherProfile,
  makeKeyParams,
  encodeBlock,
  encodeBlockWithProfile,
  encodeBase64Alpha,
  keyedMac,
  checksum,
  keystream,
  keystreamWithProfile,
  literalBytes
};
