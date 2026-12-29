'use strict';

/**
 * Byte level codec used by both protection layers.
 *
 *  - per-build 64 char alphabet (streamed base64 variant, no padding)
 *  - per-block keystream: st = (st * MUL + ADD) % 65521 ; key = st % 256
 *  - per-block checksum:  h = (h * 131 + byte) % 1073741823
 *
 * Everything is plain integer arithmetic so the generated Lua runs identically
 * on 5.1 / 5.2 / 5.3 / 5.4 / LuaJIT / Luau / GLua. No bit ops, no timing.
 */

const ALPHABET_POOL =
  'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789' +
  '!#$%&()*+,-.:;<=>?@[]^_{|}~';

const MOD = 65521;
const HASH_MOD = 1073741823;

function makeAlphabet(rng) {
  const pool = ALPHABET_POOL.split('');
  // Fisher-Yates with the build rng
  for (let i = pool.length - 1; i > 0; i--) {
    const j = rng.u32() % (i + 1);
    const t = pool[i]; pool[i] = pool[j]; pool[j] = t;
  }
  return pool.slice(0, 64).join('');
}

function keystream(seed, mul, add, count) {
  const out = Buffer.alloc(count);
  let st = seed % MOD;
  if (st <= 0) st = 1;
  for (let i = 0; i < count; i++) {
    st = (st * mul + add) % MOD;
    out[i] = st % 256;
  }
  return out;
}

function checksum(buf) {
  let h = 0;
  for (let i = 0; i < buf.length; i++) {
    h = (h * 131 + buf[i]) % HASH_MOD;
  }
  return h;
}

/** encrypt + encode one block; returns { data, len, hash } */
function encodeBlock(plain, alpha, seed, mul, add) {
  const ks = keystream(seed, mul, add, plain.length);
  const hash = checksum(plain);
  let out = '';
  for (let i = 0; i < plain.length; i += 3) {
    const has1 = i + 1 < plain.length;
    const has2 = i + 2 < plain.length;
    const b0 = (plain[i] + ks[i]) & 0xff;
    const b1 = has1 ? (plain[i + 1] + ks[i + 1]) & 0xff : 0;
    const b2 = has2 ? (plain[i + 2] + ks[i + 2]) & 0xff : 0;
    out += alpha[b0 >> 2];
    out += alpha[((b0 & 3) << 4) | (b1 >> 4)];
    if (has1) out += alpha[((b1 & 15) << 2) | (b2 >> 6)];
    if (has2) out += alpha[b2 & 63];
  }
  return { data: out, len: plain.length, hash };
}

function makeKeyParams(rng) {
  return {
    mul: 1000 + rng.int(60000),
    add: 1 + rng.int(65519)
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

/**
 * Convert the *raw* source form of a Lua string literal into the exact bytes
 * the Lua parser would produce. Falls back to UTF-8 of the decoded value.
 */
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
      const cp = ch.codePointAt(0);
      utf8EncodeInto(cp, out);
    }
    return Buffer.from(out);
  }
  const quote = raw[0];
  if (quote !== '"' && quote !== "'") throw new Error('bad quote');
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
  MOD,
  HASH_MOD,
  makeAlphabet,
  makeKeyParams,
  encodeBlock,
  checksum,
  keystream,
  literalBytes
};
