'use strict';

/**
 * Vellum v3.0 Lua/Luau Container & String Layer Emitter.
 *
 * Upgraded across all weaknesses identified in the v2.0 audit:
 *   - Per-build randomized cipher profile (mod, mul, add, salt, mode, dual-lane MAC primes/muls)
 *   - Per-build randomized container entry tuple field order (no fixed e[1..5])
 *   - Silent key-bound anti-tamper: behavioral probes and hook guards fold
 *     directly into decryption seed/key state (tampering silently corrupts output)
 *   - Clean Luau / Roblox runtime path (`_ENV`, `buffer` fast path, optional `getfenv`/`setfenv`)
 *   - Polymorphic chunkname, decoder parameter order, and wrapper structure
 */

const codec = require('./codec');

function tab(level) { return '  '.repeat(level); }

function ksExprFor(cipher, stVar, jVar) {
  if (cipher.mode === 0) return stVar + ' % 256';
  if (cipher.mode === 1) return '(' + stVar + ' + ' + cipher.salt + ' + ' + jVar + ') % 256';
  return '(' + stVar + ' + ((' + jVar + ' * ' + cipher.salt + ') % 256)) % 256';
}

/**
 * Streaming base64-like decoder in Lua/Luau using per-build cipher profile + dual-lane keyed MAC.
 */
function decoderLua(n, cipher, hashCheck, failCode, paramOrder) {
  const po = paramOrder || [0, 1, 2, 3]; // logical [s, n, seed, want] -> arg position
  const logicalParams = [n.s, n.n, n.seed, n.want];
  const args = [0, 1, 2, 3];
  for (let i = 0; i < 4; i++) args[po[i]] = logicalParams[i];
  const sig = hashCheck ? args.join(', ') : args.filter(x => x !== n.want).join(', ');

  const L = [];
  L.push('local ' + n.dec + ' = function(' + sig + ')');
  L.push('  local ' + n.o + ', ' + n.a + ', ' + n.b + ', ' + n.j + ' = {}, 0, 0, 0');
  L.push('  local ' + n.st + ' = ' + n.seed + ' % ' + cipher.mod);
  L.push('  if ' + n.st + ' <= 0 then ' + n.st + ' = 1 end');
  if (hashCheck) {
    L.push('  local ' + n.h1 + ' = (' + n.seed + ' * ' + cipher.hashMul + ' + ' + cipher.macSecret + ') % ' + cipher.hashMod);
    L.push('  local ' + n.h2 + ' = (' + n.seed + ' * ' + cipher.hashMul2 + ' + ' + cipher.salt + ') % ' + cipher.hashMod2);
  }
  L.push('  local _ub = ' + n.bufLib + ' ~= nil and ' + n.bufLib + '.fromstring ~= nil and ' + n.bufLib + '.readu8 ~= nil');
  L.push('  local _sb = _ub and ' + n.bufLib + '.fromstring(' + n.s + ') or nil');
  L.push('  for ' + n.i + ' = 1, #' + n.s + ' do');
  L.push('    local _ch = _ub and ' + n.chr + '(' + n.bufLib + '.readu8(_sb, ' + n.i + ' - 1)) or ' + n.sub + '(' + n.s + ', ' + n.i + ', ' + n.i + ')');
  L.push('    local ' + n.v + ' = ' + n.map + '[_ch] or 0');
  L.push('    ' + n.a + ' = ' + n.a + ' * 64 + ' + n.v);
  L.push('    ' + n.b + ' = ' + n.b + ' + 6');
  L.push('    if ' + n.b + ' >= 8 then');
  L.push('      ' + n.b + ' = ' + n.b + ' - 8');
  L.push('      local ' + n.p + ' = ' + n.pw + '[' + n.b + ' + 1]');
  L.push('      local ' + n.by + ' = ' + n.floor + '(' + n.a + ' / ' + n.p + ') % 256');
  L.push('      ' + n.a + ' = ' + n.a + ' % ' + n.p);
  L.push('      ' + n.st + ' = (' + n.st + ' * ' + cipher.mul + ' + ' + cipher.add + ') % ' + cipher.mod);
  L.push('      ' + n.by + ' = (' + n.by + ' - ' + ksExprFor(cipher, n.st, n.j) + ') % 256');
  if (hashCheck) {
    L.push('      ' + n.h1 + ' = (' + n.h1 + ' * ' + cipher.hashMul + ' + ' + n.by + ' + ' + cipher.hashAdd + ') % ' + cipher.hashMod);
    L.push('      ' + n.h2 + ' = (' + n.h2 + ' * ' + cipher.hashMul2 + ' + ((' + n.by + ' + (' + n.h1 + ' % 256)) % 256) + ' + cipher.hashAdd2 + ') % ' + cipher.hashMod2);
  }
  L.push('      ' + n.j + ' = ' + n.j + ' + 1');
  L.push('      ' + n.o + '[' + n.j + '] = ' + n.chr + '(' + n.by + ')');
  L.push('      if ' + n.j + ' >= ' + n.n + ' then break end');
  L.push('    end');
  L.push('  end');
  if (hashCheck) {
    L.push('  local _mac = (' + n.h1 + ' + ' + n.h2 + ') % ' + cipher.hashMod);
    L.push('  if ' + n.j + ' ~= ' + n.n + ' or _mac ~= ' + n.want + ' then');
    L.push('    ' + failCode);
    L.push('  end');
  }
  L.push('  return ' + n.concat + '(' + n.o + ')');
  L.push('end');
  return L.join('\n');
}

function aliasPrelude(names, alpha) {
  const L = [];
  L.push('local ' + names.sub + ', ' + names.byte + ', ' + names.chr + ', ' + names.concat + ', ' + names.floor +
    ' = string.sub, string.byte, string.char, table.concat, math.floor');
  L.push('local ' + names.bufLib + ' = (type(buffer) == "table" and buffer) or nil');
  L.push('local ' + names.alpha + ' = "' + alpha + '"');
  L.push('local ' + names.map + ' = {}');
  L.push('for ' + names.k + ' = 1, 64 do ' + names.map + '[' + names.sub + '(' + names.alpha + ', ' +
    names.k + ', ' + names.k + ')] = ' + names.k + ' - 1 end');
  L.push('local ' + names.pw + ' = {1, 2, 4, 8, 16, 32, 64, 128}');
  return L.join('\n');
}

function decoderNames(gen) {
  return {
    sub: gen.next(), byte: gen.next(), chr: gen.next(), concat: gen.next(), floor: gen.next(),
    bufLib: gen.next(), alpha: gen.next(), map: gen.next(), pw: gen.next(), dec: gen.next(),
    s: gen.next(), n: gen.next(), seed: gen.next(), want: gen.next(),
    o: gen.next(), a: gen.next(), b: gen.next(), j: gen.next(), h1: gen.next(), h2: gen.next(),
    st: gen.next(), i: gen.next(), v: gen.next(), p: gen.next(), by: gen.next(),
    k: gen.next(), probe: gen.next(), delta: gen.next()
  };
}

/* ------------------------------------------------------------------ *
 * layer A : string constants (inside container payload)
 * ------------------------------------------------------------------ */

function buildStringLayer(buckets, rng, gen, opts) {
  const alpha = codec.makeAlphabet(rng);
  const cipher = codec.makeCipherProfile(rng);
  const names = decoderNames(gen);
  const paramOrder = rng.shuffle([0, 1, 2, 3]);
  const state = { alpha, cipher, names, paramOrder };

  const innerPrelude = [
    aliasPrelude(names, alpha),
    decoderLua(names, cipher, false, '', paramOrder),
    'return ' + names.dec
  ].join('\n').split('\n').map(l => l ? tab(1) + l : l).join('\n');

  state.prelude = 'local ' + names.dec + ' = (function()\n' + innerPrelude + '\nend)()\n';

  let decodedBytes = 0;

  state.declFor = function (bucket) {
    const items = bucket.values.map((entry, idx) => {
      const bytes = codec.literalBytes(entry.raw, entry.value);
      decodedBytes += bytes.length;
      const seed = 1 + ((bucket.seed + idx * 7919) % (cipher.mod - 1));
      const enc = codec.encodeBlockWithProfile(bytes, alpha, seed, cipher);
      const callMap = ['"' + enc.data + '"', String(enc.len), String(seed)];
      const orderedArgs = new Array(4);
      for (let j = 0; j < 3; j++) orderedArgs[paramOrder[j]] = callMap[j];
      return names.dec + '(' + orderedArgs.filter(x => x !== undefined).join(', ') + ')';
    });
    if (!items.length) return null;

    const list = items.length > 4
      ? '{\n' + items.map(s => tab(2) + s).join(',\n') + '\n' + tab(1) + '}'
      : '{' + items.join(', ') + '}';

    if (!bucket.fnNode) {
      return 'local ' + bucket.name + ' = ' + list;
    }
    const reg = opts.registryName;
    return 'local ' + bucket.name + ' = ' + reg + '[' + (bucket.id + 1) + ']\n' +
      'if ' + bucket.name + ' == nil then\n' +
      tab(1) + bucket.name + ' = ' + list + '\n' +
      tab(1) + reg + '[' + (bucket.id + 1) + '] = ' + bucket.name + '\n' +
      'end';
  };

  state.registryDecl = opts.mode === 'contextual'
    ? 'local ' + opts.registryName + ' = {}'
    : null;

  state.stats = () => ({ strings: buckets.reduce((a, b) => a + b.values.length, 0), decodedBytes });
  return state;
}

/* ------------------------------------------------------------------ *
 * layer B : polymorphic block container (with silent key-bound anti-tamper)
 * ------------------------------------------------------------------ */

function splitBlocks(buf, preset, rng) {
  if (preset.container === 'single' || buf.length <= preset.chunkMin) return [buf];
  const out = [];
  let off = 0;
  while (off < buf.length) {
    const span = preset.chunkMin + rng.int(Math.max(1, preset.chunkMax - preset.chunkMin + 1));
    const end = Math.min(buf.length, off + span);
    out.push(buf.slice(off, end));
    off = end;
    if (buf.length - off < preset.chunkMin / 2 && off < buf.length) {
      const tail = buf.slice(off);
      const merged = Buffer.concat([out.pop(), tail]);
      out.push(merged);
      break;
    }
  }
  return out;
}

function reactionCode(policy, names) {
  if (policy === 'silent') return 'return nil';
  if (policy === 'poison') return 'return ' + names.concat + '(' + names.o + ')';
  return 'error("", 0)';
}

function emitContainer(payload, preset, rng, gen, opts) {
  const alpha = codec.makeAlphabet(rng);
  const cipher = codec.makeCipherProfile(rng);
  const names = decoderNames(gen);
  const paramOrder = rng.shuffle([0, 1, 2, 3]);
  const fo = cipher.fieldOrder; // [0=index, 1=data, 2=len, 3=hash, 4=seed] -> physical slot

  const blocks = splitBlocks(payload, preset, rng);
  const entries = blocks.map((buf, idx) => {
    const seed = 1 + rng.int(cipher.mod - 2);
    const enc = codec.encodeBlockWithProfile(buf, alpha, seed, cipher);
    return { index: idx + 1, data: enc.data, len: enc.len, hash: enc.hash, seed };
  });
  const ordered = rng.shuffle(entries);

  const P = gen.next(), T = gen.next(), SRC = gen.next(), F = gen.next(), L = gen.next();
  const ENV = gen.next(), e = gen.next(), c = gen.next(), i = gen.next(), L0 = gen.next();
  const chunkName = gen.next();

  const hook = preset.hookGuard;
  const canary = preset.integrity.indexOf('canary') >= 0;
  const tag = 'VE3-' + preset.id.toUpperCase();
  const fail = opts.diag ? `error("${tag}-CHK", 0)` : reactionCode(opts.onTamper, names);
  const failLoad = opts.diag
    ? `error("${tag}-LOAD", 0)`
    : (opts.onTamper === 'silent' ? 'return' : (opts.onTamper === 'poison' ? 'return {}' : 'error("", 0)'));
  const failHook = opts.diag ? `error("${tag}-HOOK", 0)` : null;

  const probeSalt = 1009 + rng.int(50000);
  const probeMod = 65521;
  const expectedProbe = (86 * 31 + 101 * 17 + 2 + 2 + 3 + probeSalt) % probeMod;

  const body = [];
  body.push(aliasPrelude(names, alpha));
  body.push(decoderLua(names, cipher, true, fail, paramOrder));

  if (hook) body.push('local ' + L0 + ' = loadstring or load');

  // Behavioral probe folded straight into the block seed (silent drift on tamper!)
  if (canary) {
    body.push('local ' + names.probe + ' = ((' + names.byte + '("V") * 31 + ' + names.byte + '("e") * 17 + #' +
      names.sub + '("abc", 2, 3) + #' + names.concat + '({"x", "y"}) + ' + names.floor + '(7 / 2)) + ' +
      probeSalt + ') % ' + probeMod);
    body.push('local ' + names.delta + ' = ' + names.probe + ' - ' + expectedProbe);
  } else {
    body.push('local ' + names.delta + ' = 0');
  }

  if (hook) {
    body.push('if (loadstring or load) ~= ' + L0 + ' then');
    if (failHook) body.push('  ' + failHook);
    // Feed hook mismatch into key delta instead of obvious bare error / string slice
    body.push('  ' + names.delta + ' = ' + names.delta + ' + ' + (17 + rng.int(500)));
    body.push('end');
  }

  const tableLines = ordered.map(en => {
    const logical = [
      String(en.index),
      '"' + en.data + '"',
      String(en.len),
      String(en.hash),
      String(en.seed)
    ];
    const phys = new Array(5);
    for (let j = 0; j < 5; j++) phys[fo[j]] = logical[j];
    return '  {' + phys.join(', ') + '}';
  });

  const idxSlot = fo[0] + 1;
  const dataSlot = fo[1] + 1;
  const lenSlot = fo[2] + 1;
  const hashSlot = fo[3] + 1;
  const seedSlot = fo[4] + 1;

  body.push('local ' + P + ' = {\n' + tableLines.join(',\n') + '\n}');
  body.push('local ' + T + ' = {}');
  body.push('for ' + i + ' = 1, #' + P + ' do');
  body.push('  local ' + e + ' = ' + P + '[' + i + ']');
  const decArgsLogical = [
    e + '[' + dataSlot + ']',
    e + '[' + lenSlot + ']',
    '(' + e + '[' + seedSlot + '] + ' + names.delta + ')',
    e + '[' + hashSlot + ']'
  ];
  const decArgsOrdered = new Array(4);
  for (let j = 0; j < 4; j++) decArgsOrdered[paramOrder[j]] = decArgsLogical[j];
  body.push('  local ' + c + ' = ' + names.dec + '(' + decArgsOrdered.join(', ') + ')');
  body.push('  if ' + c + ' == nil then return end');
  body.push('  ' + T + '[' + e + '[' + idxSlot + ']] = ' + c);
  body.push('end');
  body.push('local ' + SRC + ' = ' + names.concat + '(' + T + ')');
  body.push(T + ' = nil');

  const isLuauTarget = String(opts.target || '').toLowerCase() === 'luau';
  if (isLuauTarget) {
    body.push('local ' + ENV + ' = _ENV or (type(getfenv) == "function" and getfenv(1)) or _G');
  } else {
    body.push('local ' + ENV + ' = (type(getfenv) == "function" and getfenv()) or _ENV');
  }
  body.push('local ' + L + ' = loadstring or load');
  body.push('local ' + F + ' = ' + L + '(' + SRC + ', "=" .. "' + chunkName + '", "t", ' + ENV + ')');
  body.push(SRC + ' = nil');
  body.push('if ' + F + ' == nil then ' + failLoad + ' end');
  body.push('if type(setfenv) == "function" and ' + ENV + ' then setfenv(' + F + ', ' + ENV + ') end');
  body.push('return ' + F + '(...)');

  const inner = body.map(l => l.split('\n').map(x => x ? tab(1) + x : x).join('\n')).join('\n');

  let code;
  if (rng.chance(0.5)) {
    code = 'return (function(...)\n' + inner + '\nend)(...)\n';
  } else {
    const boot = gen.next();
    code = 'local ' + boot + ' = function(...)\n' + inner + '\nend\nreturn ' + boot + '(...)\n';
  }
  return {
    code,
    stats: {
      blocks: blocks.length,
      payloadBytes: payload.length,
      outputBytes: Buffer.byteLength(code, 'utf8')
    }
  };
}

module.exports = { buildStringLayer, emitContainer, decoderLua, aliasPrelude, decoderNames };
