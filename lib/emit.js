'use strict';

/**
 * Lua side runtime emission.
 *
 * Two independent layers are generated with matching JS encryption:
 *
 *   layer A (inner) : string constant decoder, lives *inside* the payload, so
 *                     after the container is unpacked the strings are still
 *                     encrypted with their own per-bucket keys.
 *   layer B (outer) : block container (shuffled, per-block key + checksum)
 *                     that carries the whole payload.
 *
 * Both layers are regenerated from scratch every build: alphabet, key
 * constants, identifier names, block sizes, block order and dispatch shape
 * all differ. Same input + different seed => structurally different output.
 */

const codec = require('./codec');

function tab(level) { return '  '.repeat(level); }

/**
 * Streaming base64-like decoder in Lua (used by both layers).
 * `hashCheck` adds the rolling checksum comparison.
 */
function decoderLua(n, hashCheck, failCode) {
  const L = [];
  L.push('local ' + n.dec + ' = function(' + n.s + ', ' + n.n + ', ' + n.seed + ', ' + n.want + ')');
  L.push('  local ' + n.o + ', ' + n.a + ', ' + n.b + ', ' + n.j + ', ' + n.h + ', ' + n.st + ' = {}, 0, 0, 0, 0, ' + n.seed);
  L.push('  for ' + n.i + ' = 1, #' + n.s + ' do');
  // `or 0`: a corrupted alphabet byte then decodes to garbage and trips the
  // checksum instead of throwing inside the decoder loop
  L.push('    local ' + n.v + ' = ' + n.map + '[' + n.sub + '(' + n.s + ', ' + n.i + ', ' + n.i + ')] or 0');
  L.push('    ' + n.a + ' = ' + n.a + ' * 64 + ' + n.v);
  L.push('    ' + n.b + ' = ' + n.b + ' + 6');
  L.push('    if ' + n.b + ' >= 8 then');
  L.push('      ' + n.b + ' = ' + n.b + ' - 8');
  L.push('      local ' + n.p + ' = ' + n.pw + '[' + n.b + ' + 1]');
  L.push('      local ' + n.by + ' = ' + n.floor + '(' + n.a + ' / ' + n.p + ') % 256');
  L.push('      ' + n.a + ' = ' + n.a + ' % ' + n.p);
  L.push('      ' + n.st + ' = (' + n.st + ' * ' + n.mul + ' + ' + n.add + ') % ' + codec.MOD);
  L.push('      ' + n.by + ' = (' + n.by + ' - ' + n.st + ' % 256) % 256');
  if (hashCheck) L.push('      ' + n.h + ' = (' + n.h + ' * 131 + ' + n.by + ') % ' + codec.HASH_MOD);
  L.push('      ' + n.j + ' = ' + n.j + ' + 1');
  L.push('      ' + n.o + '[' + n.j + '] = ' + n.chr + '(' + n.by + ')');
  L.push('      if ' + n.j + ' >= ' + n.n + ' then break end');
  L.push('    end');
  L.push('  end');
  if (hashCheck) {
    L.push('  if ' + n.j + ' ~= ' + n.n + ' or ' + n.h + ' ~= ' + n.want + ' then');
    L.push('    ' + failCode);
    L.push('  end');
  }
  L.push('  return ' + n.concat + '(' + n.o + ')');
  L.push('end');
  return L.join('\n');
}

function aliasPrelude(names, alpha) {
  const L = [];
  L.push('local ' + names.sub + ', ' + names.chr + ', ' + names.concat + ', ' + names.floor +
    ' = string.sub, string.char, table.concat, math.floor');
  L.push('local ' + names.alpha + ' = "' + alpha + '"');
  L.push('local ' + names.map + ' = {}');
  L.push('for ' + names.k + ' = 1, 64 do ' + names.map + '[' + names.sub + '(' + names.alpha + ', ' +
    names.k + ', ' + names.k + ')] = ' + names.k + ' - 1 end');
  L.push('local ' + names.pw + ' = {1, 2, 4, 8, 16, 32, 64, 128}');
  return L.join('\n');
}

function decoderNames(gen) {
  return {
    sub: gen.next(), chr: gen.next(), concat: gen.next(), floor: gen.next(),
    alpha: gen.next(), map: gen.next(), pw: gen.next(), dec: gen.next(),
    s: gen.next(), n: gen.next(), seed: gen.next(), want: gen.next(),
    o: gen.next(), a: gen.next(), b: gen.next(), j: gen.next(), h: gen.next(),
    st: gen.next(), i: gen.next(), v: gen.next(), p: gen.next(), by: gen.next(),
    k: gen.next(), mul: gen.next(), add: gen.next()
  };
}

/* ------------------------------------------------------------------ *
 * layer A : string constants
 * ------------------------------------------------------------------ */

function buildStringLayer(buckets, rng, gen, opts) {
  const alpha = codec.makeAlphabet(rng);
  const kp = codec.makeKeyParams(rng);
  const names = decoderNames(gen);
  const state = { alpha, kp, names };

  const innerPrelude = [
    aliasPrelude(names, alpha),
    'local ' + names.mul + ', ' + names.add + ' = ' + kp.mul + ', ' + kp.add,
    decoderLua(names, false, ''),
    'return ' + names.dec
  ].join('\n').split('\n').map(l => l ? tab(1) + l : l).join('\n');

  state.prelude = 'local ' + names.dec + ' = (function()\n' + innerPrelude + '\nend)()\n';

  let decodedBytes = 0;

  state.declFor = function (bucket) {
    const items = bucket.values.map((entry, idx) => {
      const bytes = codec.literalBytes(entry.raw, entry.value);
      decodedBytes += bytes.length;
      const seed = 1 + ((bucket.seed + idx * 7919) % (codec.MOD - 1));
      const enc = codec.encodeBlock(bytes, alpha, seed, kp.mul, kp.add);
      return names.dec + '("' + enc.data + '", ' + enc.len + ', ' + seed + ')';
    });
    if (!items.length) return null;

    const list = items.length > 4
      ? '{\n' + items.map(s => tab(2) + s).join(',\n') + '\n' + tab(1) + '}'
      : '{' + items.join(', ') + '}';

    if (!bucket.fnNode) {
      return 'local ' + bucket.name + ' = ' + list;
    }
    // contextual: decoded on first call of this function only
    const reg = opts.registryName;
    return 'local ' + bucket.name + ' = ' + reg + '[' + (bucket.id + 1) + ']\n' +
      'if ' + bucket.name + ' == nil then\n' +
      tab(1) + bucket.name + ' = ' + list + '\n' +
      tab(1) + reg + '[' + (bucket.id + 1) + '] = ' + bucket.name + '\n' +
      'end';
  };

  // registry used by contextual mode
  state.registryDecl = opts.mode === 'contextual'
    ? 'local ' + opts.registryName + ' = {}'
    : null;

  state.stats = () => ({ strings: buckets.reduce((a, b) => a + b.values.length, 0), decodedBytes });
  return state;
}

/* ------------------------------------------------------------------ *
 * layer B : block container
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
      // avoid a tiny tail block: merge it into the previous one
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
  const kp = codec.makeKeyParams(rng);
  const names = decoderNames(gen);

  const blocks = splitBlocks(payload, preset, rng);
  const entries = blocks.map((buf, idx) => {
    const seed = 1 + rng.int(codec.MOD - 2);
    const enc = codec.encodeBlock(buf, alpha, seed, kp.mul, kp.add);
    return { index: idx + 1, data: enc.data, len: enc.len, hash: enc.hash, seed };
  });
  const ordered = rng.shuffle(entries);

  const P = gen.next(), T = gen.next(), SRC = gen.next(), F = gen.next(), L = gen.next();
  const ENV = gen.next(), e = gen.next(), c = gen.next(), i = gen.next(), L0 = gen.next();
  const chunkName = gen.next();

  const hook = preset.hookGuard;
  const canary = preset.integrity.indexOf('canary') >= 0;
  const tag = 'VE2-' + preset.id.toUpperCase();
  const fail = opts.diag ? `error("${tag}-CHK", 0)` : reactionCode(opts.onTamper, names);
  const failLoad = opts.diag
    ? `error("${tag}-LOAD", 0)`
    : (opts.onTamper === 'silent' ? 'return' : (opts.onTamper === 'poison' ? 'return {}' : 'error("", 0)'));
  const failHook = opts.diag ? `error("${tag}-HOOK", 0)` : null;

  const body = [];
  body.push(aliasPrelude(names, alpha));
  body.push('local ' + names.mul + ', ' + names.add + ' = ' + kp.mul + ', ' + kp.add);
  body.push(decoderLua(names, true, fail));
  if (hook) body.push('local ' + L0 + ' = loadstring or load');

  const tableLines = ordered.map(en => '  {' + en.index + ', "' + en.data + '", ' + en.len + ', ' +
    en.hash + ', ' + en.seed + '}');
  body.push('local ' + P + ' = {\n' + tableLines.join(',\n') + '\n}');
  body.push('local ' + T + ' = {}');
  body.push('for ' + i + ' = 1, #' + P + ' do');
  body.push('  local ' + e + ' = ' + P + '[' + i + ']');
  body.push('  local ' + c + ' = ' + names.dec + '(' + e + '[2], ' + e + '[3], ' + e + '[5], ' + e + '[4])');
  body.push('  if ' + c + ' == nil then return end');
  body.push('  ' + T + '[' + e + '[1]] = ' + c);
  body.push('end');
  body.push('local ' + SRC + ' = ' + names.concat + '(' + T + ')');
  body.push(T + ' = nil');

  if (canary) {
    body.push('if ' + names.chr + '(65) ~= "A" or ' + names.sub + '("ab", 1, 1) ~= "a" then');
    body.push('  ' + SRC + ' = ' + names.sub + '(' + SRC + ', 2)');
    body.push('end');
  }
  if (hook) {
    body.push('if (loadstring or load) ~= ' + L0 + ' then');
    if (failHook) body.push('  ' + failHook);
    body.push('  ' + SRC + ' = ' + names.sub + '(' + SRC + ', 2, #' + SRC + ' - 1)');
    body.push('end');
  }

  body.push('local ' + ENV + ' = (getfenv and getfenv()) or _ENV');
  body.push('local ' + L + ' = loadstring or load');
  body.push('local ' + F + ' = ' + L + '(' + SRC + ', "=" .. "' + chunkName + '", "t", ' + ENV + ')');
  body.push(SRC + ' = nil');
  body.push('if ' + F + ' == nil then ' + failLoad + ' end');
  body.push('if setfenv and ' + ENV + ' then setfenv(' + F + ', ' + ENV + ') end');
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
