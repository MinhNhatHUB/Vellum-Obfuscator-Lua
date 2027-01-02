'use strict';

const crypto = require('crypto');
const luaparse = require('./vendor/luaparse');

const { getPreset, LEVELS } = require('./presets');
const { makeRng } = require('./rng');
const { NameGen, renameLocals, collectStrings, insertOpaque, flattenTree, containsType, countListLocals } = require('./transform');
const codegen = require('./codegen');
const { buildStringLayer, emitContainer } = require('./emit');
const codec = require('./codec');
const { makeVmProfile } = require('./vm/opcodes');
const { compileChunk, VmUnsupportedError } = require('./vm/compiler');
const { emitVmScript } = require('./vm/runtime');
const { minifyLua, formatCheck } = require('./minify');
const { numberSplit, insertDecoyBlocks, insertOpaqueGuards } = require('./layers');

const VERSION = '4.0.0';

const PARSE_ORDER = ['5.4', '5.3', 'Luau', '5.2', '5.1', 'LuaJIT'];

const TARGETS = {
  lua51: '5.1', lua52: '5.2', lua53: '5.3', lua54: '5.4', lua55: '5.4',
  luau: 'Luau', luajit: 'LuaJIT', fivem: '5.3', glua: '5.1'
};

const CONTAINER_RESERVED = new Set([
  'string', 'table', 'math', 'buffer', 'bit32', 'bit', 'load', 'loadstring',
  'getfenv', 'setfenv', 'error', 'type', 'tonumber', 'tostring', 'select',
  'unpack', 'getmetatable', 'next', '_ENV', '_G'
]);

const SECRET_HINTS = [
  { re: /https?:\/\/(discord\.com|discordapp\.com)\/api\/webhooks\//i, label: 'Discord webhook URL' },
  { re: /\b(api[_-]?key|secret[_-]?key|access[_-]?token|private[_-]?key)\s*=\s*["'][^"']{8,}/i, label: 'hardcoded API/secret key' },
  { re: /\b(password|passwd)\s*=\s*["'][^"']{6,}/i, label: 'hardcoded password' }
];

function detectClientSecrets(source) {
  const hits = [];
  for (const h of SECRET_HINTS) {
    if (h.re.test(source)) hits.push(h.label);
  }
  return hits;
}

/**
 * Safely minify final Lua/Luau output: never ships a minified build that doesn't
 * re-parse. Falls back to the original (unminified) code and records a warning.
 */
function applyMinify(output, luaVersion, opts, warnings) {
  if (opts && opts.minify === false) return { code: output, applied: false };
  let minified;
  try {
    minified = minifyLua(output, { removeSemicolons: true });
  } catch (e) {
    warnings.push('minify skipped (' + (e && e.message) + ')');
    return { code: output, applied: false };
  }
  const check = formatCheck(minified, luaVersion);
  if (!check.ok) {
    warnings.push('minify skipped (minified build failed to re-parse: ' + check.error + ')');
    return { code: output, applied: false };
  }
  return {
    code: minified,
    applied: true,
    beforeBytes: Buffer.byteLength(output, 'utf8'),
    afterBytes: Buffer.byteLength(minified, 'utf8')
  };
}

// Deterministic (seeded) filler so a preset's minimum output size doesn't depend on
// how much the random noise-op injector happened to add — guarantees weak < normal
// < strong < extreme in bytes regardless of RNG variance. Appended as a single inert
// `do local _x="..." end` block: valid anywhere at chunk level, no side effects, and
// (unlike the junk VM opcodes) a plain string literal that the minifier can only
// strip whitespace from, never shrink away.
const PAD_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_';
const IDENT_START = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_';
function randIdent(rng, len) {
  let s = IDENT_START[rng.int(IDENT_START.length)];
  for (let i = 1; i < len; i++) s += PAD_CHARS[rng.int(PAD_CHARS.length)];
  return s;
}
function appendPadding(output, preset, rng) {
  if (!preset.padBytes) return output;
  const name = randIdent(rng, 6 + rng.int(6));
  let s = '';
  for (let i = 0; i < preset.padBytes; i++) s += PAD_CHARS[rng.int(PAD_CHARS.length)];
  // Prepended, not appended: the emitted chunk very often ends in a top-level
  // `return <call>`, and a `return` must be the last statement in its block —
  // anything appended after it is a syntax error. A leading statement is always
  // safe regardless of how the chunk ends.
  return `do local ${name}="${s}" end\n` + output;
}

function tryParse(source, preferred) {
  let lastErr = null;
  const order = preferred && PARSE_ORDER.indexOf(preferred) >= 0
    ? [preferred].concat(PARSE_ORDER.filter(v => v !== preferred))
    : PARSE_ORDER;
  for (const luaVersion of order) {
    try {
      const ast = luaparse.parse(source, {
        luaVersion,
        comments: false,
        scope: false,
        locations: false,
        ranges: false,
        extendedIdentifiers: true
      });
      return { ast, luaVersion };
    } catch (e) {
      lastErr = e;
    }
  }
  return { ast: null, luaVersion: null, error: lastErr };
}

function collectAllIdentifiers(ast) {
  const out = new Set();
  (function walk(node) {
    if (node.type === 'Identifier') out.add(node.name);
    for (const key of Object.keys(node)) {
      const v = node[key];
      if (Array.isArray(v)) v.forEach(c => c && typeof c.type === 'string' && walk(c));
      else if (v && typeof v.type === 'string') walk(v);
    }
  })(ast);
  return out;
}

function insertBucketDecls(ast, buckets, stringLayer) {
  const chunkDecls = [];
  for (const bucket of buckets) {
    const decl = stringLayer.declFor(bucket);
    if (!decl) continue;
    if (bucket.fnNode) {
      bucket.fnNode.body.unshift({ type: 'RawExpression', code: decl });
    } else {
      chunkDecls.push({ type: 'RawExpression', code: decl });
    }
  }
  if (chunkDecls.length) ast.body.unshift(...chunkDecls);
  return ast;
}

/**
 * Main entry point.
 * @param {string} source Lua / Luau source
 * @param {object} options { level, seed, onTamper, diag, noCff, target, vm, noVm }
 */
function obfuscate(source, options) {
  const opts = options || {};
  const level = LEVELS.indexOf(opts.level) >= 0 ? opts.level : 'strong';
  const preset = getPreset(level);
  const seed = opts.seed || crypto.randomBytes(9).toString('hex');
  const rng = makeRng('vellum3|' + level + '|' + seed);

  const warnings = [];
  const inputBytes = Buffer.byteLength(source, 'utf8');

  // Architecture advisory: warn about sensitive secrets placed client-side
  const secretHits = detectClientSecrets(source);
  if (secretHits.length) {
    warnings.push('security advisory: detected ' + secretHits.join(', ') +
      ' in client script — move secrets/auth checks to the server');
  }

  const preferred = TARGETS[String(opts.target || '').toLowerCase()] || null;
  const parsed = tryParse(source, preferred);
  let ast = parsed.ast;
  let usedAst = false;
  let usedVm = false;
  let vmStats = null;

  const wantVm = opts.noVm ? false : (opts.vm !== undefined ? !!opts.vm : !!preset.vm);

  // Fast path: custom Register VM mode (NO loadstring / load, no plaintext source in memory!)
  if (ast && wantVm) {
    try {
      const rootProto = compileChunk(ast, rng, {
        injectNoise: !!preset.noiseDensity,
        noiseDensity: preset.noiseDensity || 0
      });
      const alpha = codec.makeAlphabet(rng);
      const cipher = codec.makeCipherProfile(rng);
      const vmProfile = makeVmProfile(rng);
      const vmGen = new NameGen(rng, CONTAINER_RESERVED);
      const emitted = emitVmScript(rootProto, alpha, cipher, vmProfile, rng, vmGen);

      usedVm = true;
      vmStats = emitted.stats;

      const padded = appendPadding(emitted.code, preset, rng);
      const minifyRes = applyMinify(padded, parsed.luaVersion, opts, warnings);
      const output = minifyRes.code;

      const buildId = crypto.createHash('sha256')
        .update(seed + '|' + level + '|vm|' + inputBytes + '|' + output.length)
        .digest('hex').slice(0, 12);

      const stats = {
        version: VERSION,
        level,
        seed,
        buildId,
        mode: 'vm',
        inputBytes,
        outputBytes: Buffer.byteLength(output, 'utf8'),
        ratio: +(Buffer.byteLength(output, 'utf8') / Math.max(1, inputBytes)).toFixed(2),
        parsedWith: parsed.luaVersion,
        astPassApplied: true,
        vmUsed: true,
        vm: vmStats,
        layers: {
          vm: true,
          rename: false,
          strings: 'vm-encrypted',
          opaque: 0,
          cff: false,
          keyedMac: true,
          silentAntiTamper: true
        },
        strings: vmStats.constants,
        stringBuckets: vmStats.protos,
        blocks: vmStats.protos,
        payloadBytes: vmStats.instructions * 4,
        onTamper: opts.onTamper || 'silent',
        diag: !!opts.diag,
        minify: minifyRes.applied
          ? { applied: true, beforeBytes: minifyRes.beforeBytes, afterBytes: minifyRes.afterBytes }
          : { applied: false },
        warnings
      };

      return { code: output, stats, buildId };
    } catch (e) {
      if (e instanceof VmUnsupportedError) {
        warnings.push('VM mode skipped (' + e.message + '), falling back to v3 polymorphic container');
      } else {
        warnings.push('VM compilation error (' + (e && e.message) + '), falling back to v3 polymorphic container');
      }
    }
  } else if (!ast && wantVm) {
    warnings.push('VM mode skipped (input could not be parsed), falling back to container-only protection');
  }

  let code = source;
  let buckets = [];
  let stringLayer = null;
  let layerInfo = { vm: false, rename: false, strings: 'none', opaque: 0, cff: false, keyedMac: true, silentAntiTamper: true };

  if (ast) {
    const reserved = collectAllIdentifiers(ast);

    const hasGoto = containsType(ast, new Set(['GotoStatement', 'LabelStatement']));
    const hasEnv = reserved.has('_ENV');

    if (preset.rename && !hasGoto && !hasEnv) {
      renameLocals(ast, rng);
      layerInfo.rename = true;
    } else if (preset.rename) {
      warnings.push('rename skipped (goto/label or _ENV present)');
    }

    const reservedAfter = collectAllIdentifiers(ast);
    const netGen = new NameGen(rng, reservedAfter);

    const chunkLocalCount = countListLocals(ast.body);
    const stringMode = chunkLocalCount >= 190
      ? 'none'
      : (chunkLocalCount >= 182 ? 'flat' : preset.strings);

    if (stringMode !== 'none') {
      const strings = collectStrings(ast, stringMode, rng, netGen);
      buckets = strings.buckets;
      layerInfo.strings = stringMode;

      stringLayer = buildStringLayer(buckets, rng, netGen, {
        mode: stringMode,
        registryName: strings.registryName
      });
      stringLayer.registryName = strings.registryName;
      if (stringMode !== preset.strings) {
        warnings.push('string mode downgraded to ' + stringMode + ' (high local count)');
      }
    } else {
      warnings.push('string extraction skipped (chunk close to 200-local limit)');
    }

    const chunkBucketCount = buckets.filter(b => !b.fnNode).length;
    const preludeAndBucketLocals = buckets.length
      ? (1 + (stringLayer && stringLayer.registryDecl ? 1 : 0) + chunkBucketCount)
      : 0;

    if (preset.opaque) {
      const opaqueCount = 1 + rng.int(2);
      if (chunkLocalCount + preludeAndBucketLocals + opaqueCount <= 192) {
        insertOpaque(ast, rng, netGen, opaqueCount);
        layerInfo.opaque = 1;
      } else {
        warnings.push('opaque guards skipped (chunk close to 200-local limit)');
      }
    }

    if (preset.cff && !opts.noCff) {
      if (hasGoto) {
        warnings.push('cff skipped (goto/label present)');
      } else {
        flattenTree(ast, rng, netGen, preludeAndBucketLocals);
        layerInfo.cff = true;
      }
    }

    if (preset.numberSplit && !opts.noNumberSplit) {
      const p = typeof preset.numberSplit === 'number' ? preset.numberSplit : 0.85;
      const changed = numberSplit(ast, rng, { probability: p });
      layerInfo.numberSplit = changed;
    }

    if (preset.decoys && !opts.noDecoys) {
      const n = insertDecoyBlocks(ast, rng, netGen, preset.decoys);
      layerInfo.decoys = n;
    }

    if (preset.guards && !opts.noGuards) {
      const g = insertOpaqueGuards(ast, rng, netGen, preset.guards);
      layerInfo.guards = g;
    }

    if (stringLayer) insertBucketDecls(ast, buckets, stringLayer);

    const printed = codegen.print(ast);
    const recheck = tryParse(printed, parsed.luaVersion);
    if (!recheck.ast) {
      warnings.push('generated code failed re-parse, falling back to container-only (' +
        (recheck.error && recheck.error.message) + ')');
      code = source;
      buckets = [];
      stringLayer = null;
      layerInfo = { vm: false, rename: false, strings: 'none', opaque: 0, cff: false, keyedMac: true, silentAntiTamper: true };
      usedAst = false;
    } else {
      code = printed;
      usedAst = true;
    }
  } else {
    warnings.push('input is not plain Lua (Luau/LuaJIT/syntax): container-only protection');
  }

  const preludeParts = [];
  if (usedAst && buckets.length && stringLayer) {
    if (stringLayer.registryDecl) preludeParts.push(stringLayer.registryDecl);
    preludeParts.push(stringLayer.prelude);
  }
  const payload = Buffer.from(preludeParts.join('\n') + (preludeParts.length ? '\n' : '') + code, 'utf8');

  const container = emitContainer(payload, preset, rng, new NameGen(rng, CONTAINER_RESERVED), {
    onTamper: opts.onTamper || 'abort',
    diag: !!opts.diag,
    target: opts.target,
    version: VERSION
  });

  let wrappedCode = appendPadding(container.code, preset, rng);

  if (preset.vmWrap && !opts.noWrap) {
    const outer = emitContainer(Buffer.from(wrappedCode, 'utf8'), preset, rng, new NameGen(rng, CONTAINER_RESERVED), {
      onTamper: opts.onTamper || 'abort',
      diag: !!opts.diag,
      target: opts.target,
      version: VERSION
    });
    wrappedCode = appendPadding(outer.code, preset, rng);
    layerInfo.wrap = 2;
  }

  const paddedContainer = wrappedCode;
  const minifyRes = applyMinify(paddedContainer, parsed.luaVersion, opts, warnings);
  const output = minifyRes.code;
  const buildId = crypto.createHash('sha256')
    .update(seed + '|' + level + '|' + inputBytes + '|' + output.length)
    .digest('hex').slice(0, 12);

  const stats = {
    version: VERSION,
    level,
    seed,
    buildId,
    mode: 'container',
    inputBytes,
    outputBytes: Buffer.byteLength(output, 'utf8'),
    ratio: +(Buffer.byteLength(output, 'utf8') / Math.max(1, inputBytes)).toFixed(2),
    parsedWith: parsed.luaVersion,
    astPassApplied: usedAst,
    vmUsed: usedVm,
    layers: layerInfo,
    strings: buckets.reduce((a, b) => a + b.values.length, 0),
    stringBuckets: buckets.length,
    blocks: container.stats.blocks,
    payloadBytes: container.stats.payloadBytes,
    onTamper: opts.onTamper || 'abort',
    diag: !!opts.diag,
    minify: minifyRes.applied
      ? { applied: true, beforeBytes: minifyRes.beforeBytes, afterBytes: minifyRes.afterBytes }
      : { applied: false },
    warnings
  };

  if (opts.debugPayload) return { code: output, stats, buildId, payload: payload.toString('utf8') };
  return { code: output, stats, buildId };
}

function manifestFor(stats) {
  return {
    tool: 'vellum-obfuscator',
    version: stats.version,
    buildId: stats.buildId,
    createdAt: new Date().toISOString(),
    level: stats.level,
    mode: stats.mode || (stats.vmUsed ? 'vm' : 'container'),
    seed: stats.seed,
    layers: stats.layers,
    vm: stats.vm || null,
    sizes: {
      input: stats.inputBytes,
      output: stats.outputBytes,
      payload: stats.payloadBytes,
      blocks: stats.blocks,
      ratio: stats.ratio
    },
    reactions: { onTamper: stats.onTamper, diag: stats.diag },
    warnings: stats.warnings
  };
}

module.exports = { obfuscate, manifestFor, VERSION, LEVELS };
