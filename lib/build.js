'use strict';

const crypto = require('crypto');
const luaparse = require('./vendor/luaparse');

const { getPreset, LEVELS } = require('./presets');
const { makeRng } = require('./rng');
const { NameGen, renameLocals, collectStrings, insertOpaque, flattenTree, containsType, countListLocals } = require('./transform');
const codegen = require('./codegen');
const { buildStringLayer, emitContainer } = require('./emit');

const VERSION = '2.0.1';

const PARSE_ORDER = ['5.3', '5.2', '5.1', 'LuaJIT'];

const TARGETS = {
  lua51: '5.1', lua52: '5.2', lua53: '5.3', lua54: '5.3', lua55: '5.3',
  luau: '5.3', luajit: 'LuaJIT', fivem: '5.3', glua: '5.1'
};

const CONTAINER_RESERVED = new Set([
  'string', 'table', 'math', 'load', 'loadstring', 'getfenv', 'setfenv', 'error', '_ENV'
]);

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
 * @param {object} options { level, seed, onTamper, diag, noCff }
 */
function obfuscate(source, options) {
  const opts = options || {};
  const level = LEVELS.indexOf(opts.level) >= 0 ? opts.level : 'strong';
  const preset = getPreset(level);
  const seed = opts.seed || crypto.randomBytes(9).toString('hex');
  const rng = makeRng('vellum2|' + level + '|' + seed);

  const warnings = [];
  const inputBytes = Buffer.byteLength(source, 'utf8');

  const preferred = TARGETS[String(opts.target || '').toLowerCase()] || null;
  const parsed = tryParse(source, preferred);
  let ast = parsed.ast;
  let usedAst = false;

  let code = source;
  let buckets = [];
  let stringLayer = null;
  let layerInfo = { rename: false, strings: 'none', opaque: 0, cff: false };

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

    // names introduced later must not collide with the renamed locals either
    const reservedAfter = collectAllIdentifiers(ast);
    const netGen = new NameGen(rng, reservedAfter);

    const chunkLocalCount = countListLocals(ast.body);
    // Reserve headroom for string prelude (1 local), optional registry (1), chunk buckets, and opaque guards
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
        // flattening moves statements into branches, which breaks label scope
        warnings.push('cff skipped (goto/label present)');
      } else {
        flattenTree(ast, rng, netGen, preludeAndBucketLocals);
        layerInfo.cff = true;
      }
    }

    if (stringLayer) insertBucketDecls(ast, buckets, stringLayer);

    let printed = codegen.print(ast);
    // safety net: generated code must still parse, otherwise ship container-only
    const recheck = tryParse(printed);
    if (!recheck.ast) {
      warnings.push('generated code failed re-parse, falling back to container-only (' +
        (recheck.error && recheck.error.message) + ')');
      code = source;
      buckets = [];
      stringLayer = null;
      layerInfo = { rename: false, strings: 'none', opaque: 0, cff: false };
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
    version: VERSION
  });

  const output = container.code;
  const buildId = crypto.createHash('sha256')
    .update(seed + '|' + level + '|' + inputBytes + '|' + output.length)
    .digest('hex').slice(0, 12);

  const stats = {
    version: VERSION,
    level,
    seed,
    buildId,
    inputBytes,
    outputBytes: Buffer.byteLength(output, 'utf8'),
    ratio: +(Buffer.byteLength(output, 'utf8') / Math.max(1, inputBytes)).toFixed(2),
    parsedWith: parsed.luaVersion,
    astPassApplied: usedAst,
    layers: layerInfo,
    strings: buckets.reduce((a, b) => a + b.values.length, 0),
    stringBuckets: buckets.length,
    blocks: container.stats.blocks,
    payloadBytes: container.stats.payloadBytes,
    onTamper: opts.onTamper || 'abort',
    diag: !!opts.diag,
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
    seed: stats.seed,
    layers: stats.layers,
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
