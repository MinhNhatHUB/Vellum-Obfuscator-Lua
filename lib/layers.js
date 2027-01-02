'use strict';

/**
 * Vellum v4.0 extra hardening layers.
 *
 * Each layer is a self-contained AST pass with a hard safety contract: it may only
 * ever change how a value is *computed*, never what it is. Every pass is verified
 * against a re-parse + execution parity check by test/luau.js.
 *
 *   numberSplit(ast, rng)              - constant-obfuscation: numeric literals are
 *                                        rebuilt as randomized arithmetic trees
 *   insertDecoyBlocks(ast, rng, gen, n) - junk code: never-taken opaque-predicate
 *                                        blocks containing fake local helpers
 *   insertOpaqueGuards(ast, rng, gen, n) - runtime noise: bounded loops whose
 *                                        checksum is verified by an always-true
 *                                        comparison (never aborts, never errors)
 *   encodeLayerChain / pairWrapped      - (see build.js vmWrap) double container
 */

const MAX_SAFE_INT = 0x3fffffff; // keep well inside exact double arithmetic

function walk(node, fn, parent, key) {
  if (!node || typeof node.type !== 'string') return;
  fn(node, parent, key);
  for (const k of Object.keys(node)) {
    if (k === 'type') continue;
    const v = node[k];
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const c = v[i];
        if (c && typeof c.type === 'string') walk(c, fn, v, i);
      }
    } else if (v && typeof v.type === 'string') {
      walk(v, fn, node, k);
    }
  }
}

function num(v) {
  return { type: 'NumericLiteral', value: v, raw: String(v) };
}

function randInt(rng, lo, hi) {
  return lo + rng.int(hi - lo + 1);
}

/**
 * Replace every "safe" integer literal n with ((a + b) - c) where
 * a + b - c === n exactly. Never touches: non-integers, huge values, values
 * inside a `for` numeric header's step position, or negative raw literals
 * (the unary minus stays on the outside and the inner literal is split).
 */
function numberSplit(ast, rng, opts) {
  const options = opts || {};
  const probability = typeof options.probability === 'number' ? options.probability : 0.85;
  let changed = 0;

  // Own traversal (not the shared walk()): a split node grows new NumericLiteral
  // children which must never be split again, so visited nodes are flagged.
  (function visit(node, parent) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'NumericLiteral' && !node._gen) {
      const n = node.value;
      let ok = typeof n === 'number' && Number.isInteger(n) && Math.abs(n) <= MAX_SAFE_INT;
      if (ok && node.raw && /[eE]/.test(node.raw)) ok = false;
      if (ok && parent && parent.type === 'NumericForStatement') ok = false;
      if (ok && probability < 1 && rng.int(1000) >= probability * 1000) ok = false;
      if (ok) {
        let a, b, c;
        for (let attempt = 0; attempt < 8; attempt++) {
          a = randInt(rng, 1, 4096);
          c = randInt(rng, 0, 4096);
          b = n + c - a;             // (a + b) - c === n exactly
          if (b >= 0 && b <= MAX_SAFE_INT) break;
          a = undefined;
        }
        if (a !== undefined) {
          node.type = 'BinaryExpression';
          node.operator = '-';
          node._gen = true;
          node.left = {
            type: 'BinaryExpression',
            operator: '+',
            _gen: true,
            left: Object.assign(num(a), { _gen: true }),
            right: Object.assign(num(b), { _gen: true })
          };
          node.right = Object.assign(num(c), { _gen: true });
          delete node.value;
          delete node.raw;
          changed++;
          return;                    // never descend into freshly generated nodes
        }
      }
    }
    for (const k of Object.keys(node)) {
      if (k === 'type' || k === '_gen') continue;
      const v = node[k];
      if (Array.isArray(v)) {
        for (const c2 of v) if (c2 && typeof c2.type === 'string') visit(c2, node);
      } else if (v && typeof v.type === 'string') {
        visit(v, node);
      }
    }
  })(ast, null);

  return changed;
}

/**
 * Inject never-taken blocks that look like real code: a local helper function
 * plus a call whose result feeds an opaque predicate that is provably false at
 * runtime. Locals are scoped inside `do ... end`, so the 200-local chunk limit
 * is untouched, and no global is ever indexed or called.
 */
function insertDecoyBlocks(ast, rng, gen, count) {
  const added = [];
  const total = Math.max(0, count | 0);

  for (let i = 0; i < total; i++) {
    const f = gen.next();
    const p = gen.next();
    const v = gen.next();
    const k1 = randInt(rng, 2, 97);
    const k2 = randInt(rng, 2, 97);
    const arg = randInt(rng, 2, 60);
    const value = arg * k1 - k2;
    // predicate: value < value - 1  -> always false, but not a literal `if false`
    const body = [
      'do local ' + f + ' = function(' + p + ') return ' + p + ' * ' + k1 + ' - ' + k2 + ' end',
      '  local ' + v + ' = ' + f + '(' + arg + ')',
      '  if ' + v + ' < ' + (value - 1) + ' then return ' + f + '(' + v + ') end',
      'end'
    ].join('\n');
    added.push({ type: 'RawExpression', code: body });
  }

  if (added.length) {
    // Scatter instead of stacking everything at the top: a wall of identical
    // blocks is the first thing a reader skips. Insert at deterministic-random
    // even-ish positions in the chunk body.
    for (const node of added) {
      const at = ast.body.length ? rng.int(ast.body.length) : 0;
      ast.body.splice(at, 0, node);
    }
  }
  return added.length;
}

/**
 * Cheap static estimate used by build.js to decide whether a preset is safe to
 * run on the given source size (autoTune). Returns the number of AST nodes.
 */

function insertOpaqueGuards(ast, rng, gen, count) {
  const total = Math.max(0, count | 0);
  const added = [];

  for (let i = 0; i < total; i++) {
    const n = randInt(rng, 6, 48);          // small enough to stay cheap at runtime
    const target = (n * (n + 1)) / 2;       // exact: integer <= 1176
    const a = gen.next();
    const b = gen.next();
    const c = gen.next();
    const k = randInt(rng, 1, 9);
    const body = [
      'do local ' + a + ' = 0',
      '  for ' + b + ' = 1, ' + n + ' do ' + a + ' = ' + a + ' + ' + b + ' end',
      '  local ' + c + ' = ' + a + ' * ' + k + ' - ' + (target * k),
      '  if ' + c + ' ~= 0 then return end',
      'end'
    ].join('\n');
    added.push({ type: 'RawExpression', code: body });
  }

  for (const node of added) {
    const at = ast.body.length ? rng.int(ast.body.length) : 0;
    ast.body.splice(at, 0, node);
  }
  return added.length;
}

function countNodes(ast) {
  let n = 0;
  walk(ast, () => { n++; }, null, null);
  return n;
}

module.exports = { numberSplit, insertDecoyBlocks, insertOpaqueGuards, countNodes };
