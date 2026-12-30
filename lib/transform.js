'use strict';

/**
 * AST transformation passes.
 *
 *  - renameLocals : scope aware identifier mangling (globals untouched)
 *  - extractStrings : string constants pulled out of the code into encrypted
 *    buckets. Three modes:
 *        flat       -> one eager table (fastest)
 *        segmented  -> several eager tables (no single place holds everything)
 *        contextual -> one lazy bucket per function, decoded on first call,
 *                      cached in a registry (per-context key material)
 *  - insertBuckets : materialise the bucket declarations
 *  - opaque : cheap opaque predicates (never executed branch)
 *  - flatten : control-flow flattening of a statement list into a state machine
 *              with randomised state values, dispatch order and comparison form
 */

const KEYWORDS = new Set(('and break do else elseif end false for function goto if in local nil not or ' +
  'repeat return then true until while').split(' '));

const CHILD_KEYS = {
  Chunk: ['body'],
  LocalStatement: ['variables', 'init'],
  AssignmentStatement: ['variables', 'init'],
  CallStatement: ['expression'],
  DoStatement: ['body'],
  WhileStatement: ['condition', 'body'],
  RepeatStatement: ['body', 'condition'],
  IfStatement: ['clauses', 'elseBody'],
  IfClause: ['condition', 'body'],
  ElseifClause: ['condition', 'body'],
  ForNumericStatement: ['variable', 'start', 'end', 'step', 'body'],
  ForGenericStatement: ['variables', 'iterators', 'body'],
  ReturnStatement: ['arguments'],
  FunctionDeclaration: ['identifier', 'parameters', 'body'],
  MemberExpression: ['base'],
  IndexExpression: ['base', 'index'],
  CallExpression: ['base', 'arguments'],
  TableCallExpression: ['base', 'arguments'],
  StringCallExpression: ['base', 'argument'],
  TableConstructorExpression: ['fields'],
  TableKey: ['key', 'value'],
  TableKeyString: ['key', 'value'],
  TableValue: ['value'],
  BinaryExpression: ['left', 'right'],
  LogicalExpression: ['left', 'right'],
  UnaryExpression: ['argument'],
  CompoundAssignmentStatement: ['target', 'value'],
  IfExpression: ['elseValue']
};

function eachChild(node, fn) {
  const keys = CHILD_KEYS[node.type];
  if (!keys) return;
  for (const key of keys) {
    const v = node[key];
    if (!v) continue;
    if (Array.isArray(v)) {
      for (let i = 0; i < v.length; i++) {
        const c = v[i];
        if (c && typeof c.type === 'string') {
          const r = fn(c, node, key, i);
          if (r !== undefined) v[i] = r;
        }
      }
    } else if (typeof v.type === 'string') {
      const r = fn(v, node, key, null);
      if (r !== undefined) node[key] = r;
    }
  }
}

function collectIdentifiers(node, out) {
  if (node.type === 'Identifier') out.add(node.name);
  eachChild(node, c => collectIdentifiers(c, out));
}

function containsType(node, types) {
  if (types.has(node.type)) return true;
  let found = false;
  eachChild(node, (c) => { if (!found && containsType(c, types)) { found = true; } });
  return found;
}

/* ------------------------------------------------------------------ *
 * pass 1 : rename locals
 * ------------------------------------------------------------------ */

class NameGen {
  constructor(rng, reserved) {
    this.rng = rng;
    this.reserved = reserved;
    this.counter = 0;
    this.used = new Set();
  }
  next() {
    for (;;) {
      const len = 2 + this.rng.int(3);
      let s = '';
      const pool = 'abcdefghijklmnopqrstuvwxyz';
      for (let i = 0; i < len; i++) s += pool[this.rng.u32() % pool.length];
      s += (this.counter++).toString(36);
      if (this.used.has(s) || this.reserved.has(s) || KEYWORDS.has(s)) continue;
      this.used.add(s);
      return s;
    }
  }
}

function newScope(parent) {
  return { parent, names: new Map() };
}

function declare(scope, oldName, gen) {
  const fresh = gen.next();
  scope.names.set(oldName, fresh);
  return fresh;
}

function lookup(scope, name) {
  for (let s = scope; s; s = s.parent) {
    const hit = s.names.get(name);
    if (hit) return hit;
  }
  return null;
}

function renameExpr(node, scope, gen) {
  if (!node) return;
  switch (node.type) {
    case 'Identifier': {
      const n = lookup(scope, node.name);
      if (n) node.name = n;
      return;
    }
    case 'FunctionDeclaration':
      renameFunction(node, scope, gen);
      return;
    case 'MemberExpression':
      renameExpr(node.base, scope, gen); // field / method name is not a variable
      return;
    case 'TableKeyString':
      renameExpr(node.value, scope, gen); // key stays a literal field name
      return;
    case 'IfExpression':
      for (const cl of node.clauses || []) {
        renameExpr(cl.condition, scope, gen);
        renameExpr(cl.value, scope, gen);
      }
      renameExpr(node.elseValue, scope, gen);
      return;
    case 'InterpolatedStringExpression':
      for (const seg of node.segments || []) {
        if (seg.type === 'expr') renameExpr(seg.expression, scope, gen);
      }
      return;
    case 'StringLiteral':
    case 'NumericLiteral':
    case 'BooleanLiteral':
    case 'NilLiteral':
    case 'VarargLiteral':
      return;
    default:
      eachChild(node, (c) => { renameExpr(c, scope, gen); });
      return;
  }
}

function renameFunctionBody(node, scope, gen) {
  for (const p of node.parameters) {
    if (p.type === 'Identifier') p.name = declare(scope, p.name, gen);
  }
  renameStmts(node.body, scope, gen);
}

function renameFunction(node, parentScope, gen) {
  const scope = newScope(parentScope);
  renameFunctionBody(node, scope, gen);
}

/**
 * `local function f` declares f in the *enclosing* block (so later statements
 * and the body itself resolve to it), unlike a global `function f` which must
 * never be touched.
 */
function renameLocalFunction(node, scope, gen) {
  const old = node.identifier.name;
  const fresh = declare(scope, old, gen);
  node.identifier.name = fresh;
  const fnScope = newScope(scope);
  fnScope.names.set(old, fresh);
  renameFunctionBody(node, fnScope, gen);
}

function renameStmts(list, parentScope, gen) {
  const scope = newScope(parentScope);
  for (const st of list) renameStmt(st, scope, gen);
  return scope;
}

function renameStmt(node, scope, gen) {
  switch (node.type) {
    case 'LocalStatement': {
      for (const init of node.init || []) renameExpr(init, scope, gen);
      for (const v of node.variables) v.name = declare(scope, v.name, gen);
      return;
    }
    case 'AssignmentStatement':
      for (const v of node.init || []) renameExpr(v, scope, gen);
      for (const t of node.variables) renameExpr(t, scope, gen);
      return;
    case 'CallStatement':
      renameExpr(node.expression, scope, gen);
      return;
    case 'DoStatement':
      renameStmts(node.body, scope, gen);
      return;
    case 'WhileStatement':
      renameExpr(node.condition, scope, gen);
      renameStmts(node.body, scope, gen);
      return;
    case 'RepeatStatement': {
      // Lua: locals declared in the body are visible in the until condition
      const inner = renameStmts(node.body, scope, gen);
      renameExpr(node.condition, inner, gen);
      return;
    }
    case 'IfStatement': {
      for (const clause of node.clauses) {
        renameExpr(clause.condition, scope, gen);
        renameStmts(clause.body, scope, gen);
      }
      if (node.elseBody && node.elseBody.length) renameStmts(node.elseBody, scope, gen);
      return;
    }
    case 'ForNumericStatement': {
      renameExpr(node.start, scope, gen);
      renameExpr(node.end, scope, gen);
      if (node.step) renameExpr(node.step, scope, gen);
      const inner = newScope(scope);
      node.variable.name = declare(inner, node.variable.name, gen);
      renameStmts(node.body, inner, gen);
      return;
    }
    case 'ForGenericStatement': {
      for (const it of node.iterators) renameExpr(it, scope, gen);
      const inner = newScope(scope);
      for (const v of node.variables) v.name = declare(inner, v.name, gen);
      renameStmts(node.body, inner, gen);
      return;
    }
    case 'ReturnStatement':
      for (const a of node.arguments || []) renameExpr(a, scope, gen);
      return;
    case 'FunctionDeclaration':
      if (node.isLocal && node.identifier) {
        renameLocalFunction(node, scope, gen);
      } else {
        // `function Obj.method()` / `function Obj:method()`: the receiver is a
        // variable reference and must be renamed, the member name must not.
        if (node.identifier && node.identifier.type === 'MemberExpression') {
          renameExpr(node.identifier.base, scope, gen);
        }
        renameFunction(node, scope, gen);
      }
      return;
    default:
      renameExpr(node, scope, gen);
      return;
  }
}

function renameLocals(ast, rng) {
  const reserved = new Set();
  collectIdentifiers(ast, reserved);
  const gen = new NameGen(rng, reserved);
  renameStmts(ast.body, newScope(null), gen);
  return ast;
}

/* ------------------------------------------------------------------ *
 * pass 2 : string extraction
 * ------------------------------------------------------------------ */

function mkBucket(id, rng, fnNode, name) {
  return {
    id,
    fnNode: fnNode || null,
    name,
    values: [],
    index: new Map(),
    seed: 1 + rng.int(65519),
    k: 1 + rng.int(7) // per-bucket extra seed hop
  };
}

function collectStrings(ast, mode, rng, gen) {
  const buckets = [];
  let counter = 0;
  let segCount = 0;
  let chunkBucket = null;
  const registryName = gen.next();

  function makeBucket(fnNode) {
    const b = mkBucket(buckets.length, rng, fnNode, gen.next());
    buckets.push(b);
    return b;
  }

  function bucketFor(ctx) {
    if (mode === 'contextual') {
      if (ctx.bucket) return ctx.bucket;
      ctx.bucket = makeBucket(ctx.fn);
      return ctx.bucket;
    }
    if (mode === 'segmented') {
      const idx = counter++ % segCount;
      if (!ctx.segments) ctx.segments = [];
      if (!ctx.segments[idx]) ctx.segments[idx] = makeBucket(null);
      return ctx.segments[idx];
    }
    if (!chunkBucket) chunkBucket = makeBucket(null);
    return chunkBucket;
  }

  function refFor(node, ctx) {
    const b = bucketFor(ctx);
    // dedupe on the raw literal so byte-exact duplicates collapse, but a
    // "\255" literal and a U+00FF character stay distinct entries
    const key = node.raw !== undefined ? node.raw : node.value;
    let idx = b.index.get(key);
    if (idx === undefined) {
      b.values.push({ raw: node.raw, value: node.value });
      idx = b.values.length - 1;
      b.index.set(key, idx);
    }
    return {
      type: 'IndexExpression',
      base: { type: 'Identifier', name: b.name },
      index: { type: 'NumericLiteral', value: idx + 1, raw: String(idx + 1) }
    };
  }

  segCount = 4 + rng.int(5); // 4..8 segments for the segmented mode
  const rootCtx = { bucket: mode === 'contextual' ? makeBucket(null) : null, fn: null };

  function walk(node, ctx) {
    if (node.type === 'FunctionDeclaration') {
      const inner = mode === 'contextual'
        ? { bucket: null, fn: node }
        : ctx;
      for (const st of node.body) walk(st, inner);
      return;
    }
    eachChild(node, (c) => {
      if (c.type === 'StringLiteral') return refFor(c, ctx);
      walk(c, ctx);
      return undefined;
    });
  }

  for (const st of ast.body) walk(st, rootCtx);

  return { buckets: buckets.filter(b => b.values.length > 0), registryName };
}

/* ------------------------------------------------------------------ *
 * pass 3 : opaque predicates
 * ------------------------------------------------------------------ */

function makeOpaque(rng, gen) {
  const v = gen.next();
  const k = rng.between(3, 0x3fffffff);
  const k2 = rng.between(3, 0x3fffffff);
  const form = rng.int(3);
  let cond;
  if (form === 0) cond = '((' + v + ' * ' + v + ') < 0)';
  else if (form === 1) cond = '((' + v + ' - ' + v + ') ~= 0)';
  else cond = '((' + v + ' % 2) > 1)';
  const dead = gen.next();
  return {
    type: 'IfStatement',
    clauses: [{
      type: 'IfClause',
      condition: { type: 'RawExpression', code: cond },
      body: [
        {
          type: 'LocalStatement',
          variables: [{ type: 'Identifier', name: dead }],
          init: [{ type: 'NumericLiteral', value: k2, raw: String(k2) }]
        },
        {
          type: 'AssignmentStatement',
          variables: [{ type: 'Identifier', name: dead }],
          init: [{
            type: 'BinaryExpression',
            operator: '+',
            left: { type: 'Identifier', name: dead },
            right: { type: 'Identifier', name: v }
          }]
        }
      ]
    }],
    elseBody: [],
    pre: {
      type: 'LocalStatement',
      variables: [{ type: 'Identifier', name: v }],
      init: [{ type: 'NumericLiteral', value: k, raw: String(k) }]
    }
  };
}

function insertOpaque(ast, rng, gen, amount) {
  for (let i = 0; i < amount; i++) {
    const o = makeOpaque(rng, gen);
    ast.body.unshift(o);      // guard block
    ast.body.unshift(o.pre);  // ... its variable must be declared first
  }
  return ast;
}

/* ------------------------------------------------------------------ *
 * pass 4 : control-flow flattening
 * ------------------------------------------------------------------ */

function hasEscapingBreak(node) {
  if (node.type === 'BreakStatement' || node.type === 'ContinueStatement') return true;
  if (node.type === 'WhileStatement' || node.type === 'ForNumericStatement' ||
      node.type === 'ForGenericStatement' || node.type === 'RepeatStatement') {
    return false; // a break/continue inside belongs to that loop
  }
  let found = false;
  eachChild(node, (c) => { if (!found && hasEscapingBreak(c)) found = true; });
  return found;
}

function exprIdentifiers(node, out) {
  if (!node) return;
  if (node.type === 'Identifier') {
    out.add(node.name);
    return;
  }
  if (node.type === 'TableKeyString') {
    exprIdentifiers(node.value, out);
    return;
  }
  if (node.type === 'MemberExpression') {
    exprIdentifiers(node.base, out);
    return;
  }
  eachChild(node, c => exprIdentifiers(c, out));
}

function countListLocals(list) {
  let count = 0;
  for (const st of list || []) {
    if (st.type === 'LocalStatement') count += st.variables.length;
    else if (st.type === 'FunctionDeclaration' && st.isLocal && st.identifier) count += 1;
  }
  return count;
}

function flattenList(list, rng, gen, activeLocals) {
  if (!list || list.length < 3) return null;
  for (const st of list) {
    if (st.type === 'BreakStatement') return null;
    if (hasEscapingBreak(st)) return null;
    if (st.type === 'LocalStatement' && st.attribs && st.attribs.some(Boolean)) return null;
  }

  // Collect all local names that would be hoisted to the top of this list
  const allHoisted = new Set();
  for (const st of list) {
    if (st.type === 'LocalStatement') {
      for (const v of st.variables) allHoisted.add(v.name);
    } else if (st.type === 'FunctionDeclaration' && st.isLocal && st.identifier) {
      allHoisted.add(st.identifier.name);
    }
  }

  // Check for re-declarations and ANY reference to a hoisted local before its declaration
  const hoisted = [];
  const declaredBefore = new Set();
  for (const st of list) {
    if (st.type === 'LocalStatement') {
      for (const init of st.init || []) {
        const used = new Set();
        exprIdentifiers(init, used);
        for (const n of used) {
          if (allHoisted.has(n) && !declaredBefore.has(n)) {
            return null; // hoisting would hijack an outer/global reference
          }
        }
      }
      for (const v of st.variables) {
        if (declaredBefore.has(v.name)) return null; // re-declaration: closure capture would change
        hoisted.push(v.name);
        declaredBefore.add(v.name);
      }
    } else if (st.type === 'FunctionDeclaration' && st.isLocal && st.identifier) {
      const selfName = st.identifier.name;
      if (declaredBefore.has(selfName)) return null;
      const used = new Set();
      for (const b of st.body || []) exprIdentifiers(b, used);
      for (const n of used) {
        if (n !== selfName && allHoisted.has(n) && !declaredBefore.has(n)) {
          return null; // closure body would capture a later hoisted local
        }
      }
      hoisted.push(selfName);
      declaredBefore.add(selfName);
    } else {
      const used = new Set();
      exprIdentifiers(st, used);
      for (const n of used) {
        if (allHoisted.has(n) && !declaredBefore.has(n)) {
          return null; // statement reads/writes an outer/global name declared locally later
        }
      }
    }
  }

  if (hoisted.length > 140) return null;
  // Keep comfortable headroom below Lua's hard 200-local-per-function limit
  if (typeof activeLocals === 'number' && activeLocals + hoisted.length + 2 > 185) return null;

  const states = [];
  const stateVar = gen.next();
  const bVar = gen.next();
  const n = list.length;
  const stateIds = [];
  const seen = new Set();
  for (let i = 0; i <= n; i++) {
    let id;
    do { id = rng.between(0x1000, 0x3fffffff); } while (seen.has(id));
    seen.add(id);
    stateIds.push(id);
  }

  const mul = rng.between(3, 97) * 2 + 1;

  for (let i = 0; i < n; i++) {
    const st = list[i];
    const nextId = stateIds[i + 1];
    let body;
    if (st.type === 'LocalStatement') {
      if (st.init && st.init.length) {
        body = [{ type: 'AssignmentStatement', variables: st.variables, init: st.init }];
      } else {
        body = [];
      }
    } else if (st.type === 'FunctionDeclaration' && st.isLocal && st.identifier) {
      const fnExpr = Object.assign({}, st, { isLocal: false, identifier: null });
      body = [{
        type: 'AssignmentStatement',
        variables: [{ type: 'Identifier', name: st.identifier.name }],
        init: [fnExpr]
      }];
    } else {
      body = [st];
    }
    const isReturn = st.type === 'ReturnStatement';
    if (!isReturn) {
      body = body.concat([{
        type: 'AssignmentStatement',
        variables: [{ type: 'Identifier', name: stateVar }],
        init: [{ type: 'NumericLiteral', value: nextId, raw: String(nextId) }]
      }]);
    }
    states.push({ id: stateIds[i], body });
  }

  // randomise the dispatch order
  const order = rng.shuffle(states);

  function condFor(id) {
    const form = rng.int(3);
    if (form === 0) {
      return { type: 'RawExpression', code: stateVar + ' == ' + id };
    }
    if (form === 1) {
      return { type: 'RawExpression', code: stateVar + ' * ' + mul + ' == ' + (id * mul) };
    }
    return { type: 'RawExpression', code: (id * mul) + ' == ' + stateVar + ' * ' + mul };
  }

  const clauses = order.map((s, i) => ({
    type: i === 0 ? 'IfClause' : 'ElseifClause',
    condition: condFor(s.id),
    body: s.body
  }));

  // decoy branch: a state that is never assigned
  let decoyId = (stateIds[0] ^ 0x2bad) >>> 0;
  while (seen.has(decoyId)) decoyId = (decoyId + 1) >>> 0;
  const decoyBody = [];
  if (rng.chance(0.5)) {
    // placed inside the decoy branch so it costs 0 local slots in the enclosing scope
    decoyBody.push({ type: 'RawExpression', code: 'local ' + bVar + ' = ' + rng.between(1, 999) });
  }
  decoyBody.push({
    type: 'AssignmentStatement',
    variables: [{ type: 'Identifier', name: stateVar }],
    init: [{ type: 'NumericLiteral', value: stateIds[1] || stateIds[0], raw: String(stateIds[1] || stateIds[0]) }]
  });
  clauses.push({
    type: 'ElseifClause',
    condition: { type: 'RawExpression', code: stateVar + ' == ' + decoyId },
    body: decoyBody
  });

  const out = [];
  if (hoisted.length) {
    out.push({ type: 'LocalStatement', variables: hoisted.map(h => ({ type: 'Identifier', name: h })), init: [] });
  }
  out.push({
    type: 'LocalStatement',
    variables: [{ type: 'Identifier', name: stateVar }],
    init: [{
      type: 'BinaryExpression',
      operator: '+',
      left: { type: 'NumericLiteral', value: stateIds[0], raw: String(stateIds[0]) },
      right: { type: 'NumericLiteral', value: 0, raw: '0' }
    }]
  });
  out.push({
    type: 'WhileStatement',
    condition: { type: 'BooleanLiteral', value: true, raw: 'true' },
    body: [{
      type: 'IfStatement',
      clauses,
      elseBody: [{ type: 'BreakStatement' }]
    }]
  });

  return out;
}

function flattenTree(ast, rng, gen, baseChunkLocals) {
  function doList(list, activeLocals) {
    let running = activeLocals;
    for (const st of list) {
      walkNode(st, running);
      if (st.type === 'LocalStatement') running += st.variables.length;
      else if (st.type === 'FunctionDeclaration' && st.isLocal && st.identifier) running += 1;
    }
    const flat = flattenList(list, rng, gen, activeLocals);
    if (flat) return flat;
    return list;
  }
  function walkNode(node, activeLocals) {
    switch (node.type) {
      case 'FunctionDeclaration': {
        // Functions start a fresh local register frame; reserve 2 slots for contextual bucket
        const paramCount = (node.parameters || []).filter(p => p.type === 'Identifier').length;
        node.body = doList(node.body, paramCount + 2);
        return;
      }
      case 'DoStatement':
        node.body = doList(node.body, activeLocals);
        return;
      case 'IfStatement':
        for (const clause of node.clauses) clause.body = doList(clause.body, activeLocals);
        if (node.elseBody) node.elseBody = doList(node.elseBody, activeLocals);
        return;
      case 'WhileStatement':
        node.body = doList(node.body, activeLocals);
        return;
      case 'RepeatStatement':
        node.body = doList(node.body, activeLocals);
        return;
      case 'ForNumericStatement':
        // Lua reserves internal loop control variables (~3 slots) + loop var
        node.body = doList(node.body, activeLocals + 4);
        return;
      case 'ForGenericStatement':
        // Lua reserves internal iterator state (~3-4 slots) + loop vars
        node.body = doList(node.body, activeLocals + 4 + (node.variables ? node.variables.length : 0));
        return;
      default:
        eachChild(node, (c) => { if (c.type !== 'FunctionDeclaration') walkNode(c, activeLocals); });
        return;
    }
  }
  ast.body = doList(ast.body, typeof baseChunkLocals === 'number' ? baseChunkLocals : 10);
  return ast;
}

module.exports = {
  NameGen,
  renameLocals,
  collectStrings,
  insertOpaque,
  flattenTree,
  containsType,
  countListLocals
};
