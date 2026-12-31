'use strict';

/**
 * Vellum v3.0 Register-Based Lua/Luau VM Compiler.
 *
 * Compiles a luaparse AST (Lua 5.1 / 5.2 / 5.3 / 5.4 / LuaJIT / Luau) into
 * prototype objects ready for polymorphic encoding and encryption.
 *
 * Zero plaintext source survives compilation.
 */

class VmUnsupportedError extends Error {
  constructor(msg) {
    super(msg);
    this.name = 'VmUnsupportedError';
  }
}

const BIN_OPS = {
  '+': 'ADD',
  '-': 'SUB',
  '*': 'MUL',
  '/': 'DIV',
  '//': 'IDIV',
  '%': 'MOD',
  '^': 'POW',
  '..': 'CONCAT',
  '&': 'BAND',
  '|': 'BOR',
  '~': 'BXOR',
  '<<': 'SHL',
  '>>': 'SHR',
  '==': 'EQ',
  '<': 'LT',
  '<=': 'LE'
};

const COMPOUND_TO_BIN = {
  '+=': '+',
  '-=': '-',
  '*=': '*',
  '/=': '/',
  '//=': '//',
  '%=': '%',
  '^=': '^',
  '..=': '..'
};

function isMultiExpr(node) {
  if (!node || node.inParens) return false;
  return node.type === 'CallExpression' ||
    node.type === 'TableCallExpression' ||
    node.type === 'StringCallExpression' ||
    node.type === 'VarargLiteral';
}

function makeProtoState(parent, numParams, isVararg) {
  return {
    parent: parent || null,
    code: [],          // array of { op, a, b, c }
    consts: [],        // array of { t: 'nil'|'bool'|'num'|'str', v }
    constMap: new Map(),
    protos: [],        // child proto outputs
    upvalues: [],      // { isLocal: boolean, index: number, name: string }
    locals: [],        // { name, reg, scopeDepth, captured }
    scopeDepth: 0,
    nextReg: 1,        // 1-based registers in Lua VM
    maxStack: 1,
    numParams: numParams || 0,
    isVararg: !!isVararg,
    loops: [],         // stack of { breakJumps, continueJumps, scopeDepth }
    hasCapturedLocal: false
  };
}

function allocReg(st, count) {
  const n = count || 1;
  const r = st.nextReg;
  st.nextReg += n;
  if (st.nextReg - 1 > st.maxStack) st.maxStack = st.nextReg - 1;
  return r;
}

function freeTo(st, reg) {
  st.nextReg = reg;
}

function emit(st, op, a, b, c) {
  st.code.push({ op, a: a || 0, b: b || 0, c: c || 0 });
  return st.code.length - 1; // 0-based index into st.code
}

function patchJump(st, idx, targetIdx) {
  // pc is incremented before jump executes at runtime: target = (idx + 1) + offset
  const offset = targetIdx - (idx + 1);
  if (st.code[idx].op === 'JMP') st.code[idx].a = offset;
  else if (st.code[idx].op === 'JMPF' || st.code[idx].op === 'JMPT') st.code[idx].b = offset;
  else if (st.code[idx].op === 'FORPREP' || st.code[idx].op === 'FORLOOP') st.code[idx].b = offset;
  else if (st.code[idx].op === 'TFORCALL') st.code[idx].c = offset;
  else throw new Error('cannot patch jump on op ' + st.code[idx].op);
}

function addConst(st, type, value, isFloat) {
  let key;
  if (type === 'nil') key = 'N';
  else if (type === 'bool') key = value ? 'BT' : 'BF';
  else if (type === 'num') key = 'D:' + (Object.is(value, -0) ? '-0' : String(value)) + (isFloat ? 'F' : '');
  else if (type === 'str') key = 'S:' + value;
  else throw new Error('unknown const type ' + type);

  let idx = st.constMap.get(key);
  if (idx !== undefined) return idx;
  st.consts.push({ t: type, v: value, isFloat: !!isFloat });
  idx = st.consts.length; // 1-based Lua constant index
  st.constMap.set(key, idx);
  return idx;
}

function addLocal(st, name, reg) {
  const loc = { name, reg, scopeDepth: st.scopeDepth, captured: false };
  st.locals.push(loc);
  return loc;
}

function resolveLocal(st, name) {
  for (let i = st.locals.length - 1; i >= 0; i--) {
    if (st.locals[i].name === name) return st.locals[i];
  }
  return null;
}

function addUpvalue(st, isLocal, index, name) {
  for (let i = 0; i < st.upvalues.length; i++) {
    const u = st.upvalues[i];
    if (u.isLocal === isLocal && u.index === index) return i + 1; // 1-based
  }
  st.upvalues.push({ isLocal, index, name });
  return st.upvalues.length; // 1-based
}

function resolveUpvalue(st, name) {
  if (!st.parent) return null;
  const parentLocal = resolveLocal(st.parent, name);
  if (parentLocal) {
    parentLocal.captured = true;
    st.parent.hasCapturedLocal = true;
    return addUpvalue(st, true, parentLocal.reg, name);
  }
  const parentUv = resolveUpvalue(st.parent, name);
  if (parentUv !== null) {
    return addUpvalue(st, false, parentUv, name);
  }
  return null;
}

function pushScope(st) {
  st.scopeDepth++;
}

function scopeMinCapturedReg(st, minDepth) {
  let minReg = null;
  for (let i = st.locals.length - 1; i >= 0; i--) {
    if (st.locals[i].scopeDepth < minDepth) break;
    if (st.locals[i].captured) {
      if (minReg === null || st.locals[i].reg < minReg) minReg = st.locals[i].reg;
    }
  }
  return minReg;
}

function popScope(st, restoreRegs) {
  const minCap = scopeMinCapturedReg(st, st.scopeDepth);
  if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
  while (st.locals.length && st.locals[st.locals.length - 1].scopeDepth >= st.scopeDepth) {
    st.locals.pop();
  }
  st.scopeDepth--;
  if (restoreRegs) {
    const newTop = st.locals.length ? st.locals[st.locals.length - 1].reg + 1 : 1;
    // Keep at least current param count / 1
    st.nextReg = Math.max(1, newTop);
  }
}

function emitNoiseNop(st, rng) {
  emit(st, 'NOP', rng.int(64), rng.int(64), rng.int(64));
}

// Junk arithmetic into a scratch register that is never read back. Unlike a bare
// NOP, this interleaves real opcodes (ADD/SUB/MUL/BAND/BOR/BXOR) carrying plausible-
// looking operands, so a static reader can't assume "every opcode does real work" or
// cluster instructions purely by dispatch id to recover semantics.
const JUNK_ARITH_OPS = ['ADD', 'SUB', 'MUL', 'BAND', 'BOR', 'BXOR'];

function emitNoiseJunk(st, rng) {
  const r1 = allocReg(st, 1);
  const r2 = allocReg(st, 1);
  const c1 = addConst(st, 'num', 1 + rng.int(97), false);
  const c2 = addConst(st, 'num', 1 + rng.int(53), false);
  emit(st, 'LOADK', r1, c1, 0);
  emit(st, 'LOADK', r2, c2, 0);
  const op = JUNK_ARITH_OPS[rng.int(JUNK_ARITH_OPS.length)];
  emit(st, op, r1, r1, r2);
  if (rng.chance(0.5)) emit(st, 'NOT', r2, r1, 0);
  freeTo(st, r1);
}

/**
 * Inject noise before a real statement/instruction at the given density.
 * chance in [0,1); emits 1-2 noise instructions of a randomly chosen shape.
 */
function emitNoise(st, rng, chance) {
  if (!rng || !chance) return;
  if (!rng.chance(chance)) return;
  if (rng.chance(0.5)) emitNoiseNop(st, rng);
  else emitNoiseJunk(st, rng);
  // Occasionally stack a second, different-shaped noise instruction right after.
  if (rng.chance(chance * 0.35)) {
    if (rng.chance(0.5)) emitNoiseNop(st, rng);
    else emitNoiseJunk(st, rng);
  }
}

function stringNodeValue(node) {
  if (typeof node.value === 'string') return node.value;
  // fallback via codec.literalBytes if luaparse left value null
  const codec = require('../codec');
  return codec.literalBytes(node.raw, node.value).toString('latin1');
}

function isNonAsciiRawString(node) {
  return node.type === 'StringLiteral' && (node.value === null || node.value === undefined);
}

function addStringConst(st, node) {
  const codec = require('../codec');
  if (isNonAsciiRawString(node)) {
    const buf = codec.literalBytes(node.raw, '');
    return addConst(st, 'str', buf.toString('latin1'));
  }
  // Convert literal raw accurately to preserve exact byte escapes (\000..\255, \xFF, \z, \u{})
  if (typeof node.raw === 'string') {
    const buf = codec.literalBytes(node.raw, node.value);
    return addConst(st, 'str', buf.toString('latin1'));
  }
  return addConst(st, 'str', Buffer.from(String(node.value), 'utf8').toString('latin1'));
}

function compilePrototype(params, isVararg, body, parent, rng, opts) {
  const st = makeProtoState(parent, 0, isVararg);
  let numParams = 0;

  pushScope(st);
  for (const p of params || []) {
    if (p.type === 'VarargLiteral') {
      st.isVararg = true;
    } else if (p.type === 'Identifier') {
      const r = allocReg(st, 1);
      addLocal(st, p.name, r);
      numParams++;
    }
  }
  st.numParams = numParams;

  const noiseChance = (opts && opts.injectNoise) ? (opts.noiseDensity || 0.08) : 0;

  compileBlock(st, body, rng, opts, noiseChance);

  // Close any remaining captured locals and return 0 values if we fall off the end
  if (st.hasCapturedLocal) emit(st, 'CLOSE', 1, 0, 0);
  emit(st, 'RETURN', 1, 1, 0);
  popScope(st, false);

  return {
    code: st.code,
    consts: st.consts,
    protos: st.protos,
    upvalues: st.upvalues.map(u => ({ isLocal: u.isLocal ? 1 : 0, index: u.index })),
    numParams: st.numParams,
    isVararg: st.isVararg ? 1 : 0,
    maxStack: st.maxStack
  };
}

function compileBlock(st, body, rng, opts, noiseChance) {
  for (const stmt of body || []) {
    emitNoise(st, rng, noiseChance);
    compileStmt(st, stmt, rng, opts, noiseChance);
  }
}

function compileExprListToRegs(st, exprs, baseReg, wantCount, allowOpen, rng, opts) {
  // wantCount: number of fixed target slots, or -1 if open
  if (!exprs || exprs.length === 0) {
    if (wantCount > 0) emit(st, 'LOADNIL', baseReg, baseReg + wantCount - 1, 0);
    return { open: false, count: 0 };
  }

  const saved = st.nextReg;
  for (let i = 0; i < exprs.length; i++) {
    const e = exprs[i];
    const isLast = (i === exprs.length - 1);
    const dst = baseReg + i;
    if (st.nextReg <= dst) st.nextReg = dst + 1;
    if (dst > st.maxStack) st.maxStack = dst;

    if (isLast && isMultiExpr(e)) {
      if (allowOpen) {
        compileMultiExpr(st, e, dst, 0, rng, opts);
        st.nextReg = saved;
        return { open: true, fixedCount: i };
      } else if (wantCount >= 0) {
        const remain = wantCount - i;
        if (remain > 0) {
          compileMultiExpr(st, e, dst, remain, rng, opts);
        } else {
          const tmp = allocReg(st, 1);
          compileMultiExpr(st, e, tmp, 1, rng, opts);
          freeTo(st, tmp);
        }
        st.nextReg = saved;
        return { open: false, count: wantCount };
      }
    }
    if (wantCount < 0 || i < wantCount || allowOpen) {
      compileExprInto(st, e, dst, rng, opts);
      if (st.nextReg <= dst) st.nextReg = dst + 1;
    } else {
      const tmp = allocReg(st, 1);
      compileExprInto(st, e, tmp, rng, opts);
      freeTo(st, tmp);
    }
  }

  st.nextReg = saved;
  if (wantCount > exprs.length) {
    emit(st, 'LOADNIL', baseReg + exprs.length, baseReg + wantCount - 1, 0);
  }
  return { open: false, count: exprs.length };
}

function compileMultiExpr(st, node, dst, wantCount, rng, opts) {
  // wantCount: 0 = open (all returns), >0 = fixed number of returns
  const saved = st.nextReg;
  if (st.nextReg <= dst) st.nextReg = dst + 1;
  if (st.nextReg - 1 > st.maxStack) st.maxStack = st.nextReg - 1;

  if (node.type === 'VarargLiteral') {
    emit(st, 'VARARG', dst, wantCount === 0 ? 0 : wantCount + 1, 0);
    st.nextReg = saved;
    return;
  }

  let args = [];
  if (node.type === 'CallExpression') args = node.arguments || [];
  else if (node.type === 'TableCallExpression') args = [node.arguments];
  else if (node.type === 'StringCallExpression') args = [node.argument];

  const isMethod = node.base && node.base.type === 'MemberExpression' && node.base.indexer === ':';
  if (isMethod) {
    const objTmp = allocReg(st, 1);
    compileExprInto(st, node.base.base, objTmp, rng, opts);
    const keyTmp = allocReg(st, 1);
    const kidx = addConst(st, 'str', Buffer.from(node.base.identifier.name, 'utf8').toString('latin1'));
    emit(st, 'LOADK', keyTmp, kidx, 0);
    // Reserve dst+1 for self
    if (st.nextReg <= dst + 1) st.nextReg = dst + 2;
    emit(st, 'SELF', dst, objTmp, keyTmp);
    freeTo(st, Math.max(objTmp, dst + 2));

    const argInfo = compileExprListToRegs(st, args, dst + 2, args.length, true, rng, opts);
    const bArg = argInfo.open ? 0 : (1 + argInfo.count + 1); // +1 for self, +1 encoding
    const cArg = wantCount === 0 ? 0 : (wantCount + 1);
    emit(st, 'CALL', dst, bArg, cArg);
  } else {
    compileExprInto(st, node.base, dst, rng, opts);
    const savedArgTop = st.nextReg;
    const argBase = dst + 1;
    if (st.nextReg <= argBase) st.nextReg = argBase;
    const argInfo = compileExprListToRegs(st, args, argBase, args.length, true, rng, opts);
    const bArg = argInfo.open ? 0 : (argInfo.count + 1);
    const cArg = wantCount === 0 ? 0 : (wantCount + 1);
    emit(st, 'CALL', dst, bArg, cArg);
    st.nextReg = savedArgTop;
  }

  st.nextReg = saved;
}

function compileExprToTemp(st, node, rng, opts) {
  const r = allocReg(st, 1);
  compileExprInto(st, node, r, rng, opts);
  return r;
}

function compileExprInto(st, node, dst, rng, opts) {
  if (!node) {
    emit(st, 'LOADNIL', dst, dst, 0);
    return;
  }
  const outerSaved = st.nextReg;
  if (st.nextReg <= dst) st.nextReg = dst + 1;
  if (st.nextReg - 1 > st.maxStack) st.maxStack = st.nextReg - 1;
  try {
    compileExprIntoInner(st, node, dst, rng, opts);
  } finally {
    st.nextReg = outerSaved;
  }
}

function compileExprIntoInner(st, node, dst, rng, opts) {
  switch (node.type) {
    case 'NilLiteral':
      emit(st, 'LOADNIL', dst, dst, 0);
      return;
    case 'BooleanLiteral':
      emit(st, 'LOADBOOL', dst, node.value ? 1 : 0, 0);
      return;
    case 'NumericLiteral': {
      const r = node.raw || '';
      const isHexFloat = /^0[xX]/.test(r) && /[.pP]/.test(r);
      const isDecFloat = !/^0[xXbB]/.test(r) && /[.eE]/.test(r);
      const isFloat = (isHexFloat || isDecFloat) && Number.isInteger(node.value);
      const k = addConst(st, 'num', node.value, isFloat);
      emit(st, 'LOADK', dst, k, 0);
      return;
    }
    case 'StringLiteral': {
      const k = addStringConst(st, node);
      emit(st, 'LOADK', dst, k, 0);
      return;
    }
    case 'VarargLiteral':
      compileMultiExpr(st, node, dst, 1, rng, opts);
      return;
    case 'Identifier': {
      const loc = resolveLocal(st, node.name);
      if (loc) {
        if (loc.reg !== dst) emit(st, 'MOVE', dst, loc.reg, 0);
        return;
      }
      const uv = resolveUpvalue(st, node.name);
      if (uv !== null) {
        emit(st, 'GETUPVAL', dst, uv, 0);
        return;
      }
      const k = addConst(st, 'str', Buffer.from(node.name, 'utf8').toString('latin1'));
      emit(st, 'GETGLOBAL', dst, k, 0);
      return;
    }
    case 'MemberExpression': {
      const saved = st.nextReg;
      const b = compileExprToTemp(st, node.base, rng, opts);
      const keyReg = allocReg(st, 1);
      const k = addConst(st, 'str', Buffer.from(node.identifier.name, 'utf8').toString('latin1'));
      emit(st, 'LOADK', keyReg, k, 0);
      emit(st, 'GETTABLE', dst, b, keyReg);
      freeTo(st, saved);
      return;
    }
    case 'IndexExpression': {
      const saved = st.nextReg;
      const b = compileExprToTemp(st, node.base, rng, opts);
      const idx = compileExprToTemp(st, node.index, rng, opts);
      emit(st, 'GETTABLE', dst, b, idx);
      freeTo(st, saved);
      return;
    }
    case 'CallExpression':
    case 'TableCallExpression':
    case 'StringCallExpression':
      compileMultiExpr(st, node, dst, 1, rng, opts);
      return;
    case 'FunctionDeclaration': {
      const child = compilePrototype(node.parameters, false, node.body, st, rng, opts);
      const pIdx = st.protos.push(child); // 1-based
      emit(st, 'CLOSURE', dst, pIdx, 0);
      return;
    }
    case 'TableConstructorExpression': {
      emit(st, 'NEWTABLE', dst, 0, 0);
      const fields = node.fields || [];
      const arrayValues = [];
      let hasOpenTail = false;
      const hashFields = [];

      for (let i = 0; i < fields.length; i++) {
        const f = fields[i];
        const isLast = (i === fields.length - 1);
        if (f.type === 'TableValue') {
          arrayValues.push(f.value);
          if (isLast && isMultiExpr(f.value)) hasOpenTail = true;
        } else {
          hashFields.push(f);
        }
      }

      if (arrayValues.length) {
        const saved = st.nextReg;
        const tableSlot = allocReg(st, 1);
        emit(st, 'MOVE', tableSlot, dst, 0);
        const info = compileExprListToRegs(st, arrayValues, tableSlot + 1, arrayValues.length, hasOpenTail, rng, opts);
        if (info.open) {
          emit(st, 'SETLIST', tableSlot, 0, 1);
        } else {
          emit(st, 'SETLIST', tableSlot, arrayValues.length, 1);
        }
        emit(st, 'MOVE', dst, tableSlot, 0);
        freeTo(st, saved);
      }

      for (let i = 0; i < hashFields.length; i++) {
        const f = hashFields[i];
        if (f.type === 'TableKeyString') {
          const saved = st.nextReg;
          const kReg = allocReg(st, 1);
          const kIdx = addConst(st, 'str', Buffer.from(f.key.name, 'utf8').toString('latin1'));
          emit(st, 'LOADK', kReg, kIdx, 0);
          const vReg = compileExprToTemp(st, f.value, rng, opts);
          emit(st, 'SETTABLE', dst, kReg, vReg);
          freeTo(st, saved);
        } else if (f.type === 'TableKey') {
          const saved = st.nextReg;
          const kReg = compileExprToTemp(st, f.key, rng, opts);
          const vReg = compileExprToTemp(st, f.value, rng, opts);
          emit(st, 'SETTABLE', dst, kReg, vReg);
          freeTo(st, saved);
        }
      }
      return;
    }
    case 'UnaryExpression': {
      const saved = st.nextReg;
      const src = compileExprToTemp(st, node.argument, rng, opts);
      if (node.operator === '-') emit(st, 'UNM', dst, src, 0);
      else if (node.operator === 'not') emit(st, 'NOT', dst, src, 0);
      else if (node.operator === '#') emit(st, 'LEN', dst, src, 0);
      else if (node.operator === '~') emit(st, 'BNOT', dst, src, 0);
      else throw new VmUnsupportedError('unsupported unary op: ' + node.operator);
      freeTo(st, saved);
      return;
    }
    case 'LogicalExpression': {
      compileExprInto(st, node.left, dst, rng, opts);
      const jmp = emit(st, node.operator === 'and' ? 'JMPF' : 'JMPT', dst, 0, 0);
      compileExprInto(st, node.right, dst, rng, opts);
      patchJump(st, jmp, st.code.length);
      return;
    }
    case 'BinaryExpression': {
      const op = node.operator;
      const saved = st.nextReg;
      const leftLoc = (op !== '..' && node.left.type === 'Identifier') ? resolveLocal(st, node.left.name) : null;
      const rightLoc = (op !== '..' && node.right.type === 'Identifier') ? resolveLocal(st, node.right.name) : null;
      // Match PUC Lua/Luau RK semantics: when left is a local register, read it directly
      // in the binary op instruction so `acc = acc + f()` sees mutations made by f().
      let lhs, rhs;
      if (leftLoc) {
        rhs = rightLoc ? rightLoc.reg : compileExprToTemp(st, node.right, rng, opts);
        lhs = leftLoc.reg;
      } else {
        lhs = compileExprToTemp(st, node.left, rng, opts);
        rhs = rightLoc ? rightLoc.reg : compileExprToTemp(st, node.right, rng, opts);
      }
      if (op === '~=') {
        emit(st, 'EQ', dst, lhs, rhs);
        emit(st, 'NOT', dst, dst, 0);
      } else if (op === '>') {
        emit(st, 'LT', dst, rhs, lhs);
      } else if (op === '>=') {
        emit(st, 'LE', dst, rhs, lhs);
      } else if (BIN_OPS[op]) {
        emit(st, BIN_OPS[op], dst, lhs, rhs);
      } else {
        throw new VmUnsupportedError('unsupported binary op: ' + op);
      }
      freeTo(st, saved);
      return;
    }
    case 'IfExpression': {
      const endJumps = [];
      for (const cl of node.clauses || []) {
        const saved = st.nextReg;
        const cReg = compileExprToTemp(st, cl.condition, rng, opts);
        const jFalse = emit(st, 'JMPF', cReg, 0, 0);
        freeTo(st, saved);
        compileExprInto(st, cl.value, dst, rng, opts);
        endJumps.push(emit(st, 'JMP', 0, 0, 0));
        patchJump(st, jFalse, st.code.length);
      }
      compileExprInto(st, node.elseValue, dst, rng, opts);
      const endPc = st.code.length;
      for (const j of endJumps) patchJump(st, j, endPc);
      return;
    }
    case 'InterpolatedStringExpression': {
      const segs = node.segments || [];
      if (!segs.length) {
        const k = addConst(st, 'str', '');
        emit(st, 'LOADK', dst, k, 0);
        return;
      }
      const saved = st.nextReg;
      const base = allocReg(st, segs.length);
      for (let i = 0; i < segs.length; i++) {
        const seg = segs[i];
        if (seg.type === 'text') {
          const k = addConst(st, 'str', Buffer.from(seg.value, 'utf8').toString('latin1'));
          emit(st, 'LOADK', base + i, k, 0);
        } else {
          compileExprInto(st, seg.expression, base + i, rng, opts);
          emit(st, 'TOSTRING', base + i, base + i, 0);
        }
      }
      if (segs.length === 1) {
        emit(st, 'MOVE', dst, base, 0);
      } else {
        emit(st, 'CONCAT', dst, base, base + segs.length - 1);
      }
      freeTo(st, saved);
      return;
    }
    default:
      throw new VmUnsupportedError('unsupported expression node: ' + node.type);
  }
}

function captureLValue(st, target, rng, opts) {
  if (target.type === 'Identifier') {
    const loc = resolveLocal(st, target.name);
    if (loc) return { kind: 'local', reg: loc.reg };
    const uv = resolveUpvalue(st, target.name);
    if (uv !== null) return { kind: 'upval', uv };
    const k = addConst(st, 'str', Buffer.from(target.name, 'utf8').toString('latin1'));
    return { kind: 'global', k };
  }
  if (target.type === 'MemberExpression') {
    const b = compileExprToTemp(st, target.base, rng, opts);
    const keyReg = allocReg(st, 1);
    const k = addConst(st, 'str', Buffer.from(target.identifier.name, 'utf8').toString('latin1'));
    emit(st, 'LOADK', keyReg, k, 0);
    return { kind: 'table', base: b, key: keyReg };
  }
  if (target.type === 'IndexExpression') {
    const b = compileExprToTemp(st, target.base, rng, opts);
    const keyReg = compileExprToTemp(st, target.index, rng, opts);
    return { kind: 'table', base: b, key: keyReg };
  }
  throw new VmUnsupportedError('unsupported assignment target: ' + target.type);
}

function readLValue(st, lv, dst) {
  if (lv.kind === 'local') {
    if (lv.reg !== dst) emit(st, 'MOVE', dst, lv.reg, 0);
  } else if (lv.kind === 'upval') {
    emit(st, 'GETUPVAL', dst, lv.uv, 0);
  } else if (lv.kind === 'global') {
    emit(st, 'GETGLOBAL', dst, lv.k, 0);
  } else {
    emit(st, 'GETTABLE', dst, lv.base, lv.key);
  }
}

function writeLValue(st, lv, srcReg) {
  if (lv.kind === 'local') {
    if (lv.reg !== srcReg) emit(st, 'MOVE', lv.reg, srcReg, 0);
  } else if (lv.kind === 'upval') {
    emit(st, 'SETUPVAL', srcReg, lv.uv, 0);
  } else if (lv.kind === 'global') {
    emit(st, 'SETGLOBAL', srcReg, lv.k, 0);
  } else {
    emit(st, 'SETTABLE', lv.base, lv.key, srcReg);
  }
}

function compileStmt(st, node, rng, opts, noiseChance) {
  if (!node) return;
  switch (node.type) {
    case 'TypeDeclaration':
    case 'Comment':
      return;

    case 'LocalStatement': {
      const vars = node.variables || [];
      const init = node.init || [];
      const n = vars.length;
      const saved = st.nextReg;
      // Evaluate initializers into fresh temp registers first (Lua scoping rule:
      // locals are not visible inside their own initializer)
      const valBase = allocReg(st, Math.max(1, n));
      compileExprListToRegs(st, init, valBase, n, false, rng, opts);

      // Move / register locals cleanly
      const baseLocal = saved;
      st.nextReg = baseLocal;
      // If valBase === baseLocal (which is true when no extra temps remain),
      // the values are already in place! Just declare them.
      for (let i = 0; i < n; i++) {
        const reg = allocReg(st, 1);
        if (valBase + i !== reg) emit(st, 'MOVE', reg, valBase + i, 0);
        addLocal(st, vars[i].name, reg);
      }
      return;
    }

    case 'AssignmentStatement': {
      const vars = node.variables || [];
      const init = node.init || [];
      const saved = st.nextReg;
      const lvs = vars.map(v => captureLValue(st, v, rng, opts));
      const valBase = allocReg(st, Math.max(1, vars.length));
      compileExprListToRegs(st, init, valBase, vars.length, false, rng, opts);
      // Lua assigns right-to-left when targets overlap
      for (let i = vars.length - 1; i >= 0; i--) {
        writeLValue(st, lvs[i], valBase + i);
      }
      freeTo(st, saved);
      return;
    }

    case 'CompoundAssignmentStatement': {
      const saved = st.nextReg;
      const lv = captureLValue(st, node.target, rng, opts);
      const cur = allocReg(st, 1);
      readLValue(st, lv, cur);
      const rhs = compileExprToTemp(st, node.value, rng, opts);
      const bin = COMPOUND_TO_BIN[node.operator];
      if (!bin || !BIN_OPS[bin]) throw new VmUnsupportedError('unsupported compound op: ' + node.operator);
      emit(st, BIN_OPS[bin], cur, cur, rhs);
      writeLValue(st, lv, cur);
      freeTo(st, saved);
      return;
    }

    case 'CallStatement': {
      const saved = st.nextReg;
      const tmp = allocReg(st, 1);
      compileMultiExpr(st, node.expression, tmp, 0, rng, opts);
      freeTo(st, saved);
      return;
    }

    case 'DoStatement': {
      pushScope(st);
      compileBlock(st, node.body, rng, opts, noiseChance);
      popScope(st, true);
      return;
    }

    case 'IfStatement': {
      const endJumps = [];
      let hasElse = false;
      for (const cl of node.clauses || []) {
        if (cl.type === 'ElseClause') {
          hasElse = true;
          pushScope(st);
          compileBlock(st, cl.body, rng, opts, noiseChance);
          popScope(st, true);
        } else {
          const saved = st.nextReg;
          const cReg = compileExprToTemp(st, cl.condition, rng, opts);
          const jFalse = emit(st, 'JMPF', cReg, 0, 0);
          freeTo(st, saved);

          pushScope(st);
          compileBlock(st, cl.body, rng, opts, noiseChance);
          popScope(st, true);

          endJumps.push(emit(st, 'JMP', 0, 0, 0));
          patchJump(st, jFalse, st.code.length);
        }
      }
      if (!hasElse && node.elseBody && node.elseBody.length) {
        pushScope(st);
        compileBlock(st, node.elseBody, rng, opts, noiseChance);
        popScope(st, true);
      }
      const endPc = st.code.length;
      for (const j of endJumps) patchJump(st, j, endPc);
      return;
    }

    case 'WhileStatement': {
      const loopStart = st.code.length;
      const saved = st.nextReg;
      const cReg = compileExprToTemp(st, node.condition, rng, opts);
      const jExit = emit(st, 'JMPF', cReg, 0, 0);
      freeTo(st, saved);

      const loop = { breakJumps: [], continueJumps: [], scopeDepth: st.scopeDepth + 1 };
      st.loops.push(loop);
      pushScope(st);
      compileBlock(st, node.body, rng, opts, noiseChance);
      popScope(st, true);
      st.loops.pop();

      const jBack = emit(st, 'JMP', 0, 0, 0);
      patchJump(st, jBack, loopStart);
      const exitPc = st.code.length;
      patchJump(st, jExit, exitPc);
      for (const j of loop.breakJumps) patchJump(st, j, exitPc);
      for (const j of loop.continueJumps) patchJump(st, j, loopStart);
      return;
    }

    case 'RepeatStatement': {
      const loopStart = st.code.length;
      const loop = { breakJumps: [], continueJumps: [], scopeDepth: st.scopeDepth + 1 };
      st.loops.push(loop);
      pushScope(st);
      compileBlock(st, node.body, rng, opts, noiseChance);

      const condPc = st.code.length;
      for (const j of loop.continueJumps) patchJump(st, j, condPc);

      const saved = st.nextReg;
      const cReg = compileExprToTemp(st, node.condition, rng, opts);
      const jLoop = emit(st, 'JMPF', cReg, 0, 0);
      freeTo(st, saved);

      // Close captured body locals before looping back OR exiting!
      const minCap = scopeMinCapturedReg(st, st.scopeDepth);
      if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
      patchJump(st, jLoop, loopStart);

      popScope(st, true);
      st.loops.pop();
      const exitPc = st.code.length;
      for (const j of loop.breakJumps) patchJump(st, j, exitPc);
      return;
    }

    case 'ForNumericStatement': {
      const saved = st.nextReg;
      const base = allocReg(st, 4); // base=idx, base+1=limit, base+2=step, base+3=userVar
      compileExprInto(st, node.start, base, rng, opts);
      compileExprInto(st, node.end, base + 1, rng, opts);
      if (node.step) {
        compileExprInto(st, node.step, base + 2, rng, opts);
      } else {
        const k = addConst(st, 'num', 1);
        emit(st, 'LOADK', base + 2, k, 0);
      }

      const prepJump = emit(st, 'FORPREP', base, 0, 0);
      const bodyStart = st.code.length;

      const loop = { breakJumps: [], continueJumps: [], scopeDepth: st.scopeDepth + 1 };
      st.loops.push(loop);
      pushScope(st);
      addLocal(st, node.variable.name, base + 3);
      compileBlock(st, node.body, rng, opts, noiseChance);
      const continuePc = st.code.length;
      for (const j of loop.continueJumps) patchJump(st, j, continuePc);
      // Close any upvalues captured from the loop variable / body before next iteration
      const minCap = scopeMinCapturedReg(st, st.scopeDepth);
      if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
      popScope(st, false);
      st.loops.pop();

      const loopJump = emit(st, 'FORLOOP', base, 0, 0);
      patchJump(st, loopJump, bodyStart);

      const exitPc = st.code.length;
      patchJump(st, prepJump, exitPc);
      for (const j of loop.breakJumps) patchJump(st, j, exitPc);

      freeTo(st, saved);
      return;
    }

    case 'ForGenericStatement': {
      const saved = st.nextReg;
      const vars = node.variables || [];
      const base = allocReg(st, 3 + vars.length); // iter, state, ctrl, v1..vn
      compileExprListToRegs(st, node.iterators, base, 3, false, rng, opts);
      emit(st, 'TFORPREP', base, 0, 0);

      const jToCall = emit(st, 'JMP', 0, 0, 0);
      const bodyStart = st.code.length;

      const loop = { breakJumps: [], continueJumps: [], scopeDepth: st.scopeDepth + 1 };
      st.loops.push(loop);
      pushScope(st);
      for (let i = 0; i < vars.length; i++) {
        addLocal(st, vars[i].name, base + 3 + i);
      }
      compileBlock(st, node.body, rng, opts, noiseChance);
      const continuePc = st.code.length;
      for (const j of loop.continueJumps) patchJump(st, j, continuePc);
      const minCap = scopeMinCapturedReg(st, st.scopeDepth);
      if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
      popScope(st, false);
      st.loops.pop();

      const callPc = st.code.length;
      patchJump(st, jToCall, callPc);
      const jCall = emit(st, 'TFORCALL', base, vars.length, 0);
      patchJump(st, jCall, bodyStart);

      const exitPc = st.code.length;
      for (const j of loop.breakJumps) patchJump(st, j, exitPc);

      freeTo(st, saved);
      return;
    }

    case 'BreakStatement': {
      if (!st.loops.length) throw new VmUnsupportedError('break outside loop');
      const loop = st.loops[st.loops.length - 1];
      const minCap = scopeMinCapturedReg(st, loop.scopeDepth);
      if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
      loop.breakJumps.push(emit(st, 'JMP', 0, 0, 0));
      return;
    }

    case 'ContinueStatement': {
      if (!st.loops.length) throw new VmUnsupportedError('continue outside loop');
      const loop = st.loops[st.loops.length - 1];
      const minCap = scopeMinCapturedReg(st, loop.scopeDepth);
      if (minCap !== null) emit(st, 'CLOSE', minCap, 0, 0);
      loop.continueJumps.push(emit(st, 'JMP', 0, 0, 0));
      return;
    }

    case 'ReturnStatement': {
      const args = node.arguments || [];
      if (args.length === 0) {
        if (st.hasCapturedLocal) emit(st, 'CLOSE', 1, 0, 0);
        emit(st, 'RETURN', 1, 1, 0);
        return;
      }
      const saved = st.nextReg;
      const base = allocReg(st, args.length);
      const info = compileExprListToRegs(st, args, base, args.length, true, rng, opts);
      if (st.hasCapturedLocal) emit(st, 'CLOSE', 1, 0, 0);
      if (info.open) emit(st, 'RETURN', base, 0, 0);
      else emit(st, 'RETURN', base, info.count + 1, 0);
      freeTo(st, saved);
      return;
    }

    case 'FunctionDeclaration': {
      if (node.isLocal && node.identifier && node.identifier.type === 'Identifier') {
        const reg = allocReg(st, 1);
        addLocal(st, node.identifier.name, reg);
        const child = compilePrototype(node.parameters, false, node.body, st, rng, opts);
        const pIdx = st.protos.push(child);
        emit(st, 'CLOSURE', reg, pIdx, 0);
        return;
      }
      if (node.identifier && node.identifier.type === 'MemberExpression' && node.identifier.indexer === ':') {
        // Method syntax `function obj:method(a, b)` => prepend `self` param
        const params = [{ type: 'Identifier', name: 'self' }].concat(node.parameters || []);
        const saved = st.nextReg;
        const base = compileExprToTemp(st, node.identifier.base, rng, opts);
        const kReg = allocReg(st, 1);
        const kIdx = addConst(st, 'str', Buffer.from(node.identifier.identifier.name, 'utf8').toString('latin1'));
        emit(st, 'LOADK', kReg, kIdx, 0);
        const fnReg = allocReg(st, 1);
        const child = compilePrototype(params, false, node.body, st, rng, opts);
        const pIdx = st.protos.push(child);
        emit(st, 'CLOSURE', fnReg, pIdx, 0);
        emit(st, 'SETTABLE', base, kReg, fnReg);
        freeTo(st, saved);
        return;
      }
      const saved = st.nextReg;
      const lv = captureLValue(st, node.identifier, rng, opts);
      const fnReg = allocReg(st, 1);
      const child = compilePrototype(node.parameters, false, node.body, st, rng, opts);
      const pIdx = st.protos.push(child);
      emit(st, 'CLOSURE', fnReg, pIdx, 0);
      writeLValue(st, lv, fnReg);
      freeTo(st, saved);
      return;
    }

    case 'GotoStatement':
    case 'LabelStatement':
      throw new VmUnsupportedError('goto/label not supported in VM mode');

    default:
      throw new VmUnsupportedError('unsupported statement node: ' + node.type);
  }
}

function compileChunk(ast, rng, opts) {
  if (!ast || ast.type !== 'Chunk') throw new Error('compileChunk expects a Chunk AST');
  return compilePrototype([], true, ast.body, null, rng, opts || {});
}

module.exports = { compileChunk, VmUnsupportedError };
