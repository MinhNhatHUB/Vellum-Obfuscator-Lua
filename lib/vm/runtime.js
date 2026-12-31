'use strict';

/**
 * Vellum v3.0 Polymorphic VM Serializer & Lua/Luau Interpreter Emitter.
 *
 * Key security properties:
 *   - NO loadstring / load used in VM mode: plaintext source never exists in memory.
 *   - Per-build shuffled opcode numbering, instruction tuple order, constant tags,
 *     prototype metadata layout, cipher profile, and 64-char alphabet.
 *   - Silent key-bound anti-tamper: behavioral environment probes and per-prototype
 *     keyed MAC values are folded directly into `tamperDelta`, which feeds into
 *     opcode & constant decoding. Any modification silently corrupts execution.
 *   - Native Luau / Roblox compatibility (`_ENV`, `bit32`, `buffer` fast path,
 *     generalized table iteration, `//` floor div) plus Lua 5.1 / 5.4 / LuaJIT.
 */

const codec = require('../codec');
const { encodeInst } = require('./opcodes');

/**
 * Emit one h1/h2 rolling-hash update line in one of two mathematically equivalent
 * textual shapes (see codec.js keyedMac for the proof). Used for both the string
 * decoder's MAC recompute and the per-prototype instruction/constant MAC, so a
 * static signature built against one fixed formula shape won't match every build.
 */
function h1Lua(h1, valExpr, mul, add, mod, shape) {
  return shape === 0
    ? `${h1}=(${h1}*${mul}+${valExpr}+${add})%${mod}`
    : `${h1}=((${h1}*${mul})%${mod}+${valExpr}+${add})%${mod}`;
}
function h2Lua(h2, valExpr, mul2, add2, mod2, shape) {
  return shape === 0
    ? `${h2}=(${h2}*${mul2}+(${valExpr})+${add2})%${mod2}`
    : `${h2}=((${h2}*${mul2})%${mod2}+(${valExpr})+${add2})%${mod2}`;
}

function luaNum(v, isFloat) {
  if (Number.isNaN(v)) return '(0/0)';
  if (!Number.isFinite(v)) return v > 0 ? '(1/0)' : '(-1/0)';
  if (Object.is(v, -0)) return '-0.0';
  if (isFloat && Number.isInteger(v)) return v.toFixed(1);
  return String(v);
}

/**
 * Computes a keyed MAC over a prototype's encoded instructions + encrypted constants.
 * Pure integer math strictly safe in IEEE-754 double (Lua 5.1 / LuaJIT / 5.4 / Luau).
 */
function computeProtoMac(encCode, encConsts, protoKey, cipher, vmProfile) {
  let h1 = (protoKey * cipher.hashMul + cipher.macSecret) % cipher.hashMod;
  let h2 = (protoKey * cipher.hashMul2 + cipher.salt) % cipher.hashMod2;
  const shape = cipher.hashShape || 0;

  const step1 = (v) => {
    if (shape === 0) h1 = (h1 * cipher.hashMul + v + cipher.hashAdd) % cipher.hashMod;
    else h1 = ((h1 * cipher.hashMul) % cipher.hashMod + v + cipher.hashAdd) % cipher.hashMod;
  };
  const step2 = (w) => {
    if (shape === 0) h2 = (h2 * cipher.hashMul2 + w + cipher.hashAdd2) % cipher.hashMod2;
    else h2 = ((h2 * cipher.hashMul2) % cipher.hashMod2 + w + cipher.hashAdd2) % cipher.hashMod2;
  };

  for (let i = 0; i < encCode.length; i++) {
    const inst = encCode[i];
    for (let j = 0; j < 4; j++) {
      const v = Math.abs(inst[j]) % 65521;
      step1(v);
      step2((v + (h1 % 256)) % 256);
    }
  }

  for (let i = 0; i < encConsts.length; i++) {
    const c = encConsts[i];
    step1(c.tag);
    if (c.tag === vmProfile.constTags.str) {
      step2(c.len % 256);
    } else if (c.tag === vmProfile.constTags.num) {
      const nv = Number.isFinite(c.val) ? (Math.floor(Math.abs(c.val)) % 65521) : 7;
      step2(nv % 256);
    } else if (c.tag === vmProfile.constTags.bool) {
      step2(c.val ? 1 : 2);
    }
  }

  return (h1 + h2) % cipher.hashMod;
}

/**
 * Recursively serialize a compiled prototype into encrypted Lua table source.
 */
function serializeProto(proto, alpha, cipher, vmProfile, rng) {
  const protoKey = 1009 + rng.int(cipher.mod - 2000);

  // Encode instructions
  const encCode = [];
  for (let i = 0; i < proto.code.length; i++) {
    const ins = proto.code[i];
    const pc = i + 1; // 1-based Lua pc
    const opId = vmProfile.opMap[ins.op];
    encCode.push(encodeInst(opId, ins.a, ins.b, ins.c, pc, protoKey, vmProfile));
  }

  // Encode constants (strings are stream-encrypted with cipher + custom alphabet!)
  const encConsts = [];
  for (let i = 0; i < proto.consts.length; i++) {
    const c = proto.consts[i];
    if (c.t === 'nil') {
      encConsts.push({ tag: vmProfile.constTags.nil, val: 0 });
    } else if (c.t === 'bool') {
      encConsts.push({ tag: vmProfile.constTags.bool, val: c.v ? 1 : 0 });
    } else if (c.t === 'num') {
      encConsts.push({ tag: vmProfile.constTags.num, val: c.v, isFloat: !!c.isFloat });
    } else if (c.t === 'str') {
      const buf = Buffer.from(c.v, 'latin1');
      const cSeed = 1 + ((protoKey + (i + 1) * 7919) % (cipher.mod - 1));
      const enc = codec.encodeBlockWithProfile(buf, alpha, cSeed, cipher);
      encConsts.push({
        tag: vmProfile.constTags.str,
        data: enc.data,
        len: enc.len,
        seed: cSeed,
        hash: enc.hash
      });
    }
  }

  const mac = computeProtoMac(encCode, encConsts, protoKey, cipher, vmProfile);

  // Serialize code array
  const codeLua = '{' + encCode.map(inst => '{' + inst.join(',') + '}').join(',') + '}';

  // Serialize constants array
  const constLua = '{' + encConsts.map(c => {
    if (c.tag === vmProfile.constTags.nil) return '{' + c.tag + '}';
    if (c.tag === vmProfile.constTags.bool) return '{' + c.tag + ',' + c.val + '}';
    if (c.tag === vmProfile.constTags.num) return '{' + c.tag + ',' + luaNum(c.val, c.isFloat) + '}';
    return '{' + c.tag + ',"' + c.data + '",' + c.len + ',' + c.seed + ',' + c.hash + '}';
  }).join(',') + '}';

  // Serialize child prototypes recursively
  const protosLua = '{' + proto.protos.map(p => serializeProto(p, alpha, cipher, vmProfile, rng)).join(',') + '}';

  // Serialize upvalue descriptors
  const upvalsLua = '{' + proto.upvalues.map(u => '{' + u.isLocal + ',' + u.index + '}').join(',') + '}';

  // Permute prototype metadata fields using vmProfile.protoOrder
  const logicalFields = [
    codeLua,                  // 0: code
    constLua,                 // 1: consts
    protosLua,                // 2: protos
    upvalsLua,                // 3: upvals
    String(proto.numParams),  // 4: numParams
    String(proto.isVararg),   // 5: isVararg
    String(proto.maxStack),   // 6: maxStack
    String(protoKey),         // 7: protoKey
    String(mac)               // 8: mac
  ];
  const physicalFields = new Array(9);
  for (let i = 0; i < 9; i++) {
    physicalFields[vmProfile.protoOrder[i]] = logicalFields[i];
  }
  return '{' + physicalFields.join(',') + '}';
}

function countProtos(proto) {
  let n = 1;
  for (const p of proto.protos) n += countProtos(p);
  return n;
}

function countInstructions(proto) {
  let n = proto.code.length;
  for (const p of proto.protos) n += countInstructions(p);
  return n;
}

function countConsts(proto) {
  let n = proto.consts.length;
  for (const p of proto.protos) n += countConsts(p);
  return n;
}

/**
 * Emit an opcode handler snippet (Lua source) for a given logical opcode name.
 */
function opHandlerLua(opName, v) {
  const { R, K, P, pc, top, A, B, C, env, uvs, vargs, vcount, openUvs,
    closeUvs, uvGet, uvSet, pack, unpackFn, makeClosure, concatFn, floorFn,
    tonumFn, tostrFn, typeFn, getmtFn, nextFn,
    bandFn, borFn, bxorFn, shlFn, shrFn, bnotFn } = v;

  switch (opName) {
    case 'MOVE': return `${R}[${A}]=${R}[${B}]`;
    case 'LOADK': return `${R}[${A}]=${K}[${B}]`;
    case 'LOADBOOL': return `${R}[${A}]=(${B}~=0) if ${C}~=0 then ${pc}=${pc}+1 end`;
    case 'LOADNIL': return `for _i=${A},${B} do ${R}[_i]=nil end`;
    case 'GETUPVAL': return `${R}[${A}]=${uvGet}(${uvs}[${B}])`;
    case 'SETUPVAL': return `${uvSet}(${uvs}[${B}],${R}[${A}])`;
    case 'GETGLOBAL': return `${R}[${A}]=${env}[${K}[${B}]]`;
    case 'SETGLOBAL': return `${env}[${K}[${B}]]=${R}[${A}]`;
    case 'GETTABLE': return `${R}[${A}]=${R}[${B}][${R}[${C}]]`;
    case 'SETTABLE': return `${R}[${A}][${R}[${B}]]=${R}[${C}]`;
    case 'NEWTABLE': return `${R}[${A}]={}`;
    case 'SELF': return `${R}[${A}+1]=${R}[${B}] ${R}[${A}]=${R}[${B}][${R}[${C}]]`;
    case 'ADD': return `${R}[${A}]=${R}[${B}]+${R}[${C}]`;
    case 'SUB': return `${R}[${A}]=${R}[${B}]-${R}[${C}]`;
    case 'MUL': return `${R}[${A}]=${R}[${B}]*${R}[${C}]`;
    case 'DIV': return `${R}[${A}]=${R}[${B}]/${R}[${C}]`;
    case 'IDIV': return `${R}[${A}]=${floorFn}(${R}[${B}]/${R}[${C}])`;
    case 'MOD': return `${R}[${A}]=${R}[${B}]%${R}[${C}]`;
    case 'POW': return `${R}[${A}]=${R}[${B}]^${R}[${C}]`;
    case 'CONCAT':
      return `do local _s=${R}[${B}] for _i=${B}+1,${C} do _s=_s..${R}[_i] end ${R}[${A}]=_s end`;
    case 'BAND': return `${R}[${A}]=${bandFn}(${R}[${B}],${R}[${C}])`;
    case 'BOR': return `${R}[${A}]=${borFn}(${R}[${B}],${R}[${C}])`;
    case 'BXOR': return `${R}[${A}]=${bxorFn}(${R}[${B}],${R}[${C}])`;
    case 'SHL': return `${R}[${A}]=${shlFn}(${R}[${B}],${R}[${C}])`;
    case 'SHR': return `${R}[${A}]=${shrFn}(${R}[${B}],${R}[${C}])`;
    case 'BNOT': return `${R}[${A}]=${bnotFn}(${R}[${B}])`;
    case 'UNM': return `${R}[${A}]=-${R}[${B}]`;
    case 'NOT': return `${R}[${A}]=not ${R}[${B}]`;
    case 'LEN': return `${R}[${A}]=#${R}[${B}]`;
    case 'EQ': return `${R}[${A}]=(${R}[${B}]==${R}[${C}])`;
    case 'LT': return `${R}[${A}]=(${R}[${B}]<${R}[${C}])`;
    case 'LE': return `${R}[${A}]=(${R}[${B}]<=${R}[${C}])`;
    case 'TOSTRING': return `${R}[${A}]=${tostrFn}(${R}[${B}])`;
    case 'JMP': return `${pc}=${pc}+${A}`;
    case 'JMPF': return `if not ${R}[${A}] then ${pc}=${pc}+${B} end`;
    case 'JMPT': return `if ${R}[${A}] then ${pc}=${pc}+${B} end`;
    case 'CALL':
      return `do local _fn=${R}[${A}] local _n=${B}==0 and (${top}-${A}) or (${B}-1) local _rt=${pack}(_fn(${unpackFn}(${R},${A}+1,${A}+_n))) local _rn=_rt._n if ${C}==0 then for _i=1,_rn do ${R}[${A}+_i-1]=_rt[_i] end ${top}=${A}+_rn-1 else for _i=1,${C}-1 do ${R}[${A}+_i-1]=_rt[_i] end end end`;
    case 'RETURN':
      return `do if ${B}==1 then return end local _n=${B}==0 and (${top}-${A}+1) or (${B}-1) return ${unpackFn}(${R},${A},${A}+_n-1) end`;
    case 'VARARG':
      return `do local _n=${B}==0 and ${vcount} or (${B}-1) for _i=1,_n do ${R}[${A}+_i-1]=${vargs}[_i] end if ${B}==0 then ${top}=${A}+_n-1 end end`;
    case 'SETLIST':
      return `do local _n=${B}==0 and (${top}-${A}) or ${B} if ${C}==1 then ${R}[${A}]={${unpackFn}(${R},${A}+1,${A}+_n)} else local _tb=${R}[${A}] for _i=1,_n do _tb[${C}+_i-1]=${R}[${A}+_i] end end end`;
    case 'CLOSURE':
      return `${R}[${A}]=${makeClosure}(${P}[${B}],${env},${R},${uvs},${openUvs})`;
    case 'CLOSE':
      return `${closeUvs}(${openUvs},${A})`;
    case 'FORPREP':
      return `do local _i=${tonumFn}(${R}[${A}]) local _l=${tonumFn}(${R}[${A}+1]) local _s=${tonumFn}(${R}[${A}+2]) ${R}[${A}]=_i ${R}[${A}+1]=_l ${R}[${A}+2]=_s if (_s>0 and _i>_l) or (_s<=0 and _i<_l) then ${pc}=${pc}+${B} else ${R}[${A}+3]=_i end end`;
    case 'FORLOOP':
      return `do local _s=${R}[${A}+2] local _i=${R}[${A}]+_s ${R}[${A}]=_i if (_s>0 and _i<=${R}[${A}+1]) or (_s<=0 and _i>=${R}[${A}+1]) then ${R}[${A}+3]=_i ${pc}=${pc}+${B} end end`;
    case 'TFORPREP':
      return `do local _it=${R}[${A}] if ${typeFn}(_it)~="function" then local _mt=${getmtFn}(_it) if ${typeFn}(_mt)=="table" and _mt.__iter~=nil then local _a,_b,_c=_mt.__iter(_it) ${R}[${A}]=_a ${R}[${A}+1]=_b ${R}[${A}+2]=_c elseif ${typeFn}(_it)=="table" then ${R}[${A}]=${nextFn} ${R}[${A}+1]=_it ${R}[${A}+2]=nil end end end`;
    case 'TFORCALL':
      return `do local _rt=${pack}(${R}[${A}](${R}[${A}+1],${R}[${A}+2])) for _i=1,${B} do ${R}[${A}+2+_i]=_rt[_i] end if ${R}[${A}+3]~=nil then ${R}[${A}+2]=${R}[${A}+3] ${pc}=${pc}+${C} end end`;
    case 'NOP':
      return `if ${A}==-${Math.abs(1)} then ${top}=${top} end`;
    default:
      throw new Error('unknown VM opcode: ' + opName);
  }
}

function emitDispatch(opVar, vmProfile, vars, rng, indent) {
  const entries = Object.keys(vmProfile.idToOp).map(id => ({
    id: Number(id),
    name: vmProfile.idToOp[id]
  }));

  if (vmProfile.dispatchMode === 'bst') {
    entries.sort((a, b) => a.id - b.id);
    function buildTree(lo, hi, depth) {
      const pad = '  '.repeat(depth);
      if (lo === hi) {
        const e = entries[lo];
        return pad + `if ${opVar}==${e.id} then ${opHandlerLua(e.name, vars)} end`;
      }
      if (hi - lo === 1) {
        const e0 = entries[lo], e1 = entries[hi];
        return pad + `if ${opVar}==${e0.id} then ${opHandlerLua(e0.name, vars)}\n` +
               pad + `elseif ${opVar}==${e1.id} then ${opHandlerLua(e1.name, vars)} end`;
      }
      const mid = Math.floor((lo + hi) / 2);
      return pad + `if ${opVar}<=${entries[mid].id} then\n` +
             buildTree(lo, mid, depth + 1) + '\n' +
             pad + 'else\n' +
             buildTree(mid + 1, hi, depth + 1) + '\n' +
             pad + 'end';
    }
    return buildTree(0, entries.length - 1, indent);
  }

  // Shuffled if/elseif chain (also used as fallback for handler mode to avoid closure overhead per step)
  const shuffled = rng.shuffle(entries);
  const pad = '  '.repeat(indent);
  const lines = [];
  for (let i = 0; i < shuffled.length; i++) {
    const e = shuffled[i];
    const kw = i === 0 ? 'if' : 'elseif';
    lines.push(`${pad}${kw} ${opVar}==${e.id} then ${opHandlerLua(e.name, vars)}`);
  }
  lines.push(`${pad}end`);
  return lines.join('\n');
}

/**
 * Emit the full self-contained Vellum v3.0 VM script (Lua + Luau compatible).
 */
function emitVmScript(rootProto, alpha, cipher, vmProfile, rng, gen) {
  const serializedRoot = serializeProto(rootProto, alpha, cipher, vmProfile, rng);

  // Allocate randomized identifier names
  const n = {};
  const keys = [
    'sub', 'byte', 'chr', 'concat', 'floor', 'tonum', 'tostr', 'type', 'select', 'unpack',
    'getmt', 'next', 'alpha', 'map', 'pw', 'decStr', 's', 'len', 'seed', 'want',
    'o', 'a', 'b', 'j', 'h1', 'h2', 'st', 'i', 'v', 'p', 'by', 'k',
    'bufLib', 'bitLib', 'band', 'bor', 'bxor', 'shl', 'shr', 'bnot',
    'pack', 'uvGet', 'uvSet', 'closeUvs', 'protoMac', 'decConsts', 'setmt', 'rawset', 'makeClosure', 'exec',
    'root', 'env', 'probe', 'probeDelta',
    'R', 'K', 'P', 'pc', 'top', 'A', 'B', 'C', 'op', 'uvs', 'vargs', 'vcount', 'openUvs',
    'inst', 'pKey', 'pMac', 'delta', 'boot'
  ];
  for (const key of keys) n[key] = gen.next();

  const po = vmProfile.protoOrder; // logical -> physical (0-based), add +1 for Lua
  const idxCode = po[0] + 1;
  const idxConsts = po[1] + 1;
  const idxProtos = po[2] + 1;
  const idxUpvals = po[3] + 1;
  const idxParams = po[4] + 1;
  const idxVararg = po[5] + 1;
  const idxMaxStack = po[6] + 1;
  const idxKey = po[7] + 1;
  const idxMac = po[8] + 1;

  const io = vmProfile.instOrder; // logical -> physical (0-based), add +1 for Lua
  const iOp = io[0] + 1;
  const iA = io[1] + 1;
  const iB = io[2] + 1;
  const iC = io[3] + 1;

  const cNil = vmProfile.constTags.nil;
  const cBool = vmProfile.constTags.bool;
  const cNum = vmProfile.constTags.num;
  const cStr = vmProfile.constTags.str;

  const L = [];
  // Clean runtime library locals (Luau + Lua 5.1/5.4 + LuaJIT compatible)
  L.push(`local ${n.sub},${n.byte},${n.chr},${n.concat},${n.floor}=string.sub,string.byte,string.char,table.concat,math.floor`);
  L.push(`local ${n.tonum},${n.tostr},${n.type},${n.select},${n.getmt},${n.next}=tonumber,tostring,type,select,getmetatable,next`);
  L.push(`local ${n.unpack}=table.unpack or unpack`);
  L.push(`local ${n.setmt},${n.rawset}=setmetatable,rawset`);
  L.push(`local ${n.bufLib}=(type(buffer)=="table" and buffer) or nil`);
  L.push(`local ${n.bitLib}=(type(bit32)=="table" and bit32) or (type(bit)=="table" and bit) or nil`);

  // Bitwise helper setup (native bit32 on Roblox Luau & Lua 5.2+, bit on LuaJIT, pure math fallback on 5.1)
  L.push(`local ${n.band},${n.bor},${n.bxor},${n.shl},${n.shr},${n.bnot}`);
  L.push(`if ${n.bitLib} then`);
  L.push(`  ${n.band}=${n.bitLib}.band ${n.bor}=${n.bitLib}.bor ${n.bxor}=${n.bitLib}.bxor`);
  L.push(`  ${n.shl}=${n.bitLib}.lshift ${n.shr}=${n.bitLib}.rshift ${n.bnot}=${n.bitLib}.bnot`);
  L.push(`else`);
  L.push(`  ${n.band}=function(x,y) local r,p=0,1 x=x%4294967296 y=y%4294967296 for _=0,31 do local a,b=x%2,y%2 if a==1 and b==1 then r=r+p end x=(x-a)/2 y=(y-b)/2 p=p*2 end return r end`);
  L.push(`  ${n.bor}=function(x,y) local r,p=0,1 x=x%4294967296 y=y%4294967296 for _=0,31 do local a,b=x%2,y%2 if a==1 or b==1 then r=r+p end x=(x-a)/2 y=(y-b)/2 p=p*2 end return r end`);
  L.push(`  ${n.bxor}=function(x,y) local r,p=0,1 x=x%4294967296 y=y%4294967296 for _=0,31 do local a,b=x%2,y%2 if a~=b then r=r+p end x=(x-a)/2 y=(y-b)/2 p=p*2 end return r end`);
  L.push(`  ${n.shl}=function(x,y) return ${n.floor}((x%4294967296)*(2^y))%4294967296 end`);
  L.push(`  ${n.shr}=function(x,y) return ${n.floor}((x%4294967296)/(2^y))%4294967296 end`);
  L.push(`  ${n.bnot}=function(x) return 4294967295-(x%4294967296) end`);
  L.push(`end`);

  // Exact nil-preserving pack helper
  L.push(`local ${n.pack}=function(...) return {_n=${n.select}("#",...),...} end`);

  // Custom alphabet map (randomized per build)
  L.push(`local ${n.alpha}="${alpha}"`);
  L.push(`local ${n.map}={}`);
  L.push(`for ${n.k}=1,64 do ${n.map}[${n.sub}(${n.alpha},${n.k},${n.k})]=${n.k}-1 end`);
  L.push(`local ${n.pw}={1,2,4,8,16,32,64,128}`);

  // Keystream mode expression matching codec.js
  let ksExpr;
  if (cipher.mode === 0) ksExpr = `${n.st}%256`;
  else if (cipher.mode === 1) ksExpr = `(${n.st}+${cipher.salt}+(${n.j}))%256`;
  else ksExpr = `(${n.st}+((${n.j})*${cipher.salt})%256)%256`;

  // Encrypted string decoder (uses buffer fast path on Luau when available, with silent MAC drift)
  L.push(`local ${n.decStr}=function(${n.s},${n.len},${n.seed},${n.want})`);
  L.push(`  local ${n.o},${n.a},${n.b},${n.j}=${n.s}~="" and {} or {},0,0,0`);
  L.push(`  local ${n.st}=${n.seed}%${cipher.mod} if ${n.st}<=0 then ${n.st}=1 end`);
  L.push(`  local ${n.h1}=(${n.seed}*${cipher.hashMul}+${cipher.macSecret})%${cipher.hashMod}`);
  L.push(`  local ${n.h2}=(${n.seed}*${cipher.hashMul2}+${cipher.salt})%${cipher.hashMod2}`);
  L.push(`  local _useBuf=${n.bufLib}~=nil and ${n.bufLib}.fromstring~=nil and ${n.bufLib}.readu8~=nil`);
  L.push(`  local _sb=_useBuf and ${n.bufLib}.fromstring(${n.s}) or nil`);
  L.push(`  local _sn=#${n.s}`);
  L.push(`  for ${n.i}=1,_sn do`);
  L.push(`    local _ch=_useBuf and ${n.chr}(${n.bufLib}.readu8(_sb,${n.i}-1)) or ${n.sub}(${n.s},${n.i},${n.i})`);
  L.push(`    local ${n.v}=${n.map}[_ch] or 0`);
  L.push(`    ${n.a}=${n.a}*64+${n.v}`);
  L.push(`    ${n.b}=${n.b}+6`);
  L.push(`    if ${n.b}>=8 then`);
  L.push(`      ${n.b}=${n.b}-8`);
  L.push(`      local ${n.p}=${n.pw}[${n.b}+1]`);
  L.push(`      local ${n.by}=${n.floor}(${n.a}/${n.p})%256`);
  L.push(`      ${n.a}=${n.a}%${n.p}`);
  L.push(`      ${n.st}=(${n.st}*${cipher.mul}+${cipher.add})%${cipher.mod}`);
  L.push(`      ${n.by}=(${n.by}-${ksExpr})%256`);
  L.push(`      ` + h1Lua(n.h1, n.by, cipher.hashMul, cipher.hashAdd, cipher.hashMod, cipher.hashShape));
  L.push(`      ` + h2Lua(n.h2, `(${n.by}+(${n.h1}%256))%256`, cipher.hashMul2, cipher.hashAdd2, cipher.hashMod2, cipher.hashShape));
  L.push(`      ${n.j}=${n.j}+1`);
  L.push(`      ${n.o}[${n.j}]=${n.chr}(${n.by})`);
  L.push(`      if ${n.j}>=${n.len} then break end`);
  L.push(`    end`);
  L.push(`  end`);
  L.push(`  local _mac=(${n.h1}+${n.h2})%${cipher.hashMod}`);
  L.push(`  if _mac~=${n.want} then`);
  L.push(`    local _df=(_mac-${n.want})%256`);
  // XOR with a per-position mask in [1,255] (never 0): a non-zero XOR mask always
  // flips at least one bit, so every produced byte is guaranteed to change, unlike
  // an additive/multiplicative mask that can hit a zero delta at specific positions.
  L.push(`    for _ci=1,${n.j} do local _dm=((_df+_ci*167)%255)+1 ${n.o}[_ci]=${n.chr}(${n.bxor}(${n.byte}(${n.o}[_ci] or "\\0"),_dm)) end`);
  L.push(`  end`);
  L.push(`  return ${n.concat}(${n.o})`);
  L.push(`end`);

  // Upvalue cell helpers (open cell: {regs, idx}, closed cell: {val, nil})
  L.push(`local ${n.uvGet}=function(u) if u[2] then return u[1][u[2]] else return u[1] end end`);
  L.push(`local ${n.uvSet}=function(u,val) if u[2] then u[1][u[2]]=val else u[1]=val end end`);
  L.push(`local ${n.closeUvs}=function(ov,from) for idx,u in ${n.next},ov do if idx>=from then u[1]=u[1][u[2]] u[2]=nil ov[idx]=nil end end end`);

  // Behavioral environment probe folded into VM opcode decoding key (NO bare error branch!)
  L.push(`local ${n.probe}=((${n.byte}("V")*31+${n.byte}("e")*17+#${n.sub}("abc",2,3)+#${n.concat}({"x","y"})+${n.floor}(7/2))+${vmProfile.probeSalt})%${vmProfile.probeMod}`);
  L.push(`local ${n.probeDelta}=${n.probe}-${vmProfile.expectedProbe}`);

  // Per-prototype keyed MAC (computed directly from raw encoded bytecode & constants)
  L.push(`local ${n.protoMac}=function(pr)`);
  L.push(`  local pk=pr[${idxKey}]`);
  L.push(`  local h1=(pk*${cipher.hashMul}+${cipher.macSecret})%${cipher.hashMod}`);
  L.push(`  local h2=(pk*${cipher.hashMul2}+${cipher.salt})%${cipher.hashMod2}`);
  L.push(`  local cd=pr[${idxCode}]`);
  L.push(`  for i=1,#cd do`);
  L.push(`    local ins=cd[i]`);
  L.push(`    for j=1,4 do`);
  L.push(`      local v=ins[j] if v<0 then v=-v end v=v%65521`);
  L.push(`      ` + h1Lua('h1', 'v', cipher.hashMul, cipher.hashAdd, cipher.hashMod, cipher.hashShape));
  L.push(`      ` + h2Lua('h2', '(v+(h1%256))%256', cipher.hashMul2, cipher.hashAdd2, cipher.hashMod2, cipher.hashShape));
  L.push(`    end`);
  L.push(`  end`);
  L.push(`  local cs=pr[${idxConsts}]`);
  L.push(`  for i=1,#cs do`);
  L.push(`    local c=cs[i] local tg=c[1]`);
  L.push(`    ` + h1Lua('h1', 'tg', cipher.hashMul, cipher.hashAdd, cipher.hashMod, cipher.hashShape));
  L.push(`    if tg==${cStr} then`);
  L.push(`      ` + h2Lua('h2', 'c[3]%256', cipher.hashMul2, cipher.hashAdd2, cipher.hashMod2, cipher.hashShape));
  L.push(`    elseif tg==${cNum} then`);
  L.push(`      local nv=c[2] if nv~=nv or nv==1/0 or nv==-1/0 then nv=7 else if nv<0 then nv=-nv end nv=${n.floor}(nv)%65521 end`);
  L.push(`      ` + h2Lua('h2', 'nv%256', cipher.hashMul2, cipher.hashAdd2, cipher.hashMod2, cipher.hashShape));
  L.push(`    elseif tg==${cBool} then`);
  L.push(`      ` + h2Lua('h2', 'c[2]==1 and 1 or 2', cipher.hashMul2, cipher.hashAdd2, cipher.hashMod2, cipher.hashShape));
  L.push(`    end`);
  L.push(`  end`);
  L.push(`  return (h1+h2)%${cipher.hashMod}`);
  L.push(`end`);

  // Per-index constant decoder (decodes exactly one constant, on demand — see the
  // lazy cache built in exec() below). A full-table eager decode would put every
  // string/number/global-name constant of a prototype into one plain table the
  // instant it first runs, so a single memory dump of that table after any call
  // leaks everything the prototype ever could reference. Decoding one index at a
  // time, cached only once actually read, means a dump only ever shows what this
  // run has touched so far.
  L.push(`local ${n.decConsts}=function(pr,i)`);
  L.push(`  local c=pr[${idxConsts}][i]`);
  L.push(`  if not c then return nil end`);
  L.push(`  local tg=c[1]`);
  L.push(`  if tg==${cStr} then return ${n.decStr}(c[2],c[3],c[4],c[5])`);
  L.push(`  elseif tg==${cNum} then return c[2]`);
  L.push(`  elseif tg==${cBool} then return (c[2]~=0)`);
  L.push(`  else return nil end`);
  L.push(`end`);

  // Execution engine
  const dispatchVars = {
    R: n.R, K: n.K, P: n.P, pc: n.pc, top: n.top,
    A: n.A, B: n.B, C: n.C, env: n.env, uvs: n.uvs,
    vargs: n.vargs, vcount: n.vcount, openUvs: n.openUvs,
    closeUvs: n.closeUvs, uvGet: n.uvGet, uvSet: n.uvSet,
    pack: n.pack, unpackFn: n.unpack, makeClosure: n.makeClosure,
    concatFn: n.concat, floorFn: n.floor, tonumFn: n.tonum, tostrFn: n.tostr,
    typeFn: n.type, getmtFn: n.getmt, nextFn: n.next,
    bandFn: n.band, borFn: n.bor, bxorFn: n.bxor, shlFn: n.shl, shrFn: n.shr, bnotFn: n.bnot
  };

  L.push(`local ${n.makeClosure}`);
  L.push(`local ${n.exec}=function(pr,${n.env},${n.uvs},...)`);
  L.push(`  local _cd=pr[${idxCode}]`);
  L.push(`  local ${n.P}=pr[${idxProtos}]`);
  L.push(`  local ${n.pKey}=pr[${idxKey}]`);
  L.push(`  local ${n.pMac}=pr._mc or ${n.protoMac}(pr) pr._mc=${n.pMac}`);
  L.push(`  local ${n.delta}=${n.probeDelta}+(${n.pMac}-pr[${idxMac}])`);
  L.push(`  local ${n.K}=pr._dk`);
  L.push(`  if not ${n.K} then ${n.K}=${n.setmt}({},{__index=function(_t,_i) local _v=${n.decConsts}(pr,_i) ${n.rawset}(_t,_i,_v) return _v end}) pr._dk=${n.K} end`);
  L.push(`  local ${n.R}={} local ${n.openUvs}={}`);
  L.push(`  local _ac=${n.select}("#",...) local _pa=pr[${idxParams}]`);
  L.push(`  for i=1,_pa do ${n.R}[i]=${n.select}(i,...) end`);
  L.push(`  local ${n.vargs}={} local ${n.vcount}=0`);
  L.push(`  if pr[${idxVararg}]==1 and _ac>_pa then`);
  L.push(`    ${n.vcount}=_ac-_pa`);
  L.push(`    for i=1,${n.vcount} do ${n.vargs}[i]=${n.select}(_pa+i,...) end`);
  L.push(`  end`);
  L.push(`  local ${n.pc}=1 local ${n.top}=pr[${idxMaxStack}] local _cl=#_cd`);
  L.push(`  while ${n.pc}<=_cl do`);
  L.push(`    local ${n.inst}=_cd[${n.pc}]`);
  L.push(`    local _pk=(${n.pc}*${vmProfile.opMul}+(${n.pKey}%${vmProfile.opMod}))%${vmProfile.opMod}`);
  L.push(`    local ${n.op}=(${n.inst}[${iOp}]-${vmProfile.opBias}-_pk-${n.delta})%${vmProfile.opMod}`);
  L.push(`    local ${n.A}=${n.inst}[${iA}]-${vmProfile.aBias}-(${n.pKey}%31)`);
  L.push(`    local ${n.B}=${n.inst}[${iB}]-${vmProfile.bBias}-((${n.pc}*7+${n.pKey})%29)`);
  L.push(`    local ${n.C}=${n.inst}[${iC}]-${vmProfile.cBias}-((${n.pc}*11+${n.pKey})%23)`);
  L.push(`    ${n.pc}=${n.pc}+1`);
  L.push(emitDispatch(n.op, vmProfile, dispatchVars, rng, 2));
  L.push(`  end`);
  L.push(`end`);

  L.push(`${n.makeClosure}=function(pr,${n.env},parentR,parentUvs,parentOpen)`);
  L.push(`  local ud=pr[${idxUpvals}] local cu={}`);
  L.push(`  for i=1,#ud do`);
  L.push(`    local d=ud[i]`);
  L.push(`    if d[1]==1 then`);
  L.push(`      local ri=d[2] local u=parentOpen[ri]`);
  L.push(`      if not u then u={parentR,ri} parentOpen[ri]=u end`);
  L.push(`      cu[i]=u`);
  L.push(`    else cu[i]=parentUvs[d[2]] end`);
  L.push(`  end`);
  L.push(`  return function(...) return ${n.exec}(pr,${n.env},cu,...) end`);
  L.push(`end`);

  // Environment resolution: prefer setfenv/getfenv on Lua 5.1/LuaJIT when caller sandboxes,
  // otherwise use _ENV directly on Luau / Lua 5.2+
  L.push(`local ${n.root}=${serializedRoot}`);
  L.push(`local ${n.env}=(type(getfenv)=="function" and getfenv(1)) or _ENV or _G`);
  L.push(`return ${n.exec}(${n.root},${n.env},{},...)`);

  const inner = L.map(l => l.split('\n').map(x => x ? '  ' + x : x).join('\n')).join('\n');
  let code;
  if (rng.chance(0.5)) {
    code = 'return (function(...)\n' + inner + '\nend)(...)\n';
  } else {
    code = 'local ' + n.boot + ' = function(...)\n' + inner + '\nend\nreturn ' + n.boot + '(...)\n';
  }

  return {
    code,
    stats: {
      protos: countProtos(rootProto),
      instructions: countInstructions(rootProto),
      constants: countConsts(rootProto),
      dispatchMode: vmProfile.dispatchMode,
      outputBytes: Buffer.byteLength(code, 'utf8')
    }
  };
}

module.exports = { emitVmScript, serializeProto, computeProtoMac };
