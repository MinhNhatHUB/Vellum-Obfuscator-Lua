'use strict';

/**
 * Vellum v3.0 Custom Register VM Opcode & Polymorphic Encoding Profile.
 *
 * Every build generates:
 *   - a randomly permuted opcode ID table (0..N-1)
 *   - a randomly permuted instruction tuple field order [op, a, b, c]
 *   - a randomly generated instruction key mask / additive bias for opcode & operands
 *   - a randomly chosen dispatch strategy (if-chain / binary-tree / handler-table)
 *   - a randomly permuted constant tag mapping (nil, bool, num, str)
 *   - a randomly permuted prototype field layout
 */

const OP_NAMES = [
  'MOVE',
  'LOADK',
  'LOADBOOL',
  'LOADNIL',
  'GETUPVAL',
  'SETUPVAL',
  'GETGLOBAL',
  'SETGLOBAL',
  'GETTABLE',
  'SETTABLE',
  'NEWTABLE',
  'SELF',
  'ADD',
  'SUB',
  'MUL',
  'DIV',
  'IDIV',
  'MOD',
  'POW',
  'CONCAT',
  'BAND',
  'BOR',
  'BXOR',
  'SHL',
  'SHR',
  'BNOT',
  'UNM',
  'NOT',
  'LEN',
  'EQ',
  'LT',
  'LE',
  'TOSTRING',
  'JMP',
  'JMPF',
  'JMPT',
  'CALL',
  'RETURN',
  'VARARG',
  'SETLIST',
  'CLOSURE',
  'CLOSE',
  'FORPREP',
  'FORLOOP',
  'TFORPREP',
  'TFORCALL',
  'NOP'
];

const DISPATCH_MODES = ['bst', 'ifchain', 'handlers'];

function makeVmProfile(rng) {
  // Shuffle opcode IDs (use sparse randomized range with bias for extra entropy)
  const ids = [];
  for (let i = 0; i < OP_NAMES.length; i++) ids.push(i);
  const shuffledIds = rng.shuffle(ids);

  const opMap = {};
  const idToOp = {};
  for (let i = 0; i < OP_NAMES.length; i++) {
    opMap[OP_NAMES[i]] = shuffledIds[i];
    idToOp[shuffledIds[i]] = OP_NAMES[i];
  }

  // Instruction field permutation: maps logical [0=op, 1=a, 2=b, 3=c] -> physical slot (0..3)
  const instOrder = rng.shuffle([0, 1, 2, 3]);

  // Operand/opcode rolling mask parameters (keeps arithmetic strictly safe in IEEE-754 double)
  const opBias = 17 + rng.int(197);
  const opMul = 3 + rng.int(29) * 2; // odd multiplier
  const opMod = 257 + rng.int(200);
  const aBias = 11 + rng.int(97);
  const bBias = 13 + rng.int(113);
  const cBias = 19 + rng.int(131);

  // Constant type tag mapping (shuffled 4 distinct small ints)
  const tagPool = rng.shuffle([1, 2, 3, 4, 5, 6, 7, 8, 9]).slice(0, 4);
  const constTags = {
    nil: tagPool[0],
    bool: tagPool[1],
    num: tagPool[2],
    str: tagPool[3]
  };

  // Prototype metadata field permutation:
  // [code, consts, protos, upvals, numParams, isVararg, maxStack, key, mac]
  const protoOrder = rng.shuffle([0, 1, 2, 3, 4, 5, 6, 7, 8]);

  // Runtime dispatch structure
  const dispatchMode = rng.pick(DISPATCH_MODES);

  // Anti-tamper behavioral probe expected checksum seed (mixed into VM key state)
  const probeSalt = 1009 + rng.int(50000);
  const probeMod = 65521;
  // Expected behavioral fingerprint computed identically in Lua/Luau:
  // p = ((byte("V")*31 + byte("e")*17 + #sub("abc",2,3) + #concat({"x","y"}) + floor(7/2)) + probeSalt) % probeMod
  // byte("V") = 86, byte("e") = 101, #sub("abc",2,3) = 2, #concat({"x","y"}) = 2, floor(7/2) = 3
  const probeBase = 86 * 31 + 101 * 17 + 2 + 2 + 3; // 4390
  const expectedProbe = (probeBase + probeSalt) % probeMod;

  // Dynamic opcode decode offset: realOp = (rawOp - opBias - (pc * opMul) - tamperDelta) % opMod
  // When tamperDelta == 0 (environment intact, MAC intact), decodes to exact opId!
  return {
    OP_NAMES,
    opMap,
    idToOp,
    instOrder,
    opBias,
    opMul,
    opMod,
    aBias,
    bBias,
    cBias,
    constTags,
    protoOrder,
    dispatchMode,
    probeSalt,
    probeMod,
    expectedProbe
  };
}

/**
 * Encode a logical instruction [opId, a, b, c] at 1-based pc using profile.
 */
function encodeInst(opId, a, b, c, pc, protoKey, profile) {
  const k = (pc * profile.opMul + (protoKey % profile.opMod)) % profile.opMod;
  const encOp = (opId + profile.opBias + k) % profile.opMod;
  const encA = a + profile.aBias + (protoKey % 31);
  const encB = b + profile.bBias + ((pc * 7 + protoKey) % 29);
  const encC = c + profile.cBias + ((pc * 11 + protoKey) % 23);

  const logical = [encOp, encA, encB, encC];
  const out = [0, 0, 0, 0];
  for (let i = 0; i < 4; i++) {
    out[profile.instOrder[i]] = logical[i];
  }
  return out;
}

module.exports = {
  OP_NAMES,
  DISPATCH_MODES,
  makeVmProfile,
  encodeInst
};
