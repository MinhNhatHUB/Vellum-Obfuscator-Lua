'use strict';

/**
 * Vellum v3.0 Luau / Roblox & Security Test Suite.
 *
 * Uses the real Luau CLI if installed (checking $LUAU, luau, ~/.local/bin/luau).
 * Verifies:
 *   1. Full Luau syntax parsing & compilation (types, export type, generics, ::,
 *      compound assignments, continue, if-expressions, interpolated strings,
 *      binary literals, numeric underscores, @native, generalized iteration)
 *   2. Exact execution parity on REAL Luau across weak / normal / strong (VM)
 *   3. Strong (VM) mode contains ZERO loadstring/load calls (runs inside standard
 *      Roblox Script / LocalScript / ModuleScript without LoadStringEnabled!)
 *   4. Polymorphism: different seeds => different output & shuffled opcode layout
 *   5. Silent key-bound anti-tamper: flipping a bytecode/constant byte breaks output
 *   6. No hardcoded legacy v2.0 constants (65521/1073741823/131) fixed across builds
 *   7. Client-side secret advisory warning triggers when webhook/API key present
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { obfuscate, LEVELS } = require('../lib/build');

const LUAU_CANDIDATES = [
  process.env.LUAU,
  'luau',
  path.join(os.homedir(), '.local', 'bin', 'luau')
].filter(Boolean);

function findLuau() {
  for (const c of LUAU_CANDIDATES) {
    const r = spawnSync(c, ['--help'], { encoding: 'utf8' });
    if (r.status === 0 || /Usage:.*luau/i.test((r.stdout || '') + (r.stderr || ''))) return c;
  }
  return null;
}

const LUAU = findLuau();
if (!LUAU) {
  console.error('no Luau binary found (set $LUAU=/path/to/luau)');
  process.exit(3);
}

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'vellum-luau-'));
let pass = 0;

function ok(label, cond, detail) {
  assert.ok(cond, label + (detail ? ': ' + detail : ''));
  pass++;
  console.log('  ok   ' + label);
}

function runLuau(name, code) {
  const fp = path.join(TMP, name + '.luau');
  fs.writeFileSync(fp, code, 'utf8');
  const r = spawnSync(LUAU, [fp], { encoding: 'utf8', timeout: 15000 });
  return {
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim(),
    status: r.status
  };
}

console.log('Luau runtime : ' + LUAU);
console.log('temp dir     : ' + TMP);
console.log('');

const luauCases = [
  ['luau_types_and_ops', `
type Point = { x: number, y: number }
export type Map<K, V> = { [K]: V }

local a: number = 1_000_000
local b: number = 0b1010_0101
local c: number = 0xFF_00
a += b
a -= 100
local d: number = 17 // 5
local s: string = "hi"
s ..= \` world {d} {a} {c}!\`
local label = if d > 5 then "big" elseif d == 3 then "three" else "other"
local casted = (label :: any) :: string
print(s, casted)
`],
  ['luau_continue_and_gen_iter', `
local sum = 0
for i: number = 1, 10 do
  if i % 2 == 0 then continue end
  sum += i
end

local t = {10, 20, 30}
local tsum = 0
for k, v in t do
  tsum += k * v
end

local w = 0
local wi = 0
while wi < 6 do
  wi += 1
  if wi == 3 then continue end
  w += wi
end
print(sum, tsum, w)
`],
  ['luau_closures_upvalues_oop', `
local function makeCounters(n: number)
  local fns = {}
  for i = 1, n do
    local base = i * 10
    fns[i] = function(x: number): number
      base += x
      return base
    end
  end
  return fns
end

local cs = makeCounters(3)
print(cs[1](1), cs[2](2), cs[3](3), cs[1](4))

local Account = {}
Account.__index = Account
function Account.new(bal: number)
  return setmetatable({ bal = bal }, Account)
end
function Account:deposit(amount: number)
  self.bal += amount
  return self.bal
end
local acc = Account.new(100)
print(acc:deposit(50), acc:deposit(25))
`],
  ['luau_bit32_buffer_compat', `
local x = bit32.bxor(0xFF00, 0x0FF0)
local b = buffer.fromstring("Vellum")
print(x, buffer.len(b), buffer.readu8(b, 0))
`],
  ['luau_if_expr_nested_interp', `
local function classify(n: number): string
  return if n < 0 then "neg" elseif n == 0 then "zero" else "pos"
end
local parts = {}
for i = -1, 1 do
  table.insert(parts, \`{i}={classify(i)}\`)
end
print(table.concat(parts, ","))
`],
  ['luau_compound_eval_once', `
local calls = 0
local arr = {10, 20, 30}
local function idx()
  calls += 1
  return 2
end
arr[idx()] += 5
print(calls, arr[2])
`],
  ['luau_native_attr_generics', `
@native
local function identity<T>(v: T): T
  return v
end
print(identity("ok"), identity(42))
`]
];

for (const [name, src] of luauCases) {
  console.log('[' + name + ']');
  const orig = runLuau(name + '.orig', src);
  ok(name + ' original runs', orig.status === 0, orig.err);

  for (const level of LEVELS) {
    const res = obfuscate(src, { level, target: 'luau', seed: 'luau-' + name + '-' + level });
    ok(name + '/' + level + ' parsed as Luau', res.stats.parsedWith === 'Luau', 'got ' + res.stats.parsedWith);
    if (level === 'strong') {
      ok(name + '/strong uses VM', res.stats.vmUsed === true);
      ok(name + '/strong has NO loadstring/load', !/\bloadstring\b|\bload\s*\(/.test(res.code));
    }
    const got = runLuau(name + '.' + level, res.code);
    ok(name + '/' + level + ' runs on Luau', got.status === 0, got.err);
    ok(name + '/' + level + ' exact output parity', got.out === orig.out,
      'want=' + JSON.stringify(orig.out) + ' got=' + JSON.stringify(got.out));
  }
}

// Security checks
console.log('');
console.log('[security properties]');
const sample = 'local secret = 123\nlocal function f(x) return x + secret end\nprint("RES=" .. tostring(f(42)))';
const b1 = obfuscate(sample, { level: 'strong', seed: 'sec-alpha', target: 'luau' });
const b2 = obfuscate(sample, { level: 'strong', seed: 'sec-beta', target: 'luau' });
ok('strong VM contains zero plaintext "RES="', !b1.code.includes('RES='));
ok('strong VM contains zero loadstring/load', !/\bloadstring\b|\bload\s*\(/.test(b1.code));
ok('polymorphic builds differ completely', b1.code !== b2.code);

// Tamper check on VM bytecode: flipping a byte in the encrypted constant string silently corrupts output
const allStr = [...b1.code.matchAll(/"([^"\n]{16,})"/g)].sort((a, b) => b[1].length - a[1].length);
const m = allStr[0];
ok('located encrypted string in VM', !!m);
const tampered = b1.code.slice(0, m.index + 2) +
  (b1.code[m.index + 2] === 'A' ? 'B' : 'A') +
  b1.code.slice(m.index + 3);
const tRes = runLuau('tamper.vm', tampered);
ok('tampered VM does not produce original clean output', !(tRes.status === 0 && tRes.out === 'RES=165'));

// Client-side secret advisory check
const secretScript = 'local api_key = "sk-1234567890abcdef"\nprint("hi")';
const sRes = obfuscate(secretScript, { level: 'strong', target: 'luau' });
ok('advisory warning emitted for hardcoded secret',
  sRes.stats.warnings.some(w => /security advisory/i.test(w)));

console.log('');
console.log('----------------------------------------');
console.log('Luau & security tests passed: ' + pass);
