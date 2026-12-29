'use strict';

/**
 * Edge-case regression tests covering real Lua semantic traps:
 *   - parenthesized multi-return truncation: (f()), (...), return (f()), {(f())}
 *   - CRLF / LFCR line continuations and long-string EOL normalization
 *   - NUL followed by digit in codegen.quote()
 *   - hex float literals (0x1.8p1)
 *   - forward outer/global references before local / local function when _ENV skips rename
 *   - Lua 5.1 / LuaJIT setfenv() on the whole obfuscated chunk
 *   - Lua's 200-local limit (chunk-level 195 locals & deeply nested blocks)
 *   - target options (lua51, lua52, lua53, lua54, lua55, luajit)
 *
 *   node test/edge.js
 */

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { obfuscate, LEVELS } = require('../lib/build');
const codegen = require('../lib/codegen');

function hasLua(bin) {
  const r = spawnSync(bin, ['-v'], { encoding: 'utf8' });
  return r.status === 0 || /Lua/i.test((r.stderr || '') + (r.stdout || ''));
}

const runtimes = ['lua5.4', 'lua5.3', 'lua5.1', 'luajit'].filter(hasLua);
if (!runtimes.length) {
  console.error('no Lua runtime found');
  process.exit(3);
}

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vellum-edge-'));

// 1. Direct unit check for codegen.quote() NUL + digit
assert.strictEqual(codegen.quote('\x001'), '"\\0001"');
assert.strictEqual(codegen.quote('\x079'), '"\\0079"');

const cases = [
  ['paren_truncate_multiret', null, `
local function two() return 10, 20 end
print((two()))
local a, b = (two())
print(a, b)
`],
  ['vararg_paren_truncate', null, `
local function f(...)
  print((...))
  local a, b = (...)
  print(a, b)
end
f(10, 20, 30)
`],
  ['return_paren_truncate', null, `
local function two() return 1, 2 end
local function one() return (two()) end
print(one())
`],
  ['table_with_parens_call', null, `
local function two() return 1, 2 end
local t = {(two())}
print(#t, t[1], t[2])
`],
  ['line_continuation_crlf', null,
    'local s = "a\\\r\nb"\nprint(#s, string.byte(s,1), string.byte(s,2), string.byte(s,3))\n'],
  ['line_continuation_lfcr', null,
    'local s = "a\\\n\rb"\nprint(#s, string.byte(s,1), string.byte(s,2), string.byte(s,3))\n'],
  ['long_string_crlf', null,
    'local s = [[\r\na\r\nb\rc]]\nprint(#s, string.byte(s,1), string.byte(s,2), string.byte(s,3), string.byte(s,4), string.byte(s,5))\n'],
  ['hex_float_literal', 'lua5.4', `
local x = 0x1.8p1
print(x, type(x))
`],
  ['env_present_forward_read_before_local', 'lua5.4', `
local _e = _ENV
x = "GLOBAL"
print(x, _G.x)
local x = "LOCAL"
print(x, _G.x)
`],
  ['env_present_forward_call_before_local_fn', 'lua5.4', `
local _e = _ENV
local function bar() return "OUTER_BAR" end
local function f()
  local a = bar()
  local function bar() return "INNER_BAR" end
  local b = bar()
  return a .. ":" .. b
end
print(f())
`],
  ['env_present_outer_bar_before_local_fn', 'lua5.4', `
local _e = _ENV
function bar() return "GLOBAL_BAR" end
local function f()
  local a = bar()
  local function bar() return "LOCAL_BAR" end
  local b = bar()
  return a .. ":" .. b
end
print(f())
`],
  ['env_present_closure_forward_ref', 'lua5.4', `
local _e = _ENV
local function outer() return "OUTER" end
local function test()
  local function f() return outer() end
  local function outer() return "INNER" end
  return f() .. ":" .. outer()
end
print(test())
`],
  ['env_present_table_key_not_conflict', 'lua5.4', `
local _e = _ENV
local t = { x = 1 }
local x = 2
print(t.x, x)
`],
  ['chunk_195_locals', null, (function () {
    const lines = [];
    for (let i = 0; i < 195; i++) lines.push('local v' + i + ' = "s' + i + '"');
    lines.push('print(v0, v194)');
    return lines.join('\n');
  })()],
  ['deep_nested_188_locals', null, (function () {
    const deep = ['local function deep()'];
    for (let i = 0; i < 170; i++) deep.push('  local a' + i + ' = ' + i);
    for (let d = 0; d < 18; d++) {
      deep.push('  do');
      deep.push('    local x' + d + ' = ' + d);
      deep.push('    a0 = a0 + x' + d);
      deep.push('    a1 = a1 + 1');
    }
    deep.push('    return a0 + a169');
    for (let d = 0; d < 18; d++) deep.push('  end');
    deep.push('end');
    deep.push('print(deep())');
    return deep.join('\n');
  })()],
  ['all_256_bytes', null, `
local all = "${Array.from({ length: 256 }, (_, i) => '\\' + String(i).padStart(3, '0')).join('')}"
local sum = 0
for i = 1, #all do sum = sum + string.byte(all, i) * i end
print(#all, sum)
`],
  ['vararg_chunk_returns', null, `
local a, b = ...
return (a or 0) + (b or 0), "ok"
`]
];

let pass = 1; // unit check above
for (const [name, onlyLua, src] of cases) {
  const targets = onlyLua ? (runtimes.includes(onlyLua) ? [onlyLua] : []) : runtimes;
  for (const lua of targets) {
    const fOrig = path.join(dir, name + '.' + lua + '.orig.lua');
    fs.writeFileSync(fOrig, src, 'utf8');
    const r0 = spawnSync(lua, [fOrig], { encoding: 'utf8' });
    assert.strictEqual(r0.status, 0, name + ' original failed on ' + lua + ': ' + r0.stderr);
    const want = r0.stdout.trim();
    for (const level of LEVELS) {
      const targetHint = lua === 'lua5.1' ? 'lua51' : lua === 'lua5.3' ? 'lua53' : lua === 'luajit' ? 'luajit' : 'lua54';
      const res = obfuscate(src, { level, seed: 'edge-' + name + '-' + level, target: targetHint });
      const fObf = path.join(dir, name + '.' + lua + '.' + level + '.lua');
      fs.writeFileSync(fObf, res.code, 'utf8');
      const r = spawnSync(lua, [fObf], { encoding: 'utf8' });
      assert.strictEqual(r.status, 0, name + '/' + lua + '/' + level + ' failed: ' + r.stderr);
      assert.strictEqual(r.stdout.trim(), want,
        name + '/' + lua + '/' + level + ' mismatch: want ' + JSON.stringify(want) + ' got ' + JSON.stringify(r.stdout.trim()));
      pass++;
    }
  }
}

// setfenv whole-chunk preservation on Lua 5.1 & LuaJIT
for (const lua of runtimes.filter(r => r === 'lua5.1' || r === 'luajit')) {
  for (const level of LEVELS) {
    const res = obfuscate('print(MY_SANDBOX_VAR)', { level, seed: 'env-' + level });
    const wrap = 'local f, e = loadstring(' + JSON.stringify(res.code) + ')\n' +
      'assert(f, e)\n' +
      'setfenv(f, setmetatable({ MY_SANDBOX_VAR = "OK_FROM_ENV" }, { __index = _G }))\n' +
      'f()\n';
    const fp = path.join(dir, 'setfenv.' + lua + '.' + level + '.lua');
    fs.writeFileSync(fp, wrap, 'utf8');
    const r = spawnSync(lua, [fp], { encoding: 'utf8' });
    assert.strictEqual(r.status, 0, 'setfenv/' + lua + '/' + level + ' err: ' + r.stderr);
    assert.strictEqual(r.stdout.trim(), 'OK_FROM_ENV', 'setfenv/' + lua + '/' + level + ' wrong output');
    pass++;
  }
}

console.log('edge tests (' + runtimes.join(', ') + '): ' + pass + ' passed');
