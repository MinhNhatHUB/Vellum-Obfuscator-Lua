#!/usr/bin/env node
'use strict';

/**
 * Vellum regression suite (parity + tamper + poly).
 *
 * Requires a real Lua runtime. Lookup order:
 *   $LUA, lua5.4, lua5.3, lua5.2, lua5.1, lua, luajit  (first one that answers -v)
 *
 * What it checks:
 *   1. parity   - obfuscated script prints exactly what the original prints
 *   2. poly     - same input, two seeds => different output bytes
 *   3. tamper   - flipping one payload byte must not produce the original output
 *   4. manifest - --manifest produces a valid build record
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { obfuscate, manifestFor, LEVELS } = require('../lib/build');

const CANDIDATES = process.env.LUA
  ? [process.env.LUA]
  : ['lua5.4', 'lua5.3', 'lua5.2', 'lua5.1', 'lua', 'luajit'];

function findLua() {
  for (const c of CANDIDATES) {
    const r = spawnSync(c, ['-v'], { encoding: 'utf8' });
    if (r.status === 0 || /Lua/i.test((r.stderr || '') + (r.stdout || ''))) return c;
  }
  return null;
}

const LUA = findLua();
if (!LUA) {
  console.error('no Lua runtime found (set $LUA=/path/to/lua)');
  process.exit(3);
}

const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'vellum-test-'));
let pass = 0;
let fail = 0;
const failures = [];

function check(name, ok, detail) {
  if (ok) {
    pass++;
    console.log('  ok   ' + name);
  } else {
    fail++;
    failures.push({ name, detail });
    console.log('  FAIL ' + name + (detail ? '  -> ' + String(detail).split('\n')[0].slice(0, 200) : ''));
  }
}

function runFile(file, timeout) {
  const r = spawnSync(LUA, [file], { encoding: 'utf8', timeout: timeout || 20000 });
  return {
    out: (r.stdout || '').trim(),
    err: (r.stderr || '').trim(),
    status: r.status,
    timedOut: r.error && r.error.code === 'ETIMEDOUT'
  };
}

function writeTmp(name, code) {
  const p = path.join(TMP, name);
  fs.writeFileSync(p, code, 'utf8');
  return p;
}

const fixtures = process.argv.slice(2).length
  ? process.argv.slice(2)
  : fs.readdirSync(path.join(__dirname, 'fixtures'))
    .filter(f => f.endsWith('.lua') && !/protected/.test(f))
    .map(f => path.join(__dirname, 'fixtures', f));

console.log('Lua runtime : ' + LUA);
console.log('temp dir    : ' + TMP);
console.log('fixtures    : ' + fixtures.length);
console.log('');

for (const fixture of fixtures) {
  const base = path.basename(fixture, '.lua');
  const src = fs.readFileSync(fixture, 'utf8');
  const original = runFile(fixture);
  if (original.status !== 0) {
    console.log('[' + base + '] skipped: original does not run on this runtime');
    if (original.err) console.log('       ' + original.err.split('\n')[0]);
    continue;
  }

  for (const level of LEVELS) {
    console.log('[' + base + ' / ' + level + ']');
    let res;
    try {
      res = obfuscate(src, { level, seed: 'test-' + base + '-' + level });
    } catch (e) {
      check('build', false, e && e.stack);
      continue;
    }
    check('build produced output', res.code.length > 100);
    check('generated code re-parses', !res.stats.warnings.some(w => /failed to re-parse/.test(w)),
      res.stats.warnings.join('; '));

    const out = writeTmp(base + '.' + level + '.lua', res.code);
    const got = runFile(out);

    if (got.timedOut) {
      check('runs (no hang)', false, 'timed out after 20s');
    } else {
      check('runs', got.status === 0, got.err);
      check('output matches original', got.out === original.out,
        'expected:\n' + original.out.slice(0, 300) + '\n--- got:\n' + got.out.slice(0, 300));
    }

    // polymorphism: different seed => different bytes
    const other = obfuscate(src, { level, seed: 'other-seed-' + base });
    check('output is seed-dependent', other.code !== res.code);

    // tamper: flip a byte inside the encrypted payload data (not accidental whitespace)
    const strMatch = /"([^"\n]{20,})"/.exec(res.code);
    const bytes = Buffer.from(res.code, 'utf8');
    const mid = strMatch
      ? strMatch.index + 1 + Math.floor(strMatch[1].length / 2)
      : Math.floor(bytes.length * 0.55);
    bytes[mid] = bytes[mid] === 0x41 ? 0x42 : 0x41;
    const tamperedPath = writeTmp(base + '.' + level + '.tampered.lua', bytes.toString('utf8'));
    const bad = runFile(tamperedPath, 8000);
    const survivedIntact = bad.status === 0 && bad.out === original.out;
    check('tampered build does not run clean', !survivedIntact,
      'tampered file produced identical output');

    // manifest
    const m = manifestFor(res.stats);
    const mOk = m.buildId === res.buildId && m.level === level &&
      typeof m.sizes.output === 'number' && m.sizes.output > 0;
    check('manifest is valid', mOk);
  }
  console.log('');
}

console.log('----------------------------------------');
console.log('pass: ' + pass + '   fail: ' + fail);
if (fail) {
  for (const f of failures) console.log('  x ' + f.name + (f.detail ? ': ' + f.detail : ''));
  process.exit(1);
}
console.log('all good');
