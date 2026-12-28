#!/usr/bin/env node
'use strict';

/**
 * Stress run: many seeds across every fixture and level, checking that the
 * protected script still prints exactly what the original prints.
 *
 *   node test/stress.js [runsPerLevel=8]
 */

const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const { obfuscate, LEVELS } = require('../lib/build');

const LUA = process.env.LUA || 'lua5.4';
const RUNS = parseInt(process.argv[2] || '8', 10);
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'vellum-stress-'));

function run(file) {
  const r = spawnSync(LUA, [file], { encoding: 'utf8', timeout: 30000 });
  return { out: (r.stdout || '').trim(), err: (r.stderr || '').trim(), ok: r.status === 0, timeout: !!r.error };
}

const fixtures = fs.readdirSync(path.join(__dirname, 'fixtures'))
  .filter(f => f.endsWith('.lua') && !/protected/.test(f));

let total = 0, bad = 0;
for (const f of fixtures) {
  const full = path.join(__dirname, 'fixtures', f);
  const src = fs.readFileSync(full, 'utf8');
  const want = run(full);
  if (!want.ok) { console.log(f + ': original does not run, skip'); continue; }

  for (const level of LEVELS) {
    let ok = 0;
    for (let i = 0; i < RUNS; i++) {
      total++;
      const seed = 'stress-' + f + '-' + level + '-' + i;
      let res;
      try {
        res = obfuscate(src, { level, seed });
      } catch (e) {
        bad++; ok = -1;
        console.log('BUILD FAIL ' + f + ' / ' + level + ' / ' + seed + ': ' + e.message);
        continue;
      }
      const p = path.join(dir, f + '.' + level + '.' + i + '.lua');
      fs.writeFileSync(p, res.code, 'utf8');
      const got = run(p);
      if (got.ok && got.out === want.out) ok++;
      else {
        bad++;
        console.log('RUN FAIL ' + f + ' / ' + level + ' / ' + seed +
          (got.timeout ? ' (timeout)' : ': ' + (got.err.split('\n')[0] || 'output mismatch')));
      }
    }
    console.log(f + ' / ' + level + ': ' + ok + '/' + RUNS);
  }
}
console.log('---');
console.log('total ' + total + '  failures ' + bad);
if (bad) process.exit(1);
