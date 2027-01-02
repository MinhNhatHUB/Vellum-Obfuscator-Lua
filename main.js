#!/usr/bin/env node
'use strict';

const fs = require('fs');
const path = require('path');
const { obfuscate, manifestFor, VERSION, LEVELS } = require('./lib/build');

const HELP = `Vellum Obfuscator v${VERSION}

Usage:
  vellum <input.lua> [options]

Options:
  -o, --out <file>        output file (default: <input>.protected.lua)
      --level <name>      weak | normal | strong | extreme | roblox | roblox-max | bigfile (default: strong)
      --vm                force custom Register VM bytecode (no loadstring/load)
      --no-vm             disable VM mode, use v3 polymorphic container
      --seed <string>     reproducible build seed
      --on-tamper <mode>  abort | silent | poison       (default: abort)
      --target <name>     syntax hint: lua51..lua55 | luau | luajit | fivem | glua
      --watermark <text>  accepted for compatibility, ignored (no watermark in v3)
      --diag              dev builds: coded errors (VE3-<LEVEL>-CHK / -LOAD / -HOOK)
      --no-cff            disable control-flow flattening (container fallback)
      --no-minify         keep the final build pretty-printed (minified by default)
      --manifest          write <out>.build.json next to the output
      --stats             print the layer report
  -v, --version           print version
  -h, --help              this help

Levels
  weak     rename + encrypted strings + polymorphic single-block MAC container
  normal   + segmented strings + opaque guards + shuffled multi-block MAC container
  strong   custom Register VM bytecode (no loadstring/load), shuffled opcodes,
           encrypted constants, per-proto keyed MAC + silent anti-tamper (default)
  extreme  strong + denser junk-op interleave, smaller/more container blocks,
           longer output per build; use when size is not a concern
`;

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const need = () => {
      const v = argv[++i];
      if (v === undefined) fail('missing value for ' + a);
      return v;
    };
    switch (a) {
      case '-o': case '--out': out.out = need(); break;
      case '--level': out.level = need(); break;
      case '--seed': out.seed = need(); break;
      case '--on-tamper': out.onTamper = need(); break;
      case '--target': out.target = need(); break;
      case '--watermark': need(); out.watermarkIgnored = true; break;
      case '--no-watermark': out.watermarkIgnored = true; break;
      case '--vm': out.vm = true; break;
      case '--no-vm': out.noVm = true; break;
      case '--diag': out.diag = true; break;
      case '--no-cff': out.noCff = true; break;
      case '--no-minify': out.minify = false; break;
      case '--manifest': out.manifest = true; break;
      case '--stats': out.stats = true; break;
      case '-v': case '--version': out.version = true; break;
      case '-h': case '--help': out.help = true; break;
      default:
        if (a.startsWith('-')) fail('unknown option ' + a);
        out._.push(a);
    }
  }
  return out;
}

function fail(msg) {
  console.error('error: ' + msg);
  process.exit(2);
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (args.help || (!args._.length && process.stdin.isTTY)) {
    process.stdout.write(HELP);
    return;
  }
  if (args.version) {
    console.log('Vellum Obfuscator v' + VERSION);
    return;
  }
  if (args.level && LEVELS.indexOf(args.level) < 0) {
    fail('invalid level "' + args.level + '", use one of: ' + LEVELS.join(' | '));
  }
  if (args.onTamper && ['abort', 'silent', 'poison'].indexOf(args.onTamper) < 0) {
    fail('invalid --on-tamper, use abort | silent | poison');
  }

  let source, inputName;
  if (args._.length) {
    const input = args._[0];
    if (!fs.existsSync(input)) fail('input not found: ' + input);
    source = fs.readFileSync(input, 'utf8');
    inputName = path.basename(input);
  } else {
    source = fs.readFileSync(0, 'utf8');
    inputName = 'stdin.lua';
  }

  const t0 = process.hrtime.bigint();
  const res = obfuscate(source, {
    level: args.level,
    seed: args.seed,
    onTamper: args.onTamper,
    diag: args.diag,
    noCff: args.noCff,
    target: args.target,
    vm: args.vm,
    noVm: args.noVm,
    minify: args.minify
  });
  if (args.watermarkIgnored) {
    console.log('note: the watermark layer was removed — flag ignored');
  }
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;

  const outPath = args.out || (args._.length > 1
    ? args._[1]
    : (args._.length
      ? (args._[0].replace(/\.lua$/i, '') + '.protected.lua')
      : 'stdin.protected.lua'));

  fs.writeFileSync(outPath, res.code, 'utf8');

  if (args.manifest) {
    fs.writeFileSync(outPath + '.build.json', JSON.stringify(manifestFor(res.stats), null, 2), 'utf8');
  }

  console.log('Vellum v' + VERSION + '  ·  level ' + res.stats.level + '  ·  mode ' + (res.stats.mode || 'container') + '  ·  build ' + res.buildId);
  console.log('in  ' + inputName + '  (' + res.stats.inputBytes + ' B)');
  console.log('out ' + outPath + '  (' + res.stats.outputBytes + ' B, x' + res.stats.ratio + ')');
  console.log('took ' + ms.toFixed(0) + ' ms');

  if (args.stats) {
    console.log('');
    console.log('layers:');
    if (res.stats.vmUsed && res.stats.vm) {
      console.log('  vm bytecode        yes  (' + res.stats.vm.protos + ' protos / ' +
        res.stats.vm.instructions + ' ops / ' + res.stats.vm.constants + ' consts / dispatch ' +
        res.stats.vm.dispatchMode + ')');
      console.log('  loadstring/load    none (source never reconstructed in memory)');
      console.log('  keyed mac          yes (per-proto dual-lane MAC bound to opcode key)');
      console.log('  anti-tamper        silent key-bound behavioral probe');
    } else {
      console.log('  rename locals      ' + (res.stats.layers.rename ? 'yes' : 'no'));
      console.log('  string protection  ' + res.stats.layers.strings +
        '  (' + res.stats.strings + ' constants / ' + res.stats.stringBuckets + ' buckets)');
      console.log('  opaque guards      ' + (res.stats.layers.opaque ? 'yes' : 'no'));
      console.log('  cfg flattening     ' + (res.stats.layers.cff ? 'yes' : 'no'));
      console.log('  container blocks   ' + res.stats.blocks + '  (payload ' + res.stats.payloadBytes + ' B)');
      console.log('  keyed mac          yes (dual-lane MAC + randomized field order)');
    }
    console.log('  tamper reaction    ' + res.stats.onTamper + (res.stats.diag ? ' + diagnostics' : ''));
    if (res.stats.minify && res.stats.minify.applied) {
      console.log('  minify             yes (' + res.stats.minify.beforeBytes + ' -> ' +
        res.stats.minify.afterBytes + ' B)');
    } else {
      console.log('  minify             no' + (args.minify === false ? ' (--no-minify)' : ' (skipped, see warnings)'));
    }
    console.log('  parsed as          ' + (res.stats.parsedWith || 'n/a (container only)'));
    if (res.stats.warnings.length) {
      console.log('');
      for (const w of res.stats.warnings) console.log('  ! ' + w);
    }
  }
}

main();
