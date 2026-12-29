'use strict';

/**
 * Runs the protection pipeline inside a worker thread so the HTTP server
 * process is insulated from heavy jobs: memory caps, hard timeout and any
 * thrown error are reported back as a normal message instead of a crash.
 */

const { parentPort, workerData } = require('worker_threads');
const { obfuscate, manifestFor } = require('./build');

const t0 = process.hrtime.bigint();

try {
  const res = obfuscate(workerData.code, {
    level: workerData.level,
    seed: workerData.seed,
    onTamper: workerData.onTamper,
    diag: workerData.diag,
    noCff: workerData.noCff,
    target: workerData.target
  });
  const ms = Number(process.hrtime.bigint() - t0) / 1e6;
  parentPort.postMessage({
    ok: true,
    code: res.code,
    stats: res.stats,
    ms: Math.round(ms),
    manifest: manifestFor(res.stats)
  });
} catch (e) {
  parentPort.postMessage({ ok: false, error: String((e && e.message) || e) });
}
