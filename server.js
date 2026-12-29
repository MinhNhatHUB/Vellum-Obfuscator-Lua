#!/usr/bin/env node
'use strict';

/**
 * Vellum Obfuscator v2.0 - local web UI server.
 *
 *   node server.js [--port 8080] [--host 127.0.0.1] [--max-body 8] [--max-mem 1024] [--timeout 300]
 *
 * No dependencies: static files + one JSON API endpoint.
 *   GET  /            -> public/index.html
 *   GET  /api/info    -> tool metadata (version, levels, limits)
 *   POST /api/protect -> { code, level, seed?, onTamper?, diag? } -> { code, stats }
 *
 * Every API response is always JSON. Heavy work runs inside a worker thread with
 * a memory cap, so an oversized script can never take the server process down
 * (which is what used to leave the browser with an empty reply and the cryptic
 * "Unexpected end of JSON input" error).
 */

const fs = require('fs');
const http = require('http');
const path = require('path');
const { Worker } = require('worker_threads');
const { VERSION, LEVELS } = require('./lib/build');
const { PRESETS } = require('./lib/presets');

const DEFAULT_MAX_BODY_MB = 8;        // JSON payload cap
const DEFAULT_MAX_MEM_MB = 1024;      // heap cap for the worker thread
const DEFAULT_TIMEOUT_SEC = 300;      // hard ceiling for one protect job
const PUBLIC_DIR = path.join(__dirname, 'public');
const WORKER_FILE = path.join(__dirname, 'lib', 'protect-worker.js');

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8'
};

function parseArgs(argv) {
  const out = {
    port: 8080,
    host: '127.0.0.1',
    maxBodyMb: DEFAULT_MAX_BODY_MB,
    maxMemMb: DEFAULT_MAX_MEM_MB,
    timeoutSec: DEFAULT_TIMEOUT_SEC
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--port' || a === '-p') out.port = parseInt(argv[++i], 10);
    else if (a === '--host') out.host = argv[++i];
    else if (a === '--max-body') out.maxBodyMb = parseFloat(argv[++i]) || DEFAULT_MAX_BODY_MB;
    else if (a === '--max-mem') out.maxMemMb = parseInt(argv[++i], 10) || DEFAULT_MAX_MEM_MB;
    else if (a === '--timeout') out.timeoutSec = parseInt(argv[++i], 10) || DEFAULT_TIMEOUT_SEC;
  }
  if (!Number.isFinite(out.port) || out.port <= 0) out.port = 8080;
  out.maxBodyMb = Math.max(0.5, Math.min(64, out.maxBodyMb));
  out.maxMemMb = Math.max(128, out.maxMemMb);
  out.timeoutSec = Math.max(5, out.timeoutSec);
  return out;
}

function sendJson(res, status, obj) {
  if (res.writableEnded || res.destroyed) return;
  let body;
  try {
    body = JSON.stringify(obj);
  } catch (e) {
    status = 500;
    body = JSON.stringify({ error: 'Máy chủ gặp lỗi không mong đợi. Hãy thử lại.' });
  }
  try {
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'content-length': Buffer.byteLength(body),
      'cache-control': 'no-store'
    });
    res.end(body);
  } catch (e) {
    try { res.destroy(); } catch (_) {}
  }
}

function readBody(req, limitBytes) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    let settled = false;

    function done(isOk, value) {
      if (settled) return;
      settled = true;
      if (isOk) resolve(value); else reject(value);
    }

    req.on('data', (c) => {
      if (tooLarge) return;            // keep draining, the socket stays healthy
      size += c.length;
      if (size > limitBytes) {
        tooLarge = true;
        chunks.length = 0;
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => {
      if (tooLarge) {
        done(false, Object.assign(new Error('payload too large'), { status: 413 }));
      } else {
        done(true, Buffer.concat(chunks).toString('utf8'));
      }
    });
    req.on('error', (e) => done(false, e));
    req.on('aborted', () => done(false, Object.assign(new Error('request aborted'), { status: 400 })));
    req.on('close', () => {
      if (!settled && !req.complete) done(false, Object.assign(new Error('request closed'), { status: 400 }));
    });
  });
}

function serveStatic(req, res, pathname) {
  const rel = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
  const full = path.normalize(path.join(PUBLIC_DIR, rel));
  if (full !== PUBLIC_DIR && !full.startsWith(PUBLIC_DIR + path.sep)) {
    res.writeHead(403, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('forbidden');
    return;
  }
  fs.readFile(full, (err, buf) => {
    if (err) {
      res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('not found');
      return;
    }
    res.writeHead(200, {
      'content-type': MIME[path.extname(full).toLowerCase()] || 'application/octet-stream',
      'content-length': buf.length,
      'cache-control': 'no-store'
    });
    if (req.method === 'HEAD') res.end(); else res.end(buf);
  });
}

// ---------------------------------------------------------------------------
// Worker pool: one job at a time, memory-capped, so a huge script can fail
// with a clean JSON error instead of killing the server process.
// ---------------------------------------------------------------------------

let queueTail = Promise.resolve();
function enqueue(task) {
  const run = queueTail.then(task, task);
  queueTail = run.then(() => {}, () => {});
  return run;
}

function runProtect(job, cfg) {
  return new Promise((resolve, reject) => {
    let worker;
    try {
      worker = new Worker(WORKER_FILE, {
        workerData: job,
        resourceLimits: {
          maxOldGenerationSizeMb: cfg.maxMemMb,
          maxYoungGenerationSizeMb: Math.max(16, Math.min(128, Math.floor(cfg.maxMemMb / 8))),
          stackSizeMb: 8
        }
      });
    } catch (e) {
      reject(e);
      return;
    }

    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { worker.terminate(); } catch (_) {}
      reject(Object.assign(new Error('protect timeout'), { code: 'TIMEOUT' }));
    }, cfg.timeoutSec * 1000);
    if (timer.unref) timer.unref();

    worker.once('message', (m) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { worker.terminate(); } catch (_) {}
      if (m && m.ok) resolve(m);
      else reject(Object.assign(new Error((m && m.error) || 'protect failed'), { code: 'WORKER' }));
    });
    worker.once('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    worker.once('exit', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(Object.assign(new Error('worker exited with code ' + code), { code: 'EXIT' }));
    });
  });
}

function protectErrorPayload(err, cfg) {
  const code = err && err.code;
  const msg = String((err && err.message) || '');
  if (code === 'TIMEOUT') {
    return {
      status: 504,
      error: 'Xử lý quá lâu (quá ' + cfg.timeoutSec + ' giây) — thử mức bảo vệ thấp hơn hoặc chia script nhỏ ra.'
    };
  }
  if (code === 'ERR_WORKER_OUT_OF_MEMORY' || /out of memory|heap/i.test(msg)) {
    return {
      status: 507,
      error: 'Không đủ bộ nhớ để xử lý tệp này — thử mức bảo vệ thấp hơn (Yếu) hoặc chia script nhỏ ra.'
    };
  }
  if (code === 'WORKER' || code === 'EXIT') {
    return {
      status: 500,
      error: 'Không dựng được bản bảo vệ cho tệp này — thử mức bảo vệ thấp hơn hoặc kiểm tra cú pháp script.'
    };
  }
  return { status: 500, error: 'Không dựng được bản bảo vệ cho tệp này' };
}

function makeServer(overrides) {
  const cfg = Object.assign({
    maxBodyMb: DEFAULT_MAX_BODY_MB,
    maxMemMb: DEFAULT_MAX_MEM_MB,
    timeoutSec: DEFAULT_TIMEOUT_SEC
  }, overrides || {});
  const maxBodyBytes = Math.round(cfg.maxBodyMb * 1024 * 1024);

  async function handle(req, res) {
    const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));

    if (url.pathname === '/api/info') {
      return sendJson(res, 200, {
        version: VERSION,
        maxBody: maxBodyBytes,
        levels: LEVELS.map(l => ({
          id: l,
          label: PRESETS[l].label,
          layers: {
            rename: PRESETS[l].rename,
            strings: PRESETS[l].strings,
            opaque: PRESETS[l].opaque,
            cff: PRESETS[l].cff,
            container: PRESETS[l].container,
            integrity: PRESETS[l].integrity,
            hookGuard: PRESETS[l].hookGuard
          }
        }))
      });
    }

    if (url.pathname === '/api/protect') {
      if (req.method !== 'POST') {
        return sendJson(res, 405, { error: 'method not allowed' });
      }

      let raw;
      try {
        raw = await readBody(req, maxBodyBytes);
      } catch (e) {
        if (e && e.status === 413) {
          return sendJson(res, 413, {
            error: 'Tệp quá lớn: giới hạn ' + cfg.maxBodyMb + ' MB. Hãy chia script nhỏ ra.'
          });
        }
        return sendJson(res, 400, { error: 'Không đọc được dữ liệu gửi lên' });
      }

      let payload;
      try {
        payload = JSON.parse(raw || '{}');
      } catch (e) {
        return sendJson(res, 400, { error: 'JSON không hợp lệ' });
      }
      if (!payload || typeof payload !== 'object') payload = {};

      const code = typeof payload.code === 'string' ? payload.code : '';
      if (!code.trim()) return sendJson(res, 400, { error: 'Chưa có mã nguồn để bảo vệ' });
      const level = LEVELS.indexOf(payload.level) >= 0 ? payload.level : 'strong';
      const onTamper = ['abort', 'silent', 'poison'].indexOf(payload.onTamper) >= 0 ? payload.onTamper : 'abort';
      const seed = typeof payload.seed === 'string' && payload.seed.trim() ? payload.seed.trim() : undefined;

      const job = { code, level, seed, onTamper, diag: !!payload.diag };

      let result;
      try {
        result = await enqueue(() => runProtect(job, cfg));
      } catch (e) {
        console.error('[vellum] build failed:', e && e.message);
        const p = protectErrorPayload(e, cfg);
        return sendJson(res, p.status, { error: p.error });
      }

      const name = String(payload.filename || 'script.lua')
        .replace(/[\\/:*?"<>|]/g, '_')
        .replace(/\.(lua|luau|txt)$/i, '');
      return sendJson(res, 200, {
        code: result.code,
        filename: (name || 'script') + '.protected.lua',
        stats: result.stats,
        ms: result.ms,
        manifest: result.manifest
      });
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      return sendJson(res, 405, { error: 'method not allowed' });
    }
    return serveStatic(req, res, url.pathname);
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch((err) => {
      console.error('[vellum] request failed:', err && err.message);
      if (!res.headersSent) {
        sendJson(res, 500, { error: 'Máy chủ gặp lỗi không mong đợi. Hãy thử lại.' });
      } else {
        try { res.end(); } catch (_) {}
      }
    });
  });

  // generous limits: never cut a legit upload or a long build short
  server.requestTimeout = 0;
  server.headersTimeout = 60000;
  server.keepAliveTimeout = 5000;
  return server;
}

if (require.main === module) {
  const args = parseArgs(process.argv.slice(2));
  const server = makeServer({ maxBodyMb: args.maxBodyMb, maxMemMb: args.maxMemMb, timeoutSec: args.timeoutSec });

  // never let a stray error kill the local server
  process.on('uncaughtException', (e) => {
    console.error('[vellum] uncaught exception:', e && e.message);
  });
  process.on('unhandledRejection', (e) => {
    console.error('[vellum] unhandled rejection:', e && e.message);
  });

  server.listen(args.port, args.host, () => {
    console.log('Vellum Obfuscator v' + VERSION);
    console.log('web ui: http://' + args.host + ':' + args.port);
  });
}

// Plain `node server.js` (and test/server.js, which does
// `const { makeServer } = require('../server')`) only ever need the named
// exports below. The module.exports value itself is instead the http.Server
// instance makeServer() returns, with those same named exports attached to
// it as properties — an http.Server is a plain object, so this does not
// change how `require('../server').makeServer` resolves.
//
// This is so that IF something points a Vercel Function build directly at
// this file (which the project's own vercel.json/api/*.js setup does not
// do — see api/protect.js and api/info.js, the actual Vercel entrypoints),
// it gets a valid entrypoint instead of @vercel/node's launcher error
// "Invalid export found in module ... The default export must be a
// function or server.": that launcher accepts a default export that either
// is a function, or has a .listen method (i.e. an http.Server). Building
// this Server here does not bind a port — that only happens if something
// calls .listen() on it, which require()'ing this file does not do.
const defaultServer = makeServer();
defaultServer.makeServer = makeServer;
defaultServer.parseArgs = parseArgs;
module.exports = defaultServer;
