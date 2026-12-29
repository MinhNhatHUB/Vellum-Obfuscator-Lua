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
const { VERSION, LEVELS, obfuscate, manifestFor } = require('./lib/build');
const { PRESETS } = require('./lib/presets');
const { MAX_INPUT_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES } = require('./lib/vercel-limits');

const IS_VERCEL = !!process.env.VERCEL;
const DEFAULT_MAX_BODY_MB = 8;        // JSON payload cap (local)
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
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.lua': 'text/plain; charset=utf-8',
  '.luau': 'text/plain; charset=utf-8'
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
  let decoded;
  try {
    decoded = decodeURIComponent(pathname);
  } catch (e) {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('bad request');
    return;
  }
  if (decoded.indexOf('\0') >= 0) {
    res.writeHead(400, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('bad request');
    return;
  }
  const rel = decoded === '/' ? 'index.html' : decoded.replace(/^\/+/, '');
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

function sanitizeFilename(input) {
  const raw = typeof input === 'string' ? input : 'script.lua';
  const base = raw.split(/[\\/]/).pop() || 'script.lua';
  const cleaned = base
    .replace(/[\x00-\x1f\x7f:*?"<>|]/g, '_')
    .replace(/\.(lua|luau|txt)$/i, '')
    .replace(/^\.+|\.+$/g, '')
    .trim();
  return (cleaned || 'script').slice(0, 120) + '.protected.lua';
}

function formatLimit(bytes) {
  if (bytes >= 1048576) return (bytes / 1048576).toFixed(1) + ' MB';
  return Math.round(bytes / 1024) + ' KB';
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
      error: 'Không dựng được bản bảo vệ cho tệp này' + (msg ? ': ' + msg : ' — thử mức bảo vệ thấp hơn hoặc kiểm tra cú pháp script.')
    };
  }
  return { status: 500, error: 'Không dựng được bản bảo vệ cho tệp này' + (msg ? ': ' + msg : '') };
}

function makeServer(overrides) {
  const cfg = Object.assign({
    maxBodyMb: DEFAULT_MAX_BODY_MB,
    maxMemMb: DEFAULT_MAX_MEM_MB,
    timeoutSec: DEFAULT_TIMEOUT_SEC
  }, overrides || {});
  const maxBodyBytes = IS_VERCEL && !(overrides && overrides.maxBodyMb)
    ? MAX_INPUT_BYTES
    : Math.round(cfg.maxBodyMb * 1024 * 1024);
  const maxRequestBytes = IS_VERCEL && !(overrides && overrides.maxBodyMb)
    ? MAX_REQUEST_BYTES
    : maxBodyBytes;

  async function handle(req, res) {
    let url;
    try {
      url = new URL(req.url || '/', 'http://' + (req.headers.host || 'localhost'));
    } catch (e) {
      return sendJson(res, 400, { error: 'URL không hợp lệ' });
    }

    if (url.pathname === '/api/info') {
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        return sendJson(res, 405, { error: 'method not allowed' });
      }
      const infoPayload = {
        version: VERSION,
        runtime: IS_VERCEL ? 'vercel' : 'local',
        maxBody: maxBodyBytes,
        maxRequestBytes,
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
      };
      if (req.method === 'HEAD') {
        const b = JSON.stringify(infoPayload);
        res.writeHead(200, {
          'content-type': 'application/json; charset=utf-8',
          'content-length': Buffer.byteLength(b),
          'cache-control': 'no-store'
        });
        return res.end();
      }
      return sendJson(res, 200, infoPayload);
    }

    if (url.pathname === '/api/protect') {
      if (req.method !== 'POST') {
        return sendJson(res, 405, { error: 'method not allowed' });
      }

      let raw;
      try {
        raw = await readBody(req, maxRequestBytes);
      } catch (e) {
        if (e && e.status === 413) {
          return sendJson(res, 413, {
            error: 'Tệp quá lớn: giới hạn ' + formatLimit(maxRequestBytes) + '. Hãy chia script nhỏ ra.'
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
      if (!payload || typeof payload !== 'object' || Array.isArray(payload)) payload = {};

      const code = typeof payload.code === 'string' ? payload.code : '';
      if (!code.trim()) return sendJson(res, 400, { error: 'Chưa có mã nguồn để bảo vệ' });
      if (Buffer.byteLength(code, 'utf8') > maxBodyBytes) {
        return sendJson(res, 413, {
          error: 'Tệp quá lớn: giới hạn ' + formatLimit(maxBodyBytes) + '. Hãy chia script nhỏ ra.'
        });
      }
      const level = LEVELS.indexOf(payload.level) >= 0 ? payload.level : 'strong';
      const onTamper = ['abort', 'silent', 'poison'].indexOf(payload.onTamper) >= 0 ? payload.onTamper : 'abort';
      const seed = (typeof payload.seed === 'string' && payload.seed.trim())
        ? payload.seed.trim()
        : (typeof payload.seed === 'number' && Number.isFinite(payload.seed) ? String(payload.seed) : undefined);
      const noCff = !!payload.noCff;
      const target = typeof payload.target === 'string' && payload.target.trim() ? payload.target.trim() : undefined;

      const job = { code, level, seed, onTamper, diag: !!payload.diag, noCff, target };

      let result;
      try {
        if (IS_VERCEL) {
          const t0 = process.hrtime.bigint();
          const built = obfuscate(job.code, {
            level: job.level,
            seed: job.seed,
            onTamper: job.onTamper,
            diag: job.diag,
            noCff: job.noCff,
            target: job.target
          });
          result = {
            ok: true,
            code: built.code,
            stats: built.stats,
            ms: Math.round(Number(process.hrtime.bigint() - t0) / 1e6),
            manifest: manifestFor(built.stats)
          };
        } else {
          result = await enqueue(() => runProtect(job, cfg));
        }
      } catch (e) {
        console.error('[vellum] build failed:', e && e.message);
        const p = protectErrorPayload(e, cfg);
        return sendJson(res, p.status, { error: p.error });
      }

      const responseObj = {
        code: result.code,
        filename: sanitizeFilename(payload.filename),
        stats: result.stats,
        ms: result.ms,
        manifest: result.manifest
      };
      if (IS_VERCEL && Buffer.byteLength(JSON.stringify(responseObj), 'utf8') > MAX_RESPONSE_BYTES) {
        return sendJson(res, 413, {
          error: 'Bản đã bảo vệ (' + result.stats.outputBytes + ' B, x' + result.stats.ratio +
            ') vượt quá giới hạn phản hồi 4.5 MB của Vercel. Hãy thử mức bảo vệ thấp hơn hoặc script nhỏ hơn.'
        });
      }
      return sendJson(res, 200, responseObj);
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
  server.makeServer = makeServer;
  server.parseArgs = parseArgs;
  module.exports = server;
} else {
  const defaultServer = makeServer();
  defaultServer.makeServer = makeServer;
  defaultServer.parseArgs = parseArgs;
  module.exports = defaultServer;
}
