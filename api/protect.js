'use strict';

/**
 * Vercel Function: POST /api/protect
 *
 * Request/response JSON shape matches server.js's /api/protect exactly, so
 * public/index.html works unchanged against either backend. What differs
 * from server.js, and why:
 *
 *   - Body parsing: Vercel's Node.js runtime parses a JSON request body into
 *     req.body for us (see docs.vercel.com/docs/functions/runtimes/node-js,
 *     "Request body"), so the manual stream-reading server.js does
 *     (readBody) is unnecessary here and is not duplicated.
 *   - Size limits: smaller, and derived from measurement, not server.js's
 *     8 MB default — see lib/vercel-limits.js for the reasoning. A request
 *     over Vercel's own 4.5 MB platform cap never reaches this file at all;
 *     that is a platform-level rejection this code cannot intercept or turn
 *     into JSON, which is why the client-side check in public/index.html
 *     (driven by GET /api/info's maxBody) exists to keep normal web UI use
 *     from ever reaching it.
 *   - The worker thread, timeout and memory-cap plumbing below is copied
 *     from server.js's runProtect/protectErrorPayload, unchanged in logic,
 *     because that part — insulating the function from a job that runs out
 *     of control — is exactly as relevant on Vercel as it is locally.
 */

const path = require('path');
const { Worker } = require('worker_threads');
const { LEVELS } = require('../lib/build');
const { MAX_INPUT_BYTES, MAX_RESPONSE_BYTES } = require('../lib/vercel-limits');

const WORKER_FILE = path.join(__dirname, '..', 'lib', 'protect-worker.js');

// Comfortably under the memory this function is given in vercel.json (1536
// MB) and under the maxDuration configured there (60 s): see vercel.json.
const WORKER_MAX_MEM_MB = 768;
const WORKER_TIMEOUT_SEC = 50;

function sendJson(res, status, obj) {
  res.status(status).setHeader('cache-control', 'no-store');
  res.json(obj);
}

function runProtect(job) {
  return new Promise((resolve, reject) => {
    let worker;
    try {
      worker = new Worker(WORKER_FILE, {
        workerData: job,
        resourceLimits: {
          maxOldGenerationSizeMb: WORKER_MAX_MEM_MB,
          maxYoungGenerationSizeMb: Math.max(16, Math.min(128, Math.floor(WORKER_MAX_MEM_MB / 8))),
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
    }, WORKER_TIMEOUT_SEC * 1000);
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

function protectErrorPayload(err) {
  const code = err && err.code;
  const msg = String((err && err.message) || '');
  if (code === 'TIMEOUT') {
    return {
      status: 504,
      error: 'Xử lý quá lâu (quá ' + WORKER_TIMEOUT_SEC + ' giây) — thử mức bảo vệ thấp hơn hoặc chia script nhỏ ra.'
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

module.exports = async (req, res) => {
  if (req.method !== 'POST') {
    return sendJson(res, 405, { error: 'method not allowed' });
  }

  let payload = req.body;
  if (typeof payload === 'string') {
    try {
      payload = JSON.parse(payload || '{}');
    } catch (e) {
      return sendJson(res, 400, { error: 'JSON không hợp lệ' });
    }
  }
  if (!payload || typeof payload !== 'object') payload = {};

  const code = typeof payload.code === 'string' ? payload.code : '';
  if (!code.trim()) return sendJson(res, 400, { error: 'Chưa có mã nguồn để bảo vệ' });

  const codeBytes = Buffer.byteLength(code, 'utf8');
  if (codeBytes > MAX_INPUT_BYTES) {
    return sendJson(res, 413, {
      error: 'Tệp quá lớn: giới hạn ' + (MAX_INPUT_BYTES / 1048576).toFixed(1) +
        ' MB trên bản triển khai Vercel (thấp hơn bản chạy cục bộ vì Vercel giới hạn phản hồi ở 4.5 MB). Hãy chia script nhỏ ra hoặc chạy "node server.js" cục bộ.'
    });
  }

  const level = LEVELS.indexOf(payload.level) >= 0 ? payload.level : 'strong';
  const onTamper = ['abort', 'silent', 'poison'].indexOf(payload.onTamper) >= 0 ? payload.onTamper : 'abort';
  const seed = typeof payload.seed === 'string' && payload.seed.trim() ? payload.seed.trim() : undefined;

  const job = { code, level, seed, onTamper, diag: !!payload.diag };

  let result;
  try {
    result = await runProtect(job);
  } catch (e) {
    console.error('[vellum] build failed:', e && e.message);
    const p = protectErrorPayload(e);
    return sendJson(res, p.status, { error: p.error });
  }

  const name = String(payload.filename || 'script.lua')
    .replace(/[\\/:*?"<>|]/g, '_')
    .replace(/\.(lua|luau|txt)$/i, '');

  const responseObj = {
    code: result.code,
    filename: (name || 'script') + '.protected.lua',
    stats: result.stats,
    ms: result.ms,
    manifest: result.manifest
  };

  if (Buffer.byteLength(JSON.stringify(responseObj), 'utf8') > MAX_RESPONSE_BYTES) {
    return sendJson(res, 413, {
      error: 'Bản đã bảo vệ (' + result.stats.outputBytes + ' B, x' + result.stats.ratio +
        ') vượt quá giới hạn phản hồi 4.5 MB của Vercel. Hãy thử mức bảo vệ thấp hơn, script nhỏ hơn, hoặc chạy "node server.js" cục bộ (không giới hạn này).'
    });
  }

  return sendJson(res, 200, responseObj);
};
