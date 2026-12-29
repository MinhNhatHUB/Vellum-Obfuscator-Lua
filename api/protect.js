'use strict';

/**
 * Vercel Function: POST /api/protect
 *
 * v2: calls obfuscate() directly instead of handing the job to a worker
 * thread (lib/protect-worker.js, as server.js still does for local use).
 *
 * Why the change: the first version spawned lib/protect-worker.js via
 * `new Worker(path.join(__dirname, '..', 'lib', 'protect-worker.js'))`.
 * @vercel/nft (the same file tracer Vercel's build uses) traced that path
 * correctly in this sandbox, but the real deployment still failed every
 * build with the generic "Không dựng được bản bảo vệ cho tệp này" message —
 * the catch-all branch that fires for ANY worker 'error'/'exit' with no
 * further detail reaching the client. That message is consistent with the
 * worker thread failing to start or load in the actual Lambda filesystem
 * (something this sandbox cannot fully reproduce without a real deploy),
 * and it is also consistent with a genuine bug in obfuscate() itself — the
 * old code could not tell the two apart because it only logged e.message
 * server-side and sent the client a fixed string either way.
 *
 * Removing the worker hop removes that whole failure category outright
 * instead of chasing one unverifiable bundling theory, and any failure
 * that remains is now reported to the client with its real message (see
 * the catch block below) instead of being swallowed — this is a dev tool
 * for debugging a live pipeline, so an honest error beats a friendly one.
 *
 * What this trades away, plainly:
 *   - No more catchable OOM: without a worker's own heap cap, a build that
 *     genuinely runs out of memory crashes the whole function invocation.
 *     Vercel's own per-function memory limit (vercel.json, 1536 MB) is the
 *     only backstop, and a crash past it returns a non-JSON platform error,
 *     not the old clean 507 JSON. Unobserved in testing within the 800 KB
 *     input cap (see lib/vercel-limits.js) — measured builds there finish
 *     in low single-digit seconds — but it is a real, no-longer-mitigated
 *     possibility, not a guarantee removed.
 *   - No more catchable timeout at a chosen threshold: a build that runs
 *     past vercel.json's maxDuration (60 s) is killed by the platform with
 *     its own 504 FUNCTION_INVOCATION_TIMEOUT, non-JSON, instead of the old
 *     clean 504 JSON at a shorter, configurable threshold.
 *   - Everything else (body parsing, size limits, response shape) is
 *     unchanged from the first version; public/index.html needs no changes.
 */

const { obfuscate, manifestFor, LEVELS } = require('../lib/build');
const { MAX_INPUT_BYTES, MAX_RESPONSE_BYTES } = require('../lib/vercel-limits');

function sendJson(res, status, obj) {
  res.status(status).setHeader('cache-control', 'no-store');
  res.json(obj);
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
  const diag = !!payload.diag;

  const t0 = process.hrtime.bigint();
  let result;
  try {
    const built = obfuscate(code, { level, seed, onTamper, diag });
    result = {
      code: built.code,
      stats: built.stats,
      ms: Math.round(Number(process.hrtime.bigint() - t0) / 1e6),
      manifest: manifestFor(built.stats)
    };
  } catch (e) {
    console.error('[vellum] build failed:', (e && e.stack) || e);
    return sendJson(res, 500, {
      error: 'Không dựng được bản bảo vệ cho tệp này: ' + String((e && e.message) || e)
    });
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
