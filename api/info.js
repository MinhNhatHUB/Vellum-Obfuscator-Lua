'use strict';

/**
 * Vercel Function: GET /api/info
 *
 * Same payload shape as the /api/info route in server.js (local use), minus
 * the maxMemMb/timeoutSec fields server.js derives from its own CLI flags —
 * those don't apply here, since Vercel Functions take their memory and
 * duration from vercel.json instead. maxBody reflects this route's own,
 * smaller cap: see lib/vercel-limits.js for why it differs from server.js's
 * 8 MB default.
 */

const { VERSION, LEVELS } = require('../lib/build');
const { PRESETS } = require('../lib/presets');
const { MAX_INPUT_BYTES, MAX_REQUEST_BYTES } = require('../lib/vercel-limits');

function sendJson(res, status, obj, extraHeaders) {
  if (res.writableEnded || res.destroyed) return;
  const body = JSON.stringify(obj);
  const headers = Object.assign({
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store'
  }, extraHeaders || {});
  if (typeof res.writeHead === 'function') {
    headers['content-length'] = Buffer.byteLength(body, 'utf8');
    res.writeHead(status, headers);
    res.end(body);
  } else {
    res.status(status);
    for (const [k, v] of Object.entries(headers)) res.setHeader(k, v);
    res.json(obj);
  }
}

module.exports = (req, res) => {
  if (req.method && req.method !== 'GET' && req.method !== 'HEAD') {
    return sendJson(res, 405, { error: 'method not allowed' }, { allow: 'GET, HEAD' });
  }
  const payload = {
    version: VERSION,
    runtime: 'vercel',
    maxBody: MAX_INPUT_BYTES,
    maxRequestBytes: MAX_REQUEST_BYTES,
    levels: LEVELS.map((l) => ({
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
    if (typeof res.writeHead === 'function') {
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'content-length': Buffer.byteLength(JSON.stringify(payload), 'utf8'),
        'cache-control': 'no-store'
      });
      return res.end();
    }
    return res.status(200).setHeader('cache-control', 'no-store').end();
  }
  return sendJson(res, 200, payload);
};
  return sendJson(res, 200, payload);
};
