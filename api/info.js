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
const { MAX_INPUT_BYTES } = require('../lib/vercel-limits');

module.exports = (req, res) => {
  res.setHeader('cache-control', 'no-store');
  res.status(200).json({
    version: VERSION,
    maxBody: MAX_INPUT_BYTES,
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
  });
};
