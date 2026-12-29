'use strict';

/**
 * Size limits for the Vercel-hosted API only (api/protect.js, api/info.js).
 *
 * `node server.js` (local use, README section 3) has its own, larger limit
 * (8 MB default, --max-body) because it is a normal Node http.Server with no
 * platform-imposed cap. This file exists because Vercel Functions are
 * different: both the request body and the (non-streamed) response body of a
 * Node.js function are capped at 4.5 MB by the platform itself, before our
 * code ever runs. See https://vercel.com/docs/functions/limitations
 * (checked 2026-12-29). A request or response over that line does not reach
 * our JSON error handling at all — the platform rejects it with its own
 * non-JSON error page (413 FUNCTION_PAYLOAD_TOO_LARGE / 500
 * FUNCTION_RESPONSE_PAYLOAD_TOO_LARGE), which is exactly the kind of broken,
 * non-JSON response server.js's own comments say to avoid.
 *
 * MAX_INPUT_BYTES is therefore sized from the obfuscator's own measured
 * output/input ratio, not guessed. Measured on this build while fixing the
 * Vercel deploy (see HANDOFF.md for the raw numbers):
 *   - level "strong" (the worst case: CFG flattening + per-function string
 *     buckets) on a 665,772-byte valid Lua file produced 3,165,032 bytes of
 *     output, ratio 4.75.
 *   - the same level on a 921,732-byte file produced 4,369,240 bytes,
 *     ratio 4.74 — already over the safety margin below the 4.5 MB cap.
 * Ratio was observed up to ~7x on very small (~2 KB) fixtures, but the
 * absolute output there is tiny regardless, so it is not the binding case.
 *
 * 800 KB of input keeps the worst measured case (~4.75x) at an output
 * around 3.8 MB, leaving headroom under 4.5 MB for the JSON wrapper
 * (filename, stats, manifest) around the obfuscated code.
 */
const MAX_INPUT_BYTES = 800 * 1024;

/**
 * Maximum raw HTTP JSON request body size accepted by the server/UI before
 * Vercel's 4.5 MiB platform limit rejects the request with a non-JSON 413.
 */
const MAX_REQUEST_BYTES = Math.floor(4.4 * 1024 * 1024);

/**
 * Hard safety net, checked after a build actually runs: if the full JSON
 * response would still land at or above this size (content-dependent, so
 * the static input cap above is not a guarantee), api/protect.js refuses to
 * send it as a normal 200 and returns a small JSON error instead — so the
 * client always gets valid JSON, never a platform-level cutoff.
 */
const MAX_RESPONSE_BYTES = 4 * 1024 * 1024; // 4 MiB, under the 4.5 MiB platform cap

module.exports = { MAX_INPUT_BYTES, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES };
