'use strict';

/**
 * HTTP API tests for server.js. No dependencies, plain Node.
 *   node test/server.js
 */

const assert = require('assert');
const http = require('http');
const { makeServer } = require('../server');

function request(port, method, path, body) {
  return new Promise((resolve, reject) => {
    const buf = body == null ? null : Buffer.from(body, 'utf8');
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path,
      headers: buf ? { 'content-type': 'application/json', 'content-length': buf.length } : {}
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch (e) {}
        resolve({ status: res.statusCode, text, json, headers: res.headers });
      });
    });
    req.on('error', reject);
    if (buf) req.end(buf); else req.end();
  });
}

(async () => {
  const server = makeServer({ maxBodyMb: 1, maxMemMb: 512, timeoutSec: 60 });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const port = server.address().port;
  const code = 'local x = 1\nprint("hello", x)\n';
  let pass = 0;

  // 1. info
  let r = await request(port, 'GET', '/api/info');
  assert.strictEqual(r.status, 200);
  assert.ok(r.json && r.json.version, 'info has version');
  assert.strictEqual(r.json.maxBody, 1024 * 1024);
  pass++;

  // 2. happy path
  r = await request(port, 'POST', '/api/protect', JSON.stringify({ code, level: 'weak', seed: 't1' }));
  assert.strictEqual(r.status, 200, 'protect 200, got ' + r.status + ' ' + r.text.slice(0, 120));
  assert.ok(r.json.code && r.json.stats && r.json.filename.endsWith('.protected.lua'));
  assert.ok(r.json.stats.inputBytes > 0);
  pass++;

  // 3. payload over the limit -> clean 413 JSON (this used to reset the socket)
  const big = JSON.stringify({ code: 'local a = 1\n'.repeat(150000), level: 'weak' });
  assert.ok(Buffer.byteLength(big) > 1024 * 1024);
  r = await request(port, 'POST', '/api/protect', big);
  assert.strictEqual(r.status, 413, 'expected 413, got ' + r.status);
  assert.ok(r.json && /quá lớn/i.test(r.json.error || ''), 'has meaningful error');
  pass++;

  // 4. server still alive + responds after a rejected oversized request
  r = await request(port, 'GET', '/api/info');
  assert.strictEqual(r.status, 200);
  pass++;

  // 5. malformed JSON -> 400 JSON
  r = await request(port, 'POST', '/api/protect', '{"code": "local x = 1"');
  assert.strictEqual(r.status, 400);
  assert.strictEqual(r.json.error, 'JSON không hợp lệ');
  pass++;

  // 6. empty code -> 400 JSON
  r = await request(port, 'POST', '/api/protect', JSON.stringify({ code: '   ', level: 'strong' }));
  assert.strictEqual(r.status, 400);
  assert.ok(r.json.error);
  pass++;

  // 7. wrong method -> 405 JSON
  r = await request(port, 'GET', '/api/protect');
  assert.strictEqual(r.status, 405);
  assert.ok(r.json && r.json.error);
  pass++;

  // 8. two concurrent jobs both respond (queued, one at a time)
  const [a, b] = await Promise.all([
    request(port, 'POST', '/api/protect', JSON.stringify({ code, level: 'weak', seed: 'a' })),
    request(port, 'POST', '/api/protect', JSON.stringify({ code, level: 'weak', seed: 'b' }))
  ]);
  assert.strictEqual(a.status, 200);
  assert.strictEqual(b.status, 200);
  assert.notStrictEqual(a.json.stats.buildId, b.json.stats.buildId);
  pass++;

  // 9. static page still works
  r = await request(port, 'GET', '/');
  assert.strictEqual(r.status, 200);
  assert.ok(/Vellum Obfuscator/i.test(r.text));
  pass++;

  // 10. path traversal blocked
  r = await request(port, 'GET', '/..%2f..%2fserver.js');
  assert.notStrictEqual(r.status, 200);
  pass++;

  server.close();
  console.log('server tests: ' + pass + ' passed');
})().catch((e) => {
  console.error('server tests FAILED:', e && e.message);
  process.exit(1);
});
