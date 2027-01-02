'use strict';

/**
 * Vercel deployment & serverless API tests (no Lua runtime needed).
 *   node test/vercel.js
 */

const assert = require('assert');
const fs = require('fs');
const http = require('http');
const path = require('path');

const infoHandler = require('../api/info');
const protectHandler = require('../api/protect');
const { MAX_INPUT_BYTES, MAX_REQUEST_BYTES } = require('../lib/vercel-limits');
const { LEVELS } = require('../lib/presets');

function mockRes() {
  return {
    statusCode: 200,
    headers: {},
    body: null,
    writableEnded: false,
    destroyed: false,
    status(c) { this.statusCode = c; return this; },
    setHeader(k, v) { this.headers[k.toLowerCase()] = v; return this; },
    json(obj) {
      this.headers['content-type'] = 'application/json; charset=utf-8';
      this.body = JSON.stringify(obj);
      this.writableEnded = true;
      return this;
    },
    send(str) {
      this.body = String(str);
      this.writableEnded = true;
      return this;
    },
    end(str) {
      if (str !== undefined) this.body = String(str);
      this.writableEnded = true;
      return this;
    },
    parsed() {
      return this.body ? JSON.parse(this.body) : null;
    }
  };
}

function httpReq(port, method, reqPath, body) {
  return new Promise((resolve, reject) => {
    const buf = body == null ? null : Buffer.from(body, 'utf8');
    const req = http.request({
      host: '127.0.0.1',
      port,
      method,
      path: reqPath,
      headers: buf ? { 'content-type': 'application/json', 'content-length': buf.length } : {}
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch (_) {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (buf) req.end(buf); else req.end();
  });
}

(async () => {
  let pass = 0;

  // 1. vercel.json sanity check
  const vercelCfg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'vercel.json'), 'utf8'));
  assert.strictEqual(vercelCfg.framework, null, 'framework should be null');
  assert.strictEqual(vercelCfg.outputDirectory, 'public', 'outputDirectory should be public');
  assert.ok(vercelCfg.functions && vercelCfg.functions['api/*.js'], 'functions config present');
  assert.strictEqual(vercelCfg.functions['api/*.js'].memory, undefined, 'memory should not be hardcoded');
  assert.strictEqual(vercelCfg.functions['api/*.js'].maxDuration, 60, 'maxDuration should be 60');
  assert.ok(fs.existsSync(path.join(__dirname, '..', 'public', 'index.html')), 'public/index.html exists');
  pass++;

  // 2. api/info (Vercel mock)
  let res = mockRes();
  infoHandler({ method: 'GET' }, res);
  assert.strictEqual(res.statusCode, 200);
  let j = res.parsed();
  assert.strictEqual(j.runtime, 'vercel');
  assert.strictEqual(j.maxBody, MAX_INPUT_BYTES);
  assert.strictEqual(j.maxRequestBytes, MAX_REQUEST_BYTES);
  assert.deepStrictEqual(j.levels.map(l => l.id), LEVELS);
  assert.ok(LEVELS.includes('roblox') && LEVELS.includes('bigfile'), 'roblox/bigfile presets exposed');
  pass++;

  // 3. api/info rejects POST with 405
  res = mockRes();
  infoHandler({ method: 'POST' }, res);
  assert.strictEqual(res.statusCode, 405);
  assert.strictEqual(res.headers.allow, 'GET, HEAD');
  pass++;

  // 4. api/info HEAD
  res = mockRes();
  infoHandler({ method: 'HEAD' }, res);
  assert.strictEqual(res.statusCode, 200);
  assert.strictEqual(res.writableEnded, true);
  pass++;

  // 5. api/protect rejects non-POST
  res = mockRes();
  await protectHandler({ method: 'GET' }, res);
  assert.strictEqual(res.statusCode, 405);
  assert.strictEqual(res.headers.allow, 'POST');
  pass++;

  // 6. api/protect handles lazy-throwing req.body getter (@vercel/node invalid JSON)
  const badReq = { method: 'POST' };
  Object.defineProperty(badReq, 'body', {
    get() { throw new Error('Invalid JSON'); }
  });
  res = mockRes();
  await protectHandler(badReq, res);
  assert.strictEqual(res.statusCode, 400);
  assert.strictEqual(res.parsed().error, 'JSON không hợp lệ');
  pass++;

  // 7. api/protect happy path (object body, noCff, target, numeric seed, path traversal filename)
  res = mockRes();
  await protectHandler({
    method: 'POST',
    body: {
      code: 'local a = 1\nlocal b = 2\nlocal c = a + b\nprint(c)\n',
      level: 'strong',
      seed: 12345,
      noCff: true,
      target: 'lua54',
      filename: '../../evil/my:script?.lua'
    }
  }, res);
  assert.strictEqual(res.statusCode, 200);
  j = res.parsed();
  assert.ok(j.code && j.code.length > 100);
  assert.strictEqual(j.stats.layers.cff, false, 'noCff respected');
  assert.strictEqual(j.stats.seed, '12345', 'numeric seed converted to string');
  assert.strictEqual(j.filename, 'my_script_.protected.lua', 'filename sanitized');
  pass++;

  // 8. api/protect Buffer body
  res = mockRes();
  await protectHandler({
    method: 'POST',
    body: Buffer.from(JSON.stringify({ code: 'print("buf")', level: 'weak', seed: 'b1' }), 'utf8')
  }, res);
  assert.strictEqual(res.statusCode, 200);
  assert.ok(res.parsed().code);
  pass++;

  // 9. api/protect enforces MAX_INPUT_BYTES cleanly with 413 JSON
  res = mockRes();
  await protectHandler({
    method: 'POST',
    body: { code: 'a'.repeat(MAX_INPUT_BYTES + 1), level: 'weak' }
  }, res);
  assert.strictEqual(res.statusCode, 413);
  assert.ok(/quá lớn/i.test(res.parsed().error));
  pass++;

  // 10. api/protect string malformed JSON -> 400 JSON
  res = mockRes();
  await protectHandler({ method: 'POST', body: '{bad' }, res);
  assert.strictEqual(res.statusCode, 400);
  assert.strictEqual(res.parsed().error, 'JSON không hợp lệ');
  pass++;

  // 11. api/protect works with raw Node http.createServer (no req.body, no res.status/json)
  const rawServer = http.createServer((rq, rs) => {
    if (rq.url === '/api/info') return infoHandler(rq, rs);
    if (rq.url === '/api/protect') return protectHandler(rq, rs);
    rs.writeHead(404); rs.end('nope');
  });
  await new Promise((r) => rawServer.listen(0, '127.0.0.1', r));
  const rawPort = rawServer.address().port;
  try {
    let r = await httpReq(rawPort, 'GET', '/api/info');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.runtime, 'vercel');

    r = await httpReq(rawPort, 'POST', '/api/protect', JSON.stringify({
      code: 'local x = 42\nprint(x)', level: 'normal', seed: 'raw1'
    }));
    assert.strictEqual(r.status, 200);
    assert.ok(r.json && r.json.code);

    r = await httpReq(rawPort, 'POST', '/api/protect', '{invalid');
    assert.strictEqual(r.status, 400);
    assert.strictEqual(r.json.error, 'JSON không hợp lệ');
  } finally {
    rawServer.close();
  }
  pass++;

  // 12. server.js with VERCEL=1 runs without worker thread and applies vercel limits
  const serverPath = require.resolve('../server');
  delete require.cache[serverPath];
  process.env.VERCEL = '1';
  const vercelServerMod = require('../server');
  delete process.env.VERCEL;
  delete require.cache[serverPath];
  const vSrv = vercelServerMod.makeServer();
  assert.strictEqual(typeof vercelServerMod.listen, 'function', 'server.js exports http.Server');
  await new Promise((r) => vSrv.listen(0, '127.0.0.1', r));
  const vPort = vSrv.address().port;
  try {
    let r = await httpReq(vPort, 'GET', '/api/info');
    assert.strictEqual(r.status, 200);
    assert.strictEqual(r.json.runtime, 'vercel');
    assert.strictEqual(r.json.maxBody, MAX_INPUT_BYTES);

    r = await httpReq(vPort, 'POST', '/api/protect', JSON.stringify({
      code: 'print("vercel-server")', level: 'strong', seed: 'vs1'
    }));
    assert.strictEqual(r.status, 200);
    assert.ok(r.json && r.json.code);

    // malformed percent-encoding returns 400, not crash
    r = await httpReq(vPort, 'GET', '/%E0%A4%A');
    assert.strictEqual(r.status, 400);
  } finally {
    vSrv.close();
  }
  pass++;

  // 13. api/protect rejects empty/array body cleanly
  res = mockRes();
  await protectHandler({ method: 'POST', body: [] }, res);
  assert.strictEqual(res.statusCode, 400);
  pass++;

  console.log('vercel tests: ' + pass + ' passed');
})().catch((e) => {
  console.error('vercel tests FAILED:', (e && e.stack) || e);
  process.exit(1);
});
