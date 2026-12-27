const { test } = require('node:test');
const assert = require('node:assert/strict');
const { EventEmitter } = require('node:events');
const { spawnSync } = require('node:child_process');
const { publicAddress, validateScript, runScript, validateHttpUrl, runHttp } = require('../server/cron/actions');
const { configured, authorized, requireAdmin } = require('../server/middleware/adminAuth');
const { validateCommand } = require('../server/redisCliCommands');
const { scanKeys } = require('../server/cache/scan');

test('key traversal uses SCAN until its cursor returns to zero', async () => {
  const calls = [];
  const redis = { scan: async (...args) => {
    calls.push(args);
    return calls.length === 1 ? ['17', ['demo:a']] : ['0', ['demo:b']];
  } };
  const keys = [];
  for await (const batch of scanKeys(redis, 'demo:*')) keys.push(...batch);
  assert.deepEqual(keys, ['demo:a', 'demo:b']);
  assert.deepEqual(calls, [['0', 'MATCH', 'demo:*', 'COUNT', 100], ['17', 'MATCH', 'demo:*', 'COUNT', 100]]);
});

test('Redis console accepts bounded read-only commands only', () => {
  assert.deepEqual(validateCommand(['get', 'demo:key']), ['GET', 'demo:key']);
  assert.deepEqual(validateCommand(['SCAN', '0', 'MATCH', 'demo:*']), ['SCAN', '0', 'MATCH', 'demo:*', 'COUNT', '100']);
  assert.throws(() => validateCommand(['SCAN', '0', 'COUNT', '101']), /COUNT/);
  assert.throws(() => validateCommand(['SCAN', '0', 'TYPE', 'string']), /MATCH and COUNT/);
  for (const command of ['DEL', 'SET', 'KEYS', 'FUNCTION', 'CLIENT', 'MIGRATE']) {
    assert.throws(() => validateCommand([command, 'x']), /not allowed/);
  }
});

test('admin access fails closed and ignores spoofed identity headers', () => {
  const previous = process.env.ADMIN_TOKEN;
  try {
    delete process.env.ADMIN_TOKEN;
    const request = token => ({ get: name => name === 'Authorization' ? token : name === 'X-MS-CLIENT-PRINCIPAL-ID' ? 'spoofed' : '' });
    assert.equal(configured(), false);
    assert.equal(authorized(request('Bearer token')), false);
    const response = { status(code) { this.code = code; return this; }, json(value) { this.value = value; return this; } };
    requireAdmin(request('Bearer token'), response, () => assert.fail('must fail closed'));
    assert.equal(response.code, 403);
    process.env.ADMIN_TOKEN = 'short';
    assert.equal(configured(), false);
    process.env.ADMIN_TOKEN = 'a-test-token-with-at-least-32-characters';
    assert.equal(authorized(request('Bearer wrong')), false);
    assert.equal(authorized(request('')), false);
    assert.equal(authorized(request('Bearer a-test-token-with-at-least-32-characters')), true);
    assert.equal(authorized({ get: name => name === 'X-Pulseboard-Authorization' ? 'Bearer a-test-token-with-at-least-32-characters' : '' }), true);
  } finally {
    if (previous === undefined) delete process.env.ADMIN_TOKEN;
    else process.env.ADMIN_TOKEN = previous;
  }
});

test('only named scripts may execute; shell commands and legacy paths are rejected', async () => {
  for (const script of ['echo owned', 'log-datetime; echo owned', '../log-datetime.sh', 'constructor']) {
    assert.throws(() => validateScript(script), /not allowlisted/);
    await assert.rejects(async () => runScript(script), /not allowlisted/);
  }
  validateScript('log-datetime');
  const child = spawnSync(process.execPath, ['-e', `
    const cp = require('node:child_process');
    cp.execFile = (file, args, opts, callback) => {
      if (file !== '/bin/bash' || args.length !== 1 || !args[0].endsWith('/scripts/cron/log-datetime.sh') || opts.shell !== false) process.exit(2);
      callback(null, 'ok');
    };
    require('./server/cron/actions').runScript('log-datetime').then(value => {
      if (value !== 'ok') process.exit(3);
    });
  `], { cwd: require('node:path').resolve(__dirname, '..'), encoding: 'utf8' });
  assert.equal(child.status, 0, child.stderr);
});

test('HTTP targets reject internal, metadata, mapped and non-HTTPS destinations', async () => {
  for (const ip of ['127.0.0.1', '10.0.1.1', '100.64.0.1', '172.16.0.1', '192.168.1.1',
    '169.254.169.254', '0.0.0.0', '224.0.0.1', '::1', 'fd00::1', 'fe80::1', '::ffff:169.254.169.254']) {
    assert.equal(publicAddress(ip), false, ip);
  }
  assert.equal(publicAddress('8.8.8.8'), true);
  assert.throws(() => validateHttpUrl('http://8.8.8.8/'), /HTTPS/);
  assert.throws(() => validateHttpUrl('https://user:pass@example.com/'), /credentials/);
  await assert.rejects(runHttp('https://example.com/', { lookup: async () => [
    { address: '8.8.8.8', family: 4 }, { address: '169.254.169.254', family: 4 },
  ] }), /prohibited/);
  const previous = process.env.CRON_HTTP_ALLOWED_HOSTS;
  try {
    process.env.CRON_HTTP_ALLOWED_HOSTS = 'api.example.com';
    assert.throws(() => validateHttpUrl('https://evil.api.example.com/'), /not allowlisted/);
    validateHttpUrl('https://api.example.com/');
    process.env.CRON_HTTP_ALLOWED_HOSTS = ' , ';
    assert.throws(() => validateHttpUrl('https://api.example.com/'), /not allowlisted/);
  } finally {
    if (previous === undefined) delete process.env.CRON_HTTP_ALLOWED_HOSTS;
    else process.env.CRON_HTTP_ALLOWED_HOSTS = previous;
  }
});

test('HTTPS connects only to the vetted address and does not follow redirects', async () => {
  let pinned;
  let requestCount = 0;
  const request = (_url, options, callback) => {
    requestCount++;
    options.lookup('example.com', {}, (_err, address) => { pinned = address; });
    options.lookup('example.com', { all: true }, (_err, addresses) => {
      assert.deepEqual(addresses, [{ address: '8.8.8.8', family: 4 }]);
    });
    const req = new EventEmitter();
    req.end = () => {
      callback({ statusCode: 302, resume() {} });
      req.emit('close');
    };
    req.destroy = err => req.emit('error', err);
    return req;
  };
  await assert.rejects(runHttp('https://example.com/', {
    lookup: async () => [{ address: '8.8.8.8', family: 4 }], request,
  }), /HTTP 302/);
  assert.equal(pinned, '8.8.8.8');
  assert.equal(requestCount, 1);
});
