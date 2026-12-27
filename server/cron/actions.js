const path = require('node:path');
const { execFile } = require('node:child_process');
const dns = require('node:dns').promises;
const net = require('node:net');
const https = require('node:https');

const scripts = Object.freeze({ 'log-datetime': path.resolve(__dirname, '../../scripts/cron/log-datetime.sh') });

function validateScript(name) {
  if (typeof name !== 'string' || !Object.hasOwn(scripts, name)) throw new Error('Script is not allowlisted.');
}

function runScript(name) {
  validateScript(name);
  return new Promise((resolve, reject) => {
    execFile('/bin/bash', [scripts[name]], { timeout: 30000, maxBuffer: 102400, shell: false }, (err, stdout) => {
      if (err) reject(new Error('Allowlisted script failed.'));
      else resolve(stdout.trim().substring(0, 500));
    });
  });
}

function publicAddress(address) {
  const version = net.isIP(address);
  if (version === 4) {
    const [a, b, c] = address.split('.').map(Number);
    return !(a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0 || (b === 88 && c === 99))) ||
      (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
      (a === 203 && b === 0 && c === 113));
  }
  if (version === 6) {
    const canonical = new URL(`https://[${address}]/`).hostname.slice(1, -1);
    const first = parseInt(canonical.split(':')[0], 16);
    return first >= 0x2000 && first <= 0x3fff &&
      !canonical.startsWith('2001:') && !canonical.startsWith('2002:') &&
      !canonical.startsWith('3fff:');
  }
  return false;
}

function validateHttpUrl(value) {
  let url;
  if (typeof value !== 'string') throw new Error('Invalid HTTPS URL.');
  try { url = new URL(value); } catch { throw new Error('Invalid HTTPS URL.'); }
  if (url.protocol !== 'https:' || url.username || url.password) throw new Error('Only HTTPS URLs without credentials are allowed.');
  const configuredHosts = process.env.CRON_HTTP_ALLOWED_HOSTS || '';
  const allowed = configuredHosts.split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
  const hostname = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (configuredHosts && !allowed.includes(hostname)) throw new Error('HTTP target is not allowlisted.');
  return { url, hostname };
}

async function runHttp(value, options = {}) {
  const { url, hostname } = validateHttpUrl(value);
  const lookup = options.lookup || dns.lookup;
  const addresses = net.isIP(hostname) ? [{ address: hostname, family: net.isIP(hostname) }] : await lookup(hostname, { all: true, verbatim: true });
  if (!addresses.length || addresses.some(entry => !publicAddress(entry.address))) throw new Error('HTTP target resolves to a prohibited address.');
  const selected = addresses[0];
  return new Promise((resolve, reject) => {
    const request = (options.request || https.request)(url, {
      method: 'PUT',
      agent: false,
      lookup: (_host, opts, callback) => opts.all
        ? callback(null, [selected])
        : callback(null, selected.address, selected.family),
    }, response => {
      response.resume();
      const code = response.statusCode || 0;
      if (code < 200 || code >= 300) reject(new Error(`HTTP ${code}`));
      else resolve(`HTTP ${code}`);
    });
    const timer = setTimeout(() => request.destroy(new Error('HTTP request timed out.')), 30000);
    request.on('close', () => clearTimeout(timer));
    request.on('error', reject);
    request.end();
  });
}

module.exports = { validateScript, runScript, validateHttpUrl, runHttp, publicAddress };
