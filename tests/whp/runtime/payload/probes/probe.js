// SPDX-License-Identifier: GPL-2.0-or-later
// In-guest Node probe for the Chrix WHP runtime test image.
// Talks HTTP/1.1 to the loopback rt-http service on 127.0.0.1:<port>.
'use strict';

const http = require('http');
const os = require('os');

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i + 1 < argv.length; i += 2) {
    const key = argv[i];
    if (key.startsWith('--')) out[key.slice(2)] = argv[i + 1];
  }
  return out;
}

function request(port, method, path, body) {
  return new Promise((resolve, reject) => {
    const headers = { Connection: 'close' };
    let payload = null;
    if (body !== undefined && body !== null) {
      payload = Buffer.from(body, 'utf8');
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const req = http.request(
      { host: '127.0.0.1', port: Number(port), method, path, headers, timeout: 15000 },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8') }));
      }
    );
    req.on('timeout', () => req.destroy(new Error('request timeout')));
    req.on('error', reject);
    if (payload) req.write(payload);
    req.end();
  });
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const guest = args.guest;
  const token = args.token;
  const nonce = args.nonce;
  const port = Number(args.port);
  if (!guest || !token || !nonce || !Number.isInteger(port) || port < 1 || port > 65535) {
    console.log('RT_ERROR=node:usage');
    return 2;
  }

  const health = await request(port, 'GET', '/healthz');
  if (health.status !== 200) {
    console.log('RT_ERROR=node:healthz-status-' + health.status);
    return 1;
  }
  const h = JSON.parse(health.body);
  const bad = [];
  if (h.ok !== true) bad.push('ok');
  if (h.service !== 'rt-http') bad.push('service');
  if (h.guest !== guest) bad.push('guest');
  if (h.token !== token) bad.push('token');
  if (h.nonce !== nonce) bad.push('nonce');
  if (h.port !== port) bad.push('port');
  if (h.addr !== '127.0.0.1') bad.push('addr');
  if (bad.length) {
    console.log('RT_ERROR=node:health-' + bad.join(','));
    return 1;
  }

  const fact = {
    component: 'node',
    guest,
    token,
    nonce,
    node: process.version,
    v8: process.versions.v8,
    modules: process.versions.modules,
    platform: process.platform,
    arch: process.arch,
    cpus: os.cpus().length,
    pid: process.pid,
    httpStatus: 200,
  };
  const posted = await request(port, 'POST', '/fact/node', JSON.stringify(fact));
  let reply = {};
  try {
    reply = JSON.parse(posted.body);
  } catch (err) {
    reply = {};
  }
  if (posted.status !== 200 || reply.accepted !== true || reply.guest !== guest) {
    console.log('RT_ERROR=node:post-' + posted.status);
    return 1;
  }
  if (fact.cpus < 1 || !fact.node) {
    console.log('RT_ERROR=node:fact');
    return 1;
  }
  console.log('RT_PROBE=' + JSON.stringify(fact));
  return 0;
}

main().then(
  (code) => {
    process.exitCode = code;
  },
  (err) => {
    console.log('RT_ERROR=node:' + (err && err.message ? err.message : String(err)));
    process.exitCode = 1;
  }
);
