const http = require('http');
const fs = require('fs');
const dns = require('dns').promises;
const net = require('net');
const { execFile } = require('child_process');

const OPENSSL = process.env.OPENSSL_BIN || '/usr/bin/openssl';
const PORT = process.env.PORT || 80;

// Use only the container's own OpenSSL libraries, never injected runtime paths.
const OPENSSL_ENV = { ...process.env };
delete OPENSSL_ENV.LD_PRELOAD;
delete OPENSSL_ENV.LD_LIBRARY_PATH;

// Block internal addresses so the site cannot be used to probe your network
const blocked = new net.BlockList();
[['0.0.0.0',8],['10.0.0.0',8],['100.64.0.0',10],['127.0.0.0',8],['169.254.0.0',16],
 ['172.16.0.0',12],['192.0.0.0',24],['192.168.0.0',16],['198.18.0.0',15],['224.0.0.0',3]]
  .forEach(([a, p]) => blocked.addSubnet(a, p, 'ipv4'));
const global6 = new net.BlockList();
global6.addSubnet('2000::', 3, 'ipv6');
const isPublic = ({ address, family }) =>
  family === 4 ? !blocked.check(address, 'ipv4') : global6.check(address, 'ipv6');

function cleanHost(input) {
  const h = String(input || '').trim().toLowerCase()
    .replace(/^https?:\/\//, '').replace(/[\/:?#].*$/, '').replace(/\.$/, '');
  const ok = h.length <= 253 &&
    /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/.test(h);
  return ok ? h : null;
}

// Equivalent of: openssl s_client ... -brief </dev/null  (no shell involved)
function sClient(host, ip, family, extra) {
  const target = family === 6 ? `[${ip}]:443` : `${ip}:443`;
  const args = ['s_client', '-connect', target, '-servername', host,
    '-verify_hostname', host, ...extra, '-brief'];
  return new Promise(resolve => {
    const child = execFile(OPENSSL, args, { timeout: 10000, env: OPENSSL_ENV }, (err, out, errOut) =>
      resolve(`${out}\n${errOut}`));
    child.stdin.on('error', () => {});
    child.stdin.end();
  });
}

const tls13 = group => ['-tls1_3', '-groups', group];

// SECLEVEL=0 lets the local OpenSSL offer TLS 1.0 and 1.1 so the server can answer
async function probeOld(host, ip, family) {
  const versions = [['TLSv1.2', '-tls1_2'], ['TLSv1.1', '-tls1_1'], ['TLSv1', '-tls1']];
  return Promise.all(versions.map(async ([name, flag]) => {
    const out = await sClient(host, ip, family, [flag, '-cipher', 'ALL:@SECLEVEL=0']);
    const status = /CONNECTION ESTABLISHED/.test(out) ? 'yes'
      : /alert|handshake failure|unsupported protocol|wrong version|unexpected eof|errno=104/i.test(out) ? 'no'
      : 'unknown';
    return { name, status };
  }));
}

function parse(raw) {
  const get = re => (raw.match(re) || [])[1]?.trim() || '';
  return {
    connected: /CONNECTION ESTABLISHED/.test(raw),
    protocol: get(/^Protocol version: (.*)$/m),
    cipher: get(/^Ciphersuite: (.*)$/m),
    certificate: get(/^Peer certificate: (.*)$/m),
    hash: get(/^Hash used: (.*)$/m),
    signature: get(/^Signature type: (.*)$/m),
    verification: get(/^Verification(?: error)?: (.*)$/m) || get(/^verify error:(.*)$/m),
    group: get(/^Negotiated TLS1\.3 group: (.*)$/m) || get(/^(?:Server|Peer) Temp Key: (.*)$/m),
  };
}

async function check(host) {
  let addrs;
  try { addrs = await dns.lookup(host, { all: true }); }
  catch { throw new Error(`Could not resolve ${host}. Check the spelling.`); }
  if (!addrs.every(isPublic)) throw new Error('This name points to a private or reserved address.');
  const { address, family } = addrs.find(a => a.family === 4) || addrs[0];

  let raw = await sClient(host, address, family, tls13('X25519MLKEM768'));
  if (/symbol lookup error|error while loading shared libraries|openssl: not found|No such file or directory/i.test(raw))
    throw new Error(`OpenSSL could not run on the server: ${raw.trim()}`);
  let result = parse(raw);
  const pqc = result.connected && result.group === 'X25519MLKEM768';
  if (!result.connected) {
    // Retry with classical groups to tell "no PQC" apart from "no TLS 1.3 / unreachable"
    const fallback = await sClient(host, address, family, tls13('X25519:P-256:P-384'));
    const classic = parse(fallback);
    if (classic.connected) { result = classic; raw += `\n--- classical retry ---\n${fallback}`; }
  }
  const old = await probeOld(host, address, family);
  const older = old.filter(v => v.status === 'yes').map(v => v.name);
  const unknown = old.filter(v => v.status === 'unknown').map(v => v.name);
  const protocol = [...(result.connected ? ['TLSv1.3'] : []), ...older].join(', ')
    + (unknown.length ? ` (could not check: ${unknown.join(', ')})` : '');
  return { host, ip: address, pqc, ...result, protocol, older, unknown, raw: raw.trim() };
}

let running = 0;
http.createServer(async (req, res) => {
  const send = (code, body, type = 'application/json') => {
    res.writeHead(code, { 'Content-Type': `${type}; charset=utf-8` });
    res.end(type === 'application/json' ? JSON.stringify(body) : body);
  };
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') return send(200, fs.readFileSync(__dirname + '/index.html'), 'text/html');
  if (url.pathname !== '/api/check') return send(404, { error: 'Not found' });

  const host = cleanHost(url.searchParams.get('host'));
  if (!host) return send(400, { error: 'Enter a domain name such as example.com.' });
  if (running >= 10) return send(429, { error: 'Server is busy. Try again in a few seconds.' });
  running++;
  try { send(200, await check(host)); }
  catch (e) { send(422, { error: e.message }); }
  finally { running--; }
}).listen(PORT, () => {
  console.log(`http://localhost:${PORT}`);
  execFile(OPENSSL, ['version'], { env: OPENSSL_ENV }, (e, v) => {
    const [maj, min] = (v?.match(/(\d+)\.(\d+)/) || [0, 0, 0]).slice(1).map(Number);
    if (e || maj < 3 || (maj === 3 && min < 5))
      console.warn(`WARNING: OpenSSL 3.5+ is required for X25519MLKEM768. Found: ${v || 'none'}`);
  });
});
